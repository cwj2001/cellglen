package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"github.com/cwj2001/cellglen/internal/egress/nflog"
)

type counterOutput struct{ data []byte }

func (o *counterOutput) Write(p []byte) (int, error) {
	if len(p) > 4096-len(o.data) {
		return 0, errors.New("counter response bound")
	}
	o.data = append(o.data, p...)
	return len(p), nil
}
func ReadAuditCounters(ctx context.Context, helper, id string, slot int, receipt NetworkReceipt) (nflog.CounterSnapshot, error) {
	var result nflog.CounterSnapshot
	if !filepath.IsAbs(helper) || filepath.Clean(helper) != helper || !validID.MatchString(id) || slot < 1 || slot > 32767 || receipt.Validate() != nil {
		return result, errors.New("invalid counter attachment")
	}
	data, err := json.Marshal(receipt)
	if err != nil {
		return result, err
	}
	var rawOut []byte
	res, used, daemonErr := CallHelperDaemon(ctx, helper, "audit-counters", []string{"--id", id, "--slot", strconv.Itoa(slot)}, data)
	if used {
		if res.FD != nil {
			_ = res.FD.Close()
		}
		if daemonErr != nil {
			return result, errors.New("audit counters unavailable")
		}
		if len(res.Output) > 4096 {
			return result, errors.New("counter response bound")
		}
		rawOut = res.Output
	} else {
		cmd := exec.CommandContext(ctx, "sudo", "-n", helper, "audit-counters", "--id", id, "--slot", strconv.Itoa(slot))
		cmd.WaitDelay = time.Second
		cmd.Stdin = bytes.NewReader(data)
		cmd.Stderr = io.Discard
		var out counterOutput
		cmd.Stdout = &out
		if err = cmd.Run(); err != nil {
			return result, errors.New("audit counters unavailable")
		}
		rawOut = out.data
	}
	d := json.NewDecoder(bytes.NewReader(rawOut))
	d.DisallowUnknownFields()
	if d.Decode(&result) != nil || d.Decode(new(any)) != io.EOF || result.Birth != receipt.Birth || result.Generation != receipt.Generation || result.ObservedAt.IsZero() {
		return nflog.CounterSnapshot{}, errors.New("counter receipt mismatch")
	}
	return result, nil
}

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
	cmd := exec.CommandContext(ctx, "sudo", "-n", helper, "audit-counters", "--id", id, "--slot", strconv.Itoa(slot))
	cmd.WaitDelay = time.Second
	cmd.Stdin = bytes.NewReader(data)
	cmd.Stderr = io.Discard
	var out counterOutput
	cmd.Stdout = &out
	if err = cmd.Run(); err != nil {
		return result, errors.New("audit counters unavailable")
	}
	d := json.NewDecoder(bytes.NewReader(out.data))
	d.DisallowUnknownFields()
	if d.Decode(&result) != nil || d.Decode(new(any)) != io.EOF || result.Birth != receipt.Birth || result.Generation != receipt.Generation || result.ObservedAt.IsZero() {
		return nflog.CounterSnapshot{}, errors.New("counter receipt mismatch")
	}
	return result, nil
}

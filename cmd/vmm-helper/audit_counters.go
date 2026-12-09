package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"time"

	"github.com/cwj2001/cellglen/internal/egress/nflog"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

type auditCounterOutput struct{ data []byte }

func (o *auditCounterOutput) Write(p []byte) (int, error) {
	if len(p) > 8192-len(o.data) {
		return 0, errors.New("counter output bound")
	}
	o.data = append(o.data, p...)
	return len(p), nil
}
func readAuditCounters(id string, slot int, receipt firecracker.NetworkReceipt) (nflog.CounterSnapshot, error) {
	var result nflog.CounterSnapshot
	if !identifier.MatchString(id) || slot < 1 || slot > 32767 || receipt.Validate() != nil {
		return result, errors.New("invalid audit counter identity")
	}
	err := withID(id, slot, func(s state) error {
		if err := auditCounterReceiptMatches(s.Receipt, receipt); err != nil {
			return err
		}
		device, inode, err := namespaceIdentity(slot)
		if err != nil || device != receipt.NamespaceDevice || inode != receipt.NamespaceInode {
			return errors.New("audit counter namespace mismatch")
		}
		boot, err := hostBootID()
		if err != nil || boot != receipt.BootID {
			return errors.New("audit counter boot mismatch")
		}
		return inNetworkNamespace(namespace(slot), func() error {
			var combined struct {
				NFTables []map[string]json.RawMessage `json:"nftables"`
			}
			for _, name := range []string{"denied_packets", "audit_suppressed"} {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				cmd := exec.CommandContext(ctx, "nft", "-j", "list", "counter", "inet", "cellglen_egress", name)
				var out auditCounterOutput
				cmd.Stdout, cmd.Stderr = &out, io.Discard
				err := cmd.Run()
				cancel()
				if err != nil {
					return errors.New("audit counters unavailable")
				}
				var part struct {
					NFTables []map[string]json.RawMessage `json:"nftables"`
				}
				if json.Unmarshal(out.data, &part) != nil || len(part.NFTables) > 4 {
					return errors.New("invalid counter projection")
				}
				combined.NFTables = append(combined.NFTables, part.NFTables...)
			}
			data, _ := json.Marshal(combined)
			denied, suppressed, err := nflog.ParseCounters(data)
			if err != nil {
				return err
			}
			result = nflog.CounterSnapshot{Birth: receipt.Birth, Generation: receipt.Generation, ObservedAt: time.Now().UTC(), Denied: denied, Suppressed: suppressed}
			return nil
		})
	})
	return result, err
}
func auditCounterReceiptMatches(actual, expected firecracker.NetworkReceipt) error {
	if expected.Validate() != nil || actual != expected {
		return errors.New("audit counter receipt mismatch")
	}
	return nil
}
func auditCounterRequest(data []byte) (firecracker.NetworkReceipt, error) {
	var r firecracker.NetworkReceipt
	if len(data) > 8192 {
		return r, errors.New("counter request bound")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF || r.Validate() != nil {
		return r, errors.New("invalid counter receipt")
	}
	return r, nil
}

package worker

import (
	"context"
	"errors"
	"fmt"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// WithPublishedTCPRanges carries the live application ceiling, not the
// compatibility mappings stored on the instance. Envd is always separate.
func WithPublishedTCPRanges(ctx context.Context, ranges []egress.PortRange) context.Context {
	if ranges == nil {
		return ctx
	}
	return firecracker.WithPublishedTCPRanges(ctx, core.EnvdPort, ranges)
}

func PublishedTCPRangesFromContext(ctx context.Context) []egress.PortRange {
	return firecracker.PublishedTCPRangesFromContext(ctx)
}

// A nil ceiling is a start outside dynamic node admission. An explicit empty
// ceiling publishes only envd, even if the binding has older inherited ports.
func (f *Firecracker) publishedTCPRangesForPolicy(ports []core.PortMapping, ranges []egress.PortRange) ([]uint16, []egress.PortRange) {
	if ranges != nil {
		return []uint16{core.EnvdPort}, ranges
	}
	published := make([]uint16, len(ports))
	for idx, port := range ports {
		if port.GuestPort > 0 && port.GuestPort <= 65535 {
			published[idx] = uint16(port.GuestPort)
		}
		// Invalid ports stay zero and are refused by ApplyNetwork.
	}
	return published, nil
}

type publishedReceiptKey struct{}

type publishedReceiptObserver func(context.Context, string, string, int, firecracker.NetworkReceipt) error

// WithPublishedReceiptObserver lets the owner refresh its live audit reader
// after the worker has durably replaced the slot receipt.
func WithPublishedReceiptObserver(ctx context.Context, observe func(context.Context, string, string, int, firecracker.NetworkReceipt) error) context.Context {
	return context.WithValue(ctx, publishedReceiptKey{}, publishedReceiptObserver(observe))
}

// UpdatePublishedPorts replaces only ingress. The helper retains the existing
// storage aliases and broker listeners; no guest DNS or CA bootstrap is needed.
func (f *Firecracker) UpdatePublishedPorts(ctx context.Context, i core.Instance, ports []uint16, ranges []egress.PortRange) error {
	if !identifier.MatchString(i.ID) {
		return errors.New("invalid sandbox identity")
	}
	n, err := f.readNetwork(i.ID)
	if err != nil || n.Vsock {
		return err
	}
	old := n.Receipt
	if old.Validate() != nil || old.PolicyDigest != i.Egress.Digest || egress.ValidateCaptured(i.Egress) != nil {
		return firecracker.ErrNetworkIntegrity
	}
	if ports == nil && ranges == nil {
		ports = []uint16{} // explicit replacement, not an egress-only update
	}
	plan := firecracker.NetworkPlan{Policy: i.Egress, PublishedTCP: ports, PublishedTCPRanges: ranges}
	ctx, cancel := f.w.operation(ctx)
	defer cancel()
	helper := f.w.config.Helper
	nativeID := f.resolveRunBinding(i.ID).nativeID
	updated, err := firecracker.UpdateNetwork(f.w.config.HelperContext(ctx), helper, nativeID, n.Index, plan)
	if err != nil {
		return fmt.Errorf("update published ports: %w", err)
	}
	r := updated.Receipt
	if r.Birth != old.Birth || r.BootID != old.BootID || r.NamespaceDevice != old.NamespaceDevice || r.NamespaceInode != old.NamespaceInode ||
		r.Generation <= old.Generation || r.FilterGeneration() != old.FilterGeneration() {
		return firecracker.ErrNetworkIntegrity
	}
	n.Receipt, n.Guest = r, updated.Guest
	if err := f.writeNetwork(i.ID, n); err != nil {
		return fmt.Errorf("publish network receipt: %w", err)
	}
	if f.auditAttach != nil {
		if err := f.auditAttach(ctx, helper, i.ID, n.Index, r); err != nil {
			return err
		}
	}
	if observe, ok := ctx.Value(publishedReceiptKey{}).(publishedReceiptObserver); ok {
		return observe(ctx, helper, i.ID, n.Index, r)
	}
	return nil
}

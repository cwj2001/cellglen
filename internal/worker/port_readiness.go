package worker

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// provePortListeners checks TCP publication separately from the managed guest
// application's readiness probe. For direct peers only envd is probed because
// agent-mode sandboxes may start declared application servers after creation
// (managed application mode probes separately via ProveApplication, and DNAT
// rules for all declared ports are installed by ApplyNetwork). Legacy engines
// probe every host loopback listener within the caller's operation deadline.
func (w *Worker) provePortListeners(ctx context.Context, i core.Instance, freshEnvdReady bool) error {
	if err := core.ValidateGuestPortMappings(i.Ports); err != nil {
		return err
	}
	deadline, finite := ctx.Deadline()
	if !finite || time.Until(deadline) <= 0 {
		return errors.New("host listener readiness requires a live finite deadline")
	}
	directPeer := w != nil && w.guestAddr != nil
	var dialer net.Dialer
	for {
		if err := ctx.Err(); err != nil {
			return errors.Join(errors.New("host listener readiness deadline expired"), err)
		}
		ready := true
		for _, mapping := range i.Ports {
			// Fresh /health and /init already proved the direct envd listener.
			// A proxy still needs an independent proof for every host port.
			if directPeer && (mapping.GuestPort != core.EnvdPort || freshEnvdReady) {
				continue
			}
			endpoint, direct, err := w.guestDialTarget(i, mapping.GuestPort)
			if err != nil {
				return err
			}
			attemptCtx, cancelAttempt := context.WithTimeout(ctx, 100*time.Millisecond)
			var connection net.Conn
			if direct {
				connection, err = firecracker.DialSlotPeerContext(attemptCtx, endpoint.Addr(), endpoint.Port())
			} else {
				connection, err = dialer.DialContext(attemptCtx, "tcp4", endpoint.String())
			}
			cancelAttempt()
			if err != nil {
				ready = false
				break
			}
			connection.Close()
		}
		if ready {
			return ctx.Err()
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(errors.New("host listener readiness deadline expired"), ctx.Err())
		case <-timer.C:
		}
	}
}

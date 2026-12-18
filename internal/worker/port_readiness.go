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
// application's readiness probe. All listeners must accept in one complete pass
// within the caller's existing operation deadline; no new readiness budget is added.
func (w *Worker) provePortListeners(ctx context.Context, i core.Instance) error {
	if err := core.ValidateGuestPortMappings(i.Ports); err != nil {
		return err
	}
	deadline, finite := ctx.Deadline()
	if !finite || time.Until(deadline) <= 0 {
		return errors.New("host listener readiness requires a live finite deadline")
	}
	var dialer net.Dialer
	for {
		if err := ctx.Err(); err != nil {
			return errors.Join(errors.New("host listener readiness deadline expired"), err)
		}
		ready := true
		for _, mapping := range i.Ports {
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

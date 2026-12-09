package worker

import (
	"context"
	"errors"
	"net"
	"strconv"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

// provePortListeners checks host publication separately from the managed guest
// application's readiness probe. All listeners must accept in one complete pass
// within the caller's existing operation deadline; no new readiness budget is added.
func (w *Worker) provePortListeners(ctx context.Context, i core.Instance) error {
	if err := core.ValidatePortMappings(i.Ports); err != nil {
		return err
	}
	deadline, finite := ctx.Deadline()
	if !finite || time.Until(deadline) <= 0 {
		return errors.New("host listener readiness requires a live finite deadline")
	}
	dialer := net.Dialer{Timeout: 100 * time.Millisecond}
	for {
		if err := ctx.Err(); err != nil {
			return errors.Join(errors.New("host listener readiness deadline expired"), err)
		}
		ready := true
		for _, mapping := range i.Ports {
			connection, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(mapping.HostPort)))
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

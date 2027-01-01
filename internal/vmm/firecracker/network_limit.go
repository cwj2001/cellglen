package firecracker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"runtime"
)

// ErrNetworkHelperNotDispatched means cancellation prevented a helper from
// starting. It says nothing about the cleanup of earlier operations.
var ErrNetworkHelperNotDispatched = errors.New("network helper not dispatched")

type networkNotDispatchedError struct{ err error }

func (e networkNotDispatchedError) Error() string {
	return ErrNetworkHelperNotDispatched.Error() + ": " + e.err.Error()
}
func (e networkNotDispatchedError) Unwrap() error { return e.err }
func (networkNotDispatchedError) Is(target error) bool {
	return target == ErrNetworkHelperNotDispatched
}

// Share one lifecycle budget across drivers and slots to limit contention on
// rtnl_lock and nftables commits. Guest DNS must not compete for this budget.
var networkMutations = newNetworkMutationLimiter(runtime.NumCPU())

type networkMutationLimiter struct {
	all    chan struct{}
	create chan struct{}
}

func networkMutationCaps(cpus int) (total, create int) {
	total = min(max(cpus, 8), 64)
	return total, total * 3 / 4
}

func newNetworkMutationLimiter(cpus int) networkMutationLimiter {
	total, create := networkMutationCaps(cpus)
	return networkMutationLimiter{
		all:    make(chan struct{}, total),
		create: make(chan struct{}, create),
	}
}

func withNetworkSlot(ctx context.Context, slots chan struct{}, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return networkNotDispatchedError{err: err}
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-ctx.Done():
		return networkNotDispatchedError{err: ctx.Err()}
	}
	// A permit and cancellation can become ready together.
	if err := ctx.Err(); err != nil {
		return networkNotDispatchedError{err: err}
	}
	return fn()
}

func (l networkMutationLimiter) run(ctx context.Context, verb string, fn func() error) error {
	switch verb {
	case "net-up", "net-claim":
		// Take create first so queued starts and claims never occupy the
		// slots reserved for teardown and updates. No path acquires in the
		// reverse order.
		return withNetworkSlot(ctx, l.create, func() error {
			return withNetworkSlot(ctx, l.all, fn)
		})
	case "net-down", "net-update":
		return withNetworkSlot(ctx, l.all, fn)
	default:
		return fn()
	}
}

// RunNetworkHelper runs one network command with the caller's own output
// bounds and diagnostic handling, including net-down from workers and builds.
// Mutating commands keep WaitDelay at zero so permits and operation ownership
// are held until the root helper exits.
func RunNetworkHelper(ctx context.Context, helper, verb string, stdin io.Reader, stdout, stderr io.Writer, args ...string) error {
	return networkMutations.run(ctx, verb, func() error {
		if err := ctx.Err(); err != nil {
			return networkNotDispatchedError{err: err}
		}
		var fallbackStdin io.Reader = stdin
		sock, _, resolveErr := resolveHelperDaemonSocket(ctx, helper)
		if resolveErr != nil {
			return resolveErr
		}
		if sock != "" {
			inputBytes, readErr := readAllBounded(stdin, NetworkInputLimit)
			if readErr != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return networkNotDispatchedError{err: ctxErr}
				}
				return readErr
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return networkNotDispatchedError{err: ctxErr}
			}
			waitAfterDispatch := verb == "net-up" || verb == "net-down" || verb == "net-update"
			res, used, dispatched, err := callHelperDaemon(ctx, helper, verb, args, inputBytes, waitAfterDispatch)
			if used {
				if res.FD != nil {
					_ = res.FD.Close()
				}
				if err != nil {
					if !dispatched {
						if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
							return networkNotDispatchedError{err: ctxErr}
						}
					}
					if stderr != nil && res.ErrMsg != "" {
						_, _ = io.WriteString(stderr, res.ErrMsg+"\n")
					}
					return err
				}
				if stdout != nil && len(res.Output) > 0 {
					if _, werr := stdout.Write(res.Output); werr != nil {
						return werr
					}
				}
				return nil
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return networkNotDispatchedError{err: ctxErr}
			}
			if inputBytes != nil {
				fallbackStdin = bytes.NewReader(inputBytes)
			} else {
				fallbackStdin = nil
			}
		}
		cmd := exec.CommandContext(ctx, "sudo", append([]string{"-n", helper, verb}, args...)...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = fallbackStdin, stdout, stderr
		if err := cmd.Start(); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
				return networkNotDispatchedError{err: ctxErr}
			}
			return err
		}
		return cmd.Wait()
	})
}

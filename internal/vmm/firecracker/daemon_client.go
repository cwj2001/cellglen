package firecracker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// daemonExpectedServerUID is always 0 (root) in production; tests in this
// package may override it to test unprivileged in-process Unix sockets.
var daemonExpectedServerUID uint32 = 0

// daemonAutoSocketPath defaults to DefaultHelperDaemonSocket; tests may override
// it to exercise auto-discovery without touching /run/cellglen.
var daemonAutoSocketPath = DefaultHelperDaemonSocket

var (
	helperDaemonRestartRetryWindow   = 16 * time.Second
	helperDaemonMutatingWriteTimeout = 15 * time.Second
	helperDaemonMutatingReadTimeout  = 2 * time.Minute
)

// Tests can script Unix dial errors without relying on privileges or kernel
// backlog timing. Authentication and RPC I/O always use the actual UnixConn.
var helperDaemonDialContext = (&net.Dialer{}).DialContext

var observedDaemonSockets = struct {
	sync.Mutex
	generation uint64
	byPath     map[string]uint64
}{byPath: make(map[string]uint64)}

func rememberHelperDaemonSocket(socketPath string) {
	observedDaemonSockets.Lock()
	observedDaemonSockets.generation++
	observedDaemonSockets.byPath[socketPath] = observedDaemonSockets.generation
	observedDaemonSockets.Unlock()
}

// HelperDaemonError carries an error message returned by vmm-helper daemon for
// an executed verb (mirroring helper stderr in CLI mode).
type HelperDaemonError struct {
	Verb    string
	Message string
}

func (e *HelperDaemonError) Error() string {
	return formatDaemonRPCError(e.Verb, e.Message).Error()
}

type helperSocketKey struct{}

// WithHelperSocket binds a worker's host-local daemon setting to helper calls
// without mutating environment or the settings of another worker.
func WithHelperSocket(ctx context.Context, configured string) context.Context {
	if configured == "" {
		return ctx
	}
	return context.WithValue(ctx, helperSocketKey{}, configured)
}

func ValidateHelperSocket(configured string) error {
	if configured == "" || configured == "off" || canonicalHelperSocket(configured) {
		return nil
	}
	return errors.New("worker.helperSocket must be a canonical absolute path or off")
}

func canonicalHelperSocket(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.ContainsRune(path, 0)
}

// ResolveHelperDaemonSocket determines whether a helper invocation should use
// the resident vmm-helper daemon socket.
//
// Returns (socketPath, required, err):
//   - If CELLGLEN_VMM_HELPER_SOCKET is "off"/"disabled"/"none", returns ("", false, nil).
//   - If CELLGLEN_VMM_HELPER_SOCKET is set to a path, validates it is canonical
//     absolute and returns (path, true, nil) so callers fail closed if unreachable.
//   - If unset, returns (daemonAutoSocketPath, false, nil) ONLY when helper is an
//     installed vmm-helper path (never a temporary fake helper script).
func ResolveHelperDaemonSocket(helper string) (string, bool, error) {
	return resolveHelperDaemonSocket(context.Background(), helper)
}

func resolveHelperDaemonSocket(ctx context.Context, helper string) (string, bool, error) {
	configured, _ := ctx.Value(helperSocketKey{}).(string)
	if raw, present := os.LookupEnv(HelperDaemonSocketEnv); raw != "" || present && configured == "" {
		v := strings.TrimSpace(raw)
		switch strings.ToLower(v) {
		case "", "off", "disabled", "none":
			return "", false, nil
		}
		if !canonicalHelperSocket(v) {
			return "", true, errors.New("CELLGLEN_VMM_HELPER_SOCKET must be a canonical absolute path or off")
		}
		return v, true, nil
	}
	if err := ValidateHelperSocket(configured); err != nil {
		return "", true, err
	}
	switch configured {
	case "off":
		return "", false, nil
	case "":
	default:
		return configured, true, nil
	}
	if !IsInstalledHelperPath(helper) {
		return "", false, nil
	}
	return daemonAutoSocketPath, false, nil
}

// ProbeHelperDaemon checks whether the socket will accept a connection from this
// process and authenticate as the helper. It sends no RPC and never runs sudo.
// Optional auto-discovery retains the normal fallback when the daemon is absent.
func ProbeHelperDaemon(ctx context.Context, helper string) error {
	socketPath, required, err := resolveHelperDaemonSocket(ctx, helper)
	if err != nil || socketPath == "" {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	conn, err := dialHelperDaemon(ctx, socketPath, false, required)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if !required && isDaemonAbsentError(err) {
			return nil
		}
		return err
	}
	defer conn.Close()
	if err := verifyHelperDaemonPeer(conn); err != nil {
		return err
	}
	rememberHelperDaemonSocket(socketPath)
	return ctx.Err()
}

// HelperDaemonResult holds the output of one vmm-helper daemon RPC.
type HelperDaemonResult struct {
	Output []byte
	ErrMsg string
	FD     *os.File
}

// CallHelperDaemon invokes verb on the resident vmm-helper daemon if configured
// or auto-discovered.
//
// When used == false and err == nil, the daemon is not enabled/running and the
// caller may fall back to legacy `sudo -n <helper>`.
// When used == true, the RPC was routed to the daemon (or failed closed).
func CallHelperDaemon(ctx context.Context, helper, verb string, args []string, input []byte) (res HelperDaemonResult, used bool, err error) {
	res, used, _, err = callHelperDaemon(ctx, helper, verb, args, input, false)
	return res, used, err
}

// Retry only the dial, never authentication or a possibly dispatched RPC.
func dialHelperDaemon(ctx context.Context, socketPath string, allowRestartRetry, required bool) (*net.UnixConn, error) {
	start := time.Now()
	eagainDeadline := start.Add(5 * time.Second)
	restartDeadline := start.Add(helperDaemonRestartRetryWindow)
	eagainDelay, restartDelay := 2*time.Millisecond, 20*time.Millisecond

	var observation uint64
	if allowRestartRetry && !required {
		observedDaemonSockets.Lock()
		observation = observedDaemonSockets.byPath[socketPath]
		observedDaemonSockets.Unlock()
	}
	retryRestart := required || observation != 0

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		conn, err := helperDaemonDialContext(ctx, "unix", socketPath)
		if ctxErr := ctx.Err(); ctxErr != nil {
			if err == nil {
				_ = conn.Close()
			}
			return nil, ctxErr
		}
		if err == nil {
			return conn.(*net.UnixConn), nil
		}

		var deadline time.Time
		var delay time.Duration
		switch {
		case errors.Is(err, unix.EAGAIN): // The Linux Unix-socket listen backlog is full.
			deadline, delay = eagainDeadline, eagainDelay
			eagainDelay = min(2*eagainDelay, 50*time.Millisecond)
		case allowRestartRetry:
			if errors.Is(err, unix.ECONNREFUSED) || errors.Is(err, unix.EACCES) {
				// Keep retrying if the socket disappears briefly during rebind.
				retryRestart = true
			} else if !retryRestart || !isDaemonAbsentError(err) {
				return nil, err
			}
			deadline, delay = restartDeadline, restartDelay
			restartDelay = min(2*restartDelay, 200*time.Millisecond)
		default:
			return nil, err
		}

		if waitHelperDaemonDialRetry(ctx, deadline, delay) {
			continue
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if observation != 0 && isDaemonAbsentError(err) {
			// Do not discard a newer authentication by a concurrent call or probe.
			observedDaemonSockets.Lock()
			if observedDaemonSockets.byPath[socketPath] == observation {
				delete(observedDaemonSockets.byPath, socketPath)
			}
			observedDaemonSockets.Unlock()
		}
		return nil, err
	}
}

func waitHelperDaemonDialRetry(ctx context.Context, deadline time.Time, delay time.Duration) bool {
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return false
	}
	timer := time.NewTimer(min(delay, remaining))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}

// callHelperDaemon performs one RPC against the resident vmm-helper daemon.
//
// dispatched reports whether request transmission began; cancellation while
// dispatched == false means no verb execution was initiated on the daemon.
// When waitAfterDispatch is true (mutating network lifecycle verbs), context
// cancellation after dispatch does not abort waiting for the daemon's terminal
// response, preserving legacy sudo WaitDelay=0 permit and slot ownership
// semantics while bounding a stalled connection independently of cancellation.
func callHelperDaemon(ctx context.Context, helper, verb string, args []string, input []byte, waitAfterDispatch bool) (res HelperDaemonResult, used, dispatched bool, err error) {
	return callHelperDaemonWithACK(ctx, helper, verb, args, input, waitAfterDispatch, nil)
}

// claimResumeWriter reports whether any part of claim-resume was sent,
// even if writing the complete request failed.
type claimResumeWriter struct {
	conn *net.UnixConn
	sent bool
}

func (w *claimResumeWriter) Write(data []byte) (int, error) {
	n, err := w.conn.Write(data)
	w.sent = w.sent || n > 0
	return n, err
}

// A standby caller uses the foreground context until transmission, then
// switches to its bounded operation context through the terminal reply.
func callHelperDaemonWithACK(ctx context.Context, helper, verb string, args []string, input []byte, waitAfterDispatch bool, ackCtx context.Context) (res HelperDaemonResult, used, dispatched bool, err error) {
	socketPath, required, err := resolveHelperDaemonSocket(ctx, helper)
	if err != nil {
		return HelperDaemonResult{}, true, false, err
	}
	if socketPath == "" {
		return HelperDaemonResult{}, false, false, nil
	}
	if err := ctx.Err(); err != nil {
		// If ctx is already cancelled before dispatch, report not dispatched
		// cleanly without invoking sudo either.
		return HelperDaemonResult{}, true, false, err
	}

	conn, dialErr := dialHelperDaemon(ctx, socketPath, true, required)
	if dialErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return HelperDaemonResult{}, true, false, ctxErr
		}
		if !required && isDaemonAbsentError(dialErr) {
			return HelperDaemonResult{}, false, false, nil
		}
		return HelperDaemonResult{}, true, false, fmt.Errorf("connect vmm-helper daemon %s: %w", socketPath, dialErr)
	}
	defer conn.Close()

	// Mutual authentication: verify server peer UID before sending any payload.
	if err := verifyHelperDaemonPeer(conn); err != nil {
		return HelperDaemonResult{}, true, false, err
	}
	rememberHelperDaemonSocket(socketPath)
	if ackCtx == nil {
		ackCtx = ctx
	}
	if err := ackCtx.Err(); err != nil {
		return HelperDaemonResult{}, true, false, err
	}

	if waitAfterDispatch {
		_ = conn.SetWriteDeadline(time.Now().Add(helperDaemonMutatingWriteTimeout))
	} else {
		if deadline, ok := ackCtx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		}
		done := make(chan struct{})
		defer close(done)
		if ackCtx.Done() != nil {
			go func() {
				select {
				case <-ackCtx.Done():
					_ = conn.SetDeadline(time.Now())
				case <-done:
				}
			}()
		}
	}

	req := HelperRPCRequest{
		Version: HelperRPCVersion,
		Verb:    verb,
		Args:    args,
	}
	if err := ctx.Err(); err != nil {
		return HelperDaemonResult{}, true, false, err
	}
	writer := io.Writer(conn)
	var claimWriter *claimResumeWriter
	if verb == "claim-resume" {
		claimWriter = &claimResumeWriter{conn: conn}
		writer = claimWriter
	}
	if err := WriteHelperRPCRequest(writer, req, input); err != nil {
		dispatched = claimWriter == nil || claimWriter.sent
		if !waitAfterDispatch && ackCtx.Err() != nil {
			return HelperDaemonResult{}, true, dispatched, ackCtx.Err()
		}
		return HelperDaemonResult{}, true, dispatched, fmt.Errorf("send vmm-helper daemon request: %w", err)
	}

	if waitAfterDispatch {
		timeout := helperDaemonMutatingReadTimeout
		if deadline, ok := ctx.Deadline(); ok {
			timeout = max(timeout, time.Until(deadline)+helperDaemonMutatingWriteTimeout)
		}
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
	}
	resp, output, fd, err := ReadHelperRPCResponse(conn)
	if err != nil {
		if !waitAfterDispatch && ackCtx.Err() != nil {
			return HelperDaemonResult{}, true, true, ackCtx.Err()
		}
		return HelperDaemonResult{}, true, true, fmt.Errorf("read vmm-helper daemon response: %w", err)
	}
	if !resp.OK {
		if fd != nil {
			_ = fd.Close()
		}
		return HelperDaemonResult{Output: output, ErrMsg: resp.Error}, true, true, &HelperDaemonError{Verb: verb, Message: resp.Error}
	}
	return HelperDaemonResult{Output: output, FD: fd}, true, true, nil
}

func verifyHelperDaemonPeer(conn *net.UnixConn) error {
	cred, err := PeerCredentials(conn)
	if err != nil {
		return fmt.Errorf("vmm-helper daemon peer credential check failed: %w", err)
	}
	if cred.Uid != daemonExpectedServerUID {
		return fmt.Errorf("vmm-helper daemon peer UID %d does not match expected UID %d", cred.Uid, daemonExpectedServerUID)
	}
	return nil
}

func isDaemonAbsentError(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ECONNREFUSED)
}

func readAllBounded(r io.Reader, limit int) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, errors.New("helper input exceeds limit")
	}
	return data, nil
}

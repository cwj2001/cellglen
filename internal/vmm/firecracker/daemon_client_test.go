package firecracker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/egress/nflog"
	"golang.org/x/sys/unix"
)

type cancelOnReadReader struct {
	cancel context.CancelFunc
}

func (r *cancelOnReadReader) Read(p []byte) (int, error) {
	r.cancel()
	return 0, io.EOF
}

func setDaemonExpectedUIDForTest(t *testing.T, uid uint32) {
	t.Helper()
	prev := daemonExpectedServerUID
	daemonExpectedServerUID = uid
	t.Cleanup(func() { daemonExpectedServerUID = prev })
}

func setDaemonAutoSocketPathForTest(t *testing.T, path string) {
	t.Helper()
	prev := daemonAutoSocketPath
	daemonAutoSocketPath = path
	t.Cleanup(func() { daemonAutoSocketPath = prev })
}

func setHelperDaemonRestartRetryWindowForTest(t *testing.T, window time.Duration) {
	t.Helper()
	prev := helperDaemonRestartRetryWindow
	helperDaemonRestartRetryWindow = window
	t.Cleanup(func() { helperDaemonRestartRetryWindow = prev })
}

func setHelperDaemonDialContextForTest(t *testing.T, dial func(context.Context, string, string) (net.Conn, error)) {
	t.Helper()
	prev := helperDaemonDialContext
	helperDaemonDialContext = dial
	t.Cleanup(func() { helperDaemonDialContext = prev })
}

func setOptionalHelperDaemonSocketForTest(t *testing.T, path string) {
	t.Helper()
	t.Setenv(HelperDaemonSocketEnv, "")
	if err := os.Unsetenv(HelperDaemonSocketEnv); err != nil {
		t.Fatal(err)
	}
	setDaemonAutoSocketPathForTest(t, path)
}

func installFailingSudoSentinel(t *testing.T) string {
	t.Helper()
	bin := t.TempDir()
	marker := filepath.Join(bin, "sudo-invoked")
	script := "#!/bin/sh\necho invoked > " + marker + "\nexit 99\n"
	if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	return marker
}

type mockRPCResult struct {
	resp   HelperRPCResponse
	output []byte
	fd     *os.File
	drop   bool
}

func shortSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "cg-sock-*")
	if err != nil {
		t.Fatalf("create short socket dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// startMockHelperDaemon listens on a Unix domain socket in a short /tmp dir
// (staying well under Linux's 107-byte sun_path limit regardless of TMPDIR)
// and serves framed HelperRPCRequests via handler until t.Cleanup closes it.
func startMockHelperDaemon(t *testing.T, handler func(req HelperRPCRequest, input []byte) mockRPCResult) (string, *atomic.Int64) {
	t.Helper()
	sockPath := filepath.Join(shortSocketDir(t), "d.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("listen mock daemon: %v", err)
	}
	var conns atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			conns.Add(1)
			wg.Add(1)
			go func(c *net.UnixConn) {
				defer wg.Done()
				defer c.Close()
				req, input, err := ReadHelperRPCRequest(c)
				if err != nil {
					return
				}
				res := handler(req, input)
				if res.fd != nil {
					defer res.fd.Close()
				}
				if !res.drop {
					_ = WriteHelperRPCResponse(c, res.resp, res.output, res.fd)
				}
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return sockPath, &conns
}

func newUnixConnPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	sockPath := filepath.Join(shortSocketDir(t), "p.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("listen unix pair: %v", err)
	}
	defer ln.Close()

	type accepted struct {
		conn *net.UnixConn
		err  error
	}
	ch := make(chan accepted, 1)
	go func() {
		c, e := ln.AcceptUnix()
		ch <- accepted{c, e}
	}()
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("dial unix pair: %v", err)
	}
	got := <-ch
	if got.err != nil {
		_ = client.Close()
		t.Fatalf("accept unix pair: %v", got.err)
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = got.conn.Close()
	})
	return client, got.conn
}

func TestProbeHelperDaemonAuthenticatesWithoutRPC(t *testing.T) {
	path, _ := startMockHelperDaemon(t, func(HelperRPCRequest, []byte) mockRPCResult {
		t.Error("reachability dispatched a helper verb")
		return mockRPCResult{}
	})
	const helper = "/usr/local/bin/vmm-helper"
	setOptionalHelperDaemonSocketForTest(t, path)
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid())^1)
	if err := ProbeHelperDaemon(t.Context(), helper); err == nil || !strings.Contains(err.Error(), "peer UID") {
		t.Fatalf("probe did not reject mismatched peer UID: %v", err)
	}
	synctest.Test(t, func(t *testing.T) {
		setHelperDaemonDialContextForTest(t, func(context.Context, string, string) (net.Conn, error) {
			return nil, unix.ENOENT
		})
		start := time.Now()
		if _, used, err := CallHelperDaemon(t.Context(), helper, "list", nil, nil); used || err != nil || time.Since(start) != 0 {
			t.Fatalf("missing socket after unauthenticated probe: used=%v err=%v elapsed=%v", used, err, time.Since(start))
		}
	})
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	t.Setenv(HelperDaemonSocketEnv, path)
	if err := ProbeHelperDaemon(t.Context(), helper); err != nil {
		t.Fatalf("live socket: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := ProbeHelperDaemon(ctx, helper); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled probe: %v", err)
	}

	missing := filepath.Join(filepath.Dir(path), "missing.sock")
	t.Setenv(HelperDaemonSocketEnv, missing)
	if err := ProbeHelperDaemon(t.Context(), helper); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("explicit missing socket should fail closed: %v", err)
	}
	t.Setenv(HelperDaemonSocketEnv, "")
	if err := os.Unsetenv(HelperDaemonSocketEnv); err != nil {
		t.Fatal(err)
	}
	setDaemonAutoSocketPathForTest(t, missing)
	if err := ProbeHelperDaemon(t.Context(), helper); err != nil {
		t.Fatalf("optional absent daemon should preserve fallback: %v", err)
	}
}

func TestResolveHelperDaemonSocketMatrix(t *testing.T) {
	setHelperDaemonRestartRetryWindowForTest(t, time.Millisecond)
	const installedHelper = "/usr/local/bin/vmm-helper"
	autoSock := filepath.Join(shortSocketDir(t), "auto.sock")
	setDaemonAutoSocketPathForTest(t, autoSock)

	t.Run("config_socket_is_required_unless_env_disables_it", func(t *testing.T) {
		missing := filepath.Join(shortSocketDir(t), "configured.sock")
		t.Setenv(HelperDaemonSocketEnv, "")
		sudoMarker := installFailingSudoSentinel(t)
		ctx := WithHelperSocket(t.Context(), missing)
		if err := ProbeHelperDaemon(ctx, installedHelper); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("configured probe = %v, want required socket failure", err)
		}
		d := &Driver{Root: t.TempDir(), Helper: installedHelper, HelperSocket: missing}
		if _, err := d.List(); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("configured driver listing = %v, want required socket failure", err)
		}
		if err := RunNetworkHelper(ctx, installedHelper, "net-plan", nil, nil, nil); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("configured network helper = %v, want required socket failure", err)
		}
		if _, err := os.Stat(sudoMarker); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("sudo ran despite required socket failure: %v", err)
		}
		if err := ProbeHelperDaemon(WithHelperSocket(t.Context(), "off"), installedHelper); err != nil {
			t.Fatalf("JSON off attempted daemon probe: %v", err)
		}
		t.Setenv(HelperDaemonSocketEnv, "off")
		if err := ProbeHelperDaemon(ctx, installedHelper); err != nil {
			t.Fatalf("environment off did not override configured socket: %v", err)
		}
		t.Setenv(HelperDaemonSocketEnv, "relative/socket")
		if err := ProbeHelperDaemon(ctx, installedHelper); err == nil {
			t.Fatal("invalid environment override did not fail closed")
		}
	})

	t.Run("disabled_env_values", func(t *testing.T) {
		for _, val := range []string{"", "off", "OFF", "disabled", "Disabled", "none", "  NoNe  "} {
			t.Setenv(HelperDaemonSocketEnv, val)
			sock, req, err := ResolveHelperDaemonSocket(installedHelper)
			if sock != "" || req || err != nil {
				t.Fatalf("env=%q: got (%q, %v, %v), want (\"\", false, nil)", val, sock, req, err)
			}
			if _, used, err := CallHelperDaemon(t.Context(), installedHelper, "list", nil, nil); used || err != nil {
				t.Fatalf("env=%q: disabled call used=%v err=%v", val, used, err)
			}
		}
	})

	t.Run("relative_or_noncanonical_env_fails_closed", func(t *testing.T) {
		for _, bad := range []string{"relative/sock", "./d.sock", "/run/cellglen/../vmm-helper.sock", "/tmp//d.sock"} {
			t.Setenv(HelperDaemonSocketEnv, bad)
			sock, req, err := ResolveHelperDaemonSocket(installedHelper)
			if sock != "" || !req || err == nil {
				t.Fatalf("env=%q: got (%q, %v, %v), want (\"\", true, error)", bad, sock, req, err)
			}
			_, used, callErr := CallHelperDaemon(context.Background(), installedHelper, "list", nil, nil)
			if !used || callErr == nil {
				t.Fatalf("env=%q: CallHelperDaemon got (used=%v, err=%v), want fail-closed", bad, used, callErr)
			}
		}
	})

	t.Run("nonexistent_explicit_socket_fails_closed_never_falls_back_to_sudo", func(t *testing.T) {
		missing := filepath.Join(shortSocketDir(t), "nonexistent.sock")
		t.Setenv(HelperDaemonSocketEnv, missing)
		sudoMarker := installFailingSudoSentinel(t)

		sock, req, err := ResolveHelperDaemonSocket(installedHelper)
		if sock != missing || !req || err != nil {
			t.Fatalf("ResolveHelperDaemonSocket(%q) = (%q, %v, %v)", missing, sock, req, err)
		}
		_, used, callErr := CallHelperDaemon(context.Background(), installedHelper, "list", nil, nil)
		if !used || callErr == nil {
			t.Fatalf("expected fail-closed (used=true, err!=nil), got (used=%v, err=%v)", used, callErr)
		}

		// Verify wired callers also fail closed and NEVER execute sudo.
		d := &Driver{Root: t.TempDir(), Helper: installedHelper}
		if _, err := d.List(); err == nil {
			t.Fatal("Driver.List succeeded with nonexistent explicit socket")
		}
		if err := RunNetworkHelper(context.Background(), installedHelper, "net-plan", nil, nil, nil); err == nil {
			t.Fatal("RunNetworkHelper succeeded with nonexistent explicit socket")
		}
		if _, err := os.Stat(sudoMarker); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("sudo was unexpectedly invoked when explicit daemon socket was missing (stat err=%v)", err)
		}
	})

	t.Run("unset_env_with_fake_temp_helper_never_touches_host_daemon", func(t *testing.T) {
		liveSock, conns := startMockHelperDaemon(t, func(req HelperRPCRequest, _ []byte) mockRPCResult {
			return mockRPCResult{resp: HelperRPCResponse{OK: true}}
		})
		setDaemonAutoSocketPathForTest(t, liveSock)
		setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
		t.Setenv(HelperDaemonSocketEnv, "")
		if err := os.Unsetenv(HelperDaemonSocketEnv); err != nil {
			t.Fatal(err)
		}

		fakeHelpers := []string{
			"/tmp/xyz/vmm-helper",
			"/tmp/xyz/fake",
			"/var/tmp/vmm-helper",
			filepath.Join(t.TempDir(), "vmm-helper"),
			"vmm-helper",
			"/usr/local/bin/not-vmm-helper",
			"/usr/local/bin/../bin/vmm-helper",
		}
		for _, helper := range fakeHelpers {
			if IsInstalledHelperPath(helper) {
				t.Fatalf("IsInstalledHelperPath(%q) = true, want false", helper)
			}
			sock, req, err := ResolveHelperDaemonSocket(helper)
			if sock != "" || req || err != nil {
				t.Fatalf("ResolveHelperDaemonSocket(%q) = (%q, %v, %v), want (\"\", false, nil)", helper, sock, req, err)
			}
			_, used, callErr := CallHelperDaemon(context.Background(), helper, "list", nil, nil)
			if used || callErr != nil {
				t.Fatalf("CallHelperDaemon(%q) = (used=%v, err=%v), want (false, nil)", helper, used, callErr)
			}
		}
		if conns.Load() != 0 {
			t.Fatalf("mock host daemon received %d connections for fake temp helpers, want 0", conns.Load())
		}
	})

	t.Run("unset_env_with_installed_helper_autodiscovers_and_falls_back_on_enoent_and_econnrefused", func(t *testing.T) {
		t.Setenv(HelperDaemonSocketEnv, "")
		if err := os.Unsetenv(HelperDaemonSocketEnv); err != nil {
			t.Fatal(err)
		}
		if !IsInstalledHelperPath(installedHelper) {
			t.Fatalf("IsInstalledHelperPath(%q) = false, want true", installedHelper)
		}

		// Case 1: ENOENT auto-socket -> fallback (used=false, err=nil).
		enoentSock := filepath.Join(shortSocketDir(t), "missing.sock")
		setDaemonAutoSocketPathForTest(t, enoentSock)
		sock, req, err := ResolveHelperDaemonSocket(installedHelper)
		if sock != enoentSock || req || err != nil {
			t.Fatalf("ResolveHelperDaemonSocket(installed) = (%q, %v, %v), want (%q, false, nil)", sock, req, err, enoentSock)
		}
		_, used, callErr := CallHelperDaemon(context.Background(), installedHelper, "list", nil, nil)
		if used || callErr != nil {
			t.Fatalf("ENOENT auto-discovery got (used=%v, err=%v), want (false, nil)", used, callErr)
		}

		// Case 2: Stale unlistening socket (ECONNREFUSED) -> fallback (used=false, err=nil).
		staleSock := filepath.Join(shortSocketDir(t), "stale.sock")
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: staleSock, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		ln.SetUnlinkOnClose(false)
		_ = ln.Close()
		setDaemonAutoSocketPathForTest(t, staleSock)
		_, used, callErr = CallHelperDaemon(context.Background(), installedHelper, "list", nil, nil)
		if used || callErr != nil {
			t.Fatalf("ECONNREFUSED auto-discovery got (used=%v, err=%v), want (false, nil)", used, callErr)
		}

		// Case 3: Live auto-socket -> uses daemon directly (used=true, err=nil).
		liveSock, conns := startMockHelperDaemon(t, func(req HelperRPCRequest, _ []byte) mockRPCResult {
			return mockRPCResult{resp: HelperRPCResponse{OK: true}, output: []byte("[]")}
		})
		setDaemonAutoSocketPathForTest(t, liveSock)
		setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
		res, used, callErr := CallHelperDaemon(context.Background(), installedHelper, "list", nil, nil)
		if !used || callErr != nil || string(res.Output) != "[]" || conns.Load() != 1 {
			t.Fatalf("live auto-discovery got (used=%v, err=%v, out=%q, conns=%d)", used, callErr, res.Output, conns.Load())
		}
	})
}

func TestHelperDaemonPreDialRetryPolicy(t *testing.T) {
	const helper = "/usr/local/bin/vmm-helper"
	const ms = time.Millisecond
	path := filepath.Join(shortSocketDir(t), "d.sock")
	setOptionalHelperDaemonSocketForTest(t, path)
	setHelperDaemonRestartRetryWindowForTest(t, 75*ms)

	for _, tc := range []struct {
		name            string
		probe, required bool
		dialErrors      []error // Last error repeats.
		attemptsAt      []time.Duration
		elapsed         time.Duration
		used            bool
		err             error
	}{
		{
			name: "unobserved_missing_falls_back", dialErrors: []error{os.ErrNotExist},
			attemptsAt: []time.Duration{0},
		},
		{
			name: "unobserved_refused_then_missing_latches_retry", dialErrors: []error{unix.ECONNREFUSED, unix.ENOENT},
			attemptsAt: []time.Duration{0, 20 * ms, 60 * ms, 75 * ms}, elapsed: 75 * ms,
		},
		{
			name: "access_denied_then_missing_latches_retry", dialErrors: []error{unix.EACCES, unix.ENOENT},
			attemptsAt: []time.Duration{0, 20 * ms, 60 * ms, 75 * ms}, elapsed: 75 * ms,
		},
		{
			name: "backlog_then_refused_then_missing_latches_retry", dialErrors: []error{unix.EAGAIN, unix.ECONNREFUSED, unix.ENOENT},
			attemptsAt: []time.Duration{0, 2 * ms, 22 * ms, 62 * ms, 75 * ms}, elapsed: 75 * ms,
		},
		{
			name:       "alternating_error_classes_keep_their_own_backoffs",
			dialErrors: []error{unix.EAGAIN, unix.ECONNREFUSED, unix.EAGAIN, unix.ENOENT, unix.EAGAIN, unix.EINVAL},
			attemptsAt: []time.Duration{0, 2 * ms, 22 * ms, 26 * ms, 66 * ms, 74 * ms}, elapsed: 74 * ms, used: true, err: unix.EINVAL,
		},
		{
			name: "final_access_denied_fails_closed", dialErrors: []error{unix.ECONNREFUSED, unix.ENOENT, unix.EACCES},
			attemptsAt: []time.Duration{0, 20 * ms, 60 * ms, 75 * ms}, elapsed: 75 * ms, used: true, err: unix.EACCES,
		},
		{
			name: "unrelated_error_is_terminal", dialErrors: []error{unix.ECONNREFUSED, unix.EINVAL},
			attemptsAt: []time.Duration{0, 20 * ms}, elapsed: 20 * ms, used: true, err: unix.EINVAL,
		},
		{
			name: "required_retries_from_first_missing_and_returns_last_error", required: true,
			dialErrors: []error{os.ErrNotExist, unix.EACCES, unix.ECONNREFUSED},
			attemptsAt: []time.Duration{0, 20 * ms, 60 * ms, 75 * ms}, elapsed: 75 * ms, used: true, err: unix.ECONNREFUSED,
		},
		{
			name: "required_probe_missing", probe: true, required: true, dialErrors: []error{unix.ENOENT},
			attemptsAt: []time.Duration{0}, err: os.ErrNotExist,
		},
		{
			name: "optional_probe_missing", probe: true, dialErrors: []error{unix.ENOENT},
			attemptsAt: []time.Duration{0},
		},
		{
			name: "probe_retries_backlog_but_not_refused", probe: true, dialErrors: []error{unix.EAGAIN, unix.ECONNREFUSED},
			attemptsAt: []time.Duration{0, 2 * ms}, elapsed: 2 * ms,
		},
		{
			name: "probe_does_not_retry_access_denied", probe: true, dialErrors: []error{unix.EACCES},
			attemptsAt: []time.Duration{0}, err: unix.EACCES,
		},
		{
			name: "probe_backlog_stops_at_context_deadline", probe: true, dialErrors: []error{unix.EAGAIN},
			attemptsAt: []time.Duration{0, 2 * ms, 6 * ms, 14 * ms, 30 * ms, 62 * ms}, elapsed: 100 * ms, err: context.DeadlineExceeded,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				var attempts []time.Duration
				setHelperDaemonDialContextForTest(t, func(_ context.Context, _, addr string) (net.Conn, error) {
					idx := min(len(attempts), len(tc.dialErrors)-1)
					attempts = append(attempts, time.Since(start))
					return nil, &os.PathError{Op: "connect", Path: addr, Err: tc.dialErrors[idx]}
				})

				ctx := t.Context()
				if tc.required {
					ctx = WithHelperSocket(ctx, path)
				}
				var used, dispatched bool
				var err error
				if tc.probe {
					err = ProbeHelperDaemon(ctx, helper)
				} else {
					_, used, dispatched, err = callHelperDaemon(ctx, helper, "list", nil, nil, false)
				}
				if used != tc.used || dispatched || !errors.Is(err, tc.err) {
					t.Errorf("used=%v dispatched=%v err=%v, want %v false %v", used, dispatched, err, tc.used, tc.err)
				}
				if !slices.Equal(attempts, tc.attemptsAt) || time.Since(start) != tc.elapsed {
					t.Errorf("attempts at %v, elapsed %v; want %v, %v", attempts, time.Since(start), tc.attemptsAt, tc.elapsed)
				}
			})
		})
	}
}

func TestHelperDaemonRedialsAcrossShutdown(t *testing.T) {
	client, _ := newUnixConnPair(t)
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		setHelperDaemonDialContextForTest(t, func(context.Context, string, string) (net.Conn, error) {
			if time.Since(start) <= 15*time.Second {
				return nil, unix.ENOENT
			}
			return client, nil
		})
		if conn, err := dialHelperDaemon(t.Context(), "/helper.sock", true, true); err != nil || conn != client {
			t.Fatalf("gave up before daemon restart at %s: %v", time.Since(start), err)
		}
	})
}

func TestHelperDaemonMutatingDeadlines(t *testing.T) {
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	write, read := helperDaemonMutatingWriteTimeout, helperDaemonMutatingReadTimeout
	t.Cleanup(func() { helperDaemonMutatingWriteTimeout, helperDaemonMutatingReadTimeout = write, read })
	helperDaemonMutatingWriteTimeout, helperDaemonMutatingReadTimeout = 20*time.Millisecond, 20*time.Millisecond
	for _, phase := range []string{"send", "read"} {
		t.Run(phase, func(t *testing.T) {
			client, peer := newUnixConnPair(t)
			t.Setenv(HelperDaemonSocketEnv, client.RemoteAddr().String())
			setHelperDaemonDialContextForTest(t, func(context.Context, string, string) (net.Conn, error) {
				return client, nil
			})
			var input []byte
			if phase == "send" {
				if err := client.SetWriteBuffer(4096); err != nil {
					t.Fatal(err)
				}
				input = make([]byte, NetworkInputLimit)
			}
			guard := time.AfterFunc(3*time.Second, func() { peer.Close() })
			defer guard.Stop()
			_, used, sent, err := callHelperDaemon(t.Context(), "/helper", "net-up", nil, input, true)
			if !used || !sent || !errors.Is(err, os.ErrDeadlineExceeded) || !strings.HasPrefix(err.Error(), phase) {
				t.Fatalf("stalled %s: used=%t dispatched=%t err=%v", phase, used, sent, err)
			}
		})
	}
	// Even an expired default read budget must not shorten a longer operation.
	helperDaemonMutatingReadTimeout = -time.Second
	path, _ := startMockHelperDaemon(t, func(HelperRPCRequest, []byte) mockRPCResult {
		return mockRPCResult{resp: HelperRPCResponse{OK: true}}
	})
	t.Setenv(HelperDaemonSocketEnv, path)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if _, _, _, err := callHelperDaemon(ctx, "/helper", "net-up", nil, nil, true); err != nil {
		t.Fatal(err)
	}
}

func TestHelperDaemonPreDialDeadlinesAreIndependent(t *testing.T) {
	setHelperDaemonRestartRetryWindowForTest(t, 4*time.Second)
	const helper = "/usr/local/bin/vmm-helper"
	const ms = time.Millisecond
	path := filepath.Join(shortSocketDir(t), "d.sock")
	t.Setenv(HelperDaemonSocketEnv, path)

	for _, tc := range []struct {
		name                     string
		initial, next            error
		switchAt, stopAt, lastAt time.Duration
		initialAt, changedAt     []time.Duration
	}{
		{
			name: "backlog_then_restart", initial: unix.EAGAIN, next: unix.EACCES,
			switchAt: 3800 * ms, stopAt: 4 * time.Second, lastAt: 4 * time.Second,
			initialAt: []time.Duration{0, 2 * ms, 6 * ms, 14 * ms, 30 * ms, 62 * ms, 112 * ms, 162 * ms},
			changedAt: []time.Duration{3812 * ms, 3832 * ms, 3872 * ms, 3952 * ms, 4 * time.Second},
		},
		{
			name: "restart_then_backlog", initial: unix.ENOENT, next: unix.EAGAIN,
			switchAt: 3700 * ms, stopAt: 5 * time.Second, lastAt: 5 * time.Second,
			initialAt: []time.Duration{0, 20 * ms, 60 * ms, 140 * ms, 300 * ms, 500 * ms, 700 * ms},
			changedAt: []time.Duration{3700 * ms, 3702 * ms, 3706 * ms, 3714 * ms, 3730 * ms, 3762 * ms, 3812 * ms, 3862 * ms},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				var initialAt, changedAt []time.Duration
				setHelperDaemonDialContextForTest(t, func(context.Context, string, string) (net.Conn, error) {
					elapsed := time.Since(start)
					if elapsed > tc.stopAt {
						t.Fatalf("dial attempted at %v, after deadline %v", elapsed, tc.stopAt)
					}
					if elapsed >= tc.switchAt {
						changedAt = append(changedAt, elapsed)
						return nil, tc.next
					}
					initialAt = append(initialAt, elapsed)
					return nil, tc.initial
				})
				_, used, dispatched, err := callHelperDaemon(t.Context(), helper, "list", nil, nil, false)
				if !used || dispatched || !errors.Is(err, tc.next) || time.Since(start) != tc.stopAt {
					t.Errorf("used=%v dispatched=%v err=%v elapsed=%v, want true false %v %v", used, dispatched, err, time.Since(start), tc.next, tc.stopAt)
				}
				if len(initialAt) < len(tc.initialAt) || !slices.Equal(initialAt[:len(tc.initialAt)], tc.initialAt) ||
					len(changedAt) < len(tc.changedAt) || !slices.Equal(changedAt[:len(tc.changedAt)], tc.changedAt) ||
					changedAt[len(changedAt)-1] != tc.lastAt {
					t.Errorf("initial attempts %v and changed attempts %v; want prefixes %v, %v and last attempt at %v",
						initialAt, changedAt, tc.initialAt, tc.changedAt, tc.lastAt)
				}
			})
		})
	}
}

func TestHelperDaemonAuthenticatedObservationSurvivesOnlyUntilOptionalAbsence(t *testing.T) {
	const helper = "/usr/local/bin/vmm-helper"
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	path, _ := startMockHelperDaemon(t, func(HelperRPCRequest, []byte) mockRPCResult {
		return mockRPCResult{resp: HelperRPCResponse{OK: true}}
	})
	setOptionalHelperDaemonSocketForTest(t, path)
	setHelperDaemonRestartRetryWindowForTest(t, 75*time.Millisecond)

	checkObservation := func(t *testing.T, absent error) {
		t.Helper()
		synctest.Test(t, func(t *testing.T) {
			var dialErr error
			var attempts int
			setHelperDaemonDialContextForTest(t, func(context.Context, string, string) (net.Conn, error) {
				attempts++
				return nil, dialErr
			})
			ctx := t.Context()
			assertStillObserved := func() {
				t.Helper()
				dialErr, attempts = unix.ENOENT, 0
				caller, cancel := context.WithTimeout(ctx, time.Millisecond)
				defer cancel()
				_, used, dispatched, err := callHelperDaemon(caller, helper, "list", nil, nil, false)
				if !used || dispatched || err != context.DeadlineExceeded || attempts != 1 {
					t.Fatalf("observed missing socket with shorter caller timeout: used=%v dispatched=%v err=%v attempts=%d", used, dispatched, err, attempts)
				}
			}
			assertStillObserved()
			if err := ProbeHelperDaemon(ctx, helper); err != nil || attempts != 2 {
				t.Fatalf("probe of observed missing socket: err=%v attempts since prior check=%d", err, attempts)
			}
			assertStillObserved()

			if _, used, dispatched, err := callHelperDaemon(WithHelperSocket(ctx, path), helper, "list", nil, nil, false); !used || dispatched || !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("required missing socket: used=%v dispatched=%v err=%v", used, dispatched, err)
			}
			assertStillObserved()

			dialErr, attempts = unix.EACCES, 0
			if _, used, dispatched, err := callHelperDaemon(ctx, helper, "list", nil, nil, false); !used || dispatched || !errors.Is(err, unix.EACCES) || attempts != 4 {
				t.Fatalf("observed access denied: used=%v dispatched=%v err=%v attempts=%d", used, dispatched, err, attempts)
			}
			assertStillObserved()

			dialErr, attempts = absent, 0
			if _, used, dispatched, err := callHelperDaemon(ctx, helper, "list", nil, nil, false); used || dispatched || err != nil || attempts != 4 {
				t.Fatalf("exhausted optional absence: used=%v dispatched=%v err=%v attempts=%d", used, dispatched, err, attempts)
			}
			dialErr, attempts = unix.ENOENT, 0
			start := time.Now()
			if _, used, dispatched, err := callHelperDaemon(ctx, helper, "list", nil, nil, false); used || dispatched || err != nil || attempts != 1 || time.Since(start) != 0 {
				t.Fatalf("optional missing after eviction: used=%v dispatched=%v err=%v attempts=%d elapsed=%v", used, dispatched, err, attempts, time.Since(start))
			}
		})
	}

	if err := ProbeHelperDaemon(t.Context(), helper); err != nil {
		t.Fatalf("authenticate probe: %v", err)
	}
	checkObservation(t, unix.ENOENT)

	if _, used, err := CallHelperDaemon(t.Context(), helper, "list", nil, nil); !used || err != nil {
		t.Fatalf("re-observe via RPC: used=%v err=%v", used, err)
	}
	checkObservation(t, unix.ECONNREFUSED)
}

func TestHelperDaemonCancellationDuringPreDial(t *testing.T) {
	const helper = "/usr/local/bin/vmm-helper"
	setOptionalHelperDaemonSocketForTest(t, filepath.Join(shortSocketDir(t), "d.sock"))

	for _, class := range []error{unix.EAGAIN, unix.ECONNREFUSED} {
		t.Run(class.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var attempts int
				setHelperDaemonDialContextForTest(t, func(context.Context, string, string) (net.Conn, error) {
					attempts++
					return nil, class
				})
				done := make(chan error, 1)
				networkCall := class == unix.ECONNREFUSED
				go func() {
					if networkCall {
						done <- RunNetworkHelper(ctx, helper, "net-up", nil, nil, nil)
						return
					}
					_, used, dispatched, err := callHelperDaemon(ctx, helper, "list", nil, nil, false)
					if !used || dispatched {
						t.Errorf("canceled call: used=%v dispatched=%v", used, dispatched)
					}
					done <- err
				}()
				synctest.Wait()
				if attempts != 1 || len(done) != 0 {
					t.Fatalf("before cancel: attempts=%d returned=%v", attempts, len(done) != 0)
				}
				cancel()
				synctest.Wait()
				select {
				case err := <-done:
					if !errors.Is(err, context.Canceled) || errors.Is(err, ErrNetworkHelperNotDispatched) != networkCall || attempts != 1 {
						t.Fatalf("after cancel: err=%v attempts=%d, want canceled and network not-dispatched=%v", err, attempts, networkCall)
					}
				default:
					t.Fatal("dial backoff did not wake on cancellation")
				}
			})
		})
	}

	t.Run("cancellation_wins_over_dial_result", func(t *testing.T) {
		client, server := newUnixConnPair(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		attempts := 0
		setHelperDaemonDialContextForTest(t, func(context.Context, string, string) (net.Conn, error) {
			attempts++
			cancel()
			return client, nil
		})
		_, used, dispatched, err := callHelperDaemon(ctx, helper, "list", nil, nil, false)
		if !used || dispatched || err != context.Canceled || attempts != 1 {
			t.Fatalf("canceled during connect: used=%v dispatched=%v err=%v attempts=%d", used, dispatched, err, attempts)
		}
		// A canceled dial that succeeded still owns a connection to close.
		if _, err := client.Write([]byte{0}); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("canceled connection was not closed: %v", err)
		}
		if _, _, err := ReadHelperRPCRequest(server); !errors.Is(err, io.EOF) {
			t.Errorf("canceled connection wrote an RPC: %v", err)
		}
	})
}

func TestHelperDaemonDoesNotReplayAfterConnect(t *testing.T) {
	const helper = "/usr/local/bin/vmm-helper"
	for _, tc := range []struct {
		name, errText       string
		mismatch, failWrite bool
		wantRPC             bool
	}{
		{name: "recover_from_refused_then_missing", wantRPC: true},
		{name: "peer_mismatch_fails_closed", errText: "peer UID", mismatch: true},
		{name: "write_failure", errText: "send vmm-helper daemon request", failWrite: true},
		{name: "response_lost", errText: "read vmm-helper daemon response", wantRPC: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(shortSocketDir(t), "d.sock")
			setOptionalHelperDaemonSocketForTest(t, path)
			uid := uint32(os.Geteuid())
			if tc.mismatch {
				uid ^= 1
			}
			setDaemonExpectedUIDForTest(t, uid)
			client, server := newUnixConnPair(t)
			if tc.failWrite {
				if err := client.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}

			synctest.Test(t, func(t *testing.T) {
				var attempts, connections int
				serverResult := make(chan error, 1)
				serve := func() {
					defer server.Close()
					req, _, err := ReadHelperRPCRequest(server)
					if err == nil {
						if req.Verb != "list" {
							t.Errorf("daemon got verb %q", req.Verb)
						}
						if tc.errText == "" {
							err = WriteHelperRPCResponse(server, HelperRPCResponse{OK: true}, []byte("[]"), nil)
						}
					}
					serverResult <- err
				}
				setHelperDaemonDialContextForTest(t, func(context.Context, string, string) (net.Conn, error) {
					attempts++
					switch attempts {
					case 1:
						return nil, unix.ECONNREFUSED
					case 2:
						return nil, unix.ENOENT
					case 3:
						connections++
						// Real socket reads must not block advancement of fake time
						// during the pre-dial backoffs.
						go serve()
						return client, nil
					default:
						return nil, unix.EINVAL
					}
				})
				res, used, dispatched, err := callHelperDaemon(t.Context(), helper, "list", nil, nil, false)
				_ = client.Close()
				if wantDispatched := !tc.mismatch; !used || dispatched != wantDispatched || attempts != 3 || connections != 1 {
					t.Errorf("used=%v dispatched=%v attempts=%d connections=%d err=%v", used, dispatched, attempts, connections, err)
				}
				if tc.errText == "" {
					if err != nil || string(res.Output) != "[]" {
						t.Errorf("recovered call: output=%q err=%v", res.Output, err)
					}
				} else if err == nil || !strings.Contains(err.Error(), tc.errText) {
					t.Errorf("err=%v, want %q", err, tc.errText)
				}
				if connections == 1 {
					if err := <-serverResult; tc.wantRPC && err != nil || !tc.wantRPC && !errors.Is(err, io.EOF) {
						t.Errorf("server read/write result=%v, want request=%v", err, tc.wantRPC)
					}
				}

				if tc.mismatch {
					// Reaching an unauthenticated peer must not make later ENOENT wait.
					start := time.Now()
					missingAttempts := 0
					setHelperDaemonDialContextForTest(t, func(context.Context, string, string) (net.Conn, error) {
						missingAttempts++
						return nil, unix.ENOENT
					})
					if _, used, err := CallHelperDaemon(t.Context(), helper, "list", nil, nil); used || err != nil || missingAttempts != 1 || time.Since(start) != 0 {
						t.Errorf("after peer mismatch: used=%v err=%v attempts=%d elapsed=%v", used, err, missingAttempts, time.Since(start))
					}
				}
			})
		})
	}
}

func TestHelperRPCWireProtocolAndSCMRights(t *testing.T) {
	t.Run("normal_request_response_round_trip", func(t *testing.T) {
		client, server := newUnixConnPair(t)
		wantReq := HelperRPCRequest{
			Verb: "net-plan",
			Args: []string{"--id", "sbx-1", "--slot", "4"},
		}
		wantIn := []byte(`{"request":{}}`)
		wantOut := []byte(`{"policy":{"version":1}}`)

		errCh := make(chan error, 1)
		go func() {
			gotReq, gotIn, err := ReadHelperRPCRequest(server)
			if err != nil {
				errCh <- err
				return
			}
			if gotReq.Version != HelperRPCVersion || gotReq.Verb != wantReq.Verb || !slices.Equal(gotReq.Args, wantReq.Args) || !bytes.Equal(gotIn, wantIn) {
				errCh <- errors.New("request mismatch")
				return
			}
			errCh <- WriteHelperRPCResponse(server, HelperRPCResponse{OK: true}, wantOut, nil)
		}()

		if err := WriteHelperRPCRequest(client, wantReq, wantIn); err != nil {
			t.Fatalf("WriteHelperRPCRequest: %v", err)
		}
		gotResp, gotOut, gotFD, err := ReadHelperRPCResponse(client)
		if err != nil {
			t.Fatalf("ReadHelperRPCResponse: %v", err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("server side error: %v", err)
		}
		if !gotResp.OK || gotResp.Version != HelperRPCVersion || gotResp.HasFD || gotFD != nil || !bytes.Equal(gotOut, wantOut) {
			t.Fatalf("unexpected response: resp=%+v out=%q fd=%v", gotResp, gotOut, gotFD)
		}
	})

	t.Run("scm_rights_pipe_fd_has_cloexec_and_exact_bytes", func(t *testing.T) {
		client, server := newUnixConnPair(t)
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer pr.Close()
		payload := []byte("scm-rights-pipe-exact-bytes-0123456789")
		if _, err := pw.Write(payload); err != nil {
			_ = pw.Close()
			t.Fatal(err)
		}
		if err := pw.Close(); err != nil {
			t.Fatal(err)
		}

		errCh := make(chan error, 1)
		go func() {
			errCh <- WriteHelperRPCResponse(server, HelperRPCResponse{OK: true}, []byte("meta"), pr)
		}()

		resp, out, gotFD, err := ReadHelperRPCResponse(client)
		if err != nil {
			t.Fatalf("ReadHelperRPCResponse: %v", err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("WriteHelperRPCResponse: %v", err)
		}
		if !resp.OK || !resp.HasFD || gotFD == nil || string(out) != "meta" {
			t.Fatalf("unexpected FD response: resp=%+v out=%q fd=%v", resp, out, gotFD)
		}
		defer gotFD.Close()

		flags, err := unix.FcntlInt(gotFD.Fd(), unix.F_GETFD, 0)
		if err != nil {
			t.Fatalf("fcntl F_GETFD: %v", err)
		}
		if flags&unix.FD_CLOEXEC == 0 {
			t.Fatalf("received SCM_RIGHTS fd missing O_CLOEXEC (flags=%#x)", flags)
		}
		gotBytes, err := io.ReadAll(gotFD)
		if err != nil {
			t.Fatalf("read received FD: %v", err)
		}
		if !bytes.Equal(gotBytes, payload) {
			t.Fatalf("FD payload mismatch: got %q, want %q", gotBytes, payload)
		}
	})

	t.Run("scm_rights_memfd_has_cloexec_and_exact_bytes", func(t *testing.T) {
		mfd, err := unix.MemfdCreate("helper-rpc-test", unix.MFD_CLOEXEC)
		if err != nil {
			t.Skipf("memfd_create unavailable: %v", err)
		}
		mf := os.NewFile(uintptr(mfd), "memfd")
		defer mf.Close()
		payload := []byte("scm-rights-memfd-exact-bytes-abcdef")
		if _, err := mf.Write(payload); err != nil {
			t.Fatal(err)
		}
		if _, err := mf.Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}

		client, server := newUnixConnPair(t)
		errCh := make(chan error, 1)
		go func() {
			errCh <- WriteHelperRPCResponse(server, HelperRPCResponse{OK: true}, nil, mf)
		}()

		resp, _, gotFD, err := ReadHelperRPCResponse(client)
		if err != nil {
			t.Fatalf("ReadHelperRPCResponse(memfd): %v", err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("WriteHelperRPCResponse(memfd): %v", err)
		}
		if !resp.OK || !resp.HasFD || gotFD == nil {
			t.Fatalf("unexpected memfd response: resp=%+v fd=%v", resp, gotFD)
		}
		defer gotFD.Close()

		flags, err := unix.FcntlInt(gotFD.Fd(), unix.F_GETFD, 0)
		if err != nil {
			t.Fatalf("fcntl F_GETFD: %v", err)
		}
		if flags&unix.FD_CLOEXEC == 0 {
			t.Fatalf("received memfd missing O_CLOEXEC (flags=%#x)", flags)
		}
		gotBytes, err := io.ReadAll(gotFD)
		if err != nil {
			t.Fatalf("read received memfd: %v", err)
		}
		if !bytes.Equal(gotBytes, payload) {
			t.Fatalf("memfd payload mismatch: got %q, want %q", gotBytes, payload)
		}
	})

	t.Run("invalid_request_envelopes_rejected", func(t *testing.T) {
		if err := WriteHelperRPCRequest(io.Discard, HelperRPCRequest{Verb: "list", Args: make([]string, MaxHelperRPCArgs+1)}, nil); err == nil {
			t.Fatal("accepted request exceeding MaxHelperRPCArgs")
		}
		if err := WriteHelperRPCRequest(io.Discard, HelperRPCRequest{Verb: "list"}, make([]byte, NetworkInputLimit+1)); err == nil {
			t.Fatal("accepted request exceeding NetworkInputLimit")
		}
		for name, rawHdr := range map[string]string{
			"unknown_field": `{"version":1,"verb":"list","extra":true}`,
			"wrong_version": `{"version":2,"verb":"list"}`,
			"empty_verb":    `{"version":1,"verb":""}`,
			"trailing_json": `{"version":1,"verb":"list"}{}`,
		} {
			var buf bytes.Buffer
			var prefix [4]byte
			binary.BigEndian.PutUint32(prefix[:], uint32(len(rawHdr)))
			buf.Write(prefix[:])
			buf.WriteString(rawHdr)
			if _, _, err := ReadHelperRPCRequest(&buf); err == nil {
				t.Fatalf("ReadHelperRPCRequest accepted invalid %s", name)
			}
		}
	})

	t.Run("hasfd_true_without_fd_rejected", func(t *testing.T) {
		client, server := newUnixConnPair(t)
		hdr, err := json.Marshal(HelperRPCResponse{Version: HelperRPCVersion, OK: true, HasFD: true})
		if err != nil {
			t.Fatal(err)
		}
		var prefix [4]byte
		binary.BigEndian.PutUint32(prefix[:], uint32(len(hdr)))
		go func() {
			_, _ = server.Write(prefix[:])
			_, _ = server.Write(hdr)
		}()

		_, _, gotFD, err := ReadHelperRPCResponse(client)
		if err == nil || !strings.Contains(err.Error(), "missing promised file descriptor") || gotFD != nil {
			t.Fatalf("expected missing promised fd error, got fd=%v err=%v", gotFD, err)
		}
	})

	t.Run("unexpected_fd_when_hasfd_false_rejected_without_leaking_fd", func(t *testing.T) {
		client, server := newUnixConnPair(t)
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer pw.Close()

		hdr, err := json.Marshal(HelperRPCResponse{Version: HelperRPCVersion, OK: true, HasFD: false})
		if err != nil {
			_ = pr.Close()
			t.Fatal(err)
		}
		var prefix [4]byte
		binary.BigEndian.PutUint32(prefix[:], uint32(len(hdr)))

		sent := make(chan error, 1)
		go func() {
			err := writePrefixWithOOB(server, prefix[:], unix.UnixRights(int(pr.Fd())))
			_ = pr.Close() // Drop sender's reference so receiver's close triggers EPIPE on pw.
			if err == nil {
				err = writeAll(server, hdr)
			}
			sent <- err
		}()

		_, _, gotFD, err := ReadHelperRPCResponse(client)
		if sErr := <-sent; sErr != nil {
			t.Fatalf("send unexpected FD: %v", sErr)
		}
		if err == nil || !strings.Contains(err.Error(), "unexpected file descriptor") || gotFD != nil {
			t.Fatalf("expected unexpected fd error, got fd=%v err=%v", gotFD, err)
		}
		// If ReadHelperRPCResponse closed the received FD (no leak), writing to pw
		// must fail with EPIPE now that the sender also closed pr.
		if _, werr := pw.Write([]byte("x")); !errors.Is(werr, unix.EPIPE) {
			t.Fatalf("received unexpected FD appears leaked (pipe write err=%v, want EPIPE)", werr)
		}
	})

	t.Run("multiple_extra_fds_rejected_without_leaking_any_fd", func(t *testing.T) {
		client, server := newUnixConnPair(t)
		var reads [3]*os.File
		var writes [3]*os.File
		for i := range 3 {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			reads[i], writes[i] = r, w
			defer writes[i].Close()
		}

		hdr, err := json.Marshal(HelperRPCResponse{Version: HelperRPCVersion, OK: true, HasFD: true})
		if err != nil {
			t.Fatal(err)
		}
		var prefix [4]byte
		binary.BigEndian.PutUint32(prefix[:], uint32(len(hdr)))

		sent := make(chan error, 1)
		go func() {
			oob := unix.UnixRights(int(reads[0].Fd()), int(reads[1].Fd()), int(reads[2].Fd()))
			err := writePrefixWithOOB(server, prefix[:], oob)
			for i := range 3 {
				_ = reads[i].Close()
			}
			if err == nil {
				err = writeAll(server, hdr)
			}
			sent <- err
		}()

		_, _, gotFD, err := ReadHelperRPCResponse(client)
		if sErr := <-sent; sErr != nil {
			t.Fatalf("send 3 FDs: %v", sErr)
		}
		if err == nil || !strings.Contains(err.Error(), "unexpected extra file descriptor") || gotFD != nil {
			t.Fatalf("expected extra fd error, got fd=%v err=%v", gotFD, err)
		}
		for i := range 3 {
			if _, werr := writes[i].Write([]byte("x")); !errors.Is(werr, unix.EPIPE) {
				t.Fatalf("pipe %d leaked received FD (write err=%v, want EPIPE)", i, werr)
			}
		}
	})
}

func TestCallHelperDaemonRejectsServerUIDMismatchWithoutSudoFallback(t *testing.T) {
	var handlerCalled atomic.Int64
	sockPath, _ := startMockHelperDaemon(t, func(req HelperRPCRequest, _ []byte) mockRPCResult {
		handlerCalled.Add(1)
		return mockRPCResult{resp: HelperRPCResponse{OK: true}, output: []byte("[]")}
	})
	t.Setenv(HelperDaemonSocketEnv, sockPath)
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid())+1)
	sudoMarker := installFailingSudoSentinel(t)

	_, used, err := CallHelperDaemon(context.Background(), "/usr/local/bin/vmm-helper", "list", nil, nil)
	if !used || err == nil || !strings.Contains(err.Error(), "peer UID") {
		t.Fatalf("expected fail-closed peer UID rejection, got (used=%v, err=%v)", used, err)
	}

	// Verify callers never fall back to sudo when SO_PEERCRED mismatches.
	d := &Driver{Root: t.TempDir(), Helper: "/usr/local/bin/vmm-helper"}
	if _, err := d.List(); err == nil {
		t.Fatal("Driver.List succeeded despite server UID mismatch")
	}
	if err := RunNetworkHelper(context.Background(), "/usr/local/bin/vmm-helper", "net-plan", nil, nil, nil); err == nil {
		t.Fatal("RunNetworkHelper succeeded despite server UID mismatch")
	}
	if handlerCalled.Load() != 0 {
		t.Fatalf("client sent RPC payload to mismatched server UID (%d calls)", handlerCalled.Load())
	}
	if _, err := os.Stat(sudoMarker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sudo was unexpectedly invoked on server UID mismatch (stat err=%v)", err)
	}
}

func TestWiredDaemonClientPaths(t *testing.T) {
	const installedHelper = "/usr/local/bin/vmm-helper"
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	sudoMarker := installFailingSudoSentinel(t)

	var (
		mu          sync.Mutex
		nextHandler func(req HelperRPCRequest, input []byte) mockRPCResult
	)
	setHandler := func(fn func(req HelperRPCRequest, input []byte) mockRPCResult) {
		mu.Lock()
		nextHandler = fn
		mu.Unlock()
	}

	sockPath, conns := startMockHelperDaemon(t, func(req HelperRPCRequest, input []byte) mockRPCResult {
		mu.Lock()
		fn := nextHandler
		mu.Unlock()
		return fn(req, input)
	})
	t.Setenv(HelperDaemonSocketEnv, sockPath)

	t.Run("RunNetworkHelper_net_plan_stdout_stderr_and_prestart_cancel", func(t *testing.T) {
		wantOut := []byte(`{"policy":{"version":1},"hostStoragePorts":[8080]}`)
		setHandler(func(req HelperRPCRequest, input []byte) mockRPCResult {
			if req.Verb != "net-plan" || !slices.Equal(req.Args, []string{"--id", "sbx-1", "--slot", "3"}) {
				return mockRPCResult{resp: HelperRPCResponse{OK: false, Error: "unexpected verb/args"}}
			}
			if string(input) != `{"request":{}}` {
				return mockRPCResult{resp: HelperRPCResponse{OK: false, Error: "unexpected stdin"}}
			}
			return mockRPCResult{resp: HelperRPCResponse{OK: true}, output: wantOut}
		})

		var stdout, stderr bytes.Buffer
		err := RunNetworkHelper(context.Background(), installedHelper, "net-plan", strings.NewReader(`{"request":{}}`), &stdout, &stderr, "--id", "sbx-1", "--slot", "3")
		if err != nil {
			t.Fatalf("RunNetworkHelper net-plan failed: %v", err)
		}
		if !bytes.Equal(stdout.Bytes(), wantOut) || stderr.Len() != 0 {
			t.Fatalf("unexpected stdio: stdout=%q stderr=%q", stdout.String(), stderr.String())
		}

		// Daemon returns OK:false -> error returned AND stderr receives diagnostic line.
		setHandler(func(req HelperRPCRequest, _ []byte) mockRPCResult {
			return mockRPCResult{resp: HelperRPCResponse{OK: false, Error: "storage translation exceeds captured policy"}}
		})
		stdout.Reset()
		stderr.Reset()
		err = RunNetworkHelper(context.Background(), installedHelper, "net-plan", strings.NewReader(`{}`), &stdout, &stderr, "--id", "sbx-1", "--slot", "3")
		var daemonErr *HelperDaemonError
		if !errors.As(err, &daemonErr) || daemonErr.Message != "storage translation exceeds captured policy" {
			t.Fatalf("expected HelperDaemonError, got %v", err)
		}
		if got := strings.TrimSpace(stderr.String()); got != "storage translation exceeds captured policy" {
			t.Fatalf("stderr diagnostic = %q, want %q", got, "storage translation exceeds captured policy")
		}

		// Pre-start cancel MUST return ErrNetworkHelperNotDispatched without dialing daemon.
		before := conns.Load()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err = RunNetworkHelper(ctx, installedHelper, "net-plan", strings.NewReader(`{}`), &stdout, &stderr, "--id", "sbx-1", "--slot", "3")
		if !errors.Is(err, ErrNetworkHelperNotDispatched) || !errors.Is(err, context.Canceled) {
			t.Fatalf("pre-start cancel = %v, want ErrNetworkHelperNotDispatched + context.Canceled", err)
		}
		if conns.Load() != before {
			t.Fatalf("pre-start cancelled RunNetworkHelper dialed daemon (%d -> %d)", before, conns.Load())
		}

		// Cancel while reading stdin (pre-dispatch) MUST still return
		// ErrNetworkHelperNotDispatched without dialing daemon.
		before = conns.Load()
		stdinCtx, stdinCancel := context.WithCancel(context.Background())
		cancelingStdin := &cancelOnReadReader{cancel: stdinCancel}
		err = RunNetworkHelper(stdinCtx, installedHelper, "net-up", cancelingStdin, &stdout, &stderr, "--id", "sbx-1", "--slot", "3")
		if !errors.Is(err, ErrNetworkHelperNotDispatched) || !errors.Is(err, context.Canceled) {
			t.Fatalf("pre-dispatch stdin cancel = %v, want ErrNetworkHelperNotDispatched + context.Canceled", err)
		}
		if conns.Load() != before {
			t.Fatalf("pre-dispatch cancelled RunNetworkHelper dialed daemon (%d -> %d)", before, conns.Load())
		}

		// Mid-`net-up` cancel MUST wait for the daemon's terminal response
		// (preserving mutation permit and slot ownership until daemon finishes).
		started := make(chan struct{})
		release := make(chan struct{})
		setHandler(func(req HelperRPCRequest, _ []byte) mockRPCResult {
			if req.Verb != "net-up" {
				return mockRPCResult{resp: HelperRPCResponse{OK: false, Error: "unexpected verb"}}
			}
			close(started)
			<-release
			return mockRPCResult{resp: HelperRPCResponse{OK: true}, output: []byte(`{"done":true}`)}
		})
		mutCtx, mutCancel := context.WithCancel(context.Background())
		stdout.Reset()
		stderr.Reset()
		mutDone := make(chan error, 1)
		go func() {
			mutDone <- RunNetworkHelper(mutCtx, installedHelper, "net-up", strings.NewReader(`{}`), &stdout, &stderr, "--id", "sbx-1", "--slot", "3")
		}()
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			close(release)
			mutCancel()
			t.Fatal("timed out waiting for net-up to reach daemon")
		}
		mutCancel()
		select {
		case err := <-mutDone:
			close(release)
			t.Fatalf("mutating net-up returned early on cancel before daemon finished: %v", err)
		case <-time.After(60 * time.Millisecond):
		}
		close(release)
		select {
		case err := <-mutDone:
			if err != nil {
				t.Fatalf("mutating net-up failed after release: %v", err)
			}
			if stdout.String() != `{"done":true}` {
				t.Fatalf("mutating net-up stdout = %q, want {\"done\":true}", stdout.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("mutating net-up did not complete after daemon released")
		}

		// Mid-`net-plan` (read-only) cancel MUST abort promptly without waiting
		// for a blocked daemon, and MUST NOT report ErrNetworkHelperNotDispatched.
		roStarted := make(chan struct{})
		roRelease := make(chan struct{})
		defer close(roRelease)
		setHandler(func(req HelperRPCRequest, _ []byte) mockRPCResult {
			close(roStarted)
			<-roRelease
			return mockRPCResult{resp: HelperRPCResponse{OK: true}}
		})
		roCtx, roCancel := context.WithCancel(context.Background())
		roDone := make(chan error, 1)
		go func() {
			roDone <- RunNetworkHelper(roCtx, installedHelper, "net-plan", strings.NewReader(`{}`), &stdout, &stderr, "--id", "sbx-1", "--slot", "3")
		}()
		select {
		case <-roStarted:
		case <-time.After(5 * time.Second):
			roCancel()
			t.Fatal("timed out waiting for net-plan to reach daemon")
		}
		roCancel()
		select {
		case err := <-roDone:
			if !errors.Is(err, context.Canceled) || errors.Is(err, ErrNetworkHelperNotDispatched) {
				t.Fatalf("mid-net-plan cancel = %v, want context.Canceled (dispatched)", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("read-only net-plan did not abort promptly on cancel")
		}
	})

	t.Run("Driver_AliveContext_and_List", func(t *testing.T) {
		d := &Driver{Root: t.TempDir(), Helper: installedHelper}

		wantRun := RunIdentity{PID: 43210, StartTicks: 987654321}
		setHandler(func(req HelperRPCRequest, _ []byte) mockRPCResult {
			switch req.Verb {
			case "status":
				if !slices.Equal(req.Args, []string{"--id", "sbx-live"}) {
					return mockRPCResult{resp: HelperRPCResponse{OK: false, Error: "unexpected status args"}}
				}
				b, _ := json.Marshal(Status{Run: wantRun, Alive: true, Slot: 5})
				return mockRPCResult{resp: HelperRPCResponse{OK: true}, output: b}
			case "list":
				if len(req.Args) != 0 {
					return mockRPCResult{resp: HelperRPCResponse{OK: false, Error: "unexpected list args"}}
				}
				b, _ := json.Marshal([]ListEntry{
					{ID: "sbx-live", Slot: 5, Run: wantRun, Alive: true, Namespace: "cgvm-5"},
					{ID: "sbx-dead", Slot: 6, Run: RunIdentity{PID: 111, StartTicks: 222}, Alive: false, Namespace: "cgvm-6"},
					{ID: "sbx-live-2", Slot: 7, Run: RunIdentity{PID: 555, StartTicks: 666}, Alive: true, Namespace: "cgvm-7"},
				})
				return mockRPCResult{resp: HelperRPCResponse{OK: true}, output: b}
			default:
				return mockRPCResult{resp: HelperRPCResponse{OK: false, Error: "unexpected verb"}}
			}
		})

		gotRun, alive, err := d.AliveContext(context.Background(), "sbx-live")
		if err != nil || !alive || gotRun != wantRun {
			t.Fatalf("AliveContext = (%+v, %v, %v), want (%+v, true, nil)", gotRun, alive, err, wantRun)
		}

		ids, err := d.List()
		if err != nil || !slices.Equal(ids, []string{"sbx-live", "sbx-live-2"}) {
			t.Fatalf("List = (%v, %v), want ([sbx-live sbx-live-2], nil)", ids, err)
		}
	})

	t.Run("ReadAuditCounters_valid_bound_and_errors", func(t *testing.T) {
		receipt := sampleDNSReceipt()
		now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

		// Valid JSON counter snapshot.
		wantSnap := nflog.CounterSnapshot{
			Birth:      receipt.Birth,
			Generation: receipt.Generation,
			ObservedAt: now,
			Denied:     17,
			Suppressed: 3,
		}
		setHandler(func(req HelperRPCRequest, input []byte) mockRPCResult {
			if req.Verb != "audit-counters" || !slices.Equal(req.Args, []string{"--id", "sbx-1", "--slot", "4"}) {
				return mockRPCResult{resp: HelperRPCResponse{OK: false, Error: "unexpected audit-counters args"}}
			}
			var gotRec NetworkReceipt
			if err := json.Unmarshal(input, &gotRec); err != nil || gotRec != receipt {
				return mockRPCResult{resp: HelperRPCResponse{OK: false, Error: "receipt mismatch"}}
			}
			b, _ := json.Marshal(wantSnap)
			return mockRPCResult{resp: HelperRPCResponse{OK: true}, output: b}
		})
		gotSnap, err := ReadAuditCounters(context.Background(), installedHelper, "sbx-1", 4, receipt)
		if err != nil || gotSnap != wantSnap {
			t.Fatalf("ReadAuditCounters = (%+v, %v), want (%+v, nil)", gotSnap, err, wantSnap)
		}

		// Bound check: response > 4096 bytes rejected with "counter response bound".
		setHandler(func(req HelperRPCRequest, _ []byte) mockRPCResult {
			return mockRPCResult{resp: HelperRPCResponse{OK: true}, output: bytes.Repeat([]byte(" "), 4097)}
		})
		if _, err := ReadAuditCounters(context.Background(), installedHelper, "sbx-1", 4, receipt); err == nil || err.Error() != "counter response bound" {
			t.Fatalf("oversized counter response got err=%v, want counter response bound", err)
		}

		// Daemon error -> "audit counters unavailable".
		setHandler(func(req HelperRPCRequest, _ []byte) mockRPCResult {
			return mockRPCResult{resp: HelperRPCResponse{OK: false, Error: "nft failed"}}
		})
		if _, err := ReadAuditCounters(context.Background(), installedHelper, "sbx-1", 4, receipt); err == nil || err.Error() != "audit counters unavailable" {
			t.Fatalf("daemon error got err=%v, want audit counters unavailable", err)
		}

		// Mismatched birth -> "counter receipt mismatch".
		setHandler(func(req HelperRPCRequest, _ []byte) mockRPCResult {
			bad := wantSnap
			bad.Birth = "wrong-birth"
			b, _ := json.Marshal(bad)
			return mockRPCResult{resp: HelperRPCResponse{OK: true}, output: b}
		})
		if _, err := ReadAuditCounters(context.Background(), installedHelper, "sbx-1", 4, receipt); err == nil || err.Error() != "counter receipt mismatch" {
			t.Fatalf("mismatched birth got err=%v, want counter receipt mismatch", err)
		}
	})

	t.Run("QueryDomainDNS_valid_and_ErrNetworkIntegrity_mapping", func(t *testing.T) {
		receipt := sampleDNSReceipt()
		req := DomainDNSRequest{
			Version:         1,
			Receipt:         receipt,
			ExecutionCutoff: time.Now().UTC().Add(time.Minute),
			Query:           make([]byte, 24),
		}
		replyWire := []byte{0x12, 0x34, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0}
		leaseExp := time.Date(2026, 12, 18, 12, 5, 0, 0, time.UTC)

		// Valid reply round-trip.
		setHandler(func(rpcReq HelperRPCRequest, input []byte) mockRPCResult {
			if rpcReq.Verb != "net-dns" || !slices.Equal(rpcReq.Args, []string{"--id", "sbx-dns", "--slot", "9"}) {
				return mockRPCResult{resp: HelperRPCResponse{OK: false, Error: "unexpected net-dns args"}}
			}
			if _, err := DecodeDomainDNSRequest(input); err != nil {
				return mockRPCResult{resp: HelperRPCResponse{OK: false, Error: err.Error()}}
			}
			b, _ := json.Marshal(DomainDNSResponse{
				Version:        1,
				Reply:          replyWire,
				RCode:          0,
				LeaseExpiresAt: leaseExp,
			})
			return mockRPCResult{resp: HelperRPCResponse{OK: true}, output: b}
		})
		got, err := QueryDomainDNS(context.Background(), installedHelper, "sbx-dns", 9, req)
		if err != nil {
			t.Fatalf("QueryDomainDNS failed: %v", err)
		}
		if got.Version != 1 || got.RCode != 0 || !bytes.Equal(got.Reply, replyWire) || !got.LeaseExpiresAt.Equal(leaseExp) {
			t.Fatalf("unexpected DNS reply: %+v", got)
		}

		// Integrity error mappings MUST produce ErrNetworkIntegrity with exact reason code.
		for _, tc := range []struct {
			daemonErr string
			wantCode  string
		}{
			{"installed network policy mismatch", "network_enforcement_mismatch"},
			{"network namespace identity mismatch", "network_namespace_mismatch"},
		} {
			setHandler(func(rpcReq HelperRPCRequest, _ []byte) mockRPCResult {
				return mockRPCResult{resp: HelperRPCResponse{OK: false, Error: tc.daemonErr}}
			})
			_, err := QueryDomainDNS(context.Background(), installedHelper, "sbx-dns", 9, req)
			if !errors.Is(err, ErrNetworkIntegrity) || !strings.Contains(err.Error(), tc.wantCode) {
				t.Fatalf("daemonErr=%q: got err=%v, want ErrNetworkIntegrity containing %q", tc.daemonErr, err, tc.wantCode)
			}
		}

		// Unknown raw error MUST NOT leak daemon path/text or assert ErrNetworkIntegrity.
		setHandler(func(rpcReq HelperRPCRequest, _ []byte) mockRPCResult {
			return mockRPCResult{resp: HelperRPCResponse{OK: false, Error: "/etc/secret/internal failure"}}
		})
		_, err = QueryDomainDNS(context.Background(), installedHelper, "sbx-dns", 9, req)
		if err == nil || errors.Is(err, ErrNetworkIntegrity) || strings.Contains(err.Error(), "/etc/secret/internal") {
			t.Fatalf("unexpected unknown daemon error handling: %v", err)
		}
	})

	if _, err := os.Stat(sudoMarker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sudo was unexpectedly invoked during daemon client tests (stat err=%v)", err)
	}
}

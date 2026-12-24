package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/envd"
	"github.com/cwj2001/cellglen/internal/imagespec"
)

const handshakeToken = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func handshakeInstance(port int) core.Instance {
	return core.Instance{
		ID: "handshake", StorageMode: "none", AccessToken: handshakeToken,
		Ports:    []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: port}},
		CPUCount: 1, MemoryMB: 512, DiskSizeMB: 4,
	}
}

func TestWaitHealthAdaptiveBackoffFastWakeup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i := handshakeInstance(12345)
		probes := 0
		w := &Worker{client: &http.Client{Transport: suspensionTransport(func(r *http.Request) (*http.Response, error) {
			probes++
			if r.Method != "GET" || r.URL.Path != "/health" || r.Header.Get("X-Access-Token") != i.AccessToken {
				t.Fatal("unauthenticated or unexpected readiness probe")
			}
			if probes < 3 {
				return nil, errors.New("not listening yet")
			}
			return &http.Response{StatusCode: 204, Header: http.Header{"X-Envd-Guest-Network": {"native-v1"}}, Body: http.NoBody}, nil
		})}}
		start := time.Now()
		res, err := waitHealthWith(t.Context(), w, i)
		if elapsed := time.Since(start); err != nil || probes != 3 || res.guestNetworkCap != "native-v1" || elapsed <= 0 || elapsed >= 30*time.Millisecond {
			t.Fatalf("wake after two refusals: probes=%d elapsed=%v capability=%q err=%v", probes, elapsed, res.guestNetworkCap, err)
		}

		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		expired, stop := context.WithTimeout(t.Context(), 0)
		defer stop()
		for _, ctx := range []context.Context{cancelled, expired} {
			start = time.Now()
			err := (&Firecracker{w: w}).waitHealth(ctx, i)
			if err == nil || err.Error() != "Firecracker envd health deadline expired" || probes != 3 || time.Since(start) != 0 {
				t.Fatalf("already done: probes=%d elapsed=%v err=%v", probes, time.Since(start), err)
			}
		}

		probes = 0
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		start = time.Now()
		_, err = waitHealthWith(ctx, w, i)
		if err == nil || err.Error() != "Firecracker envd health deadline expired" || probes != 1 || time.Since(start) != time.Millisecond {
			t.Fatalf("deadline during backoff: probes=%d elapsed=%v err=%v", probes, time.Since(start), err)
		}
	})
}

func TestWaitHealthAllowsRestorePageFaults(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		probes := 0
		w := &Worker{client: &http.Client{Transport: suspensionTransport(func(r *http.Request) (*http.Response, error) {
			probes++
			select {
			case <-time.After(300 * time.Millisecond): // Connected guest paging in snapshot.mem.
				return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
		})}}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := waitHealthWith(ctx, w, handshakeInstance(12345)); err != nil || probes != 1 {
			t.Fatalf("delayed health response: probes=%d err=%v", probes, err)
		}
	})
}

func TestWaitHealthBoundedPerAttemptTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		probes := 0
		w := &Worker{client: &http.Client{Transport: suspensionTransport(func(r *http.Request) (*http.Response, error) {
			probes++
			if probes == 1 {
				<-r.Context().Done() // dropped SYN
				return nil, r.Context().Err()
			}
			return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
		})}}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start := time.Now()
		_, err := waitHealthWith(ctx, w, handshakeInstance(12345))
		// The first 350 ms probe expires, then the 2 ms backoff elapses.
		if elapsed := time.Since(start); err != nil || probes != 2 || elapsed != 352*time.Millisecond {
			t.Fatalf("lost SYN: probes=%d elapsed=%v err=%v", probes, elapsed, err)
		}
	})
}

func TestWaitHealthRepeatedTimeoutsPlateau(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// A sixth lost probe must keep the two-second ceiling.
		want := []time.Duration{350 * time.Millisecond, 500 * time.Millisecond, time.Second, time.Second, 2 * time.Second, 2 * time.Second}
		var waits []time.Duration
		w := &Worker{client: &http.Client{Transport: suspensionTransport(func(r *http.Request) (*http.Response, error) {
			if len(waits) == len(want) {
				return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
			}
			start := time.Now()
			<-r.Context().Done()
			waits = append(waits, time.Since(start))
			return nil, r.Context().Err()
		})}}
		if _, err := waitHealthWith(t.Context(), w, handshakeInstance(12345)); err != nil || !slices.Equal(waits, want) {
			t.Fatalf("health probe waits = %v, want %v, err=%v", waits, want, err)
		}
	})
}

func TestEnvdOptionalCapabilitiesRejectAmbiguousHeaders(t *testing.T) {
	for _, tc := range []struct {
		native, applied, ready, version string
		count                           int
	}{
		{"native-v1", "applied-v1", "ready-v1", "0.2.0", 2},
		{"native-v1, native-v1", "applied-v1, applied-v1", "ready-v1, ready-v1", "0.2.0, 0.2.0", 1},
		{"native-v2", "applied-v2", "ready-v2", "not-a-version", 1},
	} {
		w, i := versionHTTPWorker(t, func(w http.ResponseWriter, r *http.Request) {
			for range tc.count {
				if r.URL.Path == "/health" {
					w.Header().Add("X-Envd-Guest-Network", tc.native)
				} else {
					w.Header().Set("X-Envd-Process-Env-Mode", "explicit-v1")
					w.Header().Add("X-Envd-Guest-Network", tc.applied)
					w.Header().Add("X-Envd-Init-Ready", tc.ready)
					w.Header().Add("X-Envd-Version", tc.version)
				}
			}
			w.WriteHeader(204)
		})
		health, err := w.expectResponse(t.Context(), i, "GET", "/health", i.AccessToken, nil, 204)
		if err != nil || health.guestNetworkCap != "" {
			t.Fatalf("health %q: capability=%q err=%v", tc.native, health.guestNetworkCap, err)
		}
		res, err := w.initializeFreshWithOptions(t.Context(), i, BrokerInitData{}, &guestNetworkPayload{ResolvMode: "keep"})
		if err != nil || res != (initFreshResult{}) {
			t.Fatalf("ambiguous init acknowledgement: %+v err=%v", res, err)
		}
	}
}

func loopbackEnvd(tb testing.TB, handler http.Handler, connState func(net.Conn, http.ConnState)) (*Worker, core.Instance) {
	tb.Helper()
	ts := httptest.NewUnstartedServer(handler)
	ts.Config.ConnState = connState
	ts.Start()
	tb.Cleanup(ts.Close)
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true}
	w := &Worker{client: &http.Client{Transport: tr, Timeout: 5 * time.Second}}
	return w, handshakeInstance(ts.Listener.Addr().(*net.TCPAddr).Port)
}

const (
	handshakeDisableIPv6 = "proc/sys/net/ipv6/conf/eth0/disable_ipv6"
	handshakeMarker      = "dataset ready\n"
)

// The loopback peer uses a real one-shot envd. Map guest file reads and the
// storage mount to a private root; never touch the host network or mount table.
// The benchmark swaps in an uninitialized daemon between timed handshakes.
type handshakeGuest struct {
	cfg    envd.Config
	active atomic.Pointer[envd.Server]
}

func newHandshakeGuest(tb testing.TB) *handshakeGuest {
	tb.Helper()
	root := tb.TempDir()
	for _, dir := range []string{"etc", "run", "dataset", filepath.Dir(handshakeDisableIPv6)} {
		path := filepath.Join(root, dir)
		if err := os.MkdirAll(path, 0o755); err != nil {
			tb.Fatal(err)
		}
		if err := os.Chmod(path, 0o755); err != nil {
			tb.Fatal(err)
		}
	}
	for path, body := range map[string]string{
		handshakeDisableIPv6: "0\n",
		"etc/resolv.conf":    "nameserver 172.30.0.1\n",
		"etc/hostname":       "handshake\n",
		"etc/passwd":         "user:x:1000:1000::/home/user:/bin/sh\n",
		"etc/group":          "user:x:1000:\n",
	} {
		if err := os.WriteFile(filepath.Join(root, path), []byte(body), 0o644); err != nil {
			tb.Fatal(err)
		}
	}
	stage := filepath.Join(root, "run/platform-storage")
	if err := os.Mkdir(stage, 0o700); err != nil {
		tb.Fatal(err)
	}
	owner := func() (uint32, uint32) { return uint32(os.Geteuid()), uint32(os.Getegid()) }
	g := &handshakeGuest{cfg: envd.Config{
		IsNotFC: true, NetworkRootDir: root, NetworkExpectedOwner: owner,
		NetworkIPRunner: func(context.Context, ...string) error { return errors.New("unexpected IPv6 command") },
		PasswdPath:      filepath.Join(root, "etc/passwd"), GroupPath: filepath.Join(root, "etc/group"),
		StorageDir: stage, StorageExpectedOwner: owner,
		StorageRunner: func(context.Context, time.Duration) error {
			return os.WriteFile(filepath.Join(root, core.ReadinessPath), []byte(handshakeMarker), 0o644)
		},
	}}
	tb.Cleanup(func() { g.active.Load().Close() })
	g.reset()
	return g
}

func (g *handshakeGuest) reset() {
	if previous := g.active.Swap(envd.NewServer(g.cfg)); previous != nil {
		previous.Close()
	}
}

func (g *handshakeGuest) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/health", "/init", "/envs", "/bootstrap/network-v1", "/bootstrap/storage-v1", "/bootstrap/runtime-sync-v1", "/identity/rotate", "/unfreeze":
	case "/files":
		path := r.URL.Query().Get("path")
		if r.Method != http.MethodGet || (path != "/etc/hostname" && path != core.ReadinessPath) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		r.URL.RawQuery = "path=" + url.QueryEscape(filepath.Join(g.cfg.NetworkRootDir, path))
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	g.active.Load().Handler().ServeHTTP(w, r)
}

func TestStartupKeepAliveReusesSingleTCPConnectionAndClosesOnExit(t *testing.T) {
	guest := newHandshakeGuest(t)
	var connections atomic.Int32
	closed := make(chan struct{}, 1)
	w, i := loopbackEnvd(t, guest, func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			connections.Add(1)
		case http.StateClosed:
			select {
			case closed <- struct{}{}:
			default:
			}
		}
	})
	base := w.client.Transport.(*http.Transport)
	sw, closeStartupClient := w.withStartupKeepAlive(t.Context(), false)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	_, err := waitHealthWith(ctx, sw, i)
	fcMust(t, err)
	fcMust(t, sw.initializeFresh(ctx, i))
	fcMust(t, sw.bootstrapGuestNetworkNative(ctx, i, guestNetworkPayload{ResolvMode: "replace"}))
	if connections.Load() != 1 || !base.DisableKeepAlives || w.client.Transport != base {
		t.Fatalf("startup used %d connections, base DisableKeepAlives=%t", connections.Load(), base.DisableKeepAlives)
	}
	select {
	case <-closed:
		t.Fatal("startup connection closed before the scope ended")
	default:
	}
	closeStartupClient()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("idle startup connection survived cleanup")
	}
}

type handshakeWriter struct {
	http.ResponseWriter
	rewrite func(http.Header)
}

func (w handshakeWriter) WriteHeader(status int) {
	w.rewrite(w.Header())
	w.ResponseWriter.WriteHeader(status)
}

// Project the legacy v0.2.0 wire contract while retaining real envd token
// binding, rotation, and file reads. Reject a network payload sent to /init.
func (g *handshakeGuest) legacy(tb testing.TB, policy egress.Captured, restored bool, token string) http.Handler {
	tb.Helper()
	legacyHeaders := func(h http.Header) {
		h.Del("X-Envd-Guest-Network")
		h.Del("X-Envd-Init-Ready")
		h.Del(restoreBootstrapHeader)
		h.Set("X-Envd-Version", "0.2.0")
	}
	root := g.cfg.NetworkRootDir
	if err := os.Symlink("/usr", filepath.Join(root, "usr")); err != nil {
		tb.Fatal(err)
	}
	script, err := guestNetworkScript(policy, guestSlot(policy, 1).Guest, restored)
	if err != nil {
		tb.Fatal(err)
	}
	// Map only the root UID/GID predicate to the unprivileged fixture owner.
	// Keep the real stat, mktemp, chmod and mv (no additional wrapper processes).
	local := strings.Replace(script, "'0:0:755'", fmt.Sprintf("'%d:%d:755'", os.Geteuid(), os.Getegid()), 1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /health":
			g.ServeHTTP(handshakeWriter{w, legacyHeaders}, r)
		case "POST /init":
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
			var fields map[string]json.RawMessage
			if err != nil || json.Unmarshal(body, &fields) != nil || fields["guestNetwork"] != nil {
				http.Error(w, "unexpected legacy init payload", 400)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			g.ServeHTTP(handshakeWriter{w, legacyHeaders}, r)
		case "POST /process.Process/Start":
			var header [5]byte
			var request struct {
				Tag     string
				Process struct {
					Cmd, Cwd string
					Args     []string
					ClearEnv bool
				}
			}
			if _, err := io.ReadFull(r.Body, header[:]); err != nil || header[0] != 0 || r.ContentLength > 32<<10 || int64(binary.BigEndian.Uint32(header[1:])) != r.ContentLength-5 ||
				r.Header.Get("X-Access-Token") != token || r.Header.Get("Authorization") != "Basic cm9vdDo=" ||
				json.NewDecoder(r.Body).Decode(&request) != nil || request.Tag != "_system" || !request.Process.ClearEnv ||
				request.Process.Cmd != "/bin/sh" || request.Process.Cwd != "/" || !slices.Equal(request.Process.Args, []string{"-eu", "-c", script}) {
				http.Error(w, "unexpected legacy process", 400)
				return
			}
			// Execute only the locally generated command, never input from TCP.
			cmd := exec.CommandContext(r.Context(), "/bin/sh", "-eu", "-c", local)
			cmd.Dir, cmd.Env = root, []string{}
			if err := cmd.Run(); err != nil {
				tb.Errorf("legacy guest shell: %v", err)
				w.WriteHeader(500)
				return
			}
			response := guestProcessResponse(0)
			defer response.Body.Close()
			w.Header().Set("Content-Type", response.Header.Get("Content-Type"))
			_, _ = io.Copy(w, response.Body)
		case "POST /bootstrap/runtime-sync-v1":
			http.NotFound(w, r)
		case "GET /files", "POST /identity/rotate", "POST /unfreeze":
			g.ServeHTTP(w, r)
		default:
			tb.Errorf("unexpected legacy request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	})
}

// Drive Provision/Restore themselves, not a second implementation of their
// capability negotiation. Only the VMM and privileged network helper are fixtures.
func handshakeEngine(t *testing.T, w *Worker, i core.Instance) *Firecracker {
	t.Helper()
	home, bin := t.TempDir(), t.TempDir()
	for _, dir := range []string{"vms", "networks", "snapshots/captured"} {
		fcMust(t, os.MkdirAll(filepath.Join(home, dir), 0o700))
	}
	source := filepath.Join(home, "snapshots/captured")
	for _, name := range []string{"complete", "snapshot.mem", "snapshot.state"} {
		fcMust(t, os.WriteFile(filepath.Join(source, name), []byte("snapshot"), 0o600))
	}
	fcSparseDisk(t, filepath.Join(source, "rootfs.ext4"), int64(i.DiskSizeMB)<<20)
	fcStartupNetwork(t, bin, i.Egress)
	w.config = Config{Home: home, TemplateDir: source, Helper: filepath.Join(bin, "helper"), Firecracker: "/pinned/native",
		CPUCount: i.CPUCount, MemoryMB: i.MemoryMB, DiskSizeMB: i.DiskSizeMB, OperationTimeoutSeconds: 5}
	w.resources = openNumeric(t, filepath.Join(t.TempDir(), "resources"), Guaranteed, 8<<30, numericReader())
	counters, err := readProcessCounters(uint32(os.Getpid()))
	fcMust(t, err)
	return &Firecracker{w: w, driver: &fcRestoreStartupDriver{run: fcRun{PID: os.Getpid(), StartTicks: counters.start}}}
}

func TestEnvdHandshakeFastPathVsLegacyFallback(t *testing.T) {
	const (
		health      = "GET /health"
		init        = "POST /init"
		hostname    = "GET /files?path=%2Fetc%2Fhostname"
		process     = "POST /process.Process/Start"
		rotate      = "POST /identity/rotate"
		runtimeSync = "POST /bootstrap/runtime-sync-v1"
		thaw        = "POST /unfreeze"
		network     = "POST /bootstrap/network-v1"
		restore     = "POST /bootstrap/restore-v1"

		appliedHeader = "X-Envd-Guest-Network"
		readyHeader   = "X-Envd-Init-Ready"
		versionHeader = "X-Envd-Version"
		proofVersion  = "0.3.1"
	)
	for _, tc := range []struct {
		name                      string
		legacy, restored, storage bool
		initHeader, restoreReply  string
		duplicate, failBootstrap  bool
		rollout, fixed, noClock   bool
		want                      []string
	}{
		{name: "Fast", want: []string{health, init}},
		{name: "Storage", storage: true, want: []string{health, init, "POST /bootstrap/storage-v1", "GET /files?path=" + url.QueryEscape(core.ReadinessPath)}},
		{name: "Restore", restored: true, restoreReply: "applied", want: []string{health, restore}},
		{name: "RestoreMissingVersion", restored: true, restoreReply: "no-version", want: []string{health, restore, hostname, health}},
		{name: "RestoreMissingCapability", restored: true, want: []string{health, network, rotate, hostname, rotate, runtimeSync, thaw, hostname, health}},
		{name: "RestoreNotFound", restored: true, restoreReply: "404", want: []string{health, restore, network, rotate, hostname, rotate, runtimeSync, thaw, hostname, health}},
		{name: "RestoreMissingAck", restored: true, restoreReply: "no-ack", want: []string{health, restore, network, rotate, hostname, rotate, runtimeSync, thaw, hostname, health}},
		{name: "FreshRolloutWithoutClock", rollout: true, want: []string{health, init}},
		{name: "FreshRolloutWithClock", rollout: true, fixed: true, storage: true, want: []string{health, init, "POST /bootstrap/storage-v1", "GET /files?path=" + url.QueryEscape(core.ReadinessPath), runtimeSync}},
		{name: "RestoreRolloutWithClock", restored: true, rollout: true, fixed: true, want: []string{health, network, rotate, hostname, rotate, runtimeSync, process, thaw, hostname, health}},
		{name: "RestoreRolloutWithoutClockSupport", restored: true, rollout: true, fixed: true, noClock: true, want: []string{health, network, rotate, hostname, rotate, runtimeSync}},
		{name: "Legacy", legacy: true, want: []string{health, init, process, hostname, health}},
		{name: "LegacyRestore", legacy: true, restored: true, want: []string{health, process, rotate, hostname, rotate, runtimeSync, thaw, hostname, health}},
		{name: "MissingApplied", initHeader: appliedHeader, want: []string{health, init, network}},
		{name: "AmbiguousApplied", initHeader: appliedHeader, duplicate: true, want: []string{health, init, network}},
		{name: "MissingReady", initHeader: readyHeader, want: []string{health, init, hostname, health}},
		{name: "AmbiguousReady", initHeader: readyHeader, duplicate: true, want: []string{health, init, hostname, health}},
		{name: "MissingVersion", initHeader: versionHeader, want: []string{health, init, hostname, health}},
		{name: "AmbiguousVersion", initHeader: versionHeader, duplicate: true, want: []string{health, init, hostname, health}},
		{name: "FailedProvisionBootstrap", initHeader: appliedHeader, failBootstrap: true, want: []string{health, init, network}},
		{name: "FailedRestoreBootstrap", restored: true, failBootstrap: true, want: []string{health, network}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := guestCapture(t, false, false, 1)
			oldToken := strings.Repeat("b", 64)
			var guest *handshakeGuest
			if tc.restored {
				guest = frozenRestoreGuest(t, oldToken, true)
			} else {
				guest = newHandshakeGuest(t)
			}
			var handler http.Handler = guest
			version := envd.DefaultVersion
			if tc.initHeader == readyHeader || tc.initHeader == versionHeader {
				version = proofVersion
			}
			if tc.legacy {
				token := handshakeToken
				if tc.restored {
					token = oldToken
				}
				handler = guest.legacy(t, policy, tc.restored, token)
				version = "0.2.0"
			}
			var mu sync.Mutex
			var calls []string
			var peer string
			w, i := loopbackEnvd(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				call := r.Method + " " + r.URL.RequestURI()
				calls = append(calls, call)
				first := len(calls) == 1
				// The final TCP listener proof doesn't send an HTTP request.
				if peer == "" {
					peer = r.RemoteAddr
				} else if peer != r.RemoteAddr && !tc.legacy {
					t.Errorf("%s opened a second HTTP connection", r.URL.Path)
				}
				mu.Unlock()
				switch {
				case tc.restored && call == health && tc.restoreReply == "":
					w = handshakeWriter{w, func(h http.Header) { h.Del(restoreBootstrapHeader) }}
				case call == restore:
					switch tc.restoreReply {
					case "404":
						w.WriteHeader(http.StatusNotFound)
					case "no-ack":
						w.WriteHeader(http.StatusNoContent)
					default:
						if tc.restoreReply == "no-version" {
							w = handshakeWriter{w, func(h http.Header) { h.Del(versionHeader) }}
						}
						guest.active.Load().Handler().ServeHTTP(w, r)
					}
					return
				case tc.initHeader != "" && call == init:
					w = handshakeWriter{w, func(h http.Header) {
						if h.Get(appliedHeader) != "applied-v1" || h.Get(readyHeader) != "ready-v1" || h.Get(versionHeader) != envd.DefaultVersion {
							t.Error("expected a complete native init acknowledgement before altering one header")
						}
						if tc.duplicate {
							h.Add(tc.initHeader, h.Get(tc.initHeader))
						} else {
							h.Del(tc.initHeader)
						}
					}}
				case tc.initHeader != "" && call == health && !first:
					// Distinguish the readiness proof from both earlier replies.
					w = handshakeWriter{w, func(h http.Header) { h.Set(versionHeader, proofVersion) }}
				case tc.rollout && tc.restored && call == process:
					var request envd.StartRequest
					if _, err := io.CopyN(io.Discard, r.Body, 5); err != nil || json.NewDecoder(r.Body).Decode(&request) != nil ||
						request.Tag == nil || *request.Tag != "_system" || request.Process == nil || len(request.Process.Args) != 3 ||
						!strings.Contains(request.Process.Args[2], "export CELLGLEN_ROLLOUT_SEED=42\n") ||
						!strings.Contains(request.Process.Args[2], "export CELLGLEN_ROLLOUT_BRANCH=7\n") ||
						r.Header.Get("X-Access-Token") != handshakeToken {
						t.Error("pre-thaw process did not install the branch environment with the new identity")
					}
					resp := guestProcessResponse(0)
					defer resp.Body.Close()
					w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
					io.Copy(w, resp.Body)
					return
				case call == runtimeSync && !tc.legacy:
					// Verify the request, then keep real envd from changing the
					// test host's clock and machine/boot IDs.
					req := decodeRuntimeSyncRequest(t, r, tc.restored)
					if tc.restored {
						checkEntropySeed(t, req.EntropySeedBase64)
					} else if req.EntropySeedBase64 != "" {
						t.Error("fresh clock-only sync reseeded the guest")
					}
					if tc.fixed && req.TimestampUnixNano != 1700000000000000000 {
						t.Error("guest did not receive the requested fixed clock")
					}
					if tc.noClock {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					if !tc.restored {
						req.TimestampUnixNano, req.RotateIdentity = 0, nil
					}
					body, err := json.Marshal(req)
					if err != nil {
						t.Error(err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					r.Body = io.NopCloser(bytes.NewReader(body))
				case tc.failBootstrap && call == network:
					token := handshakeToken
					if tc.restored {
						token = oldToken
					}
					if r.Header.Get("X-Access-Token") != token {
						t.Error("native bootstrap used the wrong guest identity")
					}
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				handler.ServeHTTP(w, r)
			}), nil)
			i.Egress = policy
			if tc.rollout {
				clock := "0"
				if tc.fixed {
					clock = "1700000000"
				}
				i.Metadata = map[string]string{"cellglen.io/rollout-seed": "42", "cellglen.io/fixed-clock-unix": clock}
				i.EnvVars = map[string]string{"CELLGLEN_ROLLOUT_SEED": "42", "CELLGLEN_FIXED_CLOCK_UNIX": clock, "CELLGLEN_ROLLOUT_BRANCH": "7"}
			}
			var storage core.Storage
			if tc.storage {
				i.StorageMode, i.StorageBindingID = "binding", "dataset"
				storage = core.Storage{Endpoint: "https://storage.example", Bucket: "dataset", Region: "us-east-1", Addresses: []string{"192.0.2.10"},
					CredentialsFile: filepath.Join(t.TempDir(), "credentials"), ReadinessSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(handshakeMarker)))}
				fcMust(t, os.WriteFile(storage.CredentialsFile, []byte(`{"accessKey":"fixture","secretKey":"fixture"}`), 0o600))
			}
			f := handshakeEngine(t, w, i)
			if tc.failBootstrap {
				w.templateManifest.Launch = &imagespec.RuntimePlan{
					Mode: imagespec.ApplicationMode, Command: []string{"/bin/user-app"}, User: "user", WorkingDir: "/home/user",
					Readiness: &imagespec.Probe{Kind: "command", Command: []string{"/bin/true"}, TimeoutSeconds: 1},
				}
			}
			var result core.LifecycleResult
			var err error
			if tc.storage {
				i.Egress, err = f.PlanEgress(t.Context(), i.ID, i.Egress.Request, i.StorageMode, storage)
				fcMust(t, err)
			}
			if tc.restored {
				snap := core.Snapshot{ID: "captured", EngineRef: "platform-captured:capture", AccessToken: oldToken, Egress: policy, StorageMode: "none"}
				result, err = f.Restore(t.Context(), i, storage, snap)
			} else {
				result, err = f.Provision(t.Context(), i, storage)
			}
			mu.Lock()
			defer mu.Unlock()
			if tc.failBootstrap {
				for _, forbidden := range []string{rotate, thaw, process} {
					if slices.Contains(calls, forbidden) {
						t.Errorf("failed native bootstrap allowed %s", forbidden)
					}
				}
				var startup *StartupError
				if !errors.As(err, &startup) || !startup.NativeStarted() || startup.CleanupComplete() || startup.StartupStage() != "envd initialization" || !slices.Equal(calls, tc.want) {
					t.Fatalf("native bootstrap failure: err=%v requests=%v, want %v", err, calls, tc.want)
				}
				return
			}
			if tc.noClock {
				if err == nil || !slices.Equal(calls, tc.want) {
					t.Fatalf("restore without fixed-clock support: err=%v requests=%v, want %v", err, calls, tc.want)
				}
				return
			}
			if err != nil || result.EnvdVersion != version || !slices.Equal(calls, tc.want) {
				t.Fatalf("version=%q err=%v requests=%v, want %v", result.EnvdVersion, err, calls, tc.want)
			}
			if tc.storage {
				if trace := string(fcBytes(t, os.Getenv("N1_CALLS"))); trace != "net-plan\nnet-up\n" {
					t.Fatalf("network helper calls for a preplanned create: %q", trace)
				}
			}
			if tc.restored && string(fcBytes(t, filepath.Join(guest.cfg.CgroupRoot, "user/cgroup.freeze"))) != "0" {
				t.Fatal("restore acknowledged but guest still frozen")
			}
			root := guest.cfg.NetworkRootDir
			if got := string(fcBytes(t, filepath.Join(root, "etc/resolv.conf"))); got != "options timeout:1 attempts:1 ndots:1\nnameserver 192.0.2.1\n" {
				t.Fatalf("resolv.conf = %q", got)
			}
			if got := string(fcBytes(t, filepath.Join(root, handshakeDisableIPv6))); got != "1\n" {
				t.Fatalf("disable_ipv6 = %q", got)
			}
			for token, want := range map[string]int{i.AccessToken: 200, oldToken: 401} {
				r := httptest.NewRequest("GET", "/envs", nil)
				r.Header.Set("X-Access-Token", token)
				rec := httptest.NewRecorder()
				guest.ServeHTTP(rec, r)
				if rec.Code != want {
					t.Fatalf("post-start token authorization: got %d want %d", rec.Code, want)
				}
				if tc.rollout && !tc.restored && want == http.StatusOK {
					var env map[string]string
					fcMust(t, json.Unmarshal(rec.Body.Bytes(), &env))
					for k, v := range i.EnvVars {
						if env[k] != v {
							t.Errorf("fresh envd default %s = %q, want %q", k, env[k], v)
						}
					}
				}
			}
		})
	}
}

func BenchmarkEnvdHandshakeFastPathVsLegacy(b *testing.B) {
	policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		b.Fatal(err)
	}
	n := guestSlot(policy, 1)
	for _, name := range []string{"Legacy", "Fast"} {
		b.Run(name, func(b *testing.B) {
			guest := newHandshakeGuest(b)
			var handler http.Handler = guest
			if name == "Legacy" {
				handler = guest.legacy(b, policy, false, handshakeToken)
			}
			w, i := loopbackEnvd(b, handler, nil)
			i.Egress = policy
			f := &Firecracker{w: w}
			ctx := b.Context()
			b.ReportAllocs()
			for b.Loop() {
				// A snapshot already contains a running, uninitialized daemon.
				b.StopTimer()
				guest.reset()
				b.StartTimer()
				if name == "Legacy" {
					if err := w.expect(ctx, i, "GET", "/health", i.AccessToken, nil, 204); err != nil {
						b.Fatal(err)
					}
					if err := w.initializeFresh(ctx, i); err != nil {
						b.Fatal(err)
					}
					if err := f.bootstrapGuestNetwork(ctx, i, n, false); err != nil {
						b.Fatal(err)
					}
					if err := w.expect(ctx, i, "GET", "/files?path=%2Fetc%2Fhostname", i.AccessToken, nil, 200); err != nil {
						b.Fatal(err)
					}
					if err := w.expect(ctx, i, "GET", "/health", i.AccessToken, nil, 204); err != nil {
						b.Fatal(err)
					}
					continue
				}
				sw, closeStartupClient := w.withStartupKeepAlive(ctx, false)
				health, err := waitHealthWith(ctx, sw, i)
				if err != nil || health.guestNetworkCap != "native-v1" {
					b.Fatalf("native probe: %q, %v", health.guestNetworkCap, err)
				}
				if err := validateGuestNetworkInputs(i, n); err != nil {
					b.Fatal(err)
				}
				payload, err := buildGuestNetworkPayload(i.Egress, n.Guest, false)
				if err != nil {
					b.Fatal(err)
				}
				res, err := sw.initializeFreshWithOptions(ctx, i, BrokerInitData{}, &payload)
				closeStartupClient()
				if err != nil || !res.guestNetworkApplied || !res.initReady || res.envdVersion != envd.DefaultVersion {
					b.Fatalf("native init: %+v, %v", res, err)
				}
			}
		})
	}
}

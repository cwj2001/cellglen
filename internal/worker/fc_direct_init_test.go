package worker

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/envd"
	"github.com/cwj2001/cellglen/internal/fctemplate"
)

func useDirectTemplate(t *testing.T, f *Firecracker, vsock bool) {
	t.Helper()
	cfg, m := fcTemplateFixture(t, 4)
	m.Vsock = vsock
	m.Bootstrap = fctemplate.BootstrapCapabilities{GuestNetwork: "native-v1", ProcessEnvMode: "explicit-v1", InitReady: "init-ready-v1", EnvdVersion: envd.DefaultVersion}
	writeFCTemplateManifest(t, cfg.TemplateDir, m)
	var err error
	f.validatedTemplate, f.template, err = loadFCTemplate(cfg)
	fcMust(t, err)
	f.validatedIdentity, err = f.validatedTemplate.Identity()
	fcMust(t, err)
}

func TestPristineDirectInitOneShot(t *testing.T) {
	for _, variant := range []string{"success", "missing-network", "duplicate-ready", "missing-mode", "wrong-version", "redirect", "lost-response", "refused", "restore"} {
		t.Run(variant, func(t *testing.T) {
			var guest *handshakeGuest
			oldToken := strings.Repeat("b", 64)
			if variant == "restore" {
				guest = frozenRestoreGuest(t, oldToken, true)
			} else {
				guest = newHandshakeGuest(t)
			}
			var mu sync.Mutex
			var calls []string
			w, i := loopbackEnvd(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				calls = append(calls, r.Method+" "+r.URL.Path)
				mu.Unlock()
				if r.URL.Path == "/init" {
					switch variant {
					case "redirect":
						w.Header().Set("Location", "/replayed")
						w.WriteHeader(http.StatusTemporaryRedirect)
						return
					case "lost-response":
						if n, err := io.Copy(io.Discard, r.Body); err != nil || n == 0 {
							t.Errorf("init body: %d %v", n, err)
						}
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						conn.Close()
						return
					case "refused":
						w.WriteHeader(503)
						return
					}
					w = handshakeWriter{w, func(h http.Header) {
						switch variant {
						case "missing-network":
							h.Del("X-Envd-Guest-Network")
						case "duplicate-ready":
							h.Add("X-Envd-Init-Ready", "ready-v1")
						case "missing-mode":
							h.Del("X-Envd-Process-Env-Mode")
						case "wrong-version":
							h.Set("X-Envd-Version", "1.2.3")
						}
					}}
				}
				guest.active.Load().Handler().ServeHTTP(w, r)
			}), nil)
			i.Egress = guestCapture(t, false, false, 1)
			f := handshakeEngine(t, w, i)
			useDirectTemplate(t, f, false)
			var dials atomic.Int32
			w.client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if dials.Add(1) <= 2 {
					return nil, syscall.ECONNREFUSED
				}
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			}
			want := []string{"POST /init"}
			var got core.LifecycleResult
			var err error
			if variant == "restore" {
				want = []string{"GET /health", "POST /bootstrap/restore-v1"}
				got, err = f.Restore(t.Context(), i, core.Storage{}, core.Snapshot{ID: "captured", EngineRef: "platform-captured:capture", AccessToken: oldToken, Egress: i.Egress, StorageMode: "none"})
			} else {
				got, err = f.Provision(t.Context(), i, core.Storage{})
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(calls, want) || dials.Load() != 3 {
				t.Fatalf("%d dials, requests %v want %v, err=%v", dials.Load(), calls, want, err)
			}
			if variant == "success" || variant == "restore" {
				if err != nil || got.EnvdVersion != envd.DefaultVersion {
					t.Fatalf("version=%s err=%v", got.EnvdVersion, err)
				}
			} else {
				var startup *StartupError
				if !errors.As(err, &startup) || startup.StartupStage() != "envd initialization" || !startup.NativeStarted() {
					t.Fatalf("did not stop at one-shot init: %+v %v", got, err)
				}
			}
		})
	}
}

func TestFirstInitDialBoundedByStartup(t *testing.T) {
	for _, tc := range []struct {
		name, addr string
		startup    time.Duration
		wantStarts []time.Duration
	}{
		{"TCP", "guest:49983", 370 * time.Millisecond, []time.Duration{0, 122 * time.Millisecond, 326 * time.Millisecond}},
		{"TCP full backoff", "guest:49983", 3300 * time.Millisecond, []time.Duration{
			0, 122 * time.Millisecond, 326 * time.Millisecond, 684 * time.Millisecond,
			1199 * time.Millisecond, 2224 * time.Millisecond, 3249 * time.Millisecond,
		}},
		{"Vsock", "sbx.vsock:49983", 370 * time.Millisecond, []time.Duration{0, 352 * time.Millisecond}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), tc.startup)
				defer cancel()
				start := time.Now()
				var starts []time.Duration
				dial := firstInitDial(ctx, func(ctx context.Context, _, _ string) (net.Conn, error) {
					starts = append(starts, time.Since(start))
					<-ctx.Done()
					return nil, ctx.Err()
				})
				_, err := dial(t.Context(), "tcp", tc.addr)
				if !errors.Is(err, context.DeadlineExceeded) || !slices.Equal(starts, tc.wantStarts) || time.Since(start) != tc.startup {
					t.Fatalf("dial starts=%v want=%v elapsed=%s err=%v", starts, tc.wantStarts, time.Since(start), err)
				}
			})
		})
	}
}

func TestFirstInitDialTCPAllowsSlowSYNWithoutRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, peer := net.Pipe()
		defer client.Close()
		defer peer.Close()
		startup, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		calls := 0
		dial := firstInitDial(startup, func(ctx context.Context, _, _ string) (net.Conn, error) {
			calls++
			if calls != 1 {
				return nil, syscall.ECONNREFUSED
			}
			select {
			case <-time.After(110 * time.Millisecond):
				return client, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
		if conn, err := dial(t.Context(), "tcp", "guest:49983"); err != nil || conn != client || calls != 1 {
			t.Fatalf("first connection lost its SYN: calls=%d conn=%v err=%v", calls, conn, err)
		}
		if _, err := dial(t.Context(), "tcp", "guest:49983"); !errors.Is(err, syscall.ECONNREFUSED) || calls != 2 {
			t.Fatalf("subsequent connection retried: calls=%d err=%v", calls, err)
		}
	})
}

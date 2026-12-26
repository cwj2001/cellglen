package nodeagent_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Provision a loopback guest while keeping the real agent's journal, target
// resolution, stream registration and per-sandbox HTTP transport in the path.
type loopbackEngine struct {
	worker.Engine
	profile worker.Config
	guest   *httptest.Server
	port    int
	running map[string]bool
}

func (e *loopbackEngine) Config() worker.Config { return e.profile }

func (e *loopbackEngine) RunningIDs(context.Context) (map[string]bool, error) {
	return e.running, nil
}

func (e *loopbackEngine) Provision(_ context.Context, i core.Instance, _ core.Storage) (core.LifecycleResult, error) {
	if port, ok := i.HostPort(e.port); !ok || port != e.guest.Listener.Addr().(*net.TCPAddr).Port {
		return core.LifecycleResult{}, errors.New("guest mapping does not match owned listener")
	}
	e.guest.Start()
	e.running = map[string]bool{i.ID: true}
	return core.LifecycleResult{}, nil
}

func newLocalDataGuest(t testing.TB, port int, handler http.HandlerFunc) (nodeagent.Service, core.Instance) {
	t.Helper()
	guest := httptest.NewUnstartedServer(handler)
	t.Cleanup(guest.Close)
	base := guest.Listener.Addr().(*net.TCPAddr).Port
	cfg := nodeagent.Config{
		ID: "local-node", ClusterID: "local-cluster", TemplateID: "local-template",
		StateDir: filepath.Join(t.TempDir(), "journal"), PortMin: base, PortMax: base,
		Worker: worker.Config{CPUCount: 1, MemoryMB: 64, DiskSizeMB: 256, OperationTimeoutSeconds: 3},
	}
	if port != core.EnvdPort {
		// The application sorts before envd and gets the held listener. The
		// second mapping is never contacted by an application request.
		cfg.HTTPPorts = []int{port}
		cfg.PortMax++
	}
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resources.Close() })
	service, err := nodeagent.NewLocal(cfg, &loopbackEngine{profile: cfg.Worker, guest: guest, port: port}, resources)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	i, err := service.Create(t.Context(), nodeagent.CreateRequest{TemplateID: cfg.TemplateID, StorageMode: "none", TimeoutSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	return service, i
}

var privateGatewayHeaders = [...]string{
	"X-API-KEY", nodeagent.HeaderNodeID, nodeagent.HeaderIncarnation, nodeagent.HeaderGeneration, nodeagent.HeaderClusterID, nodeagent.HeaderPublicHost,
}

func gatewayRequest(i core.Instance, port int, path string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	// ResponseRecorder has no HTTP/1 full-duplex controls.
	r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/2.0", 2, 0
	r.Header.Set("E2b-Sandbox-Id", i.ID)
	r.Header.Set("E2b-Sandbox-Port", strconv.Itoa(port))
	r.Header.Set("X-Access-Token", i.AccessToken)
	return r
}

type observedLocalTarget struct {
	t      *testing.T
	source datagateway.DataTarget
}

type observedRoundTrip func(*http.Request) (*http.Response, error)

func (f observedRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func (o observedLocalTarget) DataTarget(ctx context.Context, id, token string, port int) (url.URL, http.RoundTripper, error) {
	target, transport, err := o.source.DataTarget(ctx, id, token, port)
	if err != nil {
		return target, nil, err
	}
	return target, observedRoundTrip(func(r *http.Request) (*http.Response, error) {
		if _, ok := guestproxy.MatchValidatedOutbound(r, id, token, port); !ok {
			o.t.Error("gateway validation lost before local dispatch")
		}
		for _, key := range privateGatewayHeaders {
			if r.Header.Values(key) != nil {
				o.t.Errorf("gateway forwarded private header %s", key)
			}
		}
		resp, err := transport.RoundTrip(r)
		// A fallback Clone would replace the URL and leave the selectors on
		// the proxy's outbound header map instead of stripping them in place.
		if err == nil && (resp.Request.URL != r.URL || r.Header.Values("E2b-Sandbox-Id") != nil) {
			o.t.Error("local transport did not reuse the validated outbound request")
		}
		return resp, err
	}), nil
}

func TestLocalDataRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name, path, guestURI, auth string
		port                       int
	}{
		{"envd", "/tmp/../%66iles?raw=a%2Fb&odd=x;y", "/files?raw=a%2Fb&odd=x;y", "Basic dXNlcjo=", core.EnvdPort},
		{"application", "/api/a%2Fb//items?", "/api/a%2Fb//items?", "Bearer application", 8080},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := make(chan *http.Request, 1)
			service, i := newLocalDataGuest(t, tc.port, func(w http.ResponseWriter, r *http.Request) {
				seen <- r
				w.Header().Set("X-Guest", "preserved")
				w.WriteHeader(http.StatusCreated)
				io.WriteString(w, "guest response")
			})
			target, transport, err := service.DataTarget(t.Context(), i.ID, i.AccessToken, tc.port)
			if err != nil {
				t.Fatal(err)
			}
			check := func(t *testing.T, resp *http.Response, auth, host string) {
				t.Helper()
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				if err != nil || resp.StatusCode != http.StatusCreated || resp.Header.Get("X-Guest") != "preserved" || string(body) != "guest response" {
					t.Fatalf("guest response changed: status=%d body=%q error=%v", resp.StatusCode, body, err)
				}
				r := <-seen
				if tc.port == core.EnvdPort {
					host = target.Host
				}
				if r.RequestURI != tc.guestURI || r.Host != host || r.Header.Get("Authorization") != auth {
					t.Errorf("guest URI, host or authorization changed: %s %s", r.Host, r.RequestURI)
				}
				for _, key := range append(privateGatewayHeaders[:], "E2b-Sandbox-Id", "E2b-Sandbox-Port") {
					if r.Header.Values(key) != nil {
						t.Errorf("guest received private header %s", key)
					}
				}
				tokens := r.Header.Values("X-Access-Token")
				if tc.port == core.EnvdPort {
					if len(tokens) != 1 || tokens[0] != i.AccessToken {
						t.Error("envd did not receive exactly the pinned access token")
					}
				} else if len(tokens) != 0 {
					t.Error("application received the sandbox token")
				}
			}
			t.Run("standalone", func(t *testing.T) {
				r, err := http.NewRequest(http.MethodGet, target.String()+tc.path, nil)
				if err != nil {
					t.Fatal(err)
				}
				r.Host = "caller.example"
				r.Header.Set("Authorization", tc.auth)
				for _, key := range privateGatewayHeaders {
					r.Header.Set(key, "private")
				}
				r.Header.Set("E2b-Sandbox-Id", "wrong-sandbox")
				r.Header.Set("E2b-Sandbox-Port", "0")
				r.Header.Add("X-Access-Token", "untrusted")
				r.Header.Add("X-Access-Token", "duplicate")
				before := r.Clone(r.Context())
				resp, err := transport.RoundTrip(r)
				if err != nil {
					t.Fatal(err)
				}
				check(t, resp, tc.auth, r.Host)
				if r.Host != before.Host || *r.URL != *before.URL || !reflect.DeepEqual(r.Header, before.Header) {
					t.Error("standalone transport modified the caller's host, URL or headers")
				}
				if tc.port == core.EnvdPort {
					r.Header = nil
					resp, err = transport.RoundTrip(r)
					if err != nil {
						t.Fatal(err)
					}
					check(t, resp, "", r.Host)
					if r.Header != nil {
						t.Error("standalone transport populated the caller's nil header")
					}
				}
			})
			t.Run("via_datagateway", func(t *testing.T) {
				h := datagateway.NewHandler(func(string) (datagateway.DataTarget, error) {
					return observedLocalTarget{t: t, source: service}, nil
				})
				r := gatewayRequest(i, tc.port, tc.path)
				r.Header.Set("Authorization", tc.auth)
				for _, key := range privateGatewayHeaders {
					r.Header.Set(key, "private")
				}
				before := r.Clone(r.Context())
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				check(t, w.Result(), tc.auth, r.Host)
				if r.Host != before.Host || *r.URL != *before.URL || !reflect.DeepEqual(r.Header, before.Header) {
					t.Error("gateway modified the inbound request")
				}
			})
			t.Run("standalone_refusals", func(t *testing.T) {
				for _, invalid := range []struct {
					change   func(*http.Request)
					status   int
					envdOnly bool
				}{
					{func(r *http.Request) { r.Method = http.MethodConnect }, 403, false},
					{func(r *http.Request) { r.Header.Set("Upgrade", "websocket") }, 403, false},
					{func(r *http.Request) { r.Header.Set("Connection", "close, UpGrAdE") }, 403, false},
					{func(r *http.Request) { r.URL.Path = "/files/../init" }, 403, true},
					{func(r *http.Request) { r.SetBasicAuth("user", "password") }, 400, true},
				} {
					if invalid.envdOnly && tc.port != core.EnvdPort {
						continue
					}
					r, err := http.NewRequest(http.MethodGet, target.String()+"/files", nil)
					if err != nil {
						t.Fatal(err)
					}
					invalid.change(r)
					resp, err := transport.RoundTrip(r)
					if resp != nil {
						resp.Body.Close()
					}
					var policy *guestproxy.Error
					if !errors.As(err, &policy) || policy.Status != invalid.status || len(seen) != 0 {
						t.Fatalf("expected local refusal %d before guest contact, got %v", invalid.status, err)
					}
				}
			})
		})
	}
}

func BenchmarkLocalDataRoundTrip(b *testing.B) {
	service, i := newLocalDataGuest(b, core.EnvdPort, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	const path = "/files?path=/tmp/data"
	b.Run("standalone", func(b *testing.B) {
		target, transport, err := service.DataTarget(b.Context(), i.ID, i.AccessToken, core.EnvdPort)
		if err != nil {
			b.Fatal(err)
		}
		r, err := http.NewRequest(http.MethodGet, target.String()+path, nil)
		if err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		for b.Loop() {
			resp, err := transport.RoundTrip(r)
			if err != nil {
				b.Fatal(err)
			}
			if err := resp.Body.Close(); err != nil || resp.StatusCode != http.StatusOK {
				b.Fatalf("guest status %d, close: %v", resp.StatusCode, err)
			}
		}
	})
	b.Run("via_datagateway", func(b *testing.B) {
		h := datagateway.NewHandler(func(string) (datagateway.DataTarget, error) { return service, nil })
		r := gatewayRequest(i, core.EnvdPort, path)
		header := make(http.Header)
		w := new(httptest.ResponseRecorder)
		b.ReportAllocs()
		for b.Loop() {
			clear(header)
			*w = httptest.ResponseRecorder{HeaderMap: header}
			h.ServeHTTP(w, r)
			if w.Code != http.StatusOK {
				b.Fatalf("gateway returned %d", w.Code)
			}
		}
	})
}

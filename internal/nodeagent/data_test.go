package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/worker"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestDataDeadSandboxPorts(t *testing.T) {
	j := newCacheJournal(t)
	const tag = "aaaaaaa"
	id, err := core.NewExecutionID(tag, false)
	mustOK(t, err)
	i := insertCacheBinding(t, j, id)
	i.Ports = []core.PortMapping{{GuestPort: 8080, HostPort: 20101}, i.Ports[0]}
	a := &Agent{cfg: Config{ID: i.Owner.NodeID}, journal: j, routeTag: tag}
	for _, phase := range []string{"paused", "hibernated", "remote-hibernated", "removed", "ready"} {
		if phase == "ready" {
			i.ExpiresAt = time.Now().Add(-time.Second)
		}
		_, err := j.db.Exec("UPDATE bindings SET phase=?,payload=? WHERE id=?", phase, fixtureJSON(t, instanceWire(i)), i.ID)
		mustOK(t, err)
		for _, port := range []int{core.EnvdPort, 8080} {
			_, _, err := a.DataTarget(t.Context(), i.ID, i.AccessToken, port)
			var problem *guestproxy.Error
			if !errors.As(err, &problem) {
				t.Fatalf("%s port %d: expected a refusal, got %v", phase, port, err)
			}
			if port == core.EnvdPort {
				if problem.Status != 502 || problem.Message != "sandbox was not found" {
					t.Fatalf("%s: envd refusal = %+v", phase, *problem)
				}
			} else if problem.Status != 410 {
				t.Fatalf("%s: application refusal = %+v", phase, *problem)
			}
		}
	}
	_, err = j.db.Exec("DELETE FROM bindings WHERE id=?", id)
	mustOK(t, err)
	_, _, err = a.DataTarget(t.Context(), id, i.AccessToken, core.EnvdPort)
	var problem *guestproxy.Error
	if !errors.As(err, &problem) || problem.Status != 502 || problem.Message != "sandbox was not found" {
		t.Fatalf("collected sandbox: %v", err)
	}
}

func TestLocalAndRemoteShareCurrentTokenPathAndStreamingGate(t *testing.T) {
	for _, mode := range []string{"local", "remote"} {
		t.Run(mode, func(t *testing.T) {
			release := make(chan struct{})
			token := ""
			guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/files" || r.Header.Get("X-Access-Token") != token || r.Header.Get(HeaderNodeID) != "" || r.Header.Get("X-API-KEY") != "" {
					http.Error(w, "invalid target", 500)
					return
				}
				if r.URL.RawQuery == "guest-gone" {
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(http.StatusGone)
					io.WriteString(w, `{"code":410,"error_code":"guest_gone"}`)
					return
				}
				io.WriteString(w, "first\n")
				w.(http.Flusher).Flush()
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
				io.WriteString(w, "last\n")
			}))
			defer guest.Close()
			u, _ := url.Parse(guest.URL)
			port, _ := strconv.Atoi(u.Port())
			resources, e := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
			mustOK(t, e)
			t.Cleanup(func() { resources.Close() })
			h := newHarnessPorts(t, resources, port, port)
			var s Service = h.client
			if mode == "local" {
				h.stop()
				s, e = NewLocal(h.cfg, h.engine, resources)
				mustOK(t, e)
				h.agent = s.(*Agent)
			}
			i, e := s.Create(context.Background(), h.request())
			mustOK(t, e)
			token = i.AccessToken
			target, transport, e := s.DataTarget(context.Background(), i.ID, token, core.EnvdPort)
			mustOK(t, e)
			target.Path += "/files"
			request, _ := http.NewRequest(http.MethodGet, target.String(), nil)
			request.Header.Set("X-API-KEY", "must-not-leak")
			request.SetBasicAuth("user", "")
			response, e := transport.RoundTrip(request)
			mustOK(t, e)
			prefix := make([]byte, 6)
			_, e = io.ReadFull(response.Body, prefix)
			mustOK(t, e)
			if string(prefix) != "first\n" {
				t.Fatal("stream buffered or target changed")
			}
			close(release)
			rest, e := io.ReadAll(response.Body)
			response.Body.Close()
			mustOK(t, e)
			if string(rest) != "last\n" {
				t.Fatal("stream suffix lost")
			}
			request, e = http.NewRequest(http.MethodGet, target.String()+"?guest-gone", nil)
			mustOK(t, e)
			response, e = transport.RoundTrip(request)
			mustOK(t, e)
			gone, e := io.ReadAll(response.Body)
			response.Body.Close()
			mustOK(t, e)
			if response.StatusCode != http.StatusGone || response.Header.Get("Content-Type") != "application/problem+json" ||
				string(gone) != `{"code":410,"error_code":"guest_gone"}` {
				t.Fatalf("guest Gone response was changed: status=%d headers=%v body=%q", response.StatusCode, response.Header, gone)
			}
			badTarget := target
			badTarget.Path = target.Path[:len(target.Path)-len("/files")] + "/freeze"
			request, _ = http.NewRequest(http.MethodPost, badTarget.String(), nil)
			bad, e := transport.RoundTrip(request)
			if e == nil {
				bad.Body.Close()
				if bad.StatusCode < 400 {
					t.Fatal("private guest freeze endpoint exposed")
				}
			}
			target, transport, e = s.DataTarget(context.Background(), i.ID, "wrong-token-with-more-than-32-characters", core.EnvdPort)
			if e == nil {
				target.Path += "/files"
				request, _ = http.NewRequest(http.MethodGet, target.String(), nil)
				bad, e = transport.RoundTrip(request)
				if e == nil {
					bad.Body.Close()
					if bad.StatusCode != 401 {
						t.Fatal("stale token authorized")
					}
				}
			}
			mustOK(t, s.Remove(context.Background(), i.ID))
		})
	}
}

func listenApplicationPorts(t *testing.T) (int, map[int]net.Listener) {
	t.Helper()
	for attempt := 0; attempt < 32; attempt++ {
		first, err := net.Listen("tcp", "127.0.0.1:0")
		mustOK(t, err)
		base := first.Addr().(*net.TCPAddr).Port
		listeners := map[int]net.Listener{base: first}
		if base <= 65533 {
			for port := base + 1; port < base+3; port++ {
				listener, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
				if err != nil {
					for _, owned := range listeners {
						owned.Close()
					}
					if !errors.Is(err, syscall.EADDRINUSE) {
						t.Fatal(err)
					}
					listeners = nil
					break
				}
				listeners[port] = listener
			}
			if len(listeners) == 3 {
				for _, listener := range listeners {
					t.Cleanup(func() { listener.Close() })
				}
				return base, listeners
			}
		} else {
			first.Close()
		}
	}
	t.Fatal("cannot bind an owned three-port application fixture")
	return 0, nil
}

// These are real HTTP guest listeners and the production local/mTLS data
// transports. The state engine supplies journal lifecycle, not native evidence.
func TestApplicationHTTPForwardingPreservesPathsAndStripsPrivateCredentials(t *testing.T) {
	for _, mode := range []string{"local", "controller", "gateway"} {
		t.Run(mode, func(t *testing.T) {
			runCtx, cancelRun := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancelRun()
			resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
			mustOK(t, err)
			t.Cleanup(func() { resources.Close() })
			// Hold actual listeners before accepting any sandbox operation.
			portMin, listeners := listenApplicationPorts(t)
			h := newHarnessConfig(t, resources, portMin, portMin+2)
			h.cfg.HTTPPorts = []int{8080, 8081}
			h.cfg.DataGatewayIdentities = []string{"data-gateway"}
			h.start()
			var service Service = h.client
			if mode == "local" {
				h.stop()
				service, err = NewLocal(h.cfg, h.engine, resources)
				mustOK(t, err)
				h.agent = service.(*Agent)
			}
			instance, err := service.Create(context.Background(), h.request())
			mustOK(t, err)
			selectTarget := service.DataTarget
			if mode == "gateway" {
				client, e := NewDataClient(DataClientConfig{NodeID: h.cfg.ID, Incarnation: h.agent.Incarnation(), ClusterID: h.cfg.ClusterID, NodeIdentity: h.cfg.ID, GatewayIdentity: "data-gateway", URL: h.server.URL, Generation: 1, TLS: h.ca.identity(t, "data-gateway")})
				mustOK(t, e)
				defer client.Close()
				selectTarget = client.DataTarget
			}
			const guestURI = "/api/a%2Fb/%252e%252e//items?filter=a%2Fb&raw=%252f&odd=x;y"
			var calls atomic.Int32
			canceled := make(chan struct{}, 1)
			for _, mapping := range instance.Ports {
				mapping := mapping
				listener := listeners[mapping.HostPort]
				if listener == nil {
					t.Fatal("sandbox mapping escaped the owned application listeners")
				}
				server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					if mapping.GuestPort == core.EnvdPort {
						http.Error(w, "application reached envd", 500)
						return
					}
					for _, key := range []string{"E2b-Sandbox-Id", "E2b-Sandbox-Port", "X-Access-Token", "X-API-KEY", HeaderNodeID, HeaderIncarnation, HeaderClusterID, HeaderGeneration, HeaderPublicHost} {
						if len(r.Header.Values(key)) != 0 {
							t.Errorf("private header reached application: %s", key)
							http.Error(w, "private credentials", 500)
							return
						}
					}
					if mapping.GuestPort == 8081 {
						w.WriteHeader(http.StatusAccepted)
						io.WriteString(w, "second-application")
						return
					}
					if r.URL.Path == "/stream" {
						io.WriteString(w, "first\n")
						w.(http.Flusher).Flush()
						<-r.Context().Done()
						canceled <- struct{}{}
						return
					}
					var operation struct {
						Increment int `json:"increment"`
					}
					if json.NewDecoder(r.Body).Decode(&operation) != nil || r.Method != http.MethodPatch || r.RequestURI != guestURI ||
						r.Host != "application.example:8443" || r.Header.Get("X-Forwarded-Host") != r.Host || r.Header.Get("Authorization") != "Bearer application-only" {
						http.Error(w, "application input changed", 400)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Access-Control-Allow-Origin", "https://application.example")
					w.WriteHeader(http.StatusCreated)
					json.NewEncoder(w).Encode(map[string]int{"counter": 1 + operation.Increment})
				}))
				server.Listener.Close()
				server.Listener = listener
				server.Start()
				defer server.Close()
			}
			target, relay, err := selectTarget(context.Background(), instance.ID, instance.AccessToken, 8080)
			mustOK(t, err)
			request, err := http.NewRequestWithContext(runCtx, http.MethodPatch, target.String()+guestURI, strings.NewReader(`{"increment":4}`))
			mustOK(t, err)
			request.Host = "application.example:8443"
			request.Header.Set("Authorization", "Bearer application-only")
			request.Header.Set(HeaderPublicHost, "fake.example")
			for _, key := range []string{"X-API-KEY", HeaderNodeID, HeaderIncarnation, HeaderClusterID, HeaderGeneration} {
				request.Header.Set(key, "must-not-reach-application")
			}
			response, err := relay.RoundTrip(request)
			mustOK(t, err)
			body, err := io.ReadAll(response.Body)
			response.Body.Close()
			mustOK(t, err)
			if response.StatusCode != http.StatusCreated || string(body) != "{\"counter\":5}\n" || response.Header.Get("Access-Control-Allow-Origin") != "https://application.example" {
				t.Fatal("application execution response or headers changed")
			}
			second, secondRelay, err := selectTarget(context.Background(), instance.ID, instance.AccessToken, 8081)
			mustOK(t, err)
			secondRequest, _ := http.NewRequestWithContext(runCtx, http.MethodGet, second.String()+"/healthz", nil)
			secondResponse, err := secondRelay.RoundTrip(secondRequest)
			mustOK(t, err)
			secondBody, err := io.ReadAll(secondResponse.Body)
			secondResponse.Body.Close()
			mustOK(t, err)
			if secondResponse.StatusCode != http.StatusAccepted || string(secondBody) != "second-application" {
				t.Fatal("guest selector did not choose distinct application mapping")
			}
			assertDenied := func(port int, token, method string, upgrade bool) {
				t.Helper()
				base, transport, e := selectTarget(context.Background(), instance.ID, token, port)
				if e != nil {
					return
				}
				q, e := http.NewRequest(method, base.String()+"/health", nil)
				mustOK(t, e)
				if upgrade {
					q.Header.Set("Connection", "keep-alive, Upgrade")
					q.Header.Set("Upgrade", "websocket")
				}
				result, e := transport.RoundTrip(q)
				if e == nil {
					result.Body.Close()
					if result.StatusCode < 400 {
						t.Fatal("unauthorized or tunnel application request succeeded")
					}
				}
			}
			assertDenied(9090, instance.AccessToken, http.MethodGet, false)
			assertDenied(8080, strings.Repeat("x", 48), http.MethodGet, false)
			assertDenied(8080, instance.AccessToken, http.MethodConnect, false)
			assertDenied(8080, instance.AccessToken, http.MethodGet, true)
			if calls.Load() != 2 {
				t.Fatal("rejected application request reached a guest listener")
			}
			for _, change := range []func(*url.URL){
				func(u *url.URL) { u.Host = "127.0.0.1:1" },
				func(u *url.URL) {
					if u.Scheme == "https" {
						u.Scheme = "http"
					} else {
						u.Scheme = "https"
					}
				},
			} {
				untrusted := target
				untrusted.Path += "/health"
				change(&untrusted)
				q, e := http.NewRequestWithContext(runCtx, http.MethodGet, untrusted.String(), nil)
				mustOK(t, e)
				if result, e := relay.RoundTrip(q); e == nil {
					result.Body.Close()
					t.Fatal("transport accepted a different fixed origin")
				}
			}
			ctx, cancel := context.WithCancel(runCtx)
			stream, _ := http.NewRequestWithContext(ctx, http.MethodGet, target.String()+"/stream", nil)
			response, err = relay.RoundTrip(stream)
			mustOK(t, err)
			first := make([]byte, 6)
			_, err = io.ReadFull(response.Body, first)
			mustOK(t, err)
			if string(first) != "first\n" {
				t.Fatal("application stream was buffered or changed")
			}
			cancel()
			response.Body.Close()
			select {
			case <-canceled:
			case <-time.After(3 * time.Second):
				t.Fatal("application cancellation did not reach guest listener")
			}
			mustOK(t, service.Remove(context.Background(), instance.ID))
			// A transport obtained while ready is not a cached authorization.
			stale, _ := http.NewRequestWithContext(runCtx, http.MethodGet, target.String()+"/health", nil)
			result, e := relay.RoundTrip(stale)
			if e == nil {
				result.Body.Close()
				if result.StatusCode < 400 {
					t.Fatal("removed binding retained positive application authorization")
				}
			}
			if calls.Load() != 3 {
				t.Fatal("removed binding contacted guest application")
			}
			expiringRequest := h.request()
			expiringRequest.TimeoutSeconds = 1
			expiring, err := service.Create(runCtx, expiringRequest)
			mustOK(t, err)
			expiringTarget, expiringRelay, err := selectTarget(runCtx, expiring.ID, expiring.AccessToken, 8080)
			mustOK(t, err)
			time.Sleep(time.Until(expiring.ExpiresAt) + 10*time.Millisecond)
			expired, _ := http.NewRequestWithContext(runCtx, http.MethodGet, expiringTarget.String()+"/health", nil)
			result, e = expiringRelay.RoundTrip(expired)
			if e != nil {
				var policy *guestproxy.Error
				if !errors.As(e, &policy) || policy.Status != http.StatusGone {
					t.Fatal("expired application did not fail at the current node deadline gate")
				}
			} else {
				result.Body.Close()
				if result.StatusCode != http.StatusGone {
					t.Fatal("remote expired application did not fail at the current node deadline gate")
				}
			}
			mustOK(t, service.Remove(runCtx, expiring.ID))
		})
	}
}

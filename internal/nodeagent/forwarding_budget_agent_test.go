package nodeagent

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// This fixture uses the modeled engine with a real agent, guest HTTP server,
// and mTLS data clients. It is not native runtime or two-gateway qualification.
func newBudgetAgent(t *testing.T, guestURL string, limit int, h2 bool) (*harness, core.Instance, *DataClient) {
	t.Helper()
	u, err := url.Parse(guestURL)
	mustOK(t, err)
	port, err := strconv.Atoi(u.Port())
	mustOK(t, err)
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })
	h := newHarnessConfig(t, resources, port, port)
	h.cfg.MaxConcurrentGuestRequests = limit
	h.cfg.DataGatewayIdentities = []string{"budget-gateway"}
	h.agent, err = New(h.cfg, h.engine, resources)
	mustOK(t, err)
	tc, err := tlsMaterial(h.cfg.TLS, h.cfg.ID)
	mustOK(t, err)
	h.server = httptest.NewUnstartedServer(h.agent.Handler())
	h.server.EnableHTTP2 = h2
	h.server.TLS = tc
	h.server.StartTLS()
	client, err := NewDataClient(DataClientConfig{NodeID: h.cfg.ID, Incarnation: h.agent.Incarnation(), ClusterID: h.cfg.ClusterID, NodeIdentity: h.cfg.ID, GatewayIdentity: "budget-gateway", URL: h.server.URL, Generation: 1, TLS: h.ca.identity(t, "budget-gateway")})
	mustOK(t, err)
	t.Cleanup(func() { client.Close() })
	i, err := h.agent.Create(context.Background(), h.request())
	mustOK(t, err)
	return h, i, client
}

func budgetDataRequest(t *testing.T, ctx context.Context, service interface {
	DataTarget(context.Context, string, string, int) (url.URL, http.RoundTripper, error)
}, i core.Instance, path string) (*http.Response, error) {
	t.Helper()
	target, transport, err := service.DataTarget(ctx, i.ID, i.AccessToken, core.EnvdPort)
	if err != nil {
		return nil, err
	}
	target.Path += path
	return transport.RoundTrip(budgetRequest(t, ctx, target.String()))
}

func budgetIdle(t *testing.T, a *Agent) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for a.guestTransport.active.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("guest permits did not settle")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestAgentForwardingBudgetMixedLocalRemote(t *testing.T) {
	var calls atomic.Int32
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer guest.Close()
	h, i, remote := newBudgetAgent(t, guest.URL, 2, false)
	localResponse, err := budgetDataRequest(t, context.Background(), h.agent, i, "/files")
	mustOK(t, err)
	defer localResponse.Body.Close()
	remoteResponse, err := budgetDataRequest(t, context.Background(), remote, i, "/files")
	mustOK(t, err)
	defer remoteResponse.Body.Close()
	for _, local := range []bool{true, false} {
		var response *http.Response
		if local {
			response, err = budgetDataRequest(t, context.Background(), h.agent, i, "/files")
		} else {
			response, err = budgetDataRequest(t, context.Background(), remote, i, "/files")
		}
		mustOK(t, err)
		_, err = io.Copy(io.Discard, response.Body)
		mustOK(t, err)
		response.Body.Close()
		if response.StatusCode != 503 || response.Header.Get("Retry-After") != "1" || response.Header.Get("Cache-Control") != "no-store" || calls.Load() != 2 {
			t.Fatal("mixed capacity did not refuse without guest contact")
		}
	}
	// Authorization and route policy still precede capacity admission.
	wrong := i
	wrong.AccessToken = strings.Repeat("w", 48)
	badToken, err := budgetDataRequest(t, context.Background(), remote, wrong, "/files")
	mustOK(t, err)
	badToken.Body.Close()
	if badToken.StatusCode != 401 {
		t.Fatal("capacity hid authorization rejection")
	}
	private, err := budgetDataRequest(t, context.Background(), remote, i, "/freeze")
	if private != nil {
		private.Body.Close()
	}
	var policy *guestproxy.Error
	if !errors.As(err, &policy) || policy.Status != 403 || private != nil || calls.Load() != 2 {
		t.Fatal("client private-route rejection changed policy status or contacted guest")
	}
	unauthorized, err := remote.transport.RoundTrip(budgetRequest(t, context.Background(), h.server.URL+"/v1/executions/"+i.ID+"/files"))
	mustOK(t, err)
	unauthorized.Body.Close()
	if unauthorized.StatusCode != 403 || calls.Load() != 2 {
		t.Fatal("missing owner authorization consumed capacity")
	}
	prefix := make([]byte, 6)
	_, err = io.ReadFull(localResponse.Body, prefix)
	mustOK(t, err)
	full, err := budgetDataRequest(t, context.Background(), remote, i, "/files")
	mustOK(t, err)
	full.Body.Close()
	if full.StatusCode != 503 || calls.Load() != 2 {
		t.Fatal("partial body released capacity")
	}
	mustOK(t, localResponse.Body.Close())
	mustOK(t, remoteResponse.Body.Close())
	budgetIdle(t, h.agent)
	next, err := budgetDataRequest(t, context.Background(), h.agent, i, "/files")
	mustOK(t, err)
	if next.StatusCode != 200 || calls.Load() != 3 {
		t.Fatal("closed streams did not restore capacity or rejected work forwarded late")
	}
	next.Body.Close()
	budgetIdle(t, h.agent)
	if calls.Load() != 3 {
		t.Fatal("rejected request contacted guest after capacity became free")
	}
}

type budgetVsock struct {
	tr  *http.Transport
	mux *firecracker.VsockMux
}

func (v budgetVsock) VsockTransport(id string) (*http.Transport, error) {
	if id != "isolated" {
		return nil, nil
	}
	return v.tr, nil
}

func (v budgetVsock) EvictVsock(id string) {
	if id == "isolated" {
		v.mux.Close()
	}
}

func TestGuestVsockBudgetEviction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vsock.sock")
	ln, err := net.Listen("unix", path)
	mustOK(t, err)
	defer ln.Close()
	tr, mux, err := worker.NewVsockHTTPTransport(path, 3)
	mustOK(t, err)
	defer mux.Close()
	transport := newGuestTransport(1)
	transport.vsock = budgetVsock{tr, mux}
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		r := bufio.NewReader(c)
		if line, err := r.ReadString('\n'); err != nil || line != "CONNECT 49983\n" {
			done <- fmt.Errorf("invalid handshake: %q, %v", line, err)
			return
		}
		io.WriteString(c, "OK 1234\n")
		if _, err := http.ReadRequest(r); err != nil {
			done <- err
			return
		}
		io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\npending")
		_, err = r.ReadByte()
		done <- err
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	resp, err := transport.RoundTripFor("isolated", budgetRequest(t, ctx, "http://10.200.0.3:49983/files"))
	mustOK(t, err)
	defer resp.Body.Close()
	refused, err := transport.RoundTripFor("other", budgetRequest(t, ctx, "http://127.0.0.1:1/"))
	mustOK(t, err)
	refused.Body.Close()
	if resp.StatusCode != 200 || refused.StatusCode != 503 {
		t.Fatal("vsock stream did not consume the node budget")
	}
	transport.Evict("isolated")
	if _, err := io.ReadAll(resp.Body); err == nil || transport.active.Load() != 0 {
		t.Fatal("eviction did not interrupt and release the live vsock stream")
	}
	if err := <-done; !errors.Is(err, io.EOF) {
		t.Fatalf("guest did not observe vsock disconnect: %v", err)
	}
}

func TestAgentDefaultBudgetAdmitsConcurrentWakeTraffic(t *testing.T) {
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer guest.Close()
	h, i, _ := newBudgetAgent(t, guest.URL, 0, false)
	for n := range 65 {
		resp, err := budgetDataRequest(t, t.Context(), h.agent, i, "/files")
		mustOK(t, err)
		defer resp.Body.Close()
		want := http.StatusOK
		if n == 64 {
			want = http.StatusServiceUnavailable
		}
		if resp.StatusCode != want {
			t.Fatalf("request %d: status %d, want %d", n+1, resp.StatusCode, want)
		}
	}
}

func TestAgentHTTP2StreamsShareForwardingBudget(t *testing.T) {
	var calls atomic.Int32
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer guest.Close()
	h, i, remote := newBudgetAgent(t, guest.URL, 2, true)
	var conn any
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if conn != nil && conn != info.Conn {
			t.Error("streams did not share one actual HTTP/2 connection")
		}
		conn = info.Conn
	}})
	var responses []*http.Response
	defer func() {
		for _, response := range responses {
			response.Body.Close()
		}
	}()
	for range 3 {
		response, err := budgetDataRequest(t, ctx, remote, i, "/files")
		mustOK(t, err)
		responses = append(responses, response)
		if response.ProtoMajor != 2 {
			t.Fatal("test did not establish HTTP/2")
		}
	}
	if responses[0].StatusCode != 200 || responses[1].StatusCode != 200 || responses[2].StatusCode != 503 ||
		responses[2].Header.Get("Retry-After") != "1" || calls.Load() != 2 {
		t.Fatal("HTTP/2 streams escaped shared request budget")
	}
	for _, response := range responses {
		response.Body.Close()
	}
	budgetIdle(t, h.agent)
}

func TestAgentForwardingCancellationAndCloseOutsideRun(t *testing.T) {
	for _, mode := range []string{"local", "remote"} {
		for _, termination := range []string{"cancel", "shutdown"} {
			t.Run(mode+"/"+termination, func(t *testing.T) {
				canceled := make(chan struct{})
				guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					<-r.Context().Done()
					close(canceled)
				}))
				defer guest.Close()
				h, i, remote := newBudgetAgent(t, guest.URL, 1, false)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				var response *http.Response
				var err error
				if mode == "local" {
					response, err = budgetDataRequest(t, ctx, h.agent, i, "/files")
				} else {
					response, err = budgetDataRequest(t, ctx, remote, i, "/files")
				}
				mustOK(t, err)
				defer response.Body.Close()
				if termination == "cancel" {
					cancel()
				} else {
					if h.agent.cancel != nil {
						t.Fatal("fixture accidentally exercised Run shutdown")
					}
					done := make(chan error, 1)
					go func() { done <- h.agent.Close() }()
					select {
					case err := <-done:
						mustOK(t, err)
					case <-time.After(3 * time.Second):
						t.Fatal("Agent.Close blocked outside Run")
					}
				}
				select {
				case <-canceled:
				case <-time.After(3 * time.Second):
					t.Fatal("upstream body survived cancellation or shutdown")
				}
				budgetIdle(t, h.agent)
				response.Body.Close()
				if h.agent.guestTransport.active.Load() != 0 {
					t.Fatal("repeated close released permit twice")
				}
			})
		}
	}
}

func TestAgentBudget503ClosesWithheldHTTP1Upload(t *testing.T) {
	for _, framing := range []string{"Content-Length: 64\r\n", "Transfer-Encoding: chunked\r\n"} {
		t.Run(strings.TrimSpace(framing), func(t *testing.T) {
			var calls atomic.Int32
			guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(200)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			defer guest.Close()
			h, i, remote := newBudgetAgent(t, guest.URL, 1, false)
			held, err := budgetDataRequest(t, context.Background(), h.agent, i, "/files")
			mustOK(t, err)
			defer held.Body.Close()
			tc := remote.transport.TLSClientConfig.Clone()
			tc.NextProtos = []string{"http/1.1"}
			conn, err := tls.Dial("tcp", h.server.Listener.Addr().String(), tc)
			mustOK(t, err)
			defer conn.Close()
			mustOK(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
			_, err = fmt.Fprintf(conn, "POST /v1/executions/%s/files HTTP/1.1\r\nHost: test\r\n%s%s: %s\r\n%s: %s\r\n%s: %s\r\n%s: 1\r\nE2b-Sandbox-Id: %s\r\nE2b-Sandbox-Port: 49983\r\nX-Access-Token: %s\r\n\r\n", i.ID, framing, HeaderNodeID, h.cfg.ID, HeaderIncarnation, h.agent.Incarnation(), HeaderClusterID, h.cfg.ClusterID, HeaderGeneration, i.ID, i.AccessToken)
			mustOK(t, err)
			reader := bufio.NewReader(conn)
			response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
			mustOK(t, err)
			_, err = io.ReadAll(response.Body)
			mustOK(t, err)
			response.Body.Close()
			if response.StatusCode != 503 || response.Header.Get("Retry-After") != "1" || !response.Close || calls.Load() != 1 {
				t.Fatal("withheld upload failed prompt 503 refusal")
			}
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Fatal("refused upload connection did not reach EOF", err)
			}
			held.Body.Close()
			budgetIdle(t, h.agent)
			if calls.Load() != 1 {
				t.Fatal("refused upload forwarded after permit release")
			}
		})
	}
}

func TestForwardingBudgetConfigurationIsTransient(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "node.json")
	for _, limit := range []int{0, 1, int(^uint(0) >> 1), -1} {
		encoded, err := json.Marshal(Config{MaxConcurrentGuestRequests: limit})
		mustOK(t, err)
		mustOK(t, os.WriteFile(path, encoded, 0600))
		loaded, err := Load(path)
		if limit < 0 {
			if err == nil {
				t.Fatal("negative forwarding limit loaded")
			}
			continue
		}
		mustOK(t, err)
		if loaded.MaxConcurrentGuestRequests != limit {
			t.Fatal("loader changed configured forwarding limit")
		}
	}
	guest := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer guest.Close()
	h, _, _ := newBudgetAgent(t, guest.URL, 0, false)
	if h.agent.guestTransport.limit != 256 {
		t.Fatal("zero did not retain documented default")
	}
	inc := h.agent.Incarnation()
	var identity string
	mustOK(t, h.agent.journal.db.QueryRow("SELECT config FROM identity WHERE id=1").Scan(&identity))
	h.stop()
	h.cfg.MaxConcurrentGuestRequests = -1
	if a, err := New(h.cfg, h.engine, h.resources); err == nil {
		a.Close()
		t.Fatal("constructor accepted negative forwarding limit")
	}
	h.cfg.MaxConcurrentGuestRequests = 7
	h.start()
	var reopened string
	mustOK(t, h.agent.journal.db.QueryRow("SELECT config FROM identity WHERE id=1").Scan(&reopened))
	if h.agent.Incarnation() != inc || reopened != identity || h.agent.guestTransport.limit != 7 {
		t.Fatal("transient limit changed journal custody or was ignored")
	}
	wrong := core.Instance{ID: "invalid", AccessToken: strings.Repeat("x", 48)}
	_, err := budgetDataRequest(t, context.Background(), h.agent, wrong, "/files")
	var policy *guestproxy.Error
	if !errors.As(err, &policy) || policy.Status != 401 {
		t.Fatal("local credentials stopped rejecting before transport")
	}
}

// Upgrades are intentionally denied by the production guest policy on every
// port. This wire fixture exercises body capabilities below that policy boundary.
func TestForwardingBodyWireDuplexReadHalfEOFHoldsBudget(t *testing.T) {
	var calls atomic.Int32
	received := make(chan string, 1)
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		conn, buffer, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, err = buffer.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: budget-test\r\n\r\n")
		if err != nil {
			t.Error(err)
			return
		}
		if err := buffer.Flush(); err != nil {
			t.Error(err)
			return
		}
		tcp, ok := conn.(interface{ CloseWrite() error })
		if !ok {
			t.Error("guest connection does not expose TCP half-close")
			return
		}
		if err := tcp.CloseWrite(); err != nil {
			t.Error(err)
			return
		}
		line, err := buffer.ReadString('\n')
		if err != nil {
			t.Error(err)
			return
		}
		received <- line
	}))
	defer guest.Close()
	transport := newGuestTransport(1)
	defer transport.CloseIdleConnections()
	request := budgetRequest(t, context.Background(), guest.URL+"/files")
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "budget-test")
	response, err := transport.RoundTrip(request)
	mustOK(t, err)
	// Exercise both the transport's permit body and the outer lifetime factory
	// without claiming an upgrade is exposed through Agent.DataTarget.
	var ended atomic.Int32
	response.Body = newForwardingBody(context.Background(), response.Body, func() { ended.Add(1) })
	defer response.Body.Close()
	if response.StatusCode != 101 {
		t.Fatal("real guest upgrade failed")
	}
	writer, ok := response.Body.(io.Writer)
	if !ok {
		t.Fatal("outer lifetime wrapper erased actual duplex Writer")
	}
	_, err = io.ReadAll(response.Body)
	mustOK(t, err)
	if transport.active.Load() != 1 || ended.Load() != 0 {
		t.Fatal("duplex read-half EOF released permit or outer lifetime")
	}
	full, err := transport.RoundTrip(budgetRequest(t, context.Background(), guest.URL+"/files"))
	mustOK(t, err)
	full.Body.Close()
	if full.StatusCode != 503 || calls.Load() != 1 {
		t.Fatal("read-half EOF allowed another guest request")
	}
	_, err = writer.Write([]byte("client-data\n"))
	mustOK(t, err)
	select {
	case line := <-received:
		if line != "client-data\n" {
			t.Fatal("duplex write was changed")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("read-half EOF canceled the live duplex write half")
	}
	mustOK(t, response.Body.Close())
	if transport.active.Load() != 0 || ended.Load() != 1 {
		t.Fatal("duplex close did not settle permit and outer lifetime once")
	}
}

func TestAgentForwardingEOFAndReadErrorReleaseBudget(t *testing.T) {
	for _, mode := range []string{"local", "remote"} {
		for _, truncated := range []bool{false, true} {
			t.Run(fmt.Sprint(mode, "/truncated=", truncated), func(t *testing.T) {
				var calls atomic.Int32
				guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					if truncated {
						w.Header().Set("Content-Length", "100")
					}
					io.WriteString(w, "short")
				}))
				defer guest.Close()
				h, i, remote := newBudgetAgent(t, guest.URL, 1, false)
				var response *http.Response
				var err error
				if mode == "local" {
					response, err = budgetDataRequest(t, context.Background(), h.agent, i, "/files")
				} else {
					response, err = budgetDataRequest(t, context.Background(), remote, i, "/files")
				}
				mustOK(t, err)
				defer response.Body.Close()
				_, err = io.ReadAll(response.Body)
				if truncated && err == nil {
					t.Fatal("truncated upstream lost read failure")
				}
				if !truncated {
					mustOK(t, err)
				}
				budgetIdle(t, h.agent)
				response.Body.Close()
				if h.agent.guestTransport.active.Load() != 0 {
					t.Fatal("close after EOF or read error released twice")
				}
				next, err := budgetDataRequest(t, context.Background(), h.agent, i, "/files")
				mustOK(t, err)
				next.Body.Close()
				if next.StatusCode != 200 || calls.Load() != 2 {
					t.Fatal("terminated response did not restore capacity")
				}
			})
		}
	}
}

// This is a common-transport/body-wrapper wire fixture, not an Agent gateway.
// Production guest policy rejects upgrades, including on application ports.
func TestForwardingBodyWireClientHalfClosePreservesResponseAndBudget(t *testing.T) {
	for _, mode := range []string{"direct", "proxy"} {
		t.Run(mode, func(t *testing.T) {
			const upload = "client upload before half-close"
			const final = "guest final response after client EOF\n"
			clientEOF := make(chan string, 1)
			releaseResponse := make(chan struct{}, 1)
			guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, buffer, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.Close()
				if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Error(err)
					return
				}
				_, err = buffer.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: budget-test\r\n\r\n")
				if err != nil {
					return
				}
				if err := buffer.Flush(); err != nil {
					return
				}
				body, err := io.ReadAll(buffer)
				if err != nil {
					return
				}
				clientEOF <- string(body)
				<-releaseResponse
				_, _ = io.WriteString(conn, final)
			}))
			defer guest.Close()
			defer close(releaseResponse)
			transport := newGuestTransport(1)
			defer transport.CloseIdleConnections()
			var ended atomic.Int32
			var reader io.Reader
			var writer interface {
				io.Writer
				CloseWrite() error
			}
			if mode == "direct" {
				request := budgetRequest(t, context.Background(), guest.URL+"/files")
				request.Header.Set("Connection", "Upgrade")
				request.Header.Set("Upgrade", "budget-test")
				response, err := transport.RoundTrip(request)
				mustOK(t, err)
				response.Body = newForwardingBody(context.Background(), response.Body, func() { ended.Add(1) })
				defer response.Body.Close()
				if response.StatusCode != 101 {
					t.Fatal("wire fixture upgrade failed")
				}
				var ok bool
				writer, ok = response.Body.(interface {
					io.Writer
					CloseWrite() error
				})
				if !ok {
					t.Fatal("nested lifetime wrappers erased actual upstream CloseWrite capability")
				}
				reader = response.Body
			} else {
				target, err := url.Parse(guest.URL)
				mustOK(t, err)
				proxy := httptest.NewServer(&httputil.ReverseProxy{
					Rewrite:   func(request *httputil.ProxyRequest) { request.SetURL(target) },
					Transport: transport,
					ModifyResponse: func(response *http.Response) error {
						response.Body = newForwardingBody(context.Background(), response.Body, func() { ended.Add(1) })
						return nil
					},
				})
				defer proxy.Close()
				conn, err := net.Dial("tcp", proxy.Listener.Addr().String())
				mustOK(t, err)
				defer conn.Close()
				mustOK(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
				_, err = io.WriteString(conn, "GET /files HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: budget-test\r\n\r\n")
				mustOK(t, err)
				buffer := bufio.NewReader(conn)
				response, err := http.ReadResponse(buffer, &http.Request{Method: http.MethodGet})
				mustOK(t, err)
				if response.StatusCode != 101 {
					t.Fatal("wire fixture proxy upgrade failed")
				}
				halfCloser, ok := conn.(interface {
					io.Writer
					CloseWrite() error
				})
				if !ok {
					t.Fatal("wire fixture client does not expose TCP half-close")
				}
				reader, writer = buffer, halfCloser
			}
			_, err := io.WriteString(writer, upload)
			mustOK(t, err)
			mustOK(t, writer.CloseWrite())
			select {
			case body := <-clientEOF:
				if body != upload {
					t.Fatal("client half-close changed uploaded bytes")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("guest did not receive client EOF through nested body wrappers")
			}
			if transport.active.Load() != 1 || ended.Load() != 0 {
				t.Error("client write-half close released the live guest response permit or outer lifetime")
			}
			releaseResponse <- struct{}{}
			body, err := io.ReadAll(reader)
			mustOK(t, err)
			if string(body) != final {
				t.Fatal("guest final response was lost after client half-close")
			}
		})
	}
}

func TestAgentGuest503DelayedBodySurvivesWithheldUpload(t *testing.T) {
	for _, framing := range []string{"Content-Length: 64\r\n", "Transfer-Encoding: chunked\r\n"} {
		t.Run(strings.TrimSpace(framing), func(t *testing.T) {
			const final = "complete delayed guest 503 body\n"
			releaseBody := make(chan struct{}, 1)
			var calls atomic.Int32
			guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				conn, buffer, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.Close()
				_, err = fmt.Fprintf(buffer, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: %d\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n", len(final))
				if err != nil {
					return
				}
				if err := buffer.Flush(); err != nil {
					return
				}
				<-releaseBody
				_, _ = io.WriteString(conn, final)
			}))
			defer guest.Close()
			defer close(releaseBody)
			h, i, remote := newBudgetAgent(t, guest.URL, 1, false)
			tc := remote.transport.TLSClientConfig.Clone()
			tc.NextProtos = []string{"http/1.1"}
			conn, err := tls.Dial("tcp", h.server.Listener.Addr().String(), tc)
			mustOK(t, err)
			defer conn.Close()
			mustOK(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
			_, err = fmt.Fprintf(conn, "POST /v1/executions/%s/files HTTP/1.1\r\nHost: test\r\n%s%s: %s\r\n%s: %s\r\n%s: %s\r\n%s: 1\r\nE2b-Sandbox-Id: %s\r\nE2b-Sandbox-Port: 49983\r\nX-Access-Token: %s\r\n\r\n", i.ID, framing, HeaderNodeID, h.cfg.ID, HeaderIncarnation, h.agent.Incarnation(), HeaderClusterID, h.cfg.ClusterID, HeaderGeneration, i.ID, i.AccessToken)
			mustOK(t, err)
			reader := bufio.NewReader(conn)
			response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
			mustOK(t, err)
			defer response.Body.Close()
			if response.StatusCode != 503 || response.Header.Get("Retry-After") != "" {
				t.Fatal("guest 503 was reclassified as a retryable refusal")
			}
			if h.agent.guestTransport.active.Load() != 1 {
				t.Error("503 input cleanup terminated upstream before its delayed body")
			}
			releaseBody <- struct{}{}
			body, err := io.ReadAll(response.Body)
			if err != nil || string(body) != final {
				t.Fatalf("delayed real guest 503 body was truncated: body=%q error=%v", body, err)
			}
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Fatal("completed 503 did not settle withheld original upload", err)
			}
			budgetIdle(t, h.agent)
			if calls.Load() != 1 {
				t.Fatal("503 cleanup replayed guest work")
			}
		})
	}
}

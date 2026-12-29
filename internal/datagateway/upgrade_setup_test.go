package datagateway

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/guestproxy"
)

type setupDataTargetFunc func(context.Context, string, string, int) (url.URL, http.RoundTripper, error)

func (f setupDataTargetFunc) DataTarget(ctx context.Context, id, token string, port int) (url.URL, http.RoundTripper, error) {
	return f(ctx, id, token, port)
}

type setupRoundTripFunc func(*http.Request) (*http.Response, error)

func (f setupRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func setupTestHandler(target DataTarget) Handler {
	h := NewHandlerWithOptions(func(string) (DataTarget, error) { return target, nil }, HandlerOptions{MaxConcurrentTCPTunnels: 1})
	h.metrics = &GatewayMetrics{}
	return h
}

func tcpSetupRequest(t *testing.T, url string) *http.Request {
	t.Helper()
	r := dataRequest(t, t.Context(), http.MethodGet, url, "sandbox")
	r.Header.Set("E2b-Sandbox-Port", "8080")
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", guestproxy.TCPTunnelUpgradeProtocol)
	r.Header.Set(guestproxy.HeaderTCPTunnelVersion, guestproxy.TCPTunnelProtocolVersion)
	return r
}

func TestUpgradeSetupDeadlineReleasesTunnelPermit(t *testing.T) {
	t.Parallel()
	for _, stage := range []string{"target lookup", "response headers"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			reached, settled := make(chan struct{}), make(chan struct{})
			var originCalls atomic.Int32
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if originCalls.Add(1) == 1 && stage == "response headers" {
					defer close(settled)
					close(reached)
					select {
					case <-r.Context().Done():
					case <-t.Context().Done():
					}
					return
				}
				http.Error(w, "refused by sandbox", http.StatusForbidden)
			}))
			t.Cleanup(origin.Close)
			target, err := url.Parse(origin.URL + "/relay")
			must(t, err)
			transport := &http.Transport{}
			t.Cleanup(transport.CloseIdleConnections)
			var lookups atomic.Int32
			h := setupTestHandler(setupDataTargetFunc(func(ctx context.Context, _, _ string, _ int) (url.URL, http.RoundTripper, error) {
				if lookups.Add(1) == 1 && stage == "target lookup" {
					defer close(settled)
					close(reached)
					<-ctx.Done()
					return url.URL{}, nil, ctx.Err()
				}
				return *target, transport, nil
			}))
			firstDone := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/stall" {
					defer close(firstDone)
				}
				h.ServeHTTP(w, r)
			}))
			t.Cleanup(server.Close)
			client := server.Client()
			client.Timeout = 20 * time.Second
			type result struct {
				status int
				body   string
				err    error
			}
			get := func(r *http.Request) result {
				resp, err := client.Do(r)
				if err != nil {
					return result{err: err}
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				return result{resp.StatusCode, string(body), err}
			}
			first := tcpSetupRequest(t, server.URL+"/stall")
			results := make(chan result, 1)
			started := time.Now()
			go func() { results <- get(first) }()
			waitStreamHandler(t, reached)
			if got := get(tcpSetupRequest(t, server.URL+"/competing")); got.err != nil || got.status != http.StatusServiceUnavailable {
				t.Fatalf("stalled setup did not hold the only tunnel slot: %+v", got)
			}
			got := <-results
			if got.err != nil || got.status != http.StatusGatewayTimeout || !strings.Contains(got.body, `"code":504`) {
				t.Fatalf("stalled setup did not return a complete 504: %+v", got)
			}
			if elapsed := time.Since(started); elapsed < 10*time.Second || elapsed >= 15*time.Second {
				t.Fatalf("stalled setup finished at %v, want 10s", elapsed)
			}
			waitStreamHandler(t, settled)
			waitStreamHandler(t, firstDone)
			if got := get(tcpSetupRequest(t, server.URL+"/reuse")); got.err != nil || got.status != http.StatusForbidden || got.body != "refused by sandbox\n" {
				t.Fatalf("request could not reuse the timed-out slot and read the refusal: %+v", got)
			}
			requireGatewaySample(t, gatewayMetricsText(t, h.metrics), `cellglen_gateway_upstream_forward_errors_total{transport="http_upgrade"}`, "1")
		})
	}
}

// The in-memory recorder has no request body to drain. Expose that
// full-duplex capability to the HTTP/1 gateway in the fake-clock tests.
type setupRecorder struct{ *httptest.ResponseRecorder }

func (*setupRecorder) EnableFullDuplex() error { return nil }

func TestUpgradeHeadersLosingDeadlineRaceCloseUpstream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		upstream, peer := net.Pipe()
		defer upstream.Close()
		defer peer.Close()
		transport := setupRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			trace := httptrace.ContextClientTrace(r.Context())
			if trace == nil || trace.Got1xxResponse == nil {
				t.Error("outbound proxy trace was lost")
			}
			// The transport has a complete upgrade even though cancellation
			// just won the gate. The gateway owns the unforwarded socket.
			select {
			case <-r.Context().Done():
			case <-time.After(11 * time.Second):
				t.Error("setup did not cancel the outbound context")
			}
			header := http.Header{"Connection": {"Upgrade"}, "Upgrade": {guestproxy.TCPTunnelUpgradeProtocol}}
			header.Set(guestproxy.HeaderTCPTunnelVersion, guestproxy.TCPTunnelProtocolVersion)
			return &http.Response{StatusCode: http.StatusSwitchingProtocols, Header: header, Body: upstream}, nil
		})
		h := setupTestHandler(forwardingOrigin{url.URL{Scheme: "http", Host: "relay.test", Path: "/relay"}, transport})
		w := &setupRecorder{httptest.NewRecorder()}
		started := time.Now()
		h.ServeHTTP(w, tcpSetupRequest(t, "http://gateway.test/"))
		if w.Code != http.StatusGatewayTimeout || h.tunnels.Active() != 0 || time.Since(started) != 10*time.Second {
			t.Fatalf("late 101: code=%d permits=%d elapsed=%v", w.Code, h.tunnels.Active(), time.Since(started))
		}
		_ = peer.SetReadDeadline(time.Now().Add(time.Second))
		var b [1]byte
		if n, err := peer.Read(b[:]); n != 0 || err != io.EOF {
			t.Fatalf("upgraded upstream left open: read %d bytes, %v", n, err)
		}
		requireGatewaySample(t, gatewayMetricsText(t, h.metrics), `cellglen_gateway_upstream_forward_errors_total{transport="http_upgrade"}`, "1")
	})
}

type setupRefusalBody struct {
	ctx     context.Context
	reader  *strings.Reader
	stall   bool
	closed  bool
	atClose error
}

func (b *setupRefusalBody) Read(p []byte) (int, error) {
	if !b.stall || b.reader.Len() != 0 {
		select {
		case <-time.After(time.Second):
			return b.reader.Read(p)
		case <-b.ctx.Done():
			return 0, b.ctx.Err()
		}
	}
	select {
	case <-b.ctx.Done():
		return 0, b.ctx.Err()
	case <-time.After(11 * time.Second):
		return 0, io.ErrUnexpectedEOF
	}
}

func (b *setupRefusalBody) Close() error {
	b.closed = true
	b.atClose = b.ctx.Err()
	return nil
}

func TestUpgradeRefusalWithForeignRequestAndNoBody(t *testing.T) {
	transport := setupRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusForbidden,
			Request:    httptest.NewRequest(http.MethodGet, "http://relay.test/", nil),
		}, nil
	})
	h := setupTestHandler(forwardingOrigin{url.URL{Scheme: "http", Host: "relay.test", Path: "/relay"}, transport})
	w := &setupRecorder{httptest.NewRecorder()}
	h.ServeHTTP(w, tcpSetupRequest(t, "http://gateway.test/"))
	if w.Code != http.StatusForbidden || w.Body.Len() != 0 || h.tunnels.Active() != 0 {
		t.Fatalf("empty refusal: status=%d body=%q permits=%d", w.Code, w.Body, h.tunnels.Active())
	}
}

func TestUpgradeRefusalBodyOwnsSetupCancellation(t *testing.T) {
	for _, stall := range []bool{false, true} {
		name := "read completes before timeout"
		if stall {
			name = "stalled body canceled after headers committed"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const message = "sandbox refused the upgrade\n"
				body := &setupRefusalBody{reader: strings.NewReader(message), stall: stall}
				transport := setupRoundTripFunc(func(r *http.Request) (*http.Response, error) {
					body.ctx = r.Context()
					return &http.Response{StatusCode: http.StatusForbidden, Body: body, ContentLength: -1}, nil
				})
				h := setupTestHandler(forwardingOrigin{url.URL{Scheme: "http", Host: "relay.test", Path: "/relay"}, transport})
				w := &setupRecorder{httptest.NewRecorder()}
				started := time.Now()
				h.ServeHTTP(w, tcpSetupRequest(t, "http://gateway.test/"))
				if w.Code != http.StatusForbidden || w.Body.String() != message || !body.closed || body.ctx.Err() == nil || h.tunnels.Active() != 0 {
					t.Fatalf("refusal: code=%d body=%q closed=%t permits=%d", w.Code, w.Body, body.closed, h.tunnels.Active())
				}
				if (body.atClose != nil) != stall || stall && time.Since(started) != 10*time.Second {
					t.Fatalf("refusal closed with context error %v after %v", body.atClose, time.Since(started))
				}
				wantErrors := "0"
				if stall {
					wantErrors = "1"
				}
				requireGatewaySample(t, gatewayMetricsText(t, h.metrics), `cellglen_gateway_upstream_forward_errors_total{transport="http_upgrade"}`, wantErrors)
			})
		})
	}
}

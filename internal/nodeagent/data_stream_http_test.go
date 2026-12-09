package nodeagent_test

import (
	"context"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The watchdog bounds broken-test cleanup, not the production cutoff SLA.
// The guest is independent of model Remove: only stream binding can stop it.
func TestRoutedReadyLeaseExpiry(t *testing.T) {
	for _, route := range []string{"local", "controller", "gateway"} {
		for _, protocol := range []string{"http1", "http2"} {
			for _, input := range []string{"response", "fixed-upload", "chunked-upload"} {
				t.Run(route+"/"+protocol+"/"+input, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
					defer cancel()
					var calls atomic.Int32
					canceled := make(chan struct{}, 1)
					guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.URL.Path == "/health" {
							io.WriteString(w, "alive")
							return
						}
						calls.Add(1)
						if r.RequestURI != "/files?raw=a%2Fb" || r.Header.Get("Authorization") != "Basic dXNlcjo=" {
							t.Error("guest method, URI, or application authorization changed")
						}
						if r.Header.Get("X-API-KEY") != "" || r.Header.Get("E2b-Sandbox-Id") != "" || r.Header.Get(nodeagent.HeaderNodeID) != "" {
							t.Error("private routing credentials reached guest")
						}
						if input != "response" {
							if r.Method != http.MethodPost {
								t.Error("upload method changed")
							}
							// Permit the response prefix before the intentionally incomplete upload.
							if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
								t.Error(err)
								return
							}
							first := make([]byte, 1)
							if _, err := io.ReadFull(r.Body, first); err != nil || string(first) != "a" {
								t.Error("upload prefix changed")
								return
							}
							go func() { _, _ = io.Copy(io.Discard, r.Body) }()
						}
						w.Header().Set("Content-Type", "application/octet-stream")
						w.Header().Set("Access-Control-Allow-Origin", "https://application.example")
						w.Header().Set("Content-Length", "64")
						w.WriteHeader(http.StatusAccepted)
						io.WriteString(w, "first\n")
						w.(http.Flusher).Flush()
						<-r.Context().Done()
						select {
						case canceled <- struct{}{}:
						default:
						}
						// Anything written after the bound guest context ends must not become
						// a consumer-visible frame on the already admitted response.
						io.WriteString(w, "forbidden-after-expiry\n")
					}))
					// Close active sockets before waiting for handlers if expiry regresses.
					defer guest.Close()
					defer guest.CloseClientConnections()
					fixture := nodeagent.NewStreamHTTPFixtureTest(t, guest.URL, route, protocol == "http2")
					var handler http.Handler
					if route == "gateway" {
						gateway, err := datagateway.New(datagateway.Config{
							Listen: "127.0.0.1:0", ClusterID: fixture.ClusterID, GatewayIdentity: "stream-gateway", TLS: fixture.GatewayTLS,
							PublicTLS: datagateway.PublicTLS{CertFile: fixture.GatewayTLS.CertFile, KeyFile: fixture.GatewayTLS.KeyFile},
							Nodes:     []datagateway.Node{{ID: fixture.NodeID, Incarnation: fixture.Incarnation, Identity: fixture.NodeID, URL: fixture.NodeURL}},
						})
						if err != nil {
							t.Fatal(err)
						}
						defer gateway.Close()
						handler = gateway
					} else {
						handler = datagateway.NewHandler(func(string) (datagateway.DataTarget, error) { return fixture.Service, nil })
					}
					outer := httptest.NewUnstartedServer(handler)
					outer.EnableHTTP2 = protocol == "http2"
					outer.StartTLS()
					defer outer.Close()
					defer outer.CloseClientConnections()
					client := outer.Client()
					defer client.CloseIdleConnections()
					var body io.Reader
					method := http.MethodGet
					var upload *io.PipeWriter
					if input != "response" {
						reader, writer := io.Pipe()
						defer reader.Close()
						defer writer.Close()
						upload = writer
						body = reader
						method = http.MethodPost
					}
					request, err := http.NewRequestWithContext(ctx, method, outer.URL+"/files?raw=a%2Fb", body)
					if err != nil {
						t.Fatal(err)
					}
					if input == "fixed-upload" {
						request.ContentLength = 4
					}
					request.Header.Set("E2b-Sandbox-Id", fixture.Instance.ID)
					request.Header.Set("E2b-Sandbox-Port", strconv.Itoa(core.EnvdPort))
					request.Header.Set("X-Access-Token", fixture.Instance.AccessToken)
					request.SetBasicAuth("user", "")
					request.Header.Set("X-API-KEY", "private")
					if upload != nil {
						go func() { _, _ = io.WriteString(upload, "a") }()
					}
					response, err := client.Do(request)
					if err != nil {
						t.Fatal(err)
					}
					defer response.Body.Close()
					expectedMajor := 1
					if protocol == "http2" {
						expectedMajor = 2
					}
					if response.ProtoMajor != expectedMajor {
						t.Fatalf("wanted HTTP/%d, got %s", expectedMajor, response.Proto)
					}
					if response.StatusCode != http.StatusAccepted || response.ContentLength != 64 || response.Header.Get("Content-Type") != "application/octet-stream" || response.Header.Get("Access-Control-Allow-Origin") != "https://application.example" {
						t.Fatal("guest status, framing, or response headers changed")
					}
					prefix := make([]byte, 6)
					if _, err := io.ReadFull(response.Body, prefix); err != nil || string(prefix) != "first\n" {
						t.Fatalf("missing streamed prefix: %q, %v", prefix, err)
					}
					if !time.Now().Before(fixture.Instance.ExpiresAt) {
						t.Fatal("prefix was not observable during the ordinary READY lease")
					}
					rest, terminal := io.ReadAll(response.Body)
					if ctx.Err() != nil {
						t.Fatal("watchdog, rather than lease expiry, ended response")
					}
					if time.Now().Before(fixture.Instance.ExpiresAt) {
						t.Fatal("stream ended before lease expiry")
					}
					if len(rest) != 0 || terminal == nil {
						t.Fatalf("expired framed stream completed or forwarded extra bytes: %q, %v", rest, terminal)
					}
					select {
					case <-canceled:
					case <-ctx.Done():
						t.Fatal("bound guest context did not cancel on lease expiry")
					}
					// Do not require a particular TCP EOF/reset: valid HTTP framing was
					// established above; HTTP/2 may reset only this stream.
					for nodeagent.OutstandingDataStreamsTest(fixture.Agent) != 0 {
						select {
						case <-ctx.Done():
							t.Fatal("node forwarding permit did not settle")
						case <-time.After(time.Millisecond):
						}
					}
					late, err := http.NewRequestWithContext(ctx, http.MethodGet, outer.URL+"/files?raw=a%2Fb", nil)
					if err != nil {
						t.Fatal(err)
					}
					late.Header = request.Header.Clone()
					denied, err := client.Do(late)
					if err == nil {
						denied.Body.Close()
						if denied.StatusCode < 400 {
							t.Fatal("expired lease forwarded a new application request")
						}
					}
					if calls.Load() != 1 {
						t.Fatalf("application dispatched %d times; expiry replayed or forwarded late work", calls.Load())
					}
					if err := fixture.Service.Remove(ctx, fixture.Instance.ID); err != nil {
						t.Fatal(err)
					}
					alive, err := http.NewRequestWithContext(ctx, http.MethodGet, guest.URL+"/health", nil)
					if err != nil {
						t.Fatal(err)
					}
					health, err := http.DefaultClient.Do(alive)
					if err != nil {
						t.Fatal("model Remove stopped independent guest:", err)
					}
					healthBody, err := io.ReadAll(health.Body)
					health.Body.Close()
					if err != nil || strings.TrimSpace(string(healthBody)) != "alive" {
						t.Fatal("independent guest did not survive Remove")
					}
				})
			}
		}
	}
}

func TestRoutedDeletionRevokesActiveStreams(t *testing.T) {
	for _, route := range []string{"local", "controller", "gateway"} {
		for _, protocol := range []string{"http1", "http2"} {
			for _, input := range []string{"response", "fixed-upload"} {
				t.Run(route+"/"+protocol+"/"+input, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
					defer cancel()
					var calls atomic.Int32
					canceled := make(chan struct{}, 1)
					guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						calls.Add(1)
						if input != "response" {
							if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
								t.Error(err)
								return
							}
							first := make([]byte, 1)
							if _, err := io.ReadFull(r.Body, first); err != nil || string(first) != "a" {
								t.Error("upload prefix changed")
								return
							}
							go func() { _, _ = io.Copy(io.Discard, r.Body) }()
						}
						w.Header().Set("Content-Length", "64")
						w.WriteHeader(http.StatusAccepted)
						io.WriteString(w, "first\n")
						w.(http.Flusher).Flush()
						<-r.Context().Done()
						select {
						case canceled <- struct{}{}:
						default:
						}
						io.WriteString(w, "forbidden-after-delete\n")
					}))
					defer guest.Close()
					defer guest.CloseClientConnections()
					fixture := nodeagent.NewStreamHTTPFixtureWithTimeoutTest(t, guest.URL, route, protocol == "http2", 60)
					var handler http.Handler
					if route == "gateway" {
						gateway, err := datagateway.New(datagateway.Config{
							Listen: "127.0.0.1:0", ClusterID: fixture.ClusterID, GatewayIdentity: "stream-gateway", TLS: fixture.GatewayTLS,
							PublicTLS: datagateway.PublicTLS{CertFile: fixture.GatewayTLS.CertFile, KeyFile: fixture.GatewayTLS.KeyFile},
							Nodes:     []datagateway.Node{{ID: fixture.NodeID, Incarnation: fixture.Incarnation, Identity: fixture.NodeID, URL: fixture.NodeURL}},
						})
						if err != nil {
							t.Fatal(err)
						}
						defer gateway.Close()
						handler = gateway
					} else {
						handler = datagateway.NewHandler(func(string) (datagateway.DataTarget, error) { return fixture.Service, nil })
					}
					outer := httptest.NewUnstartedServer(handler)
					outer.EnableHTTP2 = protocol == "http2"
					outer.StartTLS()
					defer outer.Close()
					defer outer.CloseClientConnections()
					client := outer.Client()
					defer client.CloseIdleConnections()
					var body io.Reader
					method := http.MethodGet
					var upload *io.PipeWriter
					if input != "response" {
						reader, writer := io.Pipe()
						defer reader.Close()
						defer writer.Close()
						upload = writer
						body = reader
						method = http.MethodPost
					}
					request, err := http.NewRequestWithContext(ctx, method, outer.URL+"/files?raw=a%2Fb", body)
					if err != nil {
						t.Fatal(err)
					}
					if input == "fixed-upload" {
						request.ContentLength = 4
					}
					request.Header.Set("E2b-Sandbox-Id", fixture.Instance.ID)
					request.Header.Set("E2b-Sandbox-Port", strconv.Itoa(core.EnvdPort))
					request.Header.Set("X-Access-Token", fixture.Instance.AccessToken)
					if upload != nil {
						go func() { _, _ = io.WriteString(upload, "a") }()
					}
					response, err := client.Do(request)
					if err != nil {
						t.Fatal(err)
					}
					defer response.Body.Close()
					prefix := make([]byte, 6)
					if _, err := io.ReadFull(response.Body, prefix); err != nil || string(prefix) != "first\n" {
						t.Fatalf("missing streamed prefix: %q, %v", prefix, err)
					}
					if err := fixture.Service.Remove(ctx, fixture.Instance.ID); err != nil {
						t.Fatal(err)
					}
					rest, terminal := io.ReadAll(response.Body)
					if ctx.Err() != nil {
						t.Fatal("watchdog, rather than deletion, ended response")
					}
					if !time.Now().Before(fixture.Instance.ExpiresAt) {
						t.Fatal("stream waited for lease expiry instead of deletion revocation")
					}
					if len(rest) != 0 || terminal == nil {
						t.Fatalf("deleted framed stream completed or forwarded extra bytes: %q, %v", rest, terminal)
					}
					select {
					case <-canceled:
					case <-ctx.Done():
						t.Fatal("bound guest context did not cancel on deletion")
					}
					for nodeagent.OutstandingDataStreamsTest(fixture.Agent) != 0 {
						select {
						case <-ctx.Done():
							t.Fatal("node forwarding permit did not settle")
						case <-time.After(time.Millisecond):
						}
					}
					if calls.Load() != 1 {
						t.Fatalf("application dispatched %d times; deletion replayed work", calls.Load())
					}
				})
			}
		}
	}
}

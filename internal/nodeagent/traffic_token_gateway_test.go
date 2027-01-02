package nodeagent_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func TestTrafficTokenThroughExecutionNode(t *testing.T) {
	const appPort = 8080
	const domain = "apps.example"
	for _, mode := range []string{"local", "gateway"} {
		t.Run(mode, func(t *testing.T) {
			var guestCalls atomic.Int32
			guest := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				guestCalls.Add(1)
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != `{"code":"print(1)"}` || r.URL.Path != "/execute" {
					t.Error("request body or path was not relayed to the app")
				}
				for _, fields := range []http.Header{r.Header, r.Trailer} {
					for key := range fields {
						if strings.EqualFold(key, guestproxy.HeaderTrafficAccessToken) || strings.EqualFold(key, "X-Access-Token") {
							t.Error("app received a private credential")
						}
					}
				}
				w.WriteHeader(http.StatusAccepted)
			})
			fixture := nodeagent.NewAppStreamFixtureTest(t, guest, mode, 60)
			i := fixture.Instance
			var ingress http.Handler
			if mode == "gateway" {
				gateway, err := datagateway.New(datagateway.Config{
					Listen: ":0", ClusterID: fixture.ClusterID, GatewayIdentity: "stream-gateway", TLS: fixture.GatewayTLS,
					PublicTLS:     datagateway.PublicTLS{CertFile: fixture.GatewayTLS.CertFile, KeyFile: fixture.GatewayTLS.KeyFile},
					Nodes:         []datagateway.Node{{ID: fixture.NodeID, Incarnation: fixture.Incarnation, Identity: fixture.NodeID, URL: fixture.NodeURL}},
					SandboxDomain: domain, PublicAppPorts: []int{appPort}, AllowScopedPortCookie: true,
				})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { gateway.Close() })
				ingress = gateway
			} else {
				ingress = datagateway.NewHandlerWithOptions(func(string) (datagateway.DataTarget, error) {
					return fixture.Agent, nil
				}, datagateway.HandlerOptions{SandboxDomain: domain, PublicAppPorts: []int{appPort}, AllowScopedPortCookie: true})
			}
			traffic := guestproxy.DeriveTrafficAccessToken(i.AccessToken, i.ID)
			badTraffic := guestproxy.DeriveTrafficAccessToken(i.AccessToken, "different-sandbox")
			badMaster := strings.Repeat("0", len(i.AccessToken))
			cookie, err := guestproxy.MintScopedPortToken(i.AccessToken, i.ID, appPort, time.Now().Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name, traffic, master string
				port, want            int
			}{
				{"traffic only", traffic, "", appPort, 202},
				{"dual auth", traffic, i.AccessToken, appPort, 202},
				{"bad traffic cannot use cookie or public port", badTraffic, "", appPort, 401},
				{"bad traffic cannot use valid master", badTraffic, i.AccessToken, appPort, 401},
				{"valid traffic cannot use bad master", traffic, badMaster, appPort, 401},
				{"short traffic cannot downgrade", "bad", i.AccessToken, appPort, 401},
				{"envd is isolated even with valid master", traffic, i.AccessToken, core.EnvdPort, 401},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					defer cancel()
					r := httptest.NewRequestWithContext(ctx, http.MethodPost,
						"https://"+strconv.Itoa(tc.port)+"-"+i.ID+"."+domain+"/execute", strings.NewReader(`{"code":"print(1)"}`))
					// Model HTTP/2 ingress so the recorder need not implement HTTP/1 full duplex.
					r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/2.0", 2, 0
					r.ContentLength = -1
					r.Header.Set(guestproxy.HeaderTrafficAccessToken, tc.traffic)
					r.Trailer = http.Header{"e2b-traffic-access-token": {"untrusted-trailer"}, "X-Access-Token": {"untrusted-trailer"}}
					r.AddCookie((guestproxy.InspectOptions{}).NewScopedPortCookie(cookie))
					if tc.master != "" {
						r.Header.Set("X-Access-Token", tc.master)
					}
					w := httptest.NewRecorder()
					ingress.ServeHTTP(w, r)
					if w.Code != tc.want {
						t.Fatalf("HTTP status = %d, want %d", w.Code, tc.want)
					}
				})
			}
			if got := guestCalls.Load(); got != 2 {
				t.Fatalf("guest received %d requests, want the two authorized calls", got)
			}
		})
	}
}

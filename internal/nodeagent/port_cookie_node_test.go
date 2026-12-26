package nodeagent

import (
	"errors"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/guestproxy"
)

func TestScopedPortCookieRechecksLeaseAtAuthorization(t *testing.T) {
	for _, mode := range []string{"local", "controller"} {
		t.Run(mode, func(t *testing.T) {
			f := NewAppStreamFixtureTest(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				t.Error("bootstrap authorization contacted guest transport")
				w.WriteHeader(500)
			}), mode, 60)
			instance := f.Instance
			const appPort = 8080
			token, err := guestproxy.MintScopedPortToken(instance.AccessToken, instance.ID, appPort, time.Now().Add(time.Hour))
			mustOK(t, err)
			ctx := guestproxy.WithPortCookieAuth(t.Context(), true)
			base, transport, err := f.Service.DataTarget(ctx, instance.ID, token, appPort)
			mustOK(t, err)
			base.Path += guestproxy.PortCookieBootstrapPath
			r := (&http.Request{Method: http.MethodPost, URL: &base}).WithContext(ctx)
			setWallTime(f.Agent, instance.ExpiresAt)
			defer f.Agent.wallNow.Store(nil)
			res, err := transport.RoundTrip(r)
			if mode == "local" {
				var problem *guestproxy.Error
				if !errors.As(err, &problem) || problem.Status != http.StatusGone {
					t.Fatalf("local recheck did not reject the expired lease: %v", err)
				}
			} else {
				mustOK(t, err)
				defer res.Body.Close()
				if res.StatusCode != http.StatusGone {
					t.Fatalf("relay recheck did not reject the expired lease: %d", res.StatusCode)
				}
			}
		})
	}
}

func TestScopedPortCookieRelayRejectsUnboundCredentials(t *testing.T) {
	f := NewAppStreamFixtureTest(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("private relay refusal contacted the guest")
		w.WriteHeader(500)
	}), "gateway", 60)
	client, err := NewDataClient(DataClientConfig{NodeID: f.NodeID, NodeIdentity: f.NodeID, Incarnation: f.Incarnation,
		ClusterID: f.ClusterID, GatewayIdentity: "stream-gateway", URL: f.NodeURL, Generation: 1, TLS: f.GatewayTLS})
	mustOK(t, err)
	defer client.Close()
	instance := f.Instance
	const appPort = 8080
	token, err := guestproxy.MintScopedPortToken(instance.AccessToken, instance.ID, appPort, time.Now().Add(time.Hour))
	mustOK(t, err)
	for _, tc := range []struct {
		name, token string
		modes       []string
		generation  uint64
		status      int
	}{
		{"cookie cannot use master", instance.AccessToken, []string{"cookie"}, 1, 401},
		{"bootstrap cannot use master", instance.AccessToken, []string{"bootstrap"}, 1, 401},
		{"duplicate relay authentication mode", token, []string{"cookie", "bootstrap"}, 1, 403},
		{"unknown relay authentication mode", token, []string{"other"}, 1, 403},
		{"wrong owner generation", token, []string{"bootstrap"}, 2, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.NodeURL+"/v1/executions/"+instance.ID+guestproxy.PortCookieBootstrapPath, nil)
			mustOK(t, err)
			headers(r, f.NodeID, f.Incarnation, f.ClusterID, tc.generation)
			r.Header.Set("E2b-Sandbox-Id", instance.ID)
			r.Header.Set("E2b-Sandbox-Port", strconv.Itoa(appPort))
			r.Header.Set("X-Access-Token", tc.token)
			for _, mode := range tc.modes {
				r.Header.Add(HeaderPortTokenAuth, mode)
			}
			res, err := client.transport.RoundTrip(r)
			mustOK(t, err)
			defer res.Body.Close()
			if res.StatusCode != tc.status {
				t.Fatalf("relay authorization status = %d, want %d", res.StatusCode, tc.status)
			}
		})
	}
}

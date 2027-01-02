package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func TestTrafficAccessTokenAfterHibernateReopenAndFork(t *testing.T) {
	cfg, engine := newJournalHTTPNode(t, "base", 5)
	cfg.MaxInstances = 2
	cfg.PortMin, cfg.PortMax = listenApplicationPair(t, http.HandlerFunc(engine.guest))
	poolDir := filepath.Join(t.TempDir(), "pool")

	credentials := func(t *testing.T, result map[string]any) (id, master, traffic string) {
		t.Helper()
		id, _ = result["sandboxID"].(string)
		master, _ = result["envdAccessToken"].(string)
		traffic, _ = result["trafficAccessToken"].(string)
		if id == "" || master == "" || traffic == "" || traffic != guestproxy.DeriveTrafficAccessToken(master, id) {
			t.Fatal("response did not return a traffic token derived from its sandbox credentials")
		}
		return id, master, traffic
	}
	var id, master, traffic string
	if !t.Run("hibernate", func(t *testing.T) {
		f := newJournalHTTPFixtureWithPool(t, cfg, engine, false, httptest.NewServer, poolDir)
		created := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"base"}`, nil, 201)
		id, master, traffic = credentials(t, created)
		hib := f.request(f.public, "POST", "/v1/sandboxes/"+id+"/suspend", `{"level":"hibernate","operationID":"hibernate"}`, nil, 200)
		if hib["state"] != "hibernated" || hib["trafficAccessToken"] != nil {
			t.Fatal("suspend did not return token-free hibernation state")
		}
	}) {
		return
	}

	// The previous fixture has closed its node, journal and resource pool.
	f := newJournalHTTPFixtureWithPool(t, cfg, engine, false, httptest.NewServer, poolDir)
	path := "/sandboxes/" + id
	info := f.request(f.public, "GET", path, "", nil, 200)
	if info["cellglenState"] != "hibernated" || info["trafficAccessToken"] != nil {
		t.Fatal("reopened journal did not expose token-free hibernation state")
	}
	resumed := f.request(f.public, "POST", "/v1"+path+"/resume", `{"operationID":"resume"}`, nil, 200)
	resumedID, resumedMaster, resumedTraffic := credentials(t, resumed)
	if resumedID != id || resumedMaster != master || resumedTraffic != traffic {
		t.Fatal("resuming after reopen changed sandbox credentials")
	}
	connected := f.request(f.public, "POST", "/v2"+path+"/connect", `{}`, nil, 200)
	if connected["trafficAccessToken"] != traffic {
		t.Fatal("connect after resume changed the traffic token")
	}

	resp, raw := doE2BReq(t, f.server, f.key, "POST", path+"/fork", `{"count":1}`)
	var children []struct{ Sandbox map[string]any }
	if resp.StatusCode != http.StatusCreated || json.Unmarshal(raw, &children) != nil || len(children) != 1 || children[0].Sandbox == nil {
		t.Fatalf("fork did not return a child sandbox descriptor (HTTP %d)", resp.StatusCode)
	}
	childID, _, childTraffic := credentials(t, children[0].Sandbox)
	if childID == id || childTraffic == traffic {
		t.Fatal("fork reused the source sandbox identity or traffic token")
	}
	f.request(f.public, "DELETE", "/sandboxes/"+childID, "", nil, 204)
	f.request(f.public, "DELETE", path, "", nil, 204)
}

func TestAutoPausePreWakeAuthenticatesTrafficToken(t *testing.T) {
	const id, app = "sandbox", 49999
	master := strings.Repeat("k", 48)
	traffic := guestproxy.DeriveTrafficAccessToken(master, id)
	wrongTraffic := guestproxy.DeriveTrafficAccessToken(master, "different-sandbox")
	owner := core.ExecutionOwner{NodeID: "node", Incarnation: "birth", Generation: 1}
	for _, tc := range []struct {
		name, token, traffic string
		port, want           int
	}{
		{"traffic alone", "", traffic, app, 0},
		{"both valid", master, traffic, app, 0},
		{"both present but wrong traffic", master, wrongTraffic, app, 401},
		{"both present but wrong master", strings.Repeat("z", len(master)), traffic, app, 401},
		{"bad traffic cannot wake public app", "", wrongTraffic, app, 401},
		{"traffic cannot wake via envd", master, traffic, core.EnvdPort, 401},
		{"traffic cannot wake via unexposed port", "", traffic, app + 1, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := core.Instance{ID: id, AccessToken: master, Owner: owner, State: "paused", AutoPause: true, AutoPauseTimeoutSeconds: 30,
				Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 18081}, {GuestPort: app, HostPort: 18080}}}
			p := &wakeProbeService{instance: i, status: http.StatusGone, started: make(chan struct{}), release: make(chan struct{})}
			close(p.release)
			node := &executionNode{service: p, info: nodeagent.NodeInfo{Owner: owner, RouteTag: core.ExecutionRouteTag(owner.NodeID, owner.Incarnation, "cluster")}}
			gateway := &sandboxGateway{cfg: Config{PublicAppPorts: []int{app}}, wakeBaseCtx: t.Context()}
			ctx := guestproxy.WithTrafficTokenAuth(t.Context(), tc.traffic)
			target, _, err := gateway.wakeableDataTarget(node).DataTarget(ctx, id, tc.token, tc.port)
			if tc.want == 0 {
				if err != nil || target.Host != "guest" || p.resumes != 1 {
					t.Fatalf("authorized request did not resume exactly once: resumes = %d, err = %v", p.resumes, err)
				}
				return
			}
			var problem *guestproxy.Error
			if !errors.As(err, &problem) || problem.Status != tc.want || p.resumes != 0 {
				t.Fatalf("unauthorized request: err = %v, want %d; resumes = %d", err, tc.want, p.resumes)
			}
		})
	}
}

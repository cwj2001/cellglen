package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func TestMintPortTokenRequiresLiveSandbox(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	service := &e2bCompatMockService{owner: n.info.Owner, instances: make(map[string]core.Instance)}
	n.service = service
	now := time.Now()
	ids := make(map[string]string)
	for _, tc := range []struct {
		name, state string
		expiresAt   time.Time
	}{
		{"paused", "paused", now.Add(time.Hour)},
		{"queued", "queued", now.Add(time.Hour)},
		{"expired", "running", now.Add(-time.Hour)},
	} {
		id, err := core.NewExecutionID(n.info.RouteTag, false)
		if err != nil {
			t.Fatal(err)
		}
		ids[tc.name] = id
		service.instances[id] = core.Instance{
			ID: id, State: tc.state, ExpiresAt: tc.expiresAt, Owner: n.info.Owner, AccessToken: "sandbox-access-key",
			Ports: []core.PortMapping{{GuestPort: 8080, HostPort: 12000}, {GuestPort: core.EnvdPort, HostPort: 12001}},
		}
	}
	srv := controlPlaneHTTP(t, d, Config{})
	for name, id := range ids {
		t.Run(name, func(t *testing.T) {
			res, body := doE2BReq(t, srv, "test-key", "POST", "/v2/sandboxes/"+id+"/ports/8080/token", "")
			var result map[string]any
			if res.StatusCode != http.StatusConflict || json.Unmarshal(body, &result) != nil || result["token"] != nil {
				t.Fatalf("preview issuance not refused: status=%d", res.StatusCode)
			}
		})
	}
}

func TestMintPortTokenUsesLiveDirectPeerPolicy(t *testing.T) {
	cfg, engine := newJournalHTTPNode(t, "base", 5)
	cfg.HTTPPorts, cfg.PortMin, cfg.PortMax = []int{8080, 8081}, 12000, 12002
	f := newJournalHTTPFixture(t, cfg, policyDirectPeerEngine{engine}, true, httptest.NewServer)
	created := f.request(f.public, "POST", "/v2/sandboxes", `{"httpPorts":[8080]}`, nil, 201)
	id := created["sandboxID"].(string)
	endpoint := "/v2/sandboxes/" + id + "/ports/8080/token"
	f.request(f.public, "POST", endpoint, "", nil, 200)
	node, err := f.app.router.resolve(id)
	if err != nil {
		t.Fatal(err)
	}
	// The controller's last observation still allows 8080; the owner has revoked it.
	if err := node.service.ApplyPolicy(t.Context(), nodeagent.NodePolicy{
		Version: 2, MaxInstances: cfg.MaxInstances, MaxSnapshots: cfg.MaxSnapshots,
		HTTPPortPolicy: &nodeagent.HTTPPortPolicy{Mode: "allowlist", Ports: []int{8081}},
	}); err != nil {
		t.Fatal(err)
	}
	f.request(f.public, "POST", endpoint, "", nil, 403)
	f.request(f.public, "DELETE", "/v2/sandboxes/"+id, "", nil, 204)
}

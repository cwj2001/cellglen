package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
)

func TestIndependentControlStreamsAndPolicyRollback(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "signer")
	if err := os.WriteFile(path, key.Seed(), 0600); err != nil {
		t.Fatal(err)
	}
	f := newControllerHTTPFixtureConfigured(t, nil, 2, 3, func(c *Config) {
		c.StreamSigningKeyFile = path
		c.ControlPlaneURLs = []string{"https://controller.test"}
		c.DataGatewayIdentities = []controlstreams.RoleIdentity{{CommonName: "edge"}}
		c.NodeLabels = map[string]map[string]string{"node-a": {"zone": "west"}}
	})
	const identity = "/internal/streams/identity"
	const policy = "/internal/streams/policy?nodeId="
	const admin = "/internal/admin/policy"
	f.request(f.public, "GET", identity, "", nil, 403)
	f.request(f.nodeClients[0], "GET", "/internal/streams/node-directory", "", nil, 403)
	f.request(f.nodeClients[0], "GET", policy+"node-b", "", nil, 403)
	m := f.request(f.nodeClients[0], "GET", identity+"?since=0", "", nil, 200)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var signed controlstreams.IdentityTopologySnapshot
	if err = json.Unmarshal(b, &signed); err != nil {
		t.Fatal(err)
	}
	if err = signed.Verify(map[string]string{"default": base64.StdEncoding.EncodeToString(pub)}, "controller-test"); err != nil || len(signed.NodeDirectory) != 2 || signed.Revision != 1 {
		t.Fatalf("invalid signed directory: %+v, %v", signed, err)
	}
	f.request(f.nodeClients[0], "GET", policy+"node-a", "", nil, 304)
	post := func(payload string, status int) map[string]any {
		return f.request(f.public, "POST", admin, `{"schemaVersion":1,"clusterId":"controller-test",`+payload+`}`, nil, status)
	}
	for _, bad := range []string{`"scope":{"kind":"cluster"},"egressBrokerRoutes":[{"name":"x","origin":"https://x.example.com","secretFile":"/host"}]`, `"scope":{"kind":"cluster"},"egressBrokerRoutes":[{"name":"x","origin":"http://bad.example.com","secretRef":"vault","headerName":"Authorization"}]`, `"scope":{"kind":"cluster"},"observability":{"otlp":{"caFile":"/host"}}`, `"scope":{"kind":"canary"}`, `"scope":{"kind":"cluster"},"governance":{"maxTimeoutSeconds":2}`} {
		post(bad, 400)
	}
	first := post(`"scope":{"kind":"cluster"},"dataPlane":{"sandboxDomain":"apps.example.test"},"governance":{"defaultTimeoutSeconds":25,"maxTimeoutSeconds":500}`, 201)
	if first["revision"] != float64(1) || len(first["effectiveDigest"].(string)) != 64 {
		t.Fatal(first)
	}
	post(`"scope":{"kind":"canary","selector":{"zone":"west"}},"governance":{"maxAsyncQueued":3}`, 201)
	post(`"scope":{"kind":"node","nodeId":"node-a"},"governance":{"maxConcurrentGuestRequests":7}`, 201)
	for i, id := range []string{"node-a", "node-b"} {
		out := f.request(f.nodeClients[i], "GET", policy+id, "", nil, 200)
		g := out["governance"].(map[string]any)
		if out["revision"] != float64(3) || g["defaultTimeoutSeconds"] != float64(25) || (g["maxAsyncQueued"] == float64(3)) != (i == 0) || (g["maxConcurrentGuestRequests"] == float64(7)) != (i == 0) {
			t.Fatal(out)
		}
	}
	post(`"scope":{"kind":"cluster"},"governance":{"defaultTimeoutSeconds":60}`, 201)
	if seconds, _ := f.app.timeout(nil); seconds != 60 {
		t.Fatal("controller kept old timeout")
	}
	f.request(f.public, "POST", admin+"/rollback", `{"targetRevision":1}`, nil, 201)
	if seconds, _ := f.app.timeout(nil); seconds != 25 {
		t.Fatal("rollback did not take effect")
	}
	f.request(f.nodeClients[0], "GET", identity+"?since=1", "", nil, 304)
	f.request(f.nodeClients[0], "GET", policy+"node-a&since=5", "", nil, 304)
	deadline := time.Now().Add(5 * time.Second)
	for {
		out := f.request(f.public, "GET", admin+"/revisions", "", nil, 200)
		revs := out["revisions"].([]any)
		if len(revs) != 5 || revs[4].(map[string]any)["parentRevision"] != float64(1) || revs[0].(map[string]any)["revision"] != float64(1) {
			t.Fatal(out)
		}
		acks := out["nodes"].(map[string]any)
		ack, _ := acks["node-a"].(map[string]any)
		if ack["revision"] == float64(5) && ack["status"] == "applied" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("node push not acknowledged: %v", acks)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if created := f.create(http.StatusCreated); created["domain"] != "apps.example.test" {
		t.Fatal(created)
	}
}

func TestControllerVaultProviderRequiresLiveNamedGrant(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 2, 4)
	if _, err := f.app.secrets.Create(t.Context(), "team-token", []byte("test-only-credential"), nil); err != nil {
		t.Fatal(err)
	}
	const policy = `{"schemaVersion":1,"clusterId":"controller-test","scope":{"kind":"cluster"},"egressBrokerRoutes":[
		{"name":"team","origin":"https://api.example.test:443","secretRef":"team-token","headerName":"Authorization","allowedMethods":["GET"]},
		{"name":"team-alt","origin":"https://api.example.test:8443","secretRef":"team-token","headerName":"X-Team","allowedMethods":["GET"]}]}`
	f.request(f.public, "POST", "/internal/admin/policy", policy, nil, 201)
	deadline := time.Now().Add(5 * time.Second)
	for {
		acks := f.request(f.public, "GET", "/internal/admin/policy/revisions", "", nil, 200)["nodes"].(map[string]any)
		if len(acks) == 2 {
			for _, ack := range acks {
				if ack.(map[string]any)["status"] != "applied" {
					t.Fatal(acks)
				}
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("missing policy push")
		}
		time.Sleep(10 * time.Millisecond)
	}
	created := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","envVars":{"PRIVATE":"retained"},"egress":{"mode":"deny","credentialRoutes":["team","team-alt"]}}`, nil, 201)
	id := created["sandboxID"].(string)
	n, err := f.app.router.resolve(id)
	if err != nil {
		t.Fatal(err)
	}
	owner, other := f.ownerAndOtherNode(n.info.Owner)
	const resolve = "/internal/broker/v1/credentials/resolve"
	q := `{"sandboxID":"` + id + `","route":"team-token","host":"api.example.test","method":"GET"}`
	f.request(f.public, "POST", resolve, q, nil, 403)
	f.request(f.admin, "POST", resolve, q, nil, 403)
	f.request(f.nodeClients[other], "POST", resolve, q, nil, 403)
	reply := f.request(f.nodeClients[owner], "POST", resolve, q, nil, 200)
	if reply["headerName"] != "Authorization" || reply["headerValue"] != "test-only-credential" {
		t.Fatal("wrong credential")
	}
	f.request(f.nodeClients[owner], "POST", resolve, `{"sandboxID":"`+id+`","route":"team-token","host":"other.example.test","method":"GET"}`, nil, 403)
	alt := `{"sandboxID":"` + id + `","route":"team-token","host":"API.example.test","method":"GET","routeName":"team-alt","port":8443}`
	if got := f.request(f.nodeClients[owner], "POST", resolve, alt, nil, 200); got["headerName"] != "X-Team" {
		t.Fatal("credential resolution confused two ports of the same host")
	}
	for _, bad := range []string{
		`"route":"team-token","routeName":"team-alt"`,
		`"route":"team-token","routeName":"team","port":8443`,
		`"route":"team-token","port":9443`,
		`"route":"TEAM-TOKEN","routeName":"team","port":443`,
	} {
		f.request(f.nodeClients[owner], "POST", resolve, `{"sandboxID":"`+id+`","host":"api.example.test","method":"GET",`+bad+`}`, nil, 403)
	}
	// Changing the declaration cannot move an already running sandbox's
	// authority to a new port, even under the same route and secret names.
	f.request(f.public, "POST", "/internal/admin/policy", `{"schemaVersion":1,"clusterId":"controller-test","scope":{"kind":"cluster"},"egressBrokerRoutes":[{"name":"team","origin":"https://api.example.test:9443","secretRef":"team-token","headerName":"Authorization"}]}`, nil, 201)
	f.request(f.nodeClients[owner], "POST", resolve, `{"sandboxID":"`+id+`","route":"team-token","host":"api.example.test","method":"GET","routeName":"team","port":9443}`, nil, 403)
	f.request(f.public, "POST", "/internal/admin/policy", policy, nil, 201)
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	f.request(f.nodeClients[owner], "POST", resolve, q, nil, 403)
}

func TestSignedDirectoryReflectsFenceAndLabelChangeAdvancesPolicy(t *testing.T) {
	ca := newControllerCA(t)
	cfg := registryControllerConfig(t, ca)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg.StreamSigningKeyFile = filepath.Join(t.TempDir(), "signing.key")
	if err := os.WriteFile(cfg.StreamSigningKeyFile, key.Seed(), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.ControlPlaneURLs = []string{"https://control.example.test"}
	cfg.DataGatewayIdentities = []controlstreams.RoleIdentity{{CommonName: "edge"}}
	edge := controllerHTTPClient(t, ca.identity(t, "edge"), "edge")
	row, res := registryAgent(t, ca, "worker")
	app, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	f := serveRegistryController(t, app, res)
	registerExecutionNode(t, f, row)
	pollDirectory(t, app, 1)
	directory := func() controlstreams.IdentityTopologySnapshot {
		t.Helper()
		out := f.request(edge, "GET", "/internal/streams/node-directory", "", nil, 200)
		if _, ok := out["controllerIdentities"]; ok {
			t.Fatal("directory disclosed other roles")
		}
		b, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		var v controlstreams.IdentityTopologySnapshot
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		if err := v.Verify(map[string]string{"default": base64.StdEncoding.EncodeToString(pub)}, cfg.ClusterID); err != nil {
			t.Fatal(err)
		}
		return v
	}
	before := directory()
	if len(before.NodeDirectory) != 1 || before.NodeDirectory[0].Incarnation != row.Incarnation {
		t.Fatal(before)
	}
	f.request(f.admin, "POST", "/internal/admin/policy", `{"schemaVersion":1,"clusterId":"test","scope":{"kind":"canary","selector":{"zone":"west"}},"governance":{"maxInstances":1}}`, nil, 201)
	if p := app.effectivePolicy(app.policyStream.current.Load(), row.NodeID); p.Governance == nil || *p.Governance.MaxInstances != 1 {
		t.Fatal("canary skipped matching owner")
	}
	f.request(f.admin, "PUT", "/internal/nodes/worker/labels", `{"expectedRevision":1,"labels":{"zone":"east"}}`, nil, 200)
	pollDirectory(t, app, 2)
	if err := app.refreshCanaries(t.Context()); err != nil {
		t.Fatal(err)
	}
	if p := app.effectivePolicy(app.policyStream.current.Load(), row.NodeID); p.Revision != 2 || p.Governance != nil {
		t.Fatal("relabel retained canary grant")
	}
	f.request(f.admin, "POST", "/internal/nodes/worker/fence", `{"incarnation":"`+row.Incarnation+`"}`, nil, 200)
	pollDirectory(t, app, 3)
	after := directory()
	if len(after.NodeDirectory) != 0 || after.FencedIncarnations[row.NodeID] != row.Incarnation || after.Revision <= before.Revision {
		t.Fatal("fenced incarnation remained routable")
	}
	worker := controllerHTTPClient(t, ca.identity(t, row.NodeID), row.NodeID)
	for _, state := range []string{"fenced", "retired"} {
		if state == "retired" {
			f.request(f.admin, "DELETE", "/internal/nodes/worker", `{"expectedRevision":3}`, nil, 204)
		}
		out := f.request(worker, "GET", "/internal/streams/identity/watch?since=0", "", nil, 200)
		if out["fencedIncarnations"].(map[string]any)[row.NodeID] != row.Incarnation {
			t.Fatalf("%s owner did not receive its own fence", state)
		}
		f.request(worker, "GET", "/internal/streams/policy?nodeId=worker", "", nil, 403)
		f.request(worker, "POST", "/internal/broker/v1/credentials/resolve", `{}`, nil, 403)
	}
	f.request(edge, "GET", "/internal/streams/policy?nodeId=edge", "", nil, 200)
	f.request(edge, "GET", "/internal/streams/policy?nodeId=worker", "", nil, 403)
	f.request(edge, "POST", "/internal/broker/v1/credentials/resolve", `{}`, nil, 403)
}

func TestRegistryControllerSignalReloadsSafeFields(t *testing.T) {
	cfg := registryControllerConfig(t, newControllerCA(t))
	path := filepath.Join(t.TempDir(), "controller.json")
	writeReloadConfig(t, path, cfg)
	if _, err := NewServerHotReloader(path, &cfg); err != nil {
		t.Fatal(err)
	}
	s, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg.DefaultTimeoutSeconds = 9
	cfg.SandboxDomain = "test.example.org"
	cfg.PhaseTrace = true
	cfg.WriteGuard = &WriteGuardConfig{MaxConcurrentWrites: 1}
	writeReloadConfig(t, path, cfg)
	if err := s.ReloadLocalConfig(); err != nil {
		t.Fatal(err)
	}
	if seconds, _ := s.timeout(nil); seconds != 9 || s.liveConfig().SandboxDomain != "test.example.org" || !s.liveConfig().PhaseTrace {
		t.Fatal("remote SIGHUP ignored")
	}
	cfg.DefaultTimeoutSeconds = 999
	writeReloadConfig(t, path, cfg)
	if s.ReloadLocalConfig() == nil {
		t.Fatal("invalid generation accepted")
	}
	if seconds, _ := s.timeout(nil); seconds != 9 {
		t.Fatal("failed reload changed timeout")
	}
}

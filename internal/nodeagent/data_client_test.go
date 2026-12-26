package nodeagent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDataGatewayTLSRoleAndOwnerEnforcement(t *testing.T) {
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/files" || r.Header.Get("X-API-KEY") != "" || r.Header.Get(HeaderNodeID) != "" {
			t.Error("relay guard lost")
			w.WriteHeader(500)
			return
		}
		io.WriteString(w, "guest-data")
	}))
	defer guest.Close()
	u, _ := url.Parse(guest.URL)
	port, _ := strconv.Atoi(u.Port())
	r, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
	mustOK(t, err)
	defer r.Close()
	h := newHarnessPorts(t, r, port, port)
	gateway := h.ca.identity(t, "data-gateway")
	other := h.ca.identity(t, "other-role")
	h.stop()
	pub, key, err := ed25519.GenerateKey(nil)
	mustOK(t, err)
	h.cfg.StreamVerifyKeys = map[string]string{"primary": base64.StdEncoding.EncodeToString(pub)}
	h.cfg.DataGatewayIdentities = []string{"data-gateway"}
	h.start()
	i, err := h.client.Create(context.Background(), h.request())
	mustOK(t, err)
	config := DataClientConfig{NodeID: h.cfg.ID, Incarnation: h.agent.Incarnation(), ClusterID: h.cfg.ClusterID, NodeIdentity: h.cfg.ID, GatewayIdentity: "data-gateway", URL: h.server.URL, Generation: 1, TLS: gateway}
	d, err := NewDataClient(config)
	mustOK(t, err)
	defer d.Close()
	target, relay, err := d.DataTarget(context.Background(), i.ID, i.AccessToken, core.EnvdPort)
	mustOK(t, err)
	target.Path += "/files"
	req, _ := http.NewRequest(http.MethodGet, target.String(), nil)
	req.SetBasicAuth("user", "")
	req.Header.Set("X-API-KEY", "must-not-leak")
	res, err := relay.RoundTrip(req)
	mustOK(t, err)
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	mustOK(t, err)
	if res.StatusCode != 200 || string(body) != "guest-data" {
		t.Fatal("gateway data role denied")
	}
	// Use the very same trusted certificate against every management operation.
	for _, op := range []string{"info", "proof", "create", "remove", "import", "policy", "refresh", "capture", "restore", "reconcile", "checkpointPublish", "checkpointInfo", "checkpointRestore", "pause", "hibernate", "resume"} {
		q, _ := http.NewRequest(http.MethodPost, h.server.URL+"/v1/commands", strings.NewReader(`{"format":3,"operation":"`+op+`"}`))
		headers(q, h.cfg.ID, h.agent.Incarnation(), h.cfg.ClusterID, 1)
		result, e := d.transport.RoundTrip(q)
		mustOK(t, e)
		result.Body.Close()
		if result.StatusCode != http.StatusForbidden {
			t.Fatalf("gateway reached management operation %s", op)
		}
	}
	for _, change := range []func(*DataClientConfig){
		func(c *DataClientConfig) { c.ClusterID = "foreign" },
		func(c *DataClientConfig) { c.Incarnation = "foreign" },
		func(c *DataClientConfig) { c.Generation = 2 },
		func(c *DataClientConfig) { c.NodeID = "foreign" },
		func(c *DataClientConfig) { c.TLS = other; c.GatewayIdentity = "other-role" },
	} {
		bad := config
		change(&bad)
		client, e := NewDataClient(bad)
		mustOK(t, e)
		base, tr, e := client.DataTarget(context.Background(), i.ID, i.AccessToken, core.EnvdPort)
		mustOK(t, e)
		base.Path += "/files"
		q, _ := http.NewRequest(http.MethodGet, base.String(), nil)
		q.SetBasicAuth("user", "")
		result, e := tr.RoundTrip(q)
		client.Close()
		if e == nil {
			result.Body.Close()
			if result.StatusCode < 400 {
				t.Fatal("foreign role/owner authorized")
			}
		}
	}
	// An empty allowlist denies a CA-valid gateway even with correct owner.
	revoked := bootstrapIdentity(h.agent.cfg)
	revoked.SchemaVersion, revoked.Revision, revoked.IssuedAt, revoked.SignerKeyID = 1, 1, time.Now().UTC(), "primary"
	revoked.DataGatewayIdentities = nil
	mustOK(t, revoked.Sign(key))
	mustOK(t, h.agent.installIdentity(t.Context(), revoked, true))
	res, err = relay.RoundTrip(req)
	mustOK(t, err)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatal("empty gateway allowlist did not fail closed")
	}
	mustOK(t, h.client.Remove(context.Background(), i.ID))
}

func TestDataClientPinsTLSIdentityAndHostname(t *testing.T) {
	ca := newCA(t)
	node := ca.identity(t, "node-a", "not-localhost.example")
	gateway := ca.identity(t, "gateway")
	tc, err := tlsMaterial(node, "node-a")
	mustOK(t, err)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("invalid TLS reached application") }))
	server.TLS = tc
	server.StartTLS()
	defer server.Close()
	config := DataClientConfig{NodeID: "node-a", NodeIdentity: "node-a", GatewayIdentity: "gateway", ClusterID: "cluster", Incarnation: "inc", Generation: 1, URL: server.URL, TLS: gateway}
	client, err := NewDataClient(config)
	mustOK(t, err)
	defer client.Close()
	target, relay, err := client.DataTarget(context.Background(), "sandbox", strings.Repeat("a", 32), core.EnvdPort)
	mustOK(t, err)
	target.Path += "/files"
	req, _ := http.NewRequest(http.MethodGet, target.String(), nil)
	if response, e := relay.RoundTrip(req); e == nil {
		response.Body.Close()
		t.Fatal("hostname verification bypassed")
	}
	config.GatewayIdentity = "wrong"
	if c, e := NewDataClient(config); e == nil {
		c.Close()
		t.Fatal("local certificate role mismatch accepted")
	}
	config.GatewayIdentity = "gateway"
	config.Generation = 0
	if c, e := NewDataClient(config); e == nil {
		c.Close()
		t.Fatal("unpinned owner accepted")
	}
}

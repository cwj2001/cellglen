package server

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func TestHardwareLabelsDrivePlacementAfterAuthenticatedObservation(t *testing.T) {
	d, nodes := capacityTestRouter(t, 2)
	a, b := nodes[0], nodes[1]
	gateway := &sandboxGateway{router: d, cfg: Config{NodeLabels: map[string]map[string]string{
		a.config.ID: {"zone": "east", hardwareLabelPrefix + "arch": "arm64"},
		b.config.ID: {"zone": "west"},
	}}}
	selector := &LabelSelector{MatchLabels: map[string]string{"zone": "east", hardwareLabelPrefix + "arch": "amd64",
		hardwareLabelPrefix + "cpu-model": "intel-r-xeon-r-8375c", hardwareLabelPrefix + "ram-gib": "7",
		hardwareLabelPrefix + "kernel": "6.14.0-prod", hardwareLabelPrefix + "state-fs": "xfs",
		hardwareLabelPrefix + "kvm": "true", hardwareLabelPrefix + "vhost-vsock": "false"}}
	if err := ValidateLabelSelector(*selector); err != nil {
		t.Fatal(err)
	}
	if _, err := gateway.placementLabels("test", selector, nil, nil, false, nil); !errors.Is(err, ErrNoMatchingLabelNode) {
		t.Fatalf("unobserved node met reserved selector: %v", err)
	}
	capacityObserve(t, d, a, func(info *nodeagent.NodeInfo) {
		info.Heartbeat.Hardware = &core.NodeHardwareFingerprint{Architecture: "amd64", CPUModel: "Intel(R) Xeon(R) 8375C", TotalRAMBytes: 8<<30 - 1, KernelRelease: "6.14.0-prod", StateFilesystem: "xfs", KVMAvailable: true}
	})
	capacityObserve(t, d, b, func(info *nodeagent.NodeInfo) {
		info.Heartbeat.Hardware = &core.NodeHardwareFingerprint{Architecture: "arm64"}
	})
	if scores, err := gateway.placementLabels("test", selector, nil, nil, false, nil); err != nil || len(scores) != 1 || !scores.allows(a) {
		t.Fatalf("verified hardware did not survive label merge: %v (%v)", scores, err)
	}
	spoof := a.heartbeat
	spoof.Incarnation = "different-birth"
	spoof.Hardware = &core.NodeHardwareFingerprint{Architecture: "arm64"}
	if err := d.observe(spoof); err == nil {
		t.Fatal("authenticated transport alone replaced a different incarnation's evidence")
	}
	if _, err := gateway.placementLabels("test", selector, nil, nil, false, nil); err != nil {
		t.Fatalf("rejected heartbeat changed hardware placement: %v", err)
	}
}

func TestRegistryRejectsReservedHardwareLabelWrites(t *testing.T) {
	db := NewInMemoryNodeRegistry()
	row := registryTestNode("node")
	if _, err := db.RegisterNode(t.Context(), row); err != nil {
		t.Fatal(err)
	}
	api, err := NewNodeRegistryAPI(NodeRegistryAPIConfig{Store: db, Authorize: func(*http.Request) bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range []struct{ method, path, body string }{
		{"POST", "/internal/nodes/register", `{"nodeId":"new","identity":"new","address":"https://node.example","incarnation":"boot-1","labels":{"hw.cellglen.io/future-label":"spoof"}}`},
		{"PUT", "/internal/nodes/node/labels", `{"expectedRevision":1,"labels":{"hw.cellglen.io/arch":"amd64"}}`},
	} {
		w := httptest.NewRecorder()
		api.ServeHTTP(w, httptest.NewRequest(request.method, request.path, strings.NewReader(request.body)))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "read-only") {
			t.Fatalf("reserved write accepted by %s: %d %q", request.method, w.Code, w.Body.String())
		}
	}
	nodes, revision, err := db.ListNodes(t.Context())
	if err != nil || len(nodes) != 1 || revision != 1 || nodes[0].Labels["region"] != "north" {
		t.Fatalf("rejected write altered directory: %v %d %v", nodes, revision, err)
	}
}

func TestExactFencedHeartbeatRefusedWithoutCapabilityProbe(t *testing.T) {
	for _, method := range []string{"registry", "static without drain"} {
		t.Run(method, func(t *testing.T) {
			exerciseExactFencedHeartbeat(t, method == "registry")
		})
	}
}

func exerciseExactFencedHeartbeat(t *testing.T, registry bool) {
	t.Helper()
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	app := &Server{sandboxGateway: &sandboxGateway{router: d, cfg: Config{ClusterID: d.cluster, ControllerIdentity: "controller", Nodes: []core.NodeConfig{n.config}, ManagementBodyTimeoutSeconds: 2}}}
	start, ok := d.beginObservation(n)
	if !ok {
		t.Fatal("could not start observation before fencing")
	}
	if registry {
		n.registryFencedAt = time.Now()
	} else {
		app.cfg.NodeFailover = &NodeFailoverConfig{FencedIncarnations: map[string]string{n.config.ID: n.info.Owner.Incarnation}}
		d.nodeFailover = app.cfg.NodeFailover
	}
	if d.recordObservation(n, n.service.(*capacityTestService).info, d.cluster, start) ||
		d.admits(n) || !errors.Is(d.observe(n.heartbeat), errNodeFenced) {
		t.Fatal("fenced owner stayed eligible or renewed its observation")
	}
	n.capabilityObserved = false
	for _, tc := range []struct {
		birth  string
		fenced bool
	}{{n.info.Owner.Incarnation, true}, {"different-birth", false}} {
		h := n.heartbeat
		h.Incarnation = tc.birth
		payload, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", "/internal/nodes/heartbeat", bytes.NewReader(payload))
		cert := &x509.Certificate{Subject: pkix.Name{CommonName: n.config.ID}}
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}
		r.Header.Set(nodeagent.HeaderClusterID, d.cluster)
		r.Header.Set(nodeagent.HeaderNodeID, h.ID)
		r.Header.Set(nodeagent.HeaderIncarnation, tc.birth)
		r.Header.Set(nodeagent.HeaderGeneration, "0")
		w := httptest.NewRecorder()
		app.managementInput(app.heartbeat)(day2Recorder{w}, r)
		var reply nodeagent.HeartbeatFenceResponse
		if w.Code != http.StatusConflict || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.Code != http.StatusConflict {
			t.Fatalf("wrong heartbeat conflict for %q: %d %q", tc.birth, w.Code, w.Body.String())
		}
		if tc.fenced {
			if reply.ErrorCode != nodeagent.ErrorCodeNodeIncarnationFenced || reply.NodeID != h.ID || reply.FencedIncarnation != tc.birth {
				t.Fatalf("fence omitted exact owner: %+v", reply)
			}
		} else if reply.ErrorCode != "conflict" || reply.NodeID != "" || reply.FencedIncarnation != "" {
			t.Fatalf("wrong incarnation received fence authority: %+v", reply)
		}
		if n.service.(*capacityTestService).calls.Load() != 0 {
			t.Fatal("fenced or wrong-incarnation heartbeat performed a capability probe")
		}
	}
}

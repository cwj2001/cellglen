package server

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func TestAdminNodeObservationsReportEffectiveConditionsAndCustody(t *testing.T) {
	now := time.Now()
	router := newExecutionRouter(time.Minute)
	router.byID["node-test"] = &executionNode{
		config: core.NodeConfig{ID: "node-test"},
		info: nodeagent.NodeInfo{
			Owner: core.ExecutionOwner{NodeID: "node-test", Incarnation: "boot-a", Generation: 1}, PolicyVersion: 6,
			MaxInstances: 8, MaxSnapshots: 12,
		},
		heartbeat: core.NodeHeartbeat{Accepting: true},
		seen:      now, registryFencedAt: now, draining: true, policyVersion: 7,
		conditions: []NodeCondition{
			{Type: NodeConditionDiskPressure, Status: ConditionTrue, Reason: "DiskLimitShrank", Message: "path-private", LastTransitionTime: now},
			{Type: NodeConditionHelperDegraded, Status: ConditionTrue, Reason: "privateProbeReason"},
			{Type: NodeConditionTemplateDegraded, Status: ConditionTrue, Reason: nodeagent.TemplateArtifactsInvalid, Message: "path-private"},
		},
	}
	s := &Server{sandboxGateway: &sandboxGateway{cfg: Config{ControllerIdentity: "test-controller"}, router: router}}
	r := httptest.NewRequest(http.MethodGet, "/internal/nodes", nil)
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: s.cfg.ControllerIdentity}}
	r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}
	w := httptest.NewRecorder()
	s.adminNodes(w, r)
	var got []adminNodeObservation
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got) != 1 {
		t.Fatalf("node observation unavailable: status=%d body=%s", w.Code, w.Body)
	}
	n := got[0]
	if !n.LeaseFresh || !n.Fenced || n.FencedIncarnation != "boot-a" || n.Accepting || !n.PendingPolicy || n.PolicyApplied ||
		n.State != core.NodeDraining || len(n.Conditions) != 3 || !n.Conditions[0].LastTransitionTime.Equal(now) ||
		n.Conditions[2].Type != NodeConditionTemplateDegraded || n.Conditions[2].Reason != nodeagent.TemplateArtifactsInvalid ||
		n.AppliedPolicy == nil || n.AppliedPolicy.Revision != 6 || n.AppliedPolicy.MaxInstances != 8 || n.AppliedPolicy.MaxSnapshots != 12 ||
		n.Conditions[0].Status != ConditionTrue || n.Conditions[0].Reason != "DiskLimitShrank" || n.Conditions[1].Type != NodeConditionHelperDegraded {
		t.Fatalf("did not report effective custody and conditions: %s", w.Body)
	}
	for _, private := range []string{"path-private", "privateProbeReason"} {
		if strings.Contains(w.Body.String(), private) {
			t.Fatalf("free-form condition text leaked: %q", private)
		}
	}
}

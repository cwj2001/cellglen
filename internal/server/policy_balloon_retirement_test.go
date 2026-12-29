package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
)

func TestPolicyIngressRejectsRetiredBalloonReportingAndReplaysHistoricalLog(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 1)
	const admin = "/internal/admin/policy"
	const declaration = `{"schemaVersion":1,"clusterId":"controller-test","scope":{"kind":"cluster"},"governance":{"balloonReclaim":%s}}`
	for _, value := range []string{"true", "false", "null", `"false"`} {
		t.Run("ingress "+value, func(t *testing.T) {
			payload := fmt.Sprintf(`{"enableFreePageReporting":%s,"statsPollingIntervalS":3}`, value)
			f.request(f.public, http.MethodPost, admin, fmt.Sprintf(declaration, payload), nil, http.StatusBadRequest)
		})
	}

	checkEffective := func(revision uint64, interval int) {
		t.Helper()
		out := f.request(f.nodeClients[0], http.MethodGet, "/internal/streams/policy?nodeId=node-a", "", nil, http.StatusOK)
		g, ok := out["governance"].(map[string]any)
		if !ok {
			t.Fatalf("missing historical governance declaration: %v", out)
		}
		b, ok := g["balloonReclaim"].(map[string]any)
		if out["revision"] != float64(revision) || !ok || len(b) != 1 || b["statsPollingIntervalS"] != float64(interval) {
			t.Fatalf("effective historical policy did not preserve only the supported settings: %v", out)
		}
	}
	for i, value := range []string{"true", "false"} {
		revision, interval := uint64(i+1), i+3
		// Write the former wire shape through the real journal, bypassing new
		// ingress exactly as when a release starts with retained older rows.
		entry := controlstreams.PolicyLogEntry{PolicyBundle: controlstreams.PolicyBundle{
			SchemaVersion: 1, ClusterID: "controller-test", Revision: revision,
			Scope: controlstreams.PolicyScope{Kind: controlstreams.ScopeCluster}, IssuedAt: time.Unix(int64(revision), 0).UTC(),
			Governance: &controlstreams.GovernancePolicy{BalloonReclaim: json.RawMessage(fmt.Sprintf(`{"enableFreePageReporting":%s,"statsPollingIntervalS":%d}`, value, interval))},
		}}
		if err := f.app.policy.db.AppendPolicy(t.Context(), entry); err != nil {
			t.Fatal(err)
		}
		if err := f.app.syncPolicyStream(t.Context()); err != nil {
			t.Fatal(err)
		}
		checkEffective(revision, interval)
	}
	f.request(f.public, http.MethodPost, admin, fmt.Sprintf(declaration, `{"statsPollingIntervalS":5}`), nil, http.StatusCreated)
	checkEffective(3, 5)
	f.request(f.public, http.MethodPost, admin+"/rollback", `{"targetRevision":1}`, nil, http.StatusCreated)
	checkEffective(4, 3)
}

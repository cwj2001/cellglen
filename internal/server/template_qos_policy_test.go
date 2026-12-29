package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/qos"
	"github.com/cwj2001/cellglen/internal/testpg"
)

// Fill the binding list to an exact command size, including JSON punctuation.
func sizePolicyBindings(t *testing.T, p controlstreams.PolicyBundle, target int) {
	t.Helper()
	base, err := nodeagent.StreamPolicyRPCSize(p)
	if err != nil {
		t.Fatal(err)
	}
	row := controlstreams.StorageBindingMetadata{ID: "binding-00000", Label: strings.Repeat("a", 128)}
	encoded, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	width := len(encoded) + 1
	count := (target-base+1)/width + 1
	bindings := make([]controlstreams.StorageBindingMetadata, count)
	for i := range bindings {
		bindings[i] = controlstreams.StorageBindingMetadata{ID: fmt.Sprintf("binding-%05d", i), Label: row.Label}
	}
	excess := base + count*width - 1 - target
	bindings[0].Label = row.Label[:128-min(excess, 127)]
	bindings[1].Label = row.Label[:128-max(excess-127, 0)]
	p.DataPlane.StorageBindings = bindings
	if size, err := nodeagent.StreamPolicyRPCSize(p); err != nil || size != target {
		t.Fatalf("invalid size fixture: %d, want %d (%v)", size, target, err)
	}
}

func TestTemplateQoSMergedRPCSizeRejectsBeforeAdmissionOrAppend(t *testing.T) {
	cfg := Config{ClusterID: "test", DataDir: t.TempDir(), DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 100}
	if err := os.Chmod(cfg.DataDir, 0700); err != nil {
		t.Fatal(err)
	}
	policy, err := openClusterPolicy(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { policy.Close() })
	router := newExecutionRouter(time.Minute)
	for _, id := range []string{"worker", "other"} {
		router.byID[id] = &executionNode{config: core.NodeConfig{ID: id}}
	}
	s := &Server{sandboxGateway: &sandboxGateway{cfg: cfg, router: router}, policy: policy}
	setPolicyWorkerLabels(s, false)
	if err := s.initPolicyStream(t.Context()); err != nil {
		t.Fatal(err)
	}
	canary := controlstreams.PolicyBundle{SchemaVersion: 1, ClusterID: cfg.ClusterID,
		Scope:     controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{"zone": "west"}},
		DataPlane: &controlstreams.DataPlanePolicy{StorageBindings: []controlstreams.StorageBindingMetadata{}},
	}
	node := controlstreams.PolicyBundle{SchemaVersion: 1, ClusterID: cfg.ClusterID,
		Scope: controlstreams.PolicyScope{Kind: controlstreams.ScopeNode, NodeID: "worker"},
		Governance: &controlstreams.GovernancePolicy{DefaultTimeoutSeconds: new(25), TemplateQoS: []controlstreams.TemplateQoSPolicy{{
			TemplateID: "foo-dir", QoS: qos.WorkloadQoS{DriveRateLimit: &qos.TokenBucketLimit{OpsPerSec: 50}},
		}}},
	}
	// Size the two independently valid declarations so only the merged
	// command (not its embedded bundle) crosses the RPC body ceiling. The
	// envelope leaves room to tolerate live timestamps omitting nanos.
	merged := node
	merged.Revision, merged.IssuedAt, merged.DataPlane = 2, time.Unix(1, 123456789).UTC(), canary.DataPlane
	sizePolicyBindings(t, merged, controlstreams.MaxBytes+16)

	publish := func(p controlstreams.PolicyBundle, want uint64) {
		t.Helper()
		rev, _, err := s.commitPolicy(t.Context(), p)
		if rev != want || err != nil {
			t.Fatalf("publish %s: revision=%d, want %d, err=%v", p.Scope.Kind, rev, want, err)
		}
	}
	publish(canary, 1)
	if rev, _, err := s.commitPolicy(t.Context(), node); rev != 0 || !errors.Is(err, errInvalidBundle) {
		t.Fatalf("oversize merged RPC: revision=%d, err=%v", rev, err)
	}
	if s.policyStream.current.Load().revision != 1 || router.scope(router.byID["worker"]) != nil {
		t.Fatal("rejected publication installed policy or scoped admission")
	}
	if err := policy.db.VisitPolicies(t.Context(), cfg.ClusterID, 1, func(entry controlstreams.PolicyLogEntry) error {
		t.Errorf("rejected publication advanced durable history: revision=%d", entry.Revision)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// A less restrictive declaration still includes QoS, but removing the
	// scoped timeout member makes its merged command fit even with nanos.
	node.Governance.DefaultTimeoutSeconds = nil
	publish(node, 2)
	snapshot := s.policyStream.current.Load()
	if got := s.effectivePolicy(snapshot, "other").Governance; got != nil {
		t.Fatalf("nonmatching node unexpectedly inherited governance: %+v", got)
	}
	if got := s.effectivePolicy(snapshot, "worker").Governance.TemplateQoS; len(got) != 1 || got[0].TemplateID != "foo-dir" {
		t.Fatalf("controller-side stripping changed delivered node policy: %+v", got)
	}
}

func TestTemplateQoSUnmatchedCanaryReservesLongestNodeID(t *testing.T) {
	s := &Server{sandboxGateway: &sandboxGateway{cfg: Config{ClusterID: "test"}, router: newExecutionRouter(time.Minute)}}
	canary := controlstreams.PolicyBundle{SchemaVersion: 1, ClusterID: "test", Revision: 1, IssuedAt: time.Unix(1, 0).UTC(),
		Scope:     controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{"zone": "west"}},
		DataPlane: &controlstreams.DataPlanePolicy{StorageBindings: []controlstreams.StorageBindingMetadata{}},
	}
	heads := controlstreams.Heads{}
	heads.Put(canary)
	snap := s.newPolicySnapshot(heads, canary)
	longest := s.policyView(snap, strings.Repeat("x", 101), canary.Scope.Selector)
	sizePolicyBindings(t, longest, controlstreams.MaxBytes+1)
	canary.DataPlane = longest.DataPlane
	heads.Put(canary)
	if _, err := s.validatePolicySnapshot(snap); !errors.Is(err, errInvalidBundle) {
		t.Fatalf("accepted a canary one byte over the largest node envelope: %v", err)
	}
	canary.DataPlane.StorageBindings[2].Label = canary.DataPlane.StorageBindings[2].Label[1:]
	if _, err := s.validatePolicySnapshot(snap); err != nil {
		t.Fatalf("exactly fitting command refused: %v", err)
	}
}

func TestTemplateQoSCanaryReplacementsSurvivePostgresReplay(t *testing.T) {
	pg := testpg.New(t)
	cfg := Config{ClusterID: "test", DataDir: pg.DataDir, PostgresDSNFile: pg.DSNFile, PostgresSchema: pg.Schema,
		DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 100}
	db, err := openClusterPolicy(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	start := func() *Server {
		t.Helper()
		s := &Server{sandboxGateway: &sandboxGateway{cfg: cfg, router: newExecutionRouter(time.Minute)}, policy: db}
		if err := s.initPolicyStream(t.Context()); err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := start()
	labels := map[string]string{}
	for i := range 7 {
		key := fmt.Sprintf("track%d", i)
		labels[key] = "yes"
		p := controlstreams.PolicyBundle{SchemaVersion: 1, ClusterID: cfg.ClusterID,
			Scope:     controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{key: "yes"}},
			DataPlane: &controlstreams.DataPlanePolicy{StorageBindings: []controlstreams.StorageBindingMetadata{}},
		}
		sizePolicyBindings(t, p, 400<<10)
		p.DataPlane.StorageBindings[0].Label = key
		if _, _, err := s.commitPolicy(t.Context(), p); err != nil {
			t.Fatalf("replacement %d: %v", i+1, err)
		}
	}
	for _, server := range []*Server{s, start()} {
		p := server.policyView(server.policyStream.current.Load(), "worker", labels)
		if p.Revision != 7 || p.DataPlane == nil || len(p.DataPlane.StorageBindings) == 0 || p.DataPlane.StorageBindings[0].Label != "track6" {
			t.Fatal("latest matching list did not survive publication and replay")
		}
	}
}

func TestTemplateQoSCompatibleCanaryDeliveryAndReplay(t *testing.T) {
	// Each declaration is deliverable alone. No node matches both at
	// publication; a relabel or a replica's label view can change that.
	a := controlstreams.PolicyBundle{SchemaVersion: 1, ClusterID: "test", Revision: 1, IssuedAt: time.Unix(1, 0).UTC(),
		Scope:     controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{"zone": "west"}},
		DataPlane: &controlstreams.DataPlanePolicy{StorageBindings: make([]controlstreams.StorageBindingMetadata, 1580)},
	}
	for i := range a.DataPlane.StorageBindings {
		a.DataPlane.StorageBindings[i] = controlstreams.StorageBindingMetadata{ID: fmt.Sprintf("b%d", i), Label: strings.Repeat("<", 128)}
	}
	b := controlstreams.PolicyBundle{SchemaVersion: 1, ClusterID: "test", Revision: 2, IssuedAt: time.Unix(2, 0).UTC(),
		Scope:      controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{"track": "beta"}},
		Governance: &controlstreams.GovernancePolicy{TemplateQoS: make([]controlstreams.TemplateQoSPolicy, 4096)},
	}
	limit := &qos.TokenBucketLimit{BytesPerSec: 10 << 20, BurstBytes: 4096, OpsPerSec: 100, OpsBurst: 10}
	for i := range b.Governance.TemplateQoS {
		b.Governance.TemplateQoS[i] = controlstreams.TemplateQoSPolicy{TemplateID: fmt.Sprintf("foo-%d", i),
			QoS: qos.WorkloadQoS{DriveRateLimit: limit, NetworkRateLimit: &qos.NetworkRateLimitConfig{RX: limit, TX: limit}}}
	}
	// Beta can match either ~1.2 MiB declaration, but never both zones.
	beta := controlstreams.PolicyBundle{SchemaVersion: 1, ClusterID: "test", Scope: b.Scope,
		Governance: &controlstreams.GovernancePolicy{MaxAsyncQueued: new(10)}}
	east := b
	east.Scope.Selector = map[string]string{"zone": "east"}
	router := newExecutionRouter(time.Minute)
	updates := make(chan uint64, 1)
	router.byID["worker"] = &executionNode{config: core.NodeConfig{ID: "worker", Address: "https://worker.example.test"}, service: policyPushRecorder{updates: updates}}
	s := &Server{sandboxGateway: &sandboxGateway{cfg: Config{ClusterID: "test", DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 100}, router: router}}
	setPolicyWorkerLabels(s, false)
	for _, extra := range []int{0, 6} {
		heads := controlstreams.Heads{}
		heads.Put(a)
		for i := range extra {
			heads.Put(controlstreams.PolicyBundle{SchemaVersion: 1, ClusterID: "test", Revision: uint64(i + 3),
				Scope: controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{"zone": fmt.Sprint(i)}}})
		}
		heads.Put(beta)
		if _, err := s.validatePolicySnapshot(s.newPolicySnapshot(heads.With(east), b)); err != nil {
			t.Fatalf("incompatible selectors were added together: %v", err)
		}
		if _, err := s.validatePolicySnapshot(s.newPolicySnapshot(heads.With(b), b)); !errors.Is(err, errInvalidBundle) {
			t.Fatalf("ignored a possible overlap with %d other canaries: %v", extra, err)
		}
	}
	// All seven selectors can match. The smaller, newer replacements must
	// not hide the combination of the largest bindings and template limits.
	overlap := controlstreams.Heads{}
	overlap.Put(a)
	overlap.Put(b)
	for i := range 5 {
		overlap.Put(controlstreams.PolicyBundle{SchemaVersion: 1, ClusterID: "test", Revision: uint64(i + 3),
			Scope:     controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{fmt.Sprintf("track%d", i): "yes"}},
			DataPlane: &controlstreams.DataPlanePolicy{StorageBindings: []controlstreams.StorageBindingMetadata{}},
		})
	}
	if _, err := s.validatePolicySnapshot(s.newPolicySnapshot(overlap, controlstreams.PolicyBundle{Revision: 7})); !errors.Is(err, errInvalidBundle) {
		t.Fatalf("accepted oversized bindings + templateQoS across seven compatible canaries: %v", err)
	}
	t.Run("Postgres", func(t *testing.T) {
		pg := testpg.New(t)
		s.cfg.DataDir, s.cfg.PostgresDSNFile, s.cfg.PostgresSchema = pg.DataDir, pg.DSNFile, pg.Schema
		var err error
		s.policy, err = openClusterPolicy(t.Context(), s.cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer s.policy.Close()
		if err := s.initPolicyStream(t.Context()); err != nil {
			t.Fatal(err)
		}
		// Publish seven canaries and cold-replay them from PostgreSQL.
		for _, zone := range []string{"north", "south", "central", "coastal"} {
			other := beta
			other.Scope.Selector = map[string]string{"zone": zone}
			if _, _, err := s.commitPolicy(t.Context(), other); err != nil {
				t.Fatal(err)
			}
		}
		for _, p := range []controlstreams.PolicyBundle{beta, a, east} {
			if _, _, err := s.commitPolicy(t.Context(), p); err != nil {
				t.Fatalf("refused disjoint canaries: %v", err)
			}
		}
		replica := &Server{sandboxGateway: &sandboxGateway{cfg: s.cfg, router: newExecutionRouter(time.Minute)}, policy: s.policy}
		if err := replica.initPolicyStream(t.Context()); err != nil {
			t.Fatalf("replay refused disjoint canaries: %v", err)
		}
		for _, app := range []*Server{s, replica} {
			for _, zone := range []string{"west", "east"} {
				p := app.policyView(app.policyStream.current.Load(), "worker", map[string]string{"zone": zone, "track": "beta"})
				if p.Revision != 7 || p.Governance == nil || p.Governance.MaxAsyncQueued == nil ||
					(p.DataPlane != nil) != (zone == "west") || (len(p.Governance.TemplateQoS) != 0) != (zone == "east") {
					t.Fatalf("incorrect effective policy for beta/%s at revision %d", zone, p.Revision)
				}
			}
		}
		old := s.policyStream.current.Load()
		if _, _, err := s.commitPolicy(t.Context(), b); !errors.Is(err, errInvalidBundle) {
			t.Fatalf("accepted unsafe overlap: %v", err)
		}
		// Simulate an older writer that only checked its current nodes.
		unsafe := b
		unsafe.Revision = old.revision + 1
		if err := s.policy.db.AppendPolicy(t.Context(), controlstreams.PolicyLogEntry{PolicyBundle: unsafe}); err != nil {
			t.Fatal(err)
		}
		setPolicyWorkerLabels(s, true)
		if err := s.syncPolicyStream(t.Context()); !errors.Is(err, errInvalidBundle) || s.policyStream.current.Load() != old {
			t.Fatalf("unsafe replay replaced the last good generation: %v", err)
		}
	})
	// Even a pre-existing oversized generation must not leave by push or poll.
	setPolicyWorkerLabels(s, true)
	heads := controlstreams.Heads{}
	heads.Put(a)
	heads.Put(b)
	s.policyStream.current.Store(s.newPolicySnapshot(heads, b))
	s.pushPolicies(t.Context())
	if status, body := readPolicyForPeer(t, s, "worker", "worker", 0); len(updates) != 0 || status != http.StatusServiceUnavailable || len(body) > 1024 {
		t.Fatalf("oversized policy escaped: pushes=%d poll=%d bytes=%d", len(updates), status, len(body))
	}
}

func TestTemplateQoSCanaryBoundsPrunesNodeOverridesAndCatchesReenlarge(t *testing.T) {
	// 20 compatible canaries with large templateQoS + a node head with large
	// storageBindings and explicit templateQoS: [] must validate cleanly without
	// exponential exploration.
	largeBindings := make([]controlstreams.StorageBindingMetadata, 12000)
	for i := range largeBindings {
		largeBindings[i] = controlstreams.StorageBindingMetadata{ID: fmt.Sprintf("binding-%05d", i), Label: strings.Repeat("b", 64)}
	}
	largeQoS := make([]controlstreams.TemplateQoSPolicy, 4096)
	for i := range largeQoS {
		largeQoS[i] = controlstreams.TemplateQoSPolicy{
			TemplateID: fmt.Sprintf("tpl-prune-%04d", i),
			QoS: qos.WorkloadQoS{
				DriveRateLimit: &qos.TokenBucketLimit{BytesPerSec: 1 << 20, BurstBytes: 1 << 20, OpsPerSec: 100, OpsBurst: 100},
				NetworkRateLimit: &qos.NetworkRateLimitConfig{
					RX: &qos.TokenBucketLimit{BytesPerSec: 1 << 20, BurstBytes: 1 << 20},
					TX: &qos.TokenBucketLimit{BytesPerSec: 1 << 20, BurstBytes: 1 << 20},
				},
			},
		}
	}
	router := newExecutionRouter(time.Minute)
	router.byID["worker"] = &executionNode{config: core.NodeConfig{ID: "worker", Address: "https://worker.example.test"}}
	s := &Server{sandboxGateway: &sandboxGateway{cfg: Config{ClusterID: "test", DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 100}, router: router}}

	heads := controlstreams.Heads{}
	for i := range 20 {
		heads.Put(controlstreams.PolicyBundle{
			SchemaVersion: 1, ClusterID: "test", Revision: uint64(i + 1),
			Scope:      controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{fmt.Sprintf("k%d", i): "v"}},
			Governance: &controlstreams.GovernancePolicy{TemplateQoS: largeQoS},
		})
	}
	nodeHead := controlstreams.PolicyBundle{
		SchemaVersion: 1, ClusterID: "test", Revision: 21,
		Scope:      controlstreams.PolicyScope{Kind: controlstreams.ScopeNode, NodeID: "worker"},
		DataPlane:  &controlstreams.DataPlanePolicy{StorageBindings: largeBindings},
		Governance: &controlstreams.GovernancePolicy{TemplateQoS: []controlstreams.TemplateQoSPolicy{}},
	}
	heads.Put(nodeHead)
	started := time.Now()
	if _, err := s.validatePolicySnapshot(s.newPolicySnapshot(heads, nodeHead)); err != nil {
		t.Fatalf("node-overridden canary policies rejected: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 30*time.Second {
		t.Fatalf("node-overridden canary validation stalled: %s", elapsed)
	}

	// Clearing a large inherited field while enlarging another must still allow
	// a higher-precedence compatible canary to re-enlarge the cleared field and
	// be caught as oversized.
	reenlarge := controlstreams.Heads{}
	reenlarge.Put(controlstreams.PolicyBundle{
		SchemaVersion: 1, ClusterID: "test", Revision: 1,
		Scope:     controlstreams.PolicyScope{Kind: controlstreams.ScopeCluster},
		DataPlane: &controlstreams.DataPlanePolicy{StorageBindings: largeBindings},
	})
	reenlarge.Put(controlstreams.PolicyBundle{
		SchemaVersion: 1, ClusterID: "test", Revision: 2,
		Scope:      controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{"a": "1"}},
		DataPlane:  &controlstreams.DataPlanePolicy{StorageBindings: []controlstreams.StorageBindingMetadata{}},
		Governance: &controlstreams.GovernancePolicy{TemplateQoS: largeQoS},
	})
	reenlarge.Put(controlstreams.PolicyBundle{
		SchemaVersion: 1, ClusterID: "test", Revision: 3,
		Scope:     controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{"z": "1"}},
		DataPlane: &controlstreams.DataPlanePolicy{StorageBindings: largeBindings},
	})
	for i := range 5 {
		reenlarge.Put(controlstreams.PolicyBundle{
			SchemaVersion: 1, ClusterID: "test", Revision: uint64(i + 4),
			Scope: controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{fmt.Sprintf("extra%d", i): "1"}},
		})
	}
	if _, err := s.validatePolicySnapshot(s.newPolicySnapshot(reenlarge, controlstreams.PolicyBundle{Revision: 8})); !errors.Is(err, errInvalidBundle) {
		t.Fatalf("missed oversized combination after clear-and-reenlarge: %v", err)
	}

	// 20 older canaries under env=prod masked by a newer env=prod clear canary
	// must also prune without exponential exploration.
	canaryMasked := controlstreams.Heads{}
	canaryMasked.Put(controlstreams.PolicyBundle{
		SchemaVersion: 1, ClusterID: "test", Revision: 1,
		Scope:     controlstreams.PolicyScope{Kind: controlstreams.ScopeCluster},
		DataPlane: &controlstreams.DataPlanePolicy{StorageBindings: largeBindings},
	})
	for i := range 20 {
		canaryMasked.Put(controlstreams.PolicyBundle{
			SchemaVersion: 1, ClusterID: "test", Revision: uint64(i + 2),
			Scope:      controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{"env": "prod", fmt.Sprintf("k%d", i): "v"}},
			Governance: &controlstreams.GovernancePolicy{TemplateQoS: largeQoS},
		})
	}
	clearCanary := controlstreams.PolicyBundle{
		SchemaVersion: 1, ClusterID: "test", Revision: 22,
		Scope:      controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{"env": "prod"}},
		Governance: &controlstreams.GovernancePolicy{TemplateQoS: []controlstreams.TemplateQoSPolicy{}},
	}
	canaryMasked.Put(clearCanary)
	started = time.Now()
	if _, err := s.validatePolicySnapshot(s.newPolicySnapshot(canaryMasked, clearCanary)); err != nil {
		t.Fatalf("higher-revision canary clear rejected: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 30*time.Second {
		t.Fatalf("higher-revision canary clear stalled: %s", elapsed)
	}

	// An explicit empty governance: {} section adds wrapper bytes and must not
	// escape size validation when the base command is just under 2 MiB.
	allBindings := make([]controlstreams.StorageBindingMetadata, 16000)
	for i := range allBindings {
		allBindings[i] = controlstreams.StorageBindingMetadata{ID: fmt.Sprintf("b%05d", i), Label: strings.Repeat("x", 120)}
	}
	baseFor := func(items []controlstreams.StorageBindingMetadata) controlstreams.PolicyBundle {
		return controlstreams.PolicyBundle{
			SchemaVersion: 1, ClusterID: "test", Revision: 8,
			Scope:     controlstreams.PolicyScope{Kind: controlstreams.ScopeNode, NodeID: "worker"},
			DataPlane: &controlstreams.DataPlanePolicy{StorageBindings: items},
		}
	}
	lo, hi := 1, len(allBindings)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if nodeagent.ValidateStreamPolicyRPCSize(baseFor(allBindings[:mid])) == nil {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	nearLimit := append([]controlstreams.StorageBindingMetadata(nil), allBindings[:lo+1]...)
	// Binary-search the last label length so base fits within <=10 bytes of 2 MiB.
	lLo, lHi := 0, 120
	for lLo < lHi {
		mid := (lLo + lHi + 1) / 2
		nearLimit[len(nearLimit)-1].Label = strings.Repeat("x", mid)
		if nodeagent.ValidateStreamPolicyRPCSize(baseFor(nearLimit)) == nil {
			lLo = mid
		} else {
			lHi = mid - 1
		}
	}
	nearLimit[len(nearLimit)-1].Label = strings.Repeat("x", lLo)
	base := baseFor(nearLimit)
	withEmptyGov := base
	withEmptyGov.Governance = &controlstreams.GovernancePolicy{}
	if nodeagent.ValidateStreamPolicyRPCSize(base) != nil || nodeagent.ValidateStreamPolicyRPCSize(withEmptyGov) == nil {
		t.Fatalf("failed to construct near-2MiB boundary fixture")
	}
	emptySecHeads := controlstreams.Heads{}
	nodeNear := controlstreams.PolicyBundle{
		SchemaVersion: 1, ClusterID: "test", Revision: 1,
		Scope:     controlstreams.PolicyScope{Kind: controlstreams.ScopeNode, NodeID: "worker"},
		DataPlane: &controlstreams.DataPlanePolicy{StorageBindings: nearLimit},
	}
	emptySecHeads.Put(nodeNear)
	for i := range 6 {
		emptySecHeads.Put(controlstreams.PolicyBundle{
			SchemaVersion: 1, ClusterID: "test", Revision: uint64(i + 2),
			Scope: controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{fmt.Sprintf("noop%d", i): "1"}},
		})
	}
	emptyGovCanary := controlstreams.PolicyBundle{
		SchemaVersion: 1, ClusterID: "test", Revision: 8,
		Scope:      controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{"emptygov": "1"}},
		Governance: &controlstreams.GovernancePolicy{},
	}
	emptySecHeads.Put(emptyGovCanary)
	if _, err := s.validatePolicySnapshot(s.newPolicySnapshot(emptySecHeads, emptyGovCanary)); !errors.Is(err, errInvalidBundle) {
		t.Fatalf("empty governance: {} wrapper escaped size check: %v", err)
	}

	// 20 correlated-replacement canaries in increasing revision order (19 shrink
	// bindings while growing QoS, final clears bindings with full QoS) must
	// explore highest revision first so newer replacements mask older ones in O(N).
	correlated := controlstreams.Heads{}
	for i := range 19 {
		correlated.Put(controlstreams.PolicyBundle{
			SchemaVersion: 1, ClusterID: "test", Revision: uint64(i + 1),
			Scope:      controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{fmt.Sprintf("c%d", i): "1"}},
			DataPlane:  &controlstreams.DataPlanePolicy{StorageBindings: largeBindings[:12000-5*i]},
			Governance: &controlstreams.GovernancePolicy{TemplateQoS: largeQoS[:i+1]},
		})
	}
	finalCorr := controlstreams.PolicyBundle{
		SchemaVersion: 1, ClusterID: "test", Revision: 20,
		Scope:      controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{"c19": "1"}},
		DataPlane:  &controlstreams.DataPlanePolicy{StorageBindings: []controlstreams.StorageBindingMetadata{}},
		Governance: &controlstreams.GovernancePolicy{TemplateQoS: largeQoS},
	}
	correlated.Put(finalCorr)
	started = time.Now()
	if _, err := s.validatePolicySnapshot(s.newPolicySnapshot(correlated, finalCorr)); err != nil {
		t.Fatalf("correlated replacement canaries rejected: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 30*time.Second {
		t.Fatalf("correlated replacement canary validation stalled: %s", elapsed)
	}

	// Mutually exclusive large zone declarations plus 42 newer small canaries
	// across 7 independent selector keys x 6 values must partition on the
	// conflicting zone winners in 2 steps instead of exploring 7^7 combinations.
	disjointMany := controlstreams.Heads{}
	disjointMany.Put(controlstreams.PolicyBundle{
		SchemaVersion: 1, ClusterID: "test", Revision: 1,
		Scope:     controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{"zone": "west"}},
		DataPlane: &controlstreams.DataPlanePolicy{StorageBindings: largeBindings},
	})
	disjointMany.Put(controlstreams.PolicyBundle{
		SchemaVersion: 1, ClusterID: "test", Revision: 2,
		Scope:      controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{"zone": "east"}},
		Governance: &controlstreams.GovernancePolicy{TemplateQoS: largeQoS},
	})
	rev := uint64(3)
	var lastSmall controlstreams.PolicyBundle
	for keyIdx := range 7 {
		for valIdx := range 6 {
			p := controlstreams.PolicyBundle{
				SchemaVersion: 1, ClusterID: "test", Revision: rev,
				Scope: controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{fmt.Sprintf("dim%d", keyIdx): fmt.Sprintf("v%d", valIdx)}},
			}
			v := valIdx + 1
			switch keyIdx {
			case 0:
				p.Governance = &controlstreams.GovernancePolicy{MaxInstances: &v}
			case 1:
				p.Governance = &controlstreams.GovernancePolicy{MaxAsyncQueued: &v}
			case 2:
				p.Governance = &controlstreams.GovernancePolicy{MaxConcurrentCreates: &v}
			case 3:
				p.Governance = &controlstreams.GovernancePolicy{DefaultTimeoutSeconds: &v}
			case 4:
				p.Governance = &controlstreams.GovernancePolicy{MaxTimeoutSeconds: &v}
			case 5:
				p.Governance = &controlstreams.GovernancePolicy{MaxConcurrentGuestRequests: &v}
			case 6:
				p.Governance = &controlstreams.GovernancePolicy{AutoPauseRetentionSeconds: &v}
			}
			disjointMany.Put(p)
			lastSmall = p
			rev++
		}
	}
	started = time.Now()
	if _, err := s.validatePolicySnapshot(s.newPolicySnapshot(disjointMany, lastSmall)); err != nil {
		t.Fatalf("disjoint large zones with 42 newer small canaries rejected: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Fatalf("disjoint large zones with 42 newer small canaries stalled: %s", elapsed)
	}

	// Same 42 newer scalar canaries, but with compatible large declarations where
	// the newer one (track=beta) clears bindings alongside largeQoS. The pivot
	// must select the masking/unrealized large contributor, not unrelated scalars.
	compatClearMany := controlstreams.Heads{}
	for _, p := range disjointMany {
		if p.Scope.Selector["zone"] == "east" {
			p.Scope.Selector = map[string]string{"track": "beta"}
			p.DataPlane = &controlstreams.DataPlanePolicy{StorageBindings: []controlstreams.StorageBindingMetadata{}}
		}
		compatClearMany.Put(p)
	}
	started = time.Now()
	if _, err := s.validatePolicySnapshot(s.newPolicySnapshot(compatClearMany, lastSmall)); err != nil {
		t.Fatalf("compatible clearing canary with 42 newer small canaries rejected: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Fatalf("compatible clearing canary with 42 newer small canaries stalled: %s", elapsed)
	}

	// Near-limit node-specific policy ("worker") + 42 scalar canaries that fit
	// under the actual node scope (even though a 101-char scope would exceed
	// 2 MiB) must use the actual node scope in upper-bound checks and finish
	// immediately instead of branching across 6^7 scalar combinations.
	nearNodeHeads := controlstreams.Heads{}
	for _, p := range disjointMany {
		if p.Scope.Selector["zone"] != "" {
			continue
		}
		nearNodeHeads.Put(p)
	}
	// Size worker bindings so worker + all 7 scalar governance fields fits
	// within ~16 bytes of 2 MiB (so 101-char largestPolicyScope would overflow).
	allScalarsGov := &controlstreams.GovernancePolicy{
		MaxInstances: new(6), MaxAsyncQueued: new(6), MaxConcurrentCreates: new(6),
		DefaultTimeoutSeconds: new(6), MaxTimeoutSeconds: new(6),
		MaxConcurrentGuestRequests: new(6), AutoPauseRetentionSeconds: new(6),
	}
	workerScalarFor := func(items []controlstreams.StorageBindingMetadata) controlstreams.PolicyBundle {
		return controlstreams.PolicyBundle{
			SchemaVersion: 1, ClusterID: "test", Revision: rev,
			Scope:      controlstreams.PolicyScope{Kind: controlstreams.ScopeNode, NodeID: "worker"},
			DataPlane:  &controlstreams.DataPlanePolicy{StorageBindings: items},
			Governance: allScalarsGov,
		}
	}
	wLo, wHi := 1, len(allBindings)
	for wLo < wHi {
		mid := (wLo + wHi + 1) / 2
		if nodeagent.ValidateStreamPolicyRPCSize(workerScalarFor(allBindings[:mid])) == nil {
			wLo = mid
		} else {
			wHi = mid - 1
		}
	}
	workerNear := append([]controlstreams.StorageBindingMetadata(nil), allBindings[:wLo]...)
	nearNodeHead := controlstreams.PolicyBundle{
		SchemaVersion: 1, ClusterID: "test", Revision: rev,
		Scope:     controlstreams.PolicyScope{Kind: controlstreams.ScopeNode, NodeID: "worker"},
		DataPlane: &controlstreams.DataPlanePolicy{StorageBindings: workerNear},
	}
	nearNodeHeads.Put(nearNodeHead)
	started = time.Now()
	if _, err := s.validatePolicySnapshot(s.newPolicySnapshot(nearNodeHeads, nearNodeHead)); err != nil {
		t.Fatalf("near-limit node-specific policy with 42 scalar canaries rejected: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Fatalf("near-limit node-specific policy with 42 scalar canaries stalled: %s", elapsed)
	}

	// Compatible large clearing declarations plus 42 conflicting scalar canaries
	// (6 older dim0..dim5=other on AutoPauseRetentionSeconds + 6 newer groups of
	// dim0..dim5=v0..v5 on distinct scalar fields) must narrow to the overflowing
	// large core instead of branching on the unrelated scalar conflicts.
	scalarConflict := controlstreams.Heads{}
	scalarConflict.Put(controlstreams.PolicyBundle{
		SchemaVersion: 1, ClusterID: "test", Revision: 1,
		Scope:     controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{"zone": "west"}},
		DataPlane: &controlstreams.DataPlanePolicy{StorageBindings: largeBindings},
	})
	scalarConflict.Put(controlstreams.PolicyBundle{
		SchemaVersion: 1, ClusterID: "test", Revision: 2,
		Scope:      controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{"track": "beta"}},
		DataPlane:  &controlstreams.DataPlanePolicy{StorageBindings: []controlstreams.StorageBindingMetadata{}},
		Governance: &controlstreams.GovernancePolicy{TemplateQoS: largeQoS},
	})
	scRev := uint64(3)
	for keyIdx := range 6 {
		v := 100 + keyIdx
		scalarConflict.Put(controlstreams.PolicyBundle{
			SchemaVersion: 1, ClusterID: "test", Revision: scRev,
			Scope:      controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{fmt.Sprintf("dim%d", keyIdx): "other"}},
			Governance: &controlstreams.GovernancePolicy{AutoPauseRetentionSeconds: &v},
		})
		scRev++
	}
	var lastSC controlstreams.PolicyBundle
	for keyIdx := range 6 {
		for valIdx := range 6 {
			v := valIdx + 1
			p := controlstreams.PolicyBundle{
				SchemaVersion: 1, ClusterID: "test", Revision: scRev,
				Scope: controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{fmt.Sprintf("dim%d", keyIdx): fmt.Sprintf("v%d", valIdx)}},
			}
			switch keyIdx {
			case 0:
				p.Governance = &controlstreams.GovernancePolicy{MaxInstances: &v}
			case 1:
				p.Governance = &controlstreams.GovernancePolicy{MaxAsyncQueued: &v}
			case 2:
				p.Governance = &controlstreams.GovernancePolicy{MaxConcurrentCreates: &v}
			case 3:
				p.Governance = &controlstreams.GovernancePolicy{DefaultTimeoutSeconds: &v}
			case 4:
				p.Governance = &controlstreams.GovernancePolicy{MaxTimeoutSeconds: &v}
			case 5:
				p.Governance = &controlstreams.GovernancePolicy{MaxConcurrentGuestRequests: &v}
			}
			scalarConflict.Put(p)
			lastSC = p
			scRev++
		}
	}
	started = time.Now()
	if _, err := s.validatePolicySnapshot(s.newPolicySnapshot(scalarConflict, lastSC)); err != nil {
		t.Fatalf("compatible large core with conflicting scalar canaries rejected: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Fatalf("compatible large core with conflicting scalar canaries stalled: %s", elapsed)
	}

	// Scalar conflicts themselves forming the exact 1-byte overflow core: 42
	// conflicting scalar canaries + worker bindings sized so all 7 scalars
	// exceed MaxBytes by 1 byte, while every realizable policy drops >=1 scalar
	// and fits. Must resolve via cross-field conflict pivot & additive sizing
	// in milliseconds instead of 6^6 combinations.
	scalarCore := controlstreams.Heads{}
	for _, p := range scalarConflict {
		if p.Scope.Selector["zone"] != "" || p.Scope.Selector["track"] != "" {
			continue
		}
		scalarCore.Put(p)
	}
	allSevenScalars := &controlstreams.GovernancePolicy{
		MaxInstances: new(6), MaxAsyncQueued: new(6), MaxConcurrentCreates: new(6),
		DefaultTimeoutSeconds: new(6), MaxTimeoutSeconds: new(6),
		MaxConcurrentGuestRequests: new(6), AutoPauseRetentionSeconds: new(105),
	}
	sixScalars := &controlstreams.GovernancePolicy{
		MaxInstances: new(6), MaxAsyncQueued: new(6), MaxConcurrentCreates: new(6),
		DefaultTimeoutSeconds: new(6), MaxTimeoutSeconds: new(6),
		MaxConcurrentGuestRequests: new(6),
	}
	scalarWorkerFor := func(items []controlstreams.StorageBindingMetadata, gov *controlstreams.GovernancePolicy) controlstreams.PolicyBundle {
		return controlstreams.PolicyBundle{
			SchemaVersion: 1, ClusterID: "test", Revision: scRev,
			Scope:      controlstreams.PolicyScope{Kind: controlstreams.ScopeNode, NodeID: "worker"},
			DataPlane:  &controlstreams.DataPlanePolicy{StorageBindings: items},
			Governance: gov,
		}
	}
	sLo, sHi := 1, len(allBindings)
	for sLo < sHi {
		mid := (sLo + sHi + 1) / 2
		if nodeagent.ValidateStreamPolicyRPCSize(scalarWorkerFor(allBindings[:mid], allSevenScalars)) == nil {
			sLo = mid
		} else {
			sHi = mid - 1
		}
	}
	scalarWorkerBindings := append([]controlstreams.StorageBindingMetadata(nil), allBindings[:sLo+1]...)
	// Trim last label so 7 scalars overflow by <=5 bytes while 6 scalars fit.
	slLo, slHi := 0, 120
	for slLo < slHi {
		mid := (slLo + slHi + 1) / 2
		scalarWorkerBindings[len(scalarWorkerBindings)-1].Label = strings.Repeat("x", mid)
		if nodeagent.ValidateStreamPolicyRPCSize(scalarWorkerFor(scalarWorkerBindings, allSevenScalars)) == nil {
			slLo = mid
		} else {
			slHi = mid - 1
		}
	}
	scalarWorkerBindings[len(scalarWorkerBindings)-1].Label = strings.Repeat("x", slLo+1)
	if nodeagent.ValidateStreamPolicyRPCSize(scalarWorkerFor(scalarWorkerBindings, allSevenScalars)) == nil ||
		nodeagent.ValidateStreamPolicyRPCSize(scalarWorkerFor(scalarWorkerBindings, sixScalars)) != nil {
		t.Fatalf("failed to construct 7-vs-6 scalar boundary fixture")
	}
	scalarNode := controlstreams.PolicyBundle{
		SchemaVersion: 1, ClusterID: "test", Revision: scRev,
		Scope:     controlstreams.PolicyScope{Kind: controlstreams.ScopeNode, NodeID: "worker"},
		DataPlane: &controlstreams.DataPlanePolicy{StorageBindings: scalarWorkerBindings},
	}
	scalarCore.Put(scalarNode)
	// Also verify exact single-byte parity between additive exactRPCBytes and real RPC sizing.
	checkSample := scalarWorkerFor(scalarWorkerBindings, allSevenScalars)
	sampleSnap := s.newPolicySnapshot(scalarCore, scalarNode)
	sampleBase, err := nodeagent.StreamPolicyRPCSize(s.policyEnvelope(sampleSnap, controlstreams.PolicyBundle{Scope: checkSample.Scope}))
	if err != nil {
		t.Fatal(err)
	}
	sampleFields, err := measurePolicyFields(checkSample)
	if err != nil {
		t.Fatal(err)
	}
	wantBytes, err := nodeagent.StreamPolicyRPCSize(s.policyEnvelope(sampleSnap, checkSample))
	if err != nil {
		t.Fatal(err)
	}
	if gotBytes := sampleFields.exactRPCBytes(sampleBase); gotBytes != wantBytes {
		t.Fatalf("exactRPCBytes=%d, want exact parity %d", gotBytes, wantBytes)
	}
	started = time.Now()
	if _, err := s.validatePolicySnapshot(sampleSnap); err != nil {
		t.Fatalf("42-scalar 1-byte overflow core rejected: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("42-scalar 1-byte overflow core stalled: %s", elapsed)
	}

	// 32 mutually exclusive zone canaries (16 largeBindings + 16 largeQoS) plus
	// 256 node-specific heads with identical small MaxInstances overrides must
	// deduplicate equivalent node override shapes and pass cleanly without
	// exhausting the search budget.
	manyNodes := controlstreams.Heads{}
	mnRev := uint64(1)
	for i := range 16 {
		manyNodes.Put(controlstreams.PolicyBundle{
			SchemaVersion: 1, ClusterID: "test", Revision: mnRev,
			Scope:     controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{"zone": fmt.Sprintf("west-%02d", i)}},
			DataPlane: &controlstreams.DataPlanePolicy{StorageBindings: largeBindings},
		})
		mnRev++
		manyNodes.Put(controlstreams.PolicyBundle{
			SchemaVersion: 1, ClusterID: "test", Revision: mnRev,
			Scope:      controlstreams.PolicyScope{Kind: controlstreams.ScopeCanary, Selector: map[string]string{"zone": fmt.Sprintf("east-%02d", i)}},
			Governance: &controlstreams.GovernancePolicy{TemplateQoS: largeQoS},
		})
		mnRev++
	}
	var lastMN controlstreams.PolicyBundle
	for i := range 256 {
		v := 50
		p := controlstreams.PolicyBundle{
			SchemaVersion: 1, ClusterID: "test", Revision: mnRev,
			Scope:      controlstreams.PolicyScope{Kind: controlstreams.ScopeNode, NodeID: fmt.Sprintf("worker-%03d", i)},
			Governance: &controlstreams.GovernancePolicy{MaxInstances: &v},
		}
		manyNodes.Put(p)
		lastMN = p
		mnRev++
	}
	started = time.Now()
	if _, err := s.validatePolicySnapshot(s.newPolicySnapshot(manyNodes, lastMN)); err != nil {
		t.Fatalf("32 disjoint zones + 256 equivalent node heads rejected: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 15*time.Second {
		t.Fatalf("32 disjoint zones + 256 equivalent node heads stalled: %s", elapsed)
	}
}

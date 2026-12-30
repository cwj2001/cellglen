package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

type catchupGatedNode struct {
	nodeagent.Service
	nodeagent.TemplateSyncService
	nodeagent.TemplateBuildRemovalService
	replayStarted chan<- templatebuild.TemplateRemoval
	syncStarted   chan<- nodeagent.TemplateSyncRequest
	allowReplay   <-chan struct{}
	allowSync     <-chan struct{}
}

func (n *catchupGatedNode) RemoveTemplateBuild(ctx context.Context, id, buildID string) error {
	select {
	case n.replayStarted <- templatebuild.TemplateRemoval{TemplateID: id, BuildID: buildID}:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-n.allowReplay:
		return n.TemplateBuildRemovalService.RemoveTemplateBuild(ctx, id, buildID)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (n *catchupGatedNode) SyncTemplate(ctx context.Context, req nodeagent.TemplateSyncRequest) (nodeagent.TemplateInfo, error) {
	select {
	case n.syncStarted <- req:
	case <-ctx.Done():
		return nodeagent.TemplateInfo{}, ctx.Err()
	}
	select {
	case <-n.allowSync:
		return n.TemplateSyncService.SyncTemplate(ctx, req)
	case <-ctx.Done():
		return nodeagent.TemplateInfo{}, ctx.Err()
	}
}

func receiveTemplateEvent[T any](t *testing.T, events <-chan T) T {
	t.Helper()
	select {
	case value := <-events:
		return value
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for template work")
		var zero T
		return zero
	}
}

type removalReplayFixture struct {
	*capacityTestService
	templateNodeWorkStore
	pending []templatebuild.TemplateRemoval
	fail    string
}

func (f *removalReplayFixture) PendingTemplateRemovals(ctx context.Context, _ string) ([]templatebuild.TemplateRemoval, error) {
	return f.pending, ctx.Err()
}

func (f *removalReplayFixture) RemoveTemplateBuild(ctx context.Context, _, build string) error {
	// Longer than the lock wait, shorter than the per-removal deadline.
	time.Sleep(3 * time.Second)
	if build == f.fail {
		return nodeagent.ErrConflict
	}
	return ctx.Err()
}

func (f *removalReplayFixture) AcknowledgeTemplateRemoval(ctx context.Context, _ string, item templatebuild.TemplateRemoval) error {
	time.Sleep(1500 * time.Millisecond)
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(f.pending) == 0 || f.pending[0] != item || f.calls.Load() == 0 {
		return errors.New("acknowledged out of order or before catalog refresh")
	}
	f.pending = f.pending[1:]
	return nil
}

func TestTemplateRemovalReplayCommitsPartialBatches(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, nodes := capacityTestRouter(t, 1)
		n := nodes[0]
		f := &removalReplayFixture{capacityTestService: n.service.(*capacityTestService), fail: "build-18"}
		f.err = nil
		for i := range 20 {
			f.pending = append(f.pending, templatebuild.TemplateRemoval{TemplateID: "retired", BuildID: fmt.Sprintf("build-%02d", i)})
		}
		n.service, n.templateCatchup.replay = f, true
		s := &sandboxGateway{router: d, cfg: Config{ClusterID: d.cluster}}
		job := templateCatchupJob{node: n, generation: n.templateCatchup.generation}
		replay := func() error { return s.catchUpTemplateNode(t.Context(), f, job, true) }

		n.templateMutation <- struct{}{}
		if err := replay(); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("unbounded gate wait: %v", err)
		}
		<-n.templateMutation
		if err := replay(); !errors.Is(err, nodeagent.ErrConflict) || !n.templateCatchup.replay ||
			len(f.pending) != 2 || f.pending[0].BuildID != f.fail || f.calls.Load() != 2 {
			t.Fatalf("partial replay: %v, pending=%v, refreshes=%d", err, f.pending, f.calls.Load())
		}
		f.fail = ""
		if err := replay(); err != nil || n.templateCatchup.replay || len(f.pending) != 0 || f.calls.Load() != 3 {
			t.Fatalf("retry: %v, pending=%v, refreshes=%d", err, f.pending, f.calls.Load())
		}
	})
}

func TestTemplateCatchupHonorsStaticFence(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	n.templateCatchup.replay = true
	d.nodeFailover = &NodeFailoverConfig{FencedIncarnations: map[string]string{n.config.ID: n.info.Owner.Incarnation}}
	if err := d.templateNodeAvailable(n); err != nodeagent.ErrConflict {
		t.Fatalf("statically fenced template RPC: %v", err)
	}
	policy, err := openClusterPolicy(t.Context(), Config{DataDir: filepath.Join(t.TempDir(), "policy")})
	if err != nil {
		t.Fatal(err)
	}
	defer policy.Close()
	s := &sandboxGateway{router: d}
	job := templateCatchupJob{node: n, generation: n.templateCatchup.generation}
	if err := s.replayManagedTemplateRemovals(t.Context(), policy.db, job); err != nodeagent.ErrConflict || !n.templateCatchup.replay {
		t.Fatalf("fenced replay released scheduling gate: replay=%t err=%v", n.templateCatchup.replay, err)
	}
}

func TestFencedTemplateDeletionReplaysBeforeSchedulingAndReconnectCatchesUp(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 1)
	build := f.request(f.public, "POST", "/v3/templates", `{"templateID":"retired","image":"alpine"}`, nil, 202)
	awaitOnlineTemplate(t, f, build, "ready")
	app, d := f.app, f.app.router
	n := d.nodes()[0]
	syncer := n.service.(nodeagent.TemplateSyncService)
	// The controller missed this receiver at publication. An independent
	// installation left a stale observation but no controller delivery.
	wanted := publishWhileFenced(t, f, "wanted")
	info, err := syncer.SyncTemplate(t.Context(), *syncRequest(wanted))
	if err != nil {
		t.Fatal(err)
	}
	if err := app.refreshNodeCatalog(t.Context(), n, &info); err != nil {
		t.Fatal(err)
	}
	if err := syncer.RemoveTemplate(t.Context(), "wanted"); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.nodeTemplate(n, "wanted"); !ok {
		t.Fatal("fixture must retain the stale pre-disconnect catalog")
	}
	d.mu.Lock()
	n.registryFencedAt = time.Now()
	d.updateEligible(n)
	d.mu.Unlock()
	retired, err := app.templateBuilds.GetTemplate(t.Context(), "retired")
	if err != nil {
		t.Fatal(err)
	}
	f.request(f.public, "DELETE", "/v3/templates/retired", "", nil, 204)
	if _, ok := d.nodeTemplate(n, "retired"); !ok {
		t.Fatal("deletion contacted fenced owner instead of recording replay")
	}
	metadata := app.policy.db
	pending, err := metadata.PendingTemplateRemovals(t.Context(), n.config.ID)
	if err != nil || len(pending) != 1 || pending[0].BuildID != retired.BuildID {
		t.Fatalf("missing durable work after successful deletion: %v %v", pending, err)
	}

	replayStarted, allowReplay := make(chan templatebuild.TemplateRemoval), make(chan struct{})
	syncStarted, allowSync := make(chan nodeagent.TemplateSyncRequest), make(chan struct{})
	gated := &catchupGatedNode{
		Service: n.service, TemplateSyncService: syncer, TemplateBuildRemovalService: n.service.(nodeagent.TemplateBuildRemovalService),
		replayStarted: replayStarted, syncStarted: syncStarted, allowReplay: allowReplay, allowSync: allowSync,
	}
	d.mu.Lock()
	n.service = gated
	d.mu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() { cancel(); app.background.Wait() })
	app.startManagedTemplateCatchup(ctx)

	// Model transport reconnection without first delivering a new Info catalog.
	d.mu.Lock()
	n.registryFencedAt = time.Time{}
	n.seen = time.Now().Add(-2 * d.lease)
	h := n.heartbeat
	d.mu.Unlock()
	if err := d.observe(h); err != nil {
		t.Fatal(err)
	}
	if item := receiveTemplateEvent(t, replayStarted); item != pending[0] {
		t.Fatalf("replayed wrong removal: %+v", item)
	}
	if d.admits(n) {
		t.Fatal("reconnecting node could schedule before acknowledging replay")
	}
	close(allowReplay)
	if req := receiveTemplateEvent(t, syncStarted); req.TemplateID != "wanted" || req.ManifestSHA256 == "" {
		t.Fatalf("reconnect did not pull missing publication: %+v", req)
	}
	if !d.admits(n) {
		t.Fatal("a blocked active-template download prevented unrelated scheduling")
	}
	if _, found := d.nodeTemplate(n, "retired"); found {
		t.Fatal("retired template is still in the scheduling catalog")
	}
	if work, err := metadata.PendingTemplateRemovals(t.Context(), n.config.ID); err != nil || len(work) != 0 {
		t.Fatalf("successful replay was not acknowledged: %v %v", work, err)
	}
	close(allowSync)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, found := d.nodeTemplate(n, "wanted"); found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("pulled template was never admitted into the catalog")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func publishWhileFenced(t *testing.T, f *controllerHTTPFixture, id string) templatebuild.BuildRecord {
	t.Helper()
	d := f.app.router
	n := d.nodes()[0]
	d.mu.Lock()
	n.registryFencedAt = time.Now()
	d.mu.Unlock()
	build := f.request(f.public, "POST", "/v3/templates", `{"templateID":"`+id+`","image":"alpine"}`, nil, 202)
	awaitOnlineTemplate(t, f, build, "ready")
	d.mu.Lock()
	n.registryFencedAt = time.Time{}
	d.mu.Unlock()
	rec, err := f.app.templateBuilds.GetTemplate(t.Context(), id)
	if err != nil || len(rec.SyncedNodes) != 0 {
		t.Fatalf("expected publication with no deliveries: %v", err)
	}
	return rec
}

type catchupReceiver struct {
	nodeagent.Service
	nodeagent.TemplateSyncService
	refusal string
	calls   []string
}

func (n *catchupReceiver) SyncTemplate(ctx context.Context, req nodeagent.TemplateSyncRequest) (nodeagent.TemplateInfo, error) {
	n.calls = append(n.calls, req.TemplateID)
	if n.refusal != "" {
		return nodeagent.TemplateInfo{}, &nodeagent.Error{Code: n.refusal, Cleaned: true}
	}
	return n.TemplateSyncService.SyncTemplate(ctx, req)
}

func TestManagedTemplateCatchupRetainsEvictionAcrossRestartAndReconnect(t *testing.T) {
	for _, code := range []string{"node_capacity", "template_bundle_unavailable"} {
		t.Run(code, func(t *testing.T) {
			ctx := t.Context()
			f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 1)
			build := f.request(f.public, "POST", "/v3/templates", `{"templateID":"evicted","image":"alpine"}`, nil, 202)
			awaitOnlineTemplate(t, f, build, "ready")
			// From the controller, an eviction is a previous delivery absent
			// from both the latest full catalog and the heartbeat.
			if err := f.app.router.nodes()[0].service.(nodeagent.TemplateSyncService).RemoveTemplate(ctx, "evicted"); err != nil {
				t.Fatal(err)
			}
			publishWhileFenced(t, f, "missed")
			f.server.Close()
			if err := f.app.templateBuilds.Close(); err != nil {
				t.Fatal(err)
			}
			if err := f.app.policy.Close(); err != nil {
				t.Fatal(err)
			}
			peer := onlineTemplatePeer(t, f, store.Config{DataDir: f.app.cfg.DataDir})
			d, metadata := peer.app.router, peer.app.policy.db
			n := d.nodes()[0]
			receiver := &catchupReceiver{Service: n.service, TemplateSyncService: n.service.(nodeagent.TemplateSyncService), refusal: code}
			n.service = receiver
			// Drive both phases synchronously instead of racing the ticker.
			d.templateCatchupWake, d.templateSyncWake = make(chan struct{}, 1), make(chan struct{}, 1)
			d.scheduleTemplateCatchup(n, false)
			peer.app.catchUpManagedTemplates(ctx, metadata, false)
			want := []string{"missed"}
			if !slices.Equal(receiver.calls, want) {
				t.Fatalf("restart re-pulled delivered generations: %v", receiver.calls)
			}
			if code != "node_capacity" {
				if n.templateCatchup.due.IsZero() {
					t.Fatal("a transient transport failure lost its retry")
				}
				receiver.refusal = ""
				n.templateCatchup.due = time.Now()
				peer.app.catchUpManagedTemplates(ctx, metadata, false)
				want = append(want, "missed")
			}
			if !n.templateCatchup.due.IsZero() || n.templateCatchup.backoff != 0 || !slices.Equal(receiver.calls, want) {
				t.Fatalf("unsettled eager delivery: calls=%v backoff=%v", receiver.calls, n.templateCatchup.backoff)
			}
			n.seen = time.Now().Add(-2 * d.lease)
			if err := d.observe(n.heartbeat); err != nil {
				t.Fatal(err)
			}
			peer.app.catchUpManagedTemplates(ctx, metadata, true)
			peer.app.catchUpManagedTemplates(ctx, metadata, false)
			if !slices.Equal(receiver.calls, want) || !n.templateCatchup.due.IsZero() || !d.admits(n) {
				t.Fatalf("reconnect restarted settled eager work: %v", receiver.calls)
			}
			got := peer.request(peer.public, "POST", "/v2/sandboxes", `{"templateID":"evicted"}`, nil, 201)
			if got["templateID"] != "evicted" {
				t.Fatal("cold generation was unavailable on demand")
			}
		})
	}
}

func TestV3TemplateListSurfacesStaticDegradation(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 0)
	d, nodes := capacityTestRouter(t, 1)
	f.app.router = d
	n := nodes[0]
	capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) {
		info.Placement = nil
		info.TemplateCatalog = []nodeagent.TemplateInfo{
			{TemplateID: "corrupt", Profile: d.defaultProfile, LoadError: nodeagent.TemplateArtifactsInvalid, Managed: new(false)},
			{TemplateID: "test", Profile: imagespec.Profile{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256}, ManifestSHA256: strings.Repeat("a", 64), Ready: true, Managed: new(false)},
		}
		info.Heartbeat.ReadyTemplates = []string{"test"}
		info.Conditions = []nodeagent.NodeConditionReport{{Type: nodeagent.NodeConditionTemplateDegraded, Status: nodeagent.ConditionTrue, Reason: nodeagent.TemplateArtifactsInvalid}}
	})
	resp, raw := doE2BReq(t, f.server, f.key, "GET", "/v3/templates", "")
	var entries []templateCatalogEntry
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &entries) != nil || len(entries) != 2 ||
		entries[0].TemplateID != "corrupt" || entries[0].ReadyNodes != 0 || entries[0].UnavailableNodes != 1 || entries[0].LoadError != nodeagent.TemplateArtifactsInvalid ||
		entries[1].TemplateID != "test" || entries[1].ReadyNodes != 1 {
		t.Fatalf("unexpected catalog: %d %s", resp.StatusCode, raw)
	}
	if !d.admits(n) {
		t.Fatal("isolated static failure blocked admission on the otherwise healthy node")
	}
	if _, ok := d.nodeTemplate(n, "corrupt"); ok {
		t.Fatal("a corrupt template remained eligible for placement")
	}
}

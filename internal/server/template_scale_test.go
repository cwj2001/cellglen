package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/nodeagent/checkpointtest"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

func TestHeartbeatCatalog4096(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 1)
	n := f.app.router.nodes()[0]
	h := n.heartbeat
	catalog := make([]nodeagent.TemplateInfo, 4096)
	h.ReadyTemplates = make([]string, len(catalog))
	for i := range catalog {
		id := fmt.Sprintf("tpl-%064x", i)
		if i == 0 {
			id = h.TemplateID
		}
		catalog[i] = nodeagent.TemplateInfo{TemplateID: id, ManifestSHA256: strings.Repeat("a", 64), Ready: true, Profile: imagespec.Profile{CPUCount: h.CPUCount, MemoryMB: h.MemoryMB, DiskSizeMB: h.DiskSizeMB}}
		h.ReadyTemplates[i] = id
	}
	n.info.TemplateCatalog = catalog
	if n.readyTemplatesChanged(h.ReadyTemplates) || !n.readyTemplatesChanged(h.ReadyTemplates[1:]) || !n.readyTemplatesChanged(h.ReadyTemplates[:4095]) {
		t.Fatal("ready catalog delta was not detected at both ends")
	}
	ca := newControllerCA(t)
	tlsCfg, err := nodeagent.ServerTLS(ca.identity(t, "controller"))
	if err != nil {
		t.Fatal(err)
	}
	private := httptest.NewUnstartedServer(f.server.Config.Handler)
	private.TLS = tlsCfg
	private.StartTLS()
	defer private.Close()
	peer := &controllerHTTPFixture{t: t, server: private, nodeClients: []*http.Client{controllerHTTPClient(t, ca.identity(t, "node-a"), "node-a")}, heartbeats: []core.NodeHeartbeat{h}}
	peer.heartbeat(0)
	if got := n.readyTemplateIDs(); !slices.Equal(got, h.ReadyTemplates) {
		t.Fatalf("heartbeat lost entries: %d", len(got))
	}
	h.ReadyTemplates = []string{h.TemplateID, catalog[4095].TemplateID}
	if err := f.app.router.observe(h); err != nil || !slices.Equal(n.readyTemplateIDs(), h.ReadyTemplates) {
		t.Fatalf("sparse ready set: %v", err)
	}
	h.ReadyTemplates[1] = "zz-unknown"
	if f.app.router.observe(h) == nil {
		t.Fatal("accepted unknown ready template after scanning full catalog")
	}
}

// Record the generation dispatched to a cold receiver. The node-agent tests
// exercise materialization through the real checkpoint import path.
type coldCheckpointReceiver struct {
	*checkpointHTTPAuthority
	nodeagent.TemplateSyncService
}

type failoverInstallLog struct {
	*store.Store
	calls int
}

func (l *failoverInstallLog) RecordTemplateInstall(ctx context.Context, rec templatebuild.BuildRecord, node string) error {
	l.calls++
	return l.Store.RecordTemplateInstall(ctx, rec, node)
}

func TestTemplateLazyCheckpointAndFencedFailover(t *testing.T) {
	ctx := t.Context()
	artifacts, err := checkpointstore.Open(checkpointtest.New(t).Config)
	if err != nil {
		t.Fatal(err)
	}
	f := newRecoveryFixture(t, artifacts)
	base := checkpointtest.Publish(t, artifacts, "base", []byte("base"), nil)
	head := f.publish(t, base, "managed", func(spec *checkpointstore.ForkSpec) { spec.TemplateID = "tools" })
	f.pin(t, head, time.Now().UTC())
	builder := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}, AutoSyncNodes: new(false)}, 0)
	build := builder.request(builder.public, "POST", "/v3/templates", `{"templateID":"tools","image":"python"}`, nil, 202)
	_, status := awaitOnlineTemplate(t, builder, build, "ready")
	f.a.templateMetadata = builder.app.policy.db
	target := f.a.router.byID["target"]
	target.service = &coldCheckpointReceiver{f.target, nil}
	f.target.templateID = "tools"
	f.a.cfg.ManagementBodyTimeoutSeconds = 2
	f.a.cfg.MaxTimeoutSeconds = 600
	server := serveCheckpointHTTPGateway(t, f.a.sandboxGateway)
	for _, extra := range []string{"", `,"nodeID":"target"`} {
		body := fmt.Sprintf(`{"manifestSHA256":%q,"templateID":"tools"%s}`, head.ManifestSHA256, extra)
		code, raw := checkpointHTTPRequest(t, server, http.MethodPost, "/v1/checkpoints/"+head.ID+"/restore", []byte(body))
		if code != http.StatusCreated {
			t.Fatalf("cold checkpoint restore: %d %s", code, raw)
		}
	}
	list, err := f.a.ListNodeSandboxes(ctx, "source")
	if err != nil || len(list) != 1 {
		t.Fatalf("discover fenced sandbox: %+v %v", list, err)
	}
	sb := list[0]
	nodes, err := f.a.ObserveNodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cold, err := f.a.SelectTarget(ctx, sb, nodes)
	if err != nil || cold.NodeID != "target" {
		t.Fatalf("no cold target: %+v %v", cold, err)
	}
	warm := ObservedNodeHealth{NodeID: "warm", Templates: []string{"tools"}, AvailableSlots: 1, Healthy: true}
	if got, err := f.a.SelectTarget(ctx, sb, append(nodes, warm)); err != nil || got.NodeID != warm.NodeID {
		t.Fatalf("warm preference: %+v %v", got, err)
	}
	req := RelocationRestoreRequest{Sandbox: sb, TargetNodeID: cold.NodeID}
	if _, err := f.a.RestoreSandbox(ctx, req); !errors.Is(err, ErrRelocationLeaseHeld) {
		t.Fatalf("unleased relocation: %v", err)
	}
	lease, held, err := f.a.failover.cfg.Leases.TryAcquireRelocationLease(ctx, sb.SandboxID, sb.SourceNodeID, "controller", time.Minute)
	if !held || err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer f.a.failover.cfg.Leases.ReleaseRelocationLease(ctx, lease)
	req.Lease = lease
	log := &failoverInstallLog{Store: builder.app.policy.db}
	f.a.templateMetadata = log
	target.draining = true
	if _, err := f.a.RestoreSandbox(ctx, req); !errors.Is(err, ErrNoHealthyTarget) {
		t.Fatalf("new relocation to draining target: %v", err)
	}
	replay := req
	replay.Sandbox.PendingReplacementID, err = replacementID(target.info.RouteTag, sb.SandboxID, sb.PinnedManifestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.a.RestoreSandbox(ctx, replay); !nodeagent.NotAccepted(err) || log.calls != 0 {
		t.Fatalf("refused or replay-only restore recorded an install: %d, %v", log.calls, err)
	}
	target.draining = false
	if _, err := f.a.RestoreSandbox(ctx, req); err != nil || log.calls != 1 {
		t.Fatalf("admitted cold relocation: installs=%d err=%v", log.calls, err)
	}
	if len(f.target.accepted) != 3 {
		t.Fatalf("expected 2 checkpoint restores and a relocation, got %d", len(f.target.accepted))
	}
	for _, accepted := range f.target.accepted {
		q := accepted.request
		hint := q.LazyTemplateSync
		if hint == nil || hint.TemplateID != "tools" || hint.BuildID != build["buildID"] || hint.BundleSHA256 != status["bundleSHA256"] || hint.ManifestSHA256 != status["manifestSHA256"] || q.TemplateManifestSHA256 != hint.ManifestSHA256 {
			t.Fatalf("incomplete lazy generation: %+v", hint)
		}
	}
}

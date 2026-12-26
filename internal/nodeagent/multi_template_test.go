package nodeagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/worker"
)

type catalogStateEngine struct {
	*stateEngine
	catalog []worker.TemplateMetadata
	failed  []string
}

func (e *catalogStateEngine) TemplateCatalog() []worker.TemplateMetadata {
	return slices.Clone(e.catalog)
}

func (e *catalogStateEngine) FailedStaticTemplates() []string {
	return slices.Clone(e.failed)
}

func testTemplateDigest(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func TestNodeAgentMultiTemplateConfigValidation(t *testing.T) {
	base := Config{
		ManagementBodyTimeoutSeconds: 2,
		ID:                           "node-a",
		ClusterID:                    "cluster-a",
		ControllerIdentity:           "controller",
		Listen:                       "127.0.0.1:9443",
		ControlPlaneURL:              "https://127.0.0.1:8443",
		TemplateID:                   "alpha",
		PortMin:                      40000,
		PortMax:                      40010,
		Worker: worker.Config{
			CPUCount:                1,
			MemoryMB:                512,
			DiskSizeMB:              1024,
			OperationTimeoutSeconds: 30,
			Templates: []worker.TemplateConfig{
				{ID: "beta", Dir: "/srv/templates/beta", CPUCount: 2, MemoryMB: 1024, DiskSizeMB: 2048},
				{ID: "alpha", Dir: "/srv/templates/alpha", CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024},
			},
		},
	}
	normalized, err := NormalizeConfigFields(base, false)
	if err != nil {
		t.Fatalf("valid multi-template node config rejected: %v", err)
	}
	if len(normalized.Worker.Templates) != 2 || normalized.Worker.Templates[0].ID != "alpha" || normalized.Worker.Templates[1].ID != "beta" {
		t.Fatalf("templates were not normalized/sorted: %+v", normalized.Worker.Templates)
	}

	catalogOnly := base
	catalogOnly.TemplateID = ""
	if _, err := NormalizeConfigFields(catalogOnly, false); err != nil {
		t.Fatalf("valid catalog-only node config rejected: %v", err)
	}

	for _, tc := range []struct {
		name   string
		mutate func(*Config)
	}{
		{"default-not-in-catalog", func(c *Config) { c.TemplateID = "missing" }},
		{"default-geometry-mismatch", func(c *Config) { c.Worker.CPUCount = 4 }},
		{"mixed-templateDir", func(c *Config) { c.Worker.TemplateDir = "/srv/templates/alpha" }},
		{"duplicate-id", func(c *Config) {
			c.Worker.Templates = slices.Clone(c.Worker.Templates)
			c.Worker.Templates[1].ID = c.Worker.Templates[0].ID
		}},
		{"duplicate-dir", func(c *Config) {
			c.Worker.Templates = slices.Clone(c.Worker.Templates)
			c.Worker.Templates[1].Dir = c.Worker.Templates[0].Dir
		}},
		{"empty-default-and-empty-catalog", func(c *Config) {
			c.TemplateID = ""
			c.Worker.Templates = nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := base
			tc.mutate(&bad)
			if _, err := NormalizeConfigFields(bad, false); err == nil {
				t.Fatalf("accepted invalid node config: %s", tc.name)
			}
		})
	}
}

func TestNodeAgentStaticTemplateIDValidation(t *testing.T) {
	snapshot, err := core.ExecutionIDForOperation("aaaaaaa", true, "template-test")
	mustOK(t, err)
	profile := imagespec.Profile{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256}
	base := Config{
		ID: "node-a", ClusterID: "cluster-a", PortMin: 40000, PortMax: 40010,
		Worker: worker.Config{CPUCount: profile.CPUCount, MemoryMB: profile.MemoryMB, DiskSizeMB: profile.DiskSizeMB},
	}
	for _, tc := range []struct {
		name, id string
		valid    bool
	}{
		{"dotted", "python.3.12", true},
		{"maximum-alias", strings.Repeat("a", 63) + ".", true},
		{"canonical", "tpl-" + strings.Repeat("a", 64), true},
		{"long-alias", strings.Repeat("a", 65), false},
		{"noncanonical", "tpl-" + strings.Repeat("A", 64), false},
		{"traversal", "../template", false},
		{"snapshot", snapshot, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			cfg.TemplateID = tc.id
			if _, err := NormalizeConfigFields(cfg, true); (err == nil) != tc.valid {
				t.Fatalf("single template %q: %v (want valid=%v)", tc.id, err, tc.valid)
			}
			cfg.Worker.Templates = []worker.TemplateConfig{
				{ID: tc.id, CPUCount: profile.CPUCount, MemoryMB: profile.MemoryMB, DiskSizeMB: profile.DiskSizeMB},
			}
			if _, err := NormalizeConfigFields(cfg, true); (err == nil) != tc.valid {
				t.Fatalf("configured catalog template %q: %v (want valid=%v)", tc.id, err, tc.valid)
			}
			info := NodeInfo{
				Heartbeat: core.NodeHeartbeat{
					TemplateID: tc.id, ReadyTemplates: []string{tc.id},
					CPUCount: profile.CPUCount, MemoryMB: profile.MemoryMB, DiskSizeMB: profile.DiskSizeMB,
				},
			}
			if err := ValidateTemplateCatalog(info); (err == nil) != tc.valid {
				t.Fatalf("legacy catalog template %q: %v (want valid=%v)", tc.id, err, tc.valid)
			}
			// Catalog-only nodes exercise entry validation without the default ID.
			info.Heartbeat.TemplateID = ""
			info.TemplateCatalog = []TemplateInfo{
				{TemplateID: tc.id, Ready: true, Profile: profile, Managed: new(false), ManifestSHA256: strings.Repeat("a", 64)},
			}
			if err := ValidateTemplateCatalog(info); (err == nil) != tc.valid {
				t.Fatalf("advertised catalog template %q: %v (want valid=%v)", tc.id, err, tc.valid)
			}
		})
	}

	base.TemplateID, base.ID = "python.3.12", "node.a"
	if _, err := NormalizeConfigFields(base, true); err == nil {
		t.Fatal("static template grammar broadened the node ID grammar")
	}
}

func TestNodeAgentTwoTemplatesOnSameNode(t *testing.T) {
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 30})
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })

	const alphaID, betaID = "alpha.v1", "beta.v2"
	h := newHarnessConfig(t, resources, 41000, 41020)
	h.cfg.TemplateID = alphaID
	h.cfg.Worker.CPUCount = 1
	h.cfg.Worker.MemoryMB = 128
	h.cfg.Worker.DiskSizeMB = 256
	h.cfg.Worker.Templates = []worker.TemplateConfig{
		{ID: betaID, CPUCount: 2, MemoryMB: 256, DiskSizeMB: 512},
		{ID: alphaID, CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256},
	}
	h.engine.cfg = h.cfg.Worker

	// Engine without TemplateCatalogEngine must be refused for multi-template nodes.
	if _, err := New(h.cfg, h.engine, resources); err == nil {
		t.Fatal("accepted multi-template agent without validated engine catalog")
	}

	catalog := []worker.TemplateMetadata{
		{ID: alphaID, ManifestSHA256: testTemplateDigest("alpha-v1"), Profile: imagespec.Profile{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256}},
		{ID: betaID, ManifestSHA256: testTemplateDigest("beta-v1"), Profile: imagespec.Profile{CPUCount: 2, MemoryMB: 256, DiskSizeMB: 512}},
	}
	// Mismatched engine profile must be refused.
	badCatalog := slices.Clone(catalog)
	badCatalog[1].Profile.MemoryMB = 999
	if _, err := New(h.cfg, &catalogStateEngine{stateEngine: h.engine, catalog: badCatalog}, resources); err == nil {
		t.Fatal("accepted mismatched engine template catalog")
	}

	catEngine := &catalogStateEngine{stateEngine: h.engine, catalog: catalog}
	h.agent, err = New(h.cfg, catEngine, resources)
	mustOK(t, err)
	tc, err := tlsMaterial(h.cfg.TLS, h.cfg.ID)
	mustOK(t, err)
	h.server = httptest.NewUnstartedServer(h.agent.Handler())
	h.server.TLS = tc
	h.server.StartTLS()
	h.client, err = NewClient(ClientConfig{Address: h.server.URL, TLS: h.controller, NodeID: h.cfg.ID, Incarnation: h.agent.Incarnation(), ControllerIdentity: h.cfg.ControllerIdentity, ClusterID: h.cfg.ClusterID, Worker: h.cfg.Worker})
	mustOK(t, err)

	ctx := context.Background()
	for _, svc := range []Service{h.agent, h.client} {
		info, err := svc.Info(ctx)
		mustOK(t, err)
		if !slices.Equal(info.Heartbeat.ReadyTemplates, []string{alphaID, betaID}) {
			t.Fatalf("unexpected ReadyTemplates: %v", info.Heartbeat.ReadyTemplates)
		}
		if len(info.TemplateCatalog) != 2 || info.TemplateCatalog[0].TemplateID != alphaID || info.TemplateCatalog[1].TemplateID != betaID {
			t.Fatalf("unexpected TemplateCatalog: %+v", info.TemplateCatalog)
		}
		if info.TemplateCatalog[0].ManifestSHA256 != catalog[0].ManifestSHA256 || info.TemplateCatalog[1].ManifestSHA256 != catalog[1].ManifestSHA256 {
			t.Fatalf("template digests not preserved: %+v", info.TemplateCatalog)
		}
		if info.TemplateCatalog[1].Profile != (imagespec.Profile{CPUCount: 2, MemoryMB: 256, DiskSizeMB: 512}) {
			t.Fatalf("beta profile not preserved: %+v", info.TemplateCatalog[1])
		}
		if info.Placement == nil || info.Placement.Catalog == nil || info.Placement.Catalog.Availability != "available" || !info.Placement.Catalog.Complete {
			t.Fatalf("placement catalog missing or unavailable: %+v", info.Placement)
		}
	}

	// Create sandboxes from BOTH templates on the same node.
	reqAlpha := h.request()
	reqAlpha.TemplateID = alphaID
	alphaInst, err := h.client.Create(ctx, reqAlpha)
	mustOK(t, err)
	if alphaInst.TemplateID != alphaID || alphaInst.CPUCount != 1 || alphaInst.MemoryMB != 128 || alphaInst.DiskSizeMB != 256 {
		t.Fatalf("alpha instance geometry wrong: %+v", alphaInst)
	}

	reqBeta := h.request()
	reqBeta.TemplateID = betaID
	betaInst, err := h.client.Create(ctx, reqBeta)
	mustOK(t, err)
	if betaInst.TemplateID != betaID || betaInst.CPUCount != 2 || betaInst.MemoryMB != 256 || betaInst.DiskSizeMB != 512 {
		t.Fatalf("beta instance geometry wrong: %+v", betaInst)
	}

	extended, err := h.client.SetTimeout(ctx, TimeoutRequest{ID: betaInst.ID, OperationID: "extend-beta", TimeoutSeconds: 7200})
	mustOK(t, err)
	if extended.TemplateID != betaID || !extended.ExpiresAt.After(betaInst.ExpiresAt) {
		t.Fatal("lease extension lost the template identity or new deadline")
	}
	observed, err := h.client.Diagnostics(ctx, diagnostics.Query{Kind: "sandbox", SandboxID: betaInst.ID})
	mustOK(t, err)
	if observed.Sandbox == nil || observed.Sandbox.TemplateID != betaID {
		t.Fatal("diagnostics lost the instance template identity")
	}

	// Unknown template must be refused cleanly without admission leak.
	reqUnknown := h.request()
	reqUnknown.TemplateID = "gamma"
	_, err = h.client.Create(ctx, reqUnknown)
	var refusal *Error
	if !errors.As(err, &refusal) || refusal.Code != "invalid_request" || !NotAccepted(err) {
		t.Fatalf("unknown template not cleanly refused: %v", err)
	}

	// Capture snapshot of beta and restore: must preserve beta template and geometry.
	snap, err := h.client.Capture(ctx, betaInst.ID, "cap-beta-op")
	mustOK(t, err)
	crossRestore := h.request()
	crossRestore.TemplateID = alphaID
	if _, err := h.client.RestoreSandbox(ctx, snap.ID, crossRestore); !errors.As(err, &refusal) || refusal.Code != "snapshot_binding_mismatch" {
		t.Fatalf("cross-template restore was not refused: %v", err)
	}
	restoreReq := h.request()
	restoreReq.TemplateID = ""
	restored, err := h.client.RestoreSandbox(ctx, snap.ID, restoreReq)
	mustOK(t, err)
	if restored.TemplateID != betaID || restored.CPUCount != 2 || restored.MemoryMB != 256 || restored.DiskSizeMB != 512 {
		t.Fatalf("restored beta instance lost template or geometry: %+v", restored)
	}
}

func TestNodeAgentCatalogOnlyNoDefaultTemplate(t *testing.T) {
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 30})
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })

	h := newHarnessConfig(t, resources, 41100, 41110)
	h.cfg.TemplateID = ""
	h.cfg.Worker.CPUCount = 1
	h.cfg.Worker.MemoryMB = 128
	h.cfg.Worker.DiskSizeMB = 256
	h.cfg.Worker.Templates = []worker.TemplateConfig{
		{ID: "python", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256},
		{ID: "rust", CPUCount: 2, MemoryMB: 256, DiskSizeMB: 512},
	}
	h.engine.cfg = h.cfg.Worker
	catEngine := &catalogStateEngine{
		stateEngine: h.engine,
		catalog: []worker.TemplateMetadata{
			{ID: "python", ManifestSHA256: testTemplateDigest("python"), Profile: imagespec.Profile{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256}},
			{ID: "rust", ManifestSHA256: testTemplateDigest("rust"), Profile: imagespec.Profile{CPUCount: 2, MemoryMB: 256, DiskSizeMB: 512}},
		},
	}
	h.agent, err = New(h.cfg, catEngine, resources)
	mustOK(t, err)
	info, err := h.agent.Info(context.Background())
	mustOK(t, err)
	if info.Heartbeat.TemplateID != "" || !slices.Equal(info.Heartbeat.ReadyTemplates, []string{"python", "rust"}) {
		t.Fatalf("unexpected catalog-only node info: %+v", info.Heartbeat)
	}
	reqEmpty := h.request()
	reqEmpty.TemplateID = ""
	if _, err := h.agent.Create(context.Background(), reqEmpty); err == nil {
		t.Fatal("catalog-only node accepted empty templateId")
	}
	reqRust := h.request()
	reqRust.TemplateID = "rust"
	inst, err := h.agent.Create(context.Background(), reqRust)
	mustOK(t, err)
	if inst.TemplateID != "rust" || inst.CPUCount != 2 || inst.MemoryMB != 256 || inst.DiskSizeMB != 512 {
		t.Fatalf("unexpected rust instance: %+v", inst)
	}
}

func TestNodeAgentReportsIsolatedStaticTemplateFailure(t *testing.T) {
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 30})
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })
	h := newHarnessConfig(t, resources, 41000, 41020)
	h.cfg.Worker.MemoryMB = 128
	p := h.cfg.Worker
	h.cfg.Worker.Templates = []worker.TemplateConfig{
		{ID: h.cfg.TemplateID, CPUCount: p.CPUCount, MemoryMB: p.MemoryMB, DiskSizeMB: p.DiskSizeMB},
		{ID: "broken", CPUCount: 2, MemoryMB: 256, DiskSizeMB: 512},
	}
	h.engine.cfg = h.cfg.Worker
	engine := &catalogStateEngine{stateEngine: h.engine, failed: []string{"broken"}, catalog: []worker.TemplateMetadata{{
		ID: h.cfg.TemplateID, ManifestSHA256: testTemplateDigest("good"),
		Profile: imagespec.Profile{CPUCount: p.CPUCount, MemoryMB: p.MemoryMB, DiskSizeMB: p.DiskSizeMB},
	}}}
	h.agent, err = New(h.cfg, engine, resources)
	mustOK(t, err)
	info, err := h.agent.Info(t.Context())
	mustOK(t, err)
	if !slices.Equal(info.Heartbeat.ReadyTemplates, []string{h.cfg.TemplateID}) {
		t.Fatalf("corrupt template changed ready templates: %v", info.Heartbeat.ReadyTemplates)
	}
	mustOK(t, ValidateTemplateCatalog(info))
	if !slices.ContainsFunc(info.TemplateCatalog, func(v TemplateInfo) bool {
		return v.TemplateID == "broken" && v.IsStatic() && !v.Ready && v.LoadError == TemplateArtifactsInvalid
	}) {
		t.Fatalf("missing unready catalog entry: %+v", info.TemplateCatalog)
	}
	if !slices.ContainsFunc(info.Conditions, func(c NodeConditionReport) bool {
		return c.Type == NodeConditionTemplateDegraded && c.Status == ConditionTrue && c.Reason == TemplateArtifactsInvalid
	}) {
		t.Fatalf("missing template degradation condition: %+v", info.Conditions)
	}
	legacy := legacyTemplateLoadStatus(response{Info: &info}).Info
	if len(legacy.TemplateCatalog) != 1 || legacy.TemplateCatalog[0].TemplateID != h.cfg.TemplateID {
		t.Fatalf("legacy response does not serve the validated subset: %+v", legacy.TemplateCatalog)
	}
	if len(legacy.Conditions) >= len(info.Conditions) {
		t.Fatal("legacy response retained the new condition")
	}
	create := createIntentRequest(h)
	create.TemplateID = "broken"
	_, err = h.agent.Create(t.Context(), create)
	requireTemplateCode(t, err, "invalid_request")
}

func TestValidateTemplateCatalogRejectsMalformedEntries(t *testing.T) {
	validDigest := strings.Repeat("a", 64)
	good := NodeInfo{
		Heartbeat: core.NodeHeartbeat{
			TemplateID:     "alpha",
			CPUCount:       1,
			MemoryMB:       128,
			DiskSizeMB:     256,
			ReadyTemplates: []string{"alpha", "beta"},
		},
		TemplateCatalog: []TemplateInfo{
			{TemplateID: "alpha", ManifestSHA256: validDigest, Profile: imagespec.Profile{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256}, Ready: true},
			{TemplateID: "beta", ManifestSHA256: strings.Repeat("b", 64), Profile: imagespec.Profile{CPUCount: 2, MemoryMB: 256, DiskSizeMB: 512}, Ready: true},
		},
	}
	if err := ValidateTemplateCatalog(good); err != nil {
		t.Fatalf("valid catalog rejected: %v", err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*NodeInfo)
	}{
		{"unsorted-catalog", func(i *NodeInfo) {
			i.TemplateCatalog = []TemplateInfo{i.TemplateCatalog[1], i.TemplateCatalog[0]}
		}},
		{"missing-default-in-catalog", func(i *NodeInfo) {
			i.TemplateCatalog = []TemplateInfo{i.TemplateCatalog[1]}
			i.Heartbeat.ReadyTemplates = []string{"beta"}
		}},
		{"default-profile-mismatch", func(i *NodeInfo) {
			c := slices.Clone(i.TemplateCatalog)
			c[0].Profile.CPUCount = 4
			i.TemplateCatalog = c
		}},
		{"empty-digest-non-default", func(i *NodeInfo) {
			c := slices.Clone(i.TemplateCatalog)
			c[1].ManifestSHA256 = ""
			i.TemplateCatalog = c
		}},
		{"dotted-managed-template", func(i *NodeInfo) {
			c := slices.Clone(i.TemplateCatalog)
			c[1].TemplateID = "beta.v2"
			c[1].Managed = new(true)
			i.TemplateCatalog = c
			i.Heartbeat.ReadyTemplates = []string{"alpha", "beta.v2"}
		}},
		{"ready-template-unknown", func(i *NodeInfo) {
			i.Heartbeat.ReadyTemplates = []string{"alpha", "beta", "gamma"}
		}},
		{"ready-template-empty-id", func(i *NodeInfo) {
			i.TemplateCatalog = nil
			i.Heartbeat.TemplateID = ""
			i.Heartbeat.ReadyTemplates = []string{""}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := good
			tc.mutate(&bad)
			if ValidateTemplateCatalog(bad) == nil {
				t.Fatalf("accepted malformed template catalog: %s", tc.name)
			}
		})
	}
}

func TestNodeAgentDescribeProveUsesMultiTemplateFit(t *testing.T) {
	// Memory pool (256 MiB) fits ready template "small" (128 MiB) but NOT baseline "large" (512 MiB).
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{
		StateDir:        filepath.Join(t.TempDir(), "resources"),
		MemoryPoolBytes: 256 << 20,
	})
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })

	h := newHarnessConfig(t, resources, 41200, 41205)
	h.cfg.TemplateID = "large"
	h.cfg.Worker.CPUCount = 2
	h.cfg.Worker.MemoryMB = 512
	h.cfg.Worker.DiskSizeMB = 1024
	h.cfg.Worker.Templates = []worker.TemplateConfig{
		{ID: "large", CPUCount: 2, MemoryMB: 512, DiskSizeMB: 1024},
		{ID: "small", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256},
	}
	h.engine.cfg = h.cfg.Worker
	catEngine := &catalogStateEngine{
		stateEngine: h.engine,
		catalog: []worker.TemplateMetadata{
			{ID: "large", ManifestSHA256: testTemplateDigest("large"), Profile: imagespec.Profile{CPUCount: 2, MemoryMB: 512, DiskSizeMB: 1024}},
			{ID: "small", ManifestSHA256: testTemplateDigest("small"), Profile: imagespec.Profile{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256}},
		},
	}
	h.agent, err = New(h.cfg, catEngine, resources)
	mustOK(t, err)
	ctx := context.Background()
	mustOK(t, h.agent.ApplyPolicy(ctx, NodePolicy{Version: 1, MaxInstances: 2, MaxSnapshots: 4}))
	deadline := time.Now().Add(2 * time.Second)
	var routine NodeInfo
	for {
		routine, err = h.agent.Info(ctx)
		mustOK(t, err)
		if routine.Placement != nil && routine.Placement.Capacity != nil && routine.Placement.Capacity.Availability == "available" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("resource capacity observation did not become available: %+v", routine.Placement)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !routine.Heartbeat.Accepting {
		t.Fatal("routineInfo should report Accepting=true when smaller ready template fits")
	}
	proved := h.agent.describe(ctx, true)
	if proved.Info == nil || !proved.Info.Heartbeat.Accepting {
		t.Fatalf("describe(prove=true) should match routineInfo Accepting=true when smaller ready template fits: %+v", proved)
	}
}

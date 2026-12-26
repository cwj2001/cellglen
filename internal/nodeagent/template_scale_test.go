package nodeagent

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestPlacementCatalog4096(t *testing.T) {
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 1 << 30})
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })
	h := newHarnessConfig(t, resources, 41000, 41020)
	h.cfg.Worker.MemoryMB = 128
	engine := &catalogStateEngine{stateEngine: h.engine}
	for i := range 4096 {
		id := fmt.Sprintf("tpl-%064x", i)
		h.cfg.Worker.Templates = append(h.cfg.Worker.Templates, worker.TemplateConfig{ID: id, CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256})
		engine.catalog = append(engine.catalog, worker.TemplateMetadata{ID: id, ManifestSHA256: testTemplateDigest(id), Profile: imagespec.Profile{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256}})
	}
	h.cfg.TemplateID = engine.catalog[0].ID
	h.engine.cfg = h.cfg.Worker
	h.agent, err = New(h.cfg, engine, resources)
	mustOK(t, err)
	h.server = httptest.NewUnstartedServer(h.agent.Handler())
	h.server.TLS, err = tlsMaterial(h.cfg.TLS, h.cfg.ID)
	mustOK(t, err)
	h.server.StartTLS()
	h.client, err = NewClient(ClientConfig{Address: h.server.URL, TLS: h.controller, NodeID: h.cfg.ID, Incarnation: h.agent.Incarnation(), ControllerIdentity: h.cfg.ControllerIdentity, ClusterID: h.cfg.ClusterID, Worker: h.cfg.Worker})
	mustOK(t, err)
	for _, service := range []Service{h.agent, h.client} {
		info, err := service.Info(t.Context())
		mustOK(t, err)
		if len(info.TemplateCatalog) != 4096 || len(info.Heartbeat.ReadyTemplates) != 4096 || info.Placement == nil || !info.Placement.Catalog.Complete {
			t.Fatalf("truncated catalog: %d/%d", len(info.TemplateCatalog), len(info.Heartbeat.ReadyTemplates))
		}
		body, err := json.Marshal(HeartbeatPayload{NodeHeartbeat: info.Heartbeat})
		mustOK(t, err)
		if len(body) <= 64<<10 || len(body) > MaxHeartbeatBytes {
			t.Fatalf("heartbeat bytes = %d", len(body))
		}
		info.Heartbeat.ReadyTemplates = slices.Delete(info.Heartbeat.ReadyTemplates, 1, 4095)
		mustOK(t, ValidateTemplateCatalog(info))
		info.TemplateCatalog[4095].Ready = false
		if ValidateTemplateCatalog(info) == nil {
			t.Fatal("accepted a non-ready tail after a sparse ready subset")
		}
		info.Heartbeat.ReadyTemplates = nil
		info.TemplateCatalog = append(info.TemplateCatalog, TemplateInfo{TemplateID: "z", Profile: engine.catalog[0].Profile, ManifestSHA256: engine.catalog[0].ManifestSHA256})
		if ValidateTemplateCatalog(info) == nil {
			t.Fatal("accepted 4097 catalog entries")
		}
	}
}

package deploymentcheck_test

import (
	"testing"

	"github.com/cwj2001/cellglen/internal/worker"
)

func TestCoordinatedMultiTemplateProfiles(t *testing.T) {
	t.Run("single node with multiple templates and default", func(t *testing.T) {
		f := fixture(t)
		f.nodes[0].Worker.TemplateDir = ""
		f.nodes[0].Worker.Templates = []worker.TemplateConfig{
			{ID: "agent-base", Dir: "/opt/cellglen/templates/agent-base", CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024},
			{ID: "python-large", Dir: "/opt/cellglen/templates/python-large", CPUCount: 2, MemoryMB: 1024, DiskSizeMB: 2048},
		}
		result := checkFixture(t, f)
		if !result.OK {
			t.Fatalf("valid multi-template node rejected: %+v", result)
		}
	})

	t.Run("heterogeneous cluster with default and catalog-only node", func(t *testing.T) {
		f := fixture(t)
		f.nodes[0].Worker.TemplateDir = ""
		f.nodes[0].Worker.Templates = []worker.TemplateConfig{
			{ID: "agent-base", Dir: "/opt/cellglen/templates/agent-base", CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024},
			{ID: "python", Dir: "/opt/cellglen/templates/python", CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024},
		}
		n2 := f.nodes[0]
		n2.ID = "node-b"
		n2.TemplateID = ""
		n2.Worker.CPUCount, n2.Worker.MemoryMB, n2.Worker.DiskSizeMB = 2, 1024, 2048
		n2.Worker.Templates = []worker.TemplateConfig{
			{ID: "rust", Dir: "/opt/cellglen/templates/rust", CPUCount: 2, MemoryMB: 1024, DiskSizeMB: 2048},
		}
		f.nodes = append(f.nodes, n2)
		entry2 := f.controller.Nodes[0]
		entry2.ID, entry2.Address, entry2.TemplateID = "node-b", "https://127.0.0.2:9443", ""
		entry2.CPUCount, entry2.MemoryMB, entry2.DiskSizeMB = 2, 1024, 2048
		f.controller.Nodes = append(f.controller.Nodes, entry2)
		g2 := f.gateway.Nodes[0]
		g2.ID, g2.Identity, g2.URL = "node-b", "node-b", entry2.Address
		f.gateway.Nodes = append(f.gateway.Nodes, g2)
		result := checkFixture(t, f)
		if !result.OK {
			t.Fatalf("heterogeneous multi-template cluster rejected: %+v", result)
		}
	})

	t.Run("catalog-only cluster with no default template", func(t *testing.T) {
		f := fixture(t)
		f.controller.TemplateID = ""
		f.controller.Nodes[0].TemplateID = ""
		f.nodes[0].TemplateID = ""
		f.nodes[0].Worker.TemplateDir = ""
		f.nodes[0].Worker.Templates = []worker.TemplateConfig{
			{ID: "python", Dir: "/opt/cellglen/templates/python", CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024},
			{ID: "rust", Dir: "/opt/cellglen/templates/rust", CPUCount: 2, MemoryMB: 1024, DiskSizeMB: 2048},
		}
		result := checkFixture(t, f)
		if !result.OK {
			t.Fatalf("catalog-only cluster rejected: %+v", result)
		}
	})
}

func TestCoordinatedMultiTemplateRejections(t *testing.T) {
	multiBase := func(t *testing.T) deploymentFixture {
		f := fixture(t)
		f.nodes[0].Worker.TemplateDir = ""
		f.nodes[0].Worker.Templates = []worker.TemplateConfig{
			{ID: "agent-base", Dir: "/opt/cellglen/templates/agent-base", CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024},
			{ID: "python", Dir: "/opt/cellglen/templates/python", CPUCount: 2, MemoryMB: 1024, DiskSizeMB: 2048},
		}
		return f
	}
	for _, tc := range []struct {
		name   string
		mutate func(*deploymentFixture)
	}{
		{"mixed templateDir and templates", func(f *deploymentFixture) {
			f.nodes[0].Worker.TemplateDir = "/opt/cellglen/template"
		}},
		{"duplicate template id", func(f *deploymentFixture) {
			f.nodes[0].Worker.Templates[1].ID = "agent-base"
		}},
		{"duplicate template dir", func(f *deploymentFixture) {
			f.nodes[0].Worker.Templates[1].Dir = f.nodes[0].Worker.Templates[0].Dir
		}},
		{"node default missing from templates", func(f *deploymentFixture) {
			f.nodes[0].Worker.Templates[0].ID = "rust"
		}},
		{"node default geometry mismatch", func(f *deploymentFixture) {
			f.nodes[0].Worker.Templates[0].CPUCount = 2
		}},
		{"remote controller declares worker.templates", func(f *deploymentFixture) {
			f.controller.Worker.TemplateDir = ""
			f.controller.Worker.Templates = f.nodes[0].Worker.Templates
		}},
		{"template dir aliases home", func(f *deploymentFixture) {
			f.nodes[0].Worker.Templates[1].Dir = f.nodes[0].Worker.Home
		}},
		{"template dir aliases stateDir", func(f *deploymentFixture) {
			f.nodes[0].Worker.Templates[1].Dir = f.nodes[0].StateDir
		}},
		{"controller default template not on any node", func(f *deploymentFixture) {
			f.controller.Nodes[0].TemplateID = ""
			f.nodes[0].TemplateID = ""
			f.nodes[0].Worker.Templates[0].ID = "rust"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := multiBase(t)
			tc.mutate(&f)
			result := checkFixture(t, f)
			if result.OK || len(result.Problems) == 0 {
				t.Fatalf("invalid multi-template profile was accepted (%s): %+v", tc.name, result)
			}
		})
	}
}

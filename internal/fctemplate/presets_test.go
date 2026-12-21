package fctemplate

import (
	"slices"
	"testing"
)

func TestPresetCatalog(t *testing.T) {
	names := []string{"base", "python", "node", "code-interpreter", "browser"}
	images := []string{"alpine:3.23", "python:3.12-alpine", "node:22-alpine", "python:3.12-slim", "debian:bookworm-slim"}
	if !slices.Equal(PresetNames(), names) || len(Presets()) != len(names) {
		t.Fatalf("presets: %v", Presets())
	}
	for i, name := range names {
		p, ok := LookupPreset(name)
		if !ok || p.Validate() != nil || p.Name != name || p.DefaultID != name || p.BaseImage != images[i] || p.IncludeCodeInterpreter != (i == 3) {
			t.Fatalf("preset %s: %+v (%v)", name, p, p.Validate())
		}
	}
	if _, ok := LookupPreset("unknown"); ok {
		t.Fatal("unknown preset found")
	}
	p, _ := LookupPreset("code-interpreter")
	if p.KernelEntrypoint != "/usr/local/bin/cellglen-codeinterp-kernel" || p.KernelScriptPath != "/usr/local/lib/cellglen/codeinterp-kernel.py" || p.RecommendedMemoryMiB != 1024 || p.RecommendedDiskMiB != 2048 || !slices.Equal(p.PythonPackages, []string{"numpy", "pandas", "matplotlib", "pillow"}) {
		t.Fatalf("kernel manifest: %+v", p)
	}
	p.PythonPackages[0] = "--invalid"
	if p.Validate() == nil {
		t.Error("invalid package accepted")
	}
	p, _ = LookupPreset("code-interpreter")
	if p.PythonPackages[0] != "numpy" {
		t.Error("mutating a lookup changed the catalog")
	}
	for _, change := range []func(*PresetSpec){
		func(p *PresetSpec) { p.Name = "../ci" },
		func(p *PresetSpec) { p.DefaultID = "" },
		func(p *PresetSpec) { p.BaseImage = "-bad" },
		func(p *PresetSpec) { p.KernelEntrypoint = "" },
		func(p *PresetSpec) { p.KernelScriptPath = "../kernel.py" },
		func(p *PresetSpec) { p.IncludeCodeInterpreter = false },
		func(p *PresetSpec) { p.RecommendedMemoryMiB = -1 },
		func(p *PresetSpec) { p.RecommendedDiskMiB = -1 },
	} {
		invalid := p
		change(&invalid)
		if invalid.Validate() == nil {
			t.Errorf("accepted invalid preset: %+v", invalid)
		}
	}
}

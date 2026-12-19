package templatebuild

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
)

func TestFakeBuilderDeterministicArtifactsAndLaunchManifest(t *testing.T) {
	builder := FakeBuilder{
		FirecrackerSHA256: strings.Repeat("a", 64),
		KernelSHA256:      strings.Repeat("b", 64),
		EnvdSHA256:        strings.Repeat("c", 64),
	}
	req := BuildRequest{Spec: BuildSpec{
		TemplateID: "app", BaseImage: "alpine", CPUCount: 2, MemoryMB: 256, DiskSizeMB: 3,
		StartCmd: "exec ./serve", ReadyCmd: "./ready",
	}}
	var identity string
	for _, id := range []string{"first", "second"} {
		req.BuildID, req.OutDir = id, filepath.Join(t.TempDir(), "out")
		artifact, err := builder.Build(t.Context(), req, nil)
		if err != nil {
			t.Fatal(err)
		}
		manifest, err := fctemplate.Read(artifact.Dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := manifest.ValidateArtifacts(artifact.Dir); err != nil {
			t.Fatal(err)
		}
		if manifest.VCPUs != 2 || manifest.MemMiB != 256 || manifest.RootfsBytes != 3<<20 ||
			manifest.FirecrackerSHA256 != builder.FirecrackerSHA256 || manifest.KernelSHA256 != builder.KernelSHA256 || manifest.EnvdSHA256 != builder.EnvdSHA256 {
			t.Fatalf("built manifest = %+v", manifest)
		}
		got, err := manifest.Identity()
		if err != nil {
			t.Fatal(err)
		}
		if identity != "" && got != identity {
			t.Fatalf("identical build geometry produced different identities: %s and %s", identity, got)
		}
		identity = got
		data, err := os.ReadFile(filepath.Join(artifact.Dir, "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		var app imagespec.Manifest
		if err := json.Unmarshal(data, &app); err != nil {
			t.Fatal(err)
		}
		if app.Version != 2 || app.Launch == nil || app.Launch.Mode != imagespec.ApplicationMode ||
			!slices.Equal(app.Launch.Command, []string{"/bin/sh", "-c", "exec ./serve"}) ||
			app.Launch.Readiness == nil || app.Launch.Readiness.Kind != "command" ||
			!slices.Equal(app.Launch.Readiness.Command, []string{"/bin/sh", "-c", "./ready"}) {
			t.Fatalf("invalid application manifest: %+v", app.Launch)
		}
	}
}

package worker

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/cwj2001/cellglen/internal/fctemplate"
)

func TestFirecrackerDynamicTemplateCheckpointRoundTrip(t *testing.T) {
	for _, mode := range []string{"legacy", "multi"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f := dynamicFirecrackerFixture(t, mode == "legacy")
			guest, _, live, _ := fcSuspensionFixture(t)
			f.w.resources, f.w.client, f.w.guestAddr = guest.w.resources, guest.w.client, guest.w.guestAddr
			freeze := f.w.client.Transport
			f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/unfreeze" {
					return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
				}
				return freeze.RoundTrip(r)
			})
			f.driver = &fcCycleDriver{state: "Running", ram: make([]byte, fcSparsePageSize)}
			spec, m := dynamicFCTemplate(t, f, "online")
			if mode == "multi" {
				m.Init = fctemplate.OCIInit
				writeFCTemplateManifest(t, spec.Dir, m)
			}
			meta, err := f.RegisterTemplate(ctx, spec)
			fcMust(t, err)
			i := dynamicFCInstance(spec)
			i.ID, i.Ports = live.ID, live.Ports
			fcMust(t, os.Mkdir(f.vmDir(i.ID), 0700))
			fcSparseDisk(t, filepath.Join(f.vmDir(i.ID), "rootfs.ext4"), m.RootfsBytes)
			s := fcCycleSnapshot(i, "p-online")
			capture, err := f.CaptureCheckpoint(ctx, i, s.ID)
			fcMust(t, err)
			if capture.Runtime != runtimeIdentityForManifest(m) || capture.Reference != s.EngineRef {
				t.Fatal("dynamic capture used another template's runtime")
			}
			fcMust(t, f.CheckpointCompatible(capture.Runtime))
			fcMust(t, f.TemplateCheckpointCompatible(spec.ID, capture.Runtime))
			if _, ok := f.LocalIncrementalBaseDir(ctx, "template-"+meta.ManifestSHA256, "", capture.Runtime); !ok {
				t.Fatal("generic base lookup did not find online template")
			}
			exports := t.TempDir()
			fcMust(t, os.Chmod(exports, 0700))
			path := filepath.Join(exports, "archive")
			fcMust(t, f.ExportCheckpoint(ctx, s, capture, path))
			d, encoded, _, err := fcReadArchiveDescriptor(ctx, openArchive(t, path))
			fcMust(t, err)
			if d.Init != m.Init || m.Init == "" && bytes.Contains(encoded, []byte(`"init"`)) {
				t.Fatalf("capture archive lost the template init or changed legacy bytes: %s", encoded)
			}
			file, err := os.Open(path)
			fcMust(t, err)
			defer file.Close()
			fcMust(t, f.PrepareCheckpointArchive(ctx, file, path, capture, 10<<20))
			graph, err := f.InspectCheckpointArchive(ctx, openArchive(t, path), capture.Runtime)
			fcMust(t, err)
			if graph.HeadID != capture.NativeID {
				t.Fatal("inspection changed the captured head")
			}
			alias := spec
			alias.ID = "other"
			_, err = f.RegisterTemplate(ctx, alias)
			fcMust(t, err)
			if _, err = f.InspectTemplateCheckpointArchive(ctx, alias.ID, openArchive(t, path), capture.Runtime); err == nil {
				t.Fatal("accepted an identically configured but differently tagged archive")
			}
			if err = f.PrepareTemplateCheckpointArchive(ctx, alias.ID, file, path, capture, 10<<20); err == nil {
				t.Fatal("published an archive under the wrong template ID")
			}
			sha, err := fileSHA256Hex(path)
			fcMust(t, err)
			fence, err := NewCheckpointImportFence("p-import", f.w.resources.Identity(), f.Config().Home, sha, graph)
			fcMust(t, err)
			fcMust(t, f.ImportCheckpoint(ctx, file, fence.ArtifactID, graph, fence))
			fcMust(t, f.ProveCheckpointGraph(ctx, fence.ArtifactID, graph))
			fcMust(t, f.RemoveCheckpointGraph(ctx, fence.ArtifactID, graph))

			// A restart can lose both registrations while the agent still
			// holds the capture evidence needed to retire this snapshot.
			fcMust(t, f.UnregisterTemplate(alias.ID))
			fcMust(t, f.UnregisterTemplate(spec.ID))
			if f.TemplateCheckpointCompatible(spec.ID, capture.Runtime) == nil {
				t.Fatal("lost template still available for restore")
			}
			fcMust(t, f.ProveCheckpointCapture(ctx, s, capture))
			foreign := capture
			foreign.NativeDigest = "sha256:" + digestBytes([]byte("other"))
			if f.ProveCheckpointCapture(ctx, s, foreign) == nil {
				t.Fatal("accepted foreign capture evidence without a template")
			}
			fcMust(t, f.RemoveSnapshot(ctx, s))
			fcMust(t, f.ProveSnapshotAbsent(ctx, s.ID))
		})
	}
}

func TestFirecrackerDynamicTemplateUntaggedCheckpoint(t *testing.T) {
	f := dynamicFirecrackerFixture(t, true)
	spec, m := dynamicFCTemplate(t, f, "online")
	_, err := f.RegisterTemplate(t.Context(), spec)
	fcMust(t, err)
	d := fcCheckpointDescriptor{Sizes: map[string]int64{"rootfs.ext4": m.RootfsBytes}}
	if _, err := f.resolveUntaggedDescriptorRuntime(d, ""); err == nil {
		t.Fatal("same-disk online and legacy templates did not make untagged descriptor ambiguous")
	}
	fcMust(t, f.UnregisterTemplate(spec.ID))
	got, err := f.resolveUntaggedDescriptorRuntime(d, "")
	fcMust(t, err)
	if got != runtimeIdentityForManifest(f.validatedTemplate) {
		t.Fatal("legacy template disappeared after removing online registration")
	}
	c := f.Config()
	dir, unique := buildFCTemplateDir(t, c.Firecracker, c.Kernel, 2, 256, 3, "envd-3", "mem-3", "state-3", nil)
	spec.Dir, spec.DiskSizeMB = dir, 3
	_, err = f.RegisterTemplate(t.Context(), spec)
	fcMust(t, err)
	d.Sizes["rootfs.ext4"] = unique.RootfsBytes
	got, err = f.resolveUntaggedDescriptorRuntime(d, "")
	fcMust(t, err)
	if got != runtimeIdentityForManifest(unique) {
		t.Fatal("unique dynamic disk geometry did not resolve")
	}
}

package templatebuild

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/klauspost/compress/zstd"
)

const (
	artifactTestTemplate = "alpine-build"
	artifactTestBuild    = "build-17"
	artifactTestApp      = `{"version":2,"launch":{"mode":"application","command":["/bin/sh","-c","echo ready"]}}`
)

func fixtureBundleDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func fixtureTemplateBundle(t *testing.T, app bool) (string, fctemplate.Manifest, BundleManifest, []byte) {
	t.Helper()
	dir := t.TempDir()
	rootfs := filepath.Join(dir, "rootfs.ext4")
	if err := os.WriteFile(rootfs, []byte("test rootfs"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(rootfs, fctemplate.MiB); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"snapshot.mem": "memory contents", "snapshot.state": "state contents"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if app {
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(artifactTestApp), 0640); err != nil {
			t.Fatal(err)
		}
	}
	pin := strings.Repeat("a", 64)
	m, err := (fctemplate.Manifest{
		Schema: fctemplate.Schema, VCPUs: 1, MemMiB: 128, DiskSizeMB: 1, DrivePath: firecracker.JailDisk,
		FirecrackerSHA256: pin, KernelSHA256: pin, EnvdSHA256: pin,
	}).Measure(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFixtureTemplateManifest(dir, m); err != nil {
		t.Fatal(err)
	}
	var dst bytes.Buffer
	b, err := PackBundle(t.Context(), artifactTestTemplate, artifactTestBuild, dir, &dst)
	if err != nil {
		t.Fatal(err)
	}
	return dir, m, b, dst.Bytes()
}

func writeFixtureTemplateManifest(dir string, m fctemplate.Manifest) error {
	manifest, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "template.json"), manifest, 0600)
}

func TestTemplateBundleRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name string
		app  bool
	}{{"agent", false}, {"application", true}} {
		t.Run(tc.name, func(t *testing.T) {
			dir, template, m, compressed := fixtureTemplateBundle(t, tc.app)
			identity, err := template.Identity()
			if err != nil || m.ManifestSHA256 != identity || m.TemplateManifest != template || m.Profile.CPUCount != 1 || m.Profile.MemoryMB != 128 || m.Profile.DiskSizeMB != 1 {
				t.Fatalf("unexpected manifest identity or machine profile: %+v (identity err=%v)", m, err)
			}
			if !bytes.HasPrefix(compressed, []byte{0x28, 0xb5, 0x2f, 0xfd}) || m.BundleSHA256 != fixtureBundleDigest(compressed) || m.BundleBytes != int64(len(compressed)) {
				t.Fatalf("invalid compressed digest or zstd frame: %v", m.BundleSHA256)
			}
			want := []string{"rootfs.ext4", "snapshot.mem", "snapshot.state", "template.json"}
			if tc.app {
				want = append([]string{"manifest.json"}, want...)
			}
			if len(m.Files) != len(want) {
				t.Fatalf("files = %+v, want %v", m.Files, want)
			}
			dest := t.TempDir()
			decoded, err := UnpackBundle(t.Context(), bytes.NewReader(compressed), m, dest)
			if err != nil || decoded != template {
				t.Fatalf("UnpackBundle: manifest=%+v, error=%v", decoded, err)
			}
			for i, f := range m.Files {
				original, err := os.ReadFile(filepath.Join(dir, want[i]))
				if err != nil {
					t.Fatal(err)
				}
				if f.Name != want[i] || f.RawBytes != int64(len(original)) || f.RawSHA256 != fixtureBundleDigest(original) {
					t.Fatalf("file %v does not describe source %q", f, want[i])
				}
				file := filepath.Join(dest, want[i])
				got, err := os.ReadFile(file)
				if err != nil || !bytes.Equal(got, original) {
					t.Fatalf("extracted %q differs from source: %v", want[i], err)
				}
				stat, err := os.Stat(file)
				if err != nil || uint32(stat.Mode().Perm()) != f.Mode {
					t.Fatalf("extracted file %q mode differs: %v", want[i], err)
				}
			}
		})
	}
}

func TestTemplateBundleV2AtPublicationLimit(t *testing.T) {
	dir, m, _, _ := fixtureTemplateBundle(t, false)
	m.LifecycleHooks = `{"pad":""}`
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	m.LifecycleHooks = fctemplate.LifecycleHooksJSON(`{"pad":"` + strings.Repeat("x", int(m.ManifestLimit())-len(b)-1) + `"}`)
	b, err = json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "template.json"), append(b, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	var archive bytes.Buffer
	bundle, err := PackBundle(ctx, artifactTestTemplate, artifactTestBuild, dir, &archive)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bundle.tar.zst")
	if err := os.WriteFile(path, archive.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(StoreConfig{LocalDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Publish(ctx, bundle.TemplateID, bundle.BuildID, bundle, path); err != nil {
		t.Fatal(err)
	}
	assertStoredBundle(t, store, bundle, archive.Bytes())
	got, err := UnpackBundle(ctx, &archive, bundle, t.TempDir())
	if err != nil || got != m {
		t.Fatalf("maximum-size v2 manifest did not round-trip: %v", err)
	}
}

func TestTemplateBundleV3SparseRoundTrip(t *testing.T) {
	dir, m, _, _ := fixtureTemplateBundle(t, true)
	mem := filepath.Join(dir, "snapshot.mem")
	f, err := os.OpenFile(mem, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	const size = 12<<20 + 15
	if _, err := f.WriteAt([]byte("tail"), size-4); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	m.Schema = fctemplate.SchemaV3
	m, err = m.Measure(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFixtureTemplateManifest(dir, m); err != nil {
		t.Fatal(err)
	}
	var data bytes.Buffer
	bundle, err := PackBundle(t.Context(), artifactTestTemplate, artifactTestBuild, dir, &data)
	if err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	got, err := UnpackBundle(t.Context(), bytes.NewReader(data.Bytes()), bundle, dst)
	if err != nil || got != m {
		t.Fatalf("v3 round trip: %v, manifest match=%t", err, got == m)
	}
	raw, err := os.ReadFile(filepath.Join(dst, "snapshot.mem"))
	if err != nil || len(raw) != size || string(raw[:15]) != "memory contents" || string(raw[size-4:]) != "tail" || !bytes.Equal(raw[15:size-4], make([]byte, size-19)) {
		t.Fatalf("wrong extracted sparse contents: %v", err)
	}
	for _, mutate := range []func(*BundleFile){
		func(f *BundleFile) { f.RootSHA256 = strings.Repeat("1", 64) },
		func(f *BundleFile) { f.RawSHA256, f.RootSHA256 = f.RootSHA256, "" },
		func(f *BundleFile) { f.RawSHA256 = f.RootSHA256 },
	} {
		bad := bundle
		bad.Files = append([]BundleFile(nil), bundle.Files...)
		mutate(&bad.Files[2])
		if err := bad.Validate(); err == nil {
			t.Fatal("bundle accepted substituted or ambiguous memory integrity pins")
		}
	}
	// Even a correctly checksummed archive must not write data in a v3 gap.
	var files []fixtureTarFile
	for _, file := range bundle.Files {
		body, err := os.ReadFile(filepath.Join(dir, file.Name))
		if err != nil {
			t.Fatal(err)
		}
		if file.Name == "snapshot.mem" {
			body[7<<20] = 1
		}
		files = append(files, fixtureTarFile{tar.Header{Name: file.Name, Mode: int64(file.Mode), Typeflag: tar.TypeReg}, body})
	}
	changed, compressed := fixtureCompressTar(t, bundle, files, nil)
	assertBundleUnpackRejected(t, changed, bytes.NewReader(compressed))
}

func TestTemplateBundleBindsExternalBaseAndVsock(t *testing.T) {
	ctx := t.Context()
	dir, template, legacy, _ := fixtureTemplateBundle(t, false)
	template.BaseImageSHA256, template.Vsock = fixtureBundleDigest([]byte("external base")), true
	if err := writeFixtureTemplateManifest(dir, template); err != nil {
		t.Fatal(err)
	}
	// The drive is an external restore dependency, not an archive member.
	var dst bytes.Buffer
	m, err := PackBundle(ctx, artifactTestTemplate, artifactTestBuild, dir, &dst)
	if err != nil {
		t.Fatal(err)
	}
	if m.ManifestSHA256 == legacy.ManifestSHA256 || len(m.Files) != len(legacy.Files) {
		t.Fatalf("unexpected shared-base bundle identity or file list: %+v", m)
	}
	store, err := OpenStore(StoreConfig{LocalDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bundle.tar.zst")
	if err := os.WriteFile(path, dst.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.Publish(ctx, artifactTestTemplate, artifactTestBuild, m, path); err != nil {
		t.Fatal(err)
	}
	bundle, stored, err := store.OpenBundle(ctx, artifactTestTemplate, artifactTestBuild)
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Close()
	decoded, err := UnpackBundle(ctx, bundle, stored, t.TempDir())
	if err != nil || decoded.BaseImageSHA256 != template.BaseImageSHA256 || !decoded.Vsock {
		t.Fatalf("unpacked manifest lost shared base or vsock: %+v, %v", decoded, err)
	}

	for _, tc := range []struct {
		name string
		edit func(*fctemplate.Manifest)
	}{
		{"change-base", func(m *fctemplate.Manifest) { m.BaseImageSHA256 = strings.Repeat("b", 64) }},
		{"drop-base", func(m *fctemplate.Manifest) { m.BaseImageSHA256 = "" }},
		{"disable-vsock", func(m *fctemplate.Manifest) { m.Vsock = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := stored
			tc.edit(&bad.TemplateManifest)
			if err := bad.Validate(); err == nil {
				t.Fatal("bundle identity accepted a changed restore dependency")
			}
			bad.ManifestSHA256, err = bad.TemplateManifest.Identity()
			if err != nil {
				t.Fatal(err)
			}
			assertBundleUnpackRejected(t, bad, bytes.NewReader(dst.Bytes()))
		})
	}
}

func TestTemplateBundleManifestBindsEveryRestoreFile(t *testing.T) {
	_, _, m, _ := fixtureTemplateBundle(t, true)
	for _, tc := range []struct {
		name string
		edit func(*BundleManifest)
	}{
		{"bad-compressed-sha", func(m *BundleManifest) { m.BundleSHA256 = strings.Repeat("A", 64) }},
		{"bad-template-sha", func(m *BundleManifest) { m.ManifestSHA256 = strings.Repeat("1", 64) }},
		{"bad-profile", func(m *BundleManifest) { m.Profile.MemoryMB++ }},
		{"bad-app-sha", func(m *BundleManifest) { m.Files[0].RawSHA256 = "not-a-digest" }},
		{"bad-rootfs-size", func(m *BundleManifest) { m.Files[1].RawBytes-- }},
		{"bad-memory-sha", func(m *BundleManifest) { m.Files[2].RawSHA256 = strings.Repeat("1", 64) }},
		{"bad-state-sha", func(m *BundleManifest) { m.Files[3].RawSHA256 = strings.Repeat("1", 64) }},
		{"bad-template-raw-sha", func(m *BundleManifest) { m.Files[4].RawSHA256 = "not-a-digest" }},
		{"missing-state", func(m *BundleManifest) { m.Files = append(m.Files[:3], m.Files[4]) }},
		{"unsorted-files", func(m *BundleManifest) { m.Files[2], m.Files[3] = m.Files[3], m.Files[2] }},
		{"special-mode", func(m *BundleManifest) { m.Files[2].Mode |= 04000 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := m
			bad.Files = append([]BundleFile(nil), m.Files...)
			tc.edit(&bad)
			if err := bad.Validate(); err == nil {
				t.Fatal("invalid manifest was accepted")
			}
		})
	}
}

func assertBundleUnpackRejected(t *testing.T, m BundleManifest, src io.Reader) {
	t.Helper()
	dest := t.TempDir()
	if _, err := UnpackBundle(t.Context(), src, m, dest); err == nil {
		t.Fatal("UnpackBundle accepted malformed data")
	}
	if entries, err := os.ReadDir(dest); err != nil || len(entries) != 0 {
		t.Fatalf("staging debris after rejection: %v, %v", entries, err)
	}
	if _, err := os.Lstat(filepath.Join(filepath.Dir(dest), "escaped")); !os.IsNotExist(err) {
		t.Fatalf("extraction escaped destination: %v", err)
	}
}

func TestTemplateBundleRejectsCompressedCorruptionAndOverrun(t *testing.T) {
	_, _, m, compressed := fixtureTemplateBundle(t, false)
	t.Run("corrupt", func(t *testing.T) {
		bad := append([]byte(nil), compressed...)
		bad[len(bad)/2] ^= 0xff
		assertBundleUnpackRejected(t, m, bytes.NewReader(bad))
	})
	t.Run("truncated", func(t *testing.T) {
		assertBundleUnpackRejected(t, m, bytes.NewReader(compressed[:len(compressed)-1]))
	})
	t.Run("wrong-digest", func(t *testing.T) {
		bad := m
		bad.BundleSHA256 = strings.Repeat("1", 64)
		assertBundleUnpackRejected(t, bad, bytes.NewReader(compressed))
	})
	t.Run("bounded-overrun", func(t *testing.T) {
		const extra = 1 << 16
		input := bytes.NewReader(append(append([]byte(nil), compressed...), make([]byte, extra)...))
		assertBundleUnpackRejected(t, m, input)
		if input.Len() < extra-1 {
			t.Fatalf("consumed %d bytes past the declared compressed length; want at most one", extra-input.Len())
		}
	})
}

type fixtureTarFile struct {
	header tar.Header
	data   []byte
}

func fixtureCompressTar(t *testing.T, m BundleManifest, files []fixtureTarFile, afterTar []byte) (BundleManifest, []byte) {
	t.Helper()
	var dst bytes.Buffer
	zw, err := zstd.NewWriter(&dst)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for _, f := range files {
		h := f.header
		h.Size = int64(len(f.data))
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if len(f.data) != 0 {
			if _, err := tw.Write(f.data); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(afterTar); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	m.BundleBytes, m.BundleSHA256 = int64(dst.Len()), fixtureBundleDigest(dst.Bytes())
	return m, dst.Bytes()
}

func TestTemplateBundleRejectsUntrustedTarEntries(t *testing.T) {
	dir, _, m, _ := fixtureTemplateBundle(t, true)
	var files []fixtureTarFile
	for _, f := range m.Files {
		data, err := os.ReadFile(filepath.Join(dir, f.Name))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, fixtureTarFile{tar.Header{Name: f.Name, Mode: int64(f.Mode), Typeflag: tar.TypeReg}, data})
	}
	for _, tc := range []struct {
		name string
		edit func([]fixtureTarFile) []fixtureTarFile
	}{
		{"corrupt-inner-app-file", func(f []fixtureTarFile) []fixtureTarFile {
			f[0].data = bytes.Replace(f[0].data, []byte("ready"), []byte("other"), 1)
			return f
		}},
		{"traversal", func(f []fixtureTarFile) []fixtureTarFile { f[0].header.Name = "../escaped"; return f }},
		{"absolute", func(f []fixtureTarFile) []fixtureTarFile { f[0].header.Name = "/escaped"; return f }},
		{"symlink", func(f []fixtureTarFile) []fixtureTarFile {
			f[0].header.Typeflag, f[0].header.Linkname, f[0].data = tar.TypeSymlink, "../escaped", nil
			return f
		}},
		{"hardlink", func(f []fixtureTarFile) []fixtureTarFile {
			f[0].header.Typeflag, f[0].header.Linkname, f[0].data = tar.TypeLink, "../escaped", nil
			return f
		}},
		{"device", func(f []fixtureTarFile) []fixtureTarFile {
			f[0].header.Typeflag, f[0].data = tar.TypeChar, nil
			return f
		}},
		{"hidden-pax", func(f []fixtureTarFile) []fixtureTarFile {
			f[0].header.PAXRecords = map[string]string{"comment": "hidden tar header"}
			return f
		}},
		{"expanded-file-overrun", func(f []fixtureTarFile) []fixtureTarFile {
			f[1].data = append(f[1].data, 0)
			return f
		}},
		{"duplicate", func(f []fixtureTarFile) []fixtureTarFile { return append(f, f[0]) }},
		{"missing", func(f []fixtureTarFile) []fixtureTarFile { return f[:len(f)-1] }},
		{"extra", func(f []fixtureTarFile) []fixtureTarFile {
			return append(f, fixtureTarFile{tar.Header{Name: "other", Mode: 0600, Typeflag: tar.TypeReg}, []byte("extra")})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutated, compressed := fixtureCompressTar(t, m, tc.edit(append([]fixtureTarFile(nil), files...)), nil)
			assertBundleUnpackRejected(t, mutated, bytes.NewReader(compressed))
		})
	}
	t.Run("authenticated-extra-decoded-data", func(t *testing.T) {
		mutated, compressed := fixtureCompressTar(t, m, files, make([]byte, 512))
		assertBundleUnpackRejected(t, mutated, bytes.NewReader(compressed))
	})
	t.Run("authenticated-template-json-with-wrong-identity", func(t *testing.T) {
		altered := append([]fixtureTarFile(nil), files...)
		altered[4].data = bytes.Replace(altered[4].data, []byte(`"vcpus": 1`), []byte(`"vcpus": 2`), 1)
		changed := m
		changed.Files = append([]BundleFile(nil), m.Files...)
		changed.Files[4].RawSHA256 = fixtureBundleDigest(altered[4].data)
		mutated, compressed := fixtureCompressTar(t, changed, altered, nil)
		assertBundleUnpackRejected(t, mutated, bytes.NewReader(compressed))
	})
}

func TestTemplateBundlePackRejectsInvalidSourceFiles(t *testing.T) {
	t.Run("restore-bytes-disagree-with-manifest", func(t *testing.T) {
		dir, _, _, _ := fixtureTemplateBundle(t, true)
		if err := os.WriteFile(filepath.Join(dir, "snapshot.state"), []byte("wrong contents"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := PackBundle(t.Context(), artifactTestTemplate, artifactTestBuild, dir, io.Discard); err == nil {
			t.Fatal("PackBundle accepted a corrupt restore file")
		}
	})
	t.Run("symlinked-application-manifest", func(t *testing.T) {
		dir, _, _, _ := fixtureTemplateBundle(t, false)
		donor := filepath.Join(t.TempDir(), "outside.json")
		if err := os.WriteFile(donor, []byte(artifactTestApp), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(donor, filepath.Join(dir, "manifest.json")); err != nil {
			t.Fatal(err)
		}
		if _, err := PackBundle(t.Context(), artifactTestTemplate, artifactTestBuild, dir, io.Discard); err == nil {
			t.Fatal("PackBundle followed an application manifest symlink")
		}
	})
}

func TestTemplateBundleDoesNotOverwriteExistingFiles(t *testing.T) {
	_, _, m, compressed := fixtureTemplateBundle(t, true)
	dest := t.TempDir()
	target := filepath.Join(dest, "snapshot.state")
	if err := os.WriteFile(target, []byte("keep me"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := UnpackBundle(t.Context(), bytes.NewReader(compressed), m, dest); err == nil {
		t.Fatal("unpack overwrote an existing file")
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "keep me" {
		t.Fatalf("existing file was modified or removed: %q, %v", got, err)
	}
	entries, err := os.ReadDir(dest)
	if err != nil || len(entries) != 1 {
		t.Fatalf("unpack left staging debris: %v, %v", entries, err)
	}
}

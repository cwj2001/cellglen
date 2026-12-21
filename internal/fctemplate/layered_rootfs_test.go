package fctemplate

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func writeLayeredFile(t *testing.T, root, name, data string) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
}

func requireDeltaFile(t *testing.T, root, name, want string) {
	t.Helper()
	path := filepath.Join(root, name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("%s is not a regular file: %v", name, err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != want {
		t.Fatalf("%s = %q, %v; want %q", name, data, err, want)
	}
}

func requireNoDelta(t *testing.T, root string, names ...string) {
	t.Helper()
	for _, name := range names {
		if _, err := os.Lstat(filepath.Join(root, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s to be absent, got %v", name, err)
		}
	}
}

func readDeltaTar(t *testing.T, dir string) []byte {
	t.Helper()
	var buf bytes.Buffer
	digest, n, err := WriteDeltaTar(t.Context(), dir, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(buf.Len()) || digest != fmt.Sprintf("%x", sha256.Sum256(buf.Bytes())) {
		t.Fatalf("reported tar identity %s (%d bytes) does not match output", digest, n)
	}
	return buf.Bytes()
}

func TestLayeredDeltaEntries(t *testing.T) {
	base, template := t.TempDir(), t.TempDir()
	delta := filepath.Join(t.TempDir(), "delta")
	for _, root := range []string{base, template} {
		writeLayeredFile(t, root, "unchanged", "keep")
		writeLayeredFile(t, root, "executable", "script")
		if err := os.Symlink("missing", filepath.Join(root, "same-link")); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(template, "executable"), 0751); err != nil {
		t.Fatal(err)
	}
	writeLayeredFile(t, base, "modified", "old")
	writeLayeredFile(t, template, "modified", "new")
	writeLayeredFile(t, template, "added", "data")
	if err := os.Symlink("old", filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("new", filepath.Join(template, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/absent", filepath.Join(template, "added-link")); err != nil {
		t.Fatal(err)
	}
	stats, err := BuildLayeredDelta(t.Context(), base, template, delta)
	if err != nil {
		t.Fatal(err)
	}
	if stats != (DeltaStats{Added: 2, Modified: 3, Unchanged: 2}) {
		t.Fatalf("unexpected changes: %+v", stats)
	}
	requireDeltaFile(t, delta, "modified", "new")
	requireDeltaFile(t, delta, "added", "data")
	requireDeltaFile(t, delta, "executable", "script")
	requireNoDelta(t, delta, "unchanged", "same-link")
	if info, err := os.Stat(filepath.Join(delta, "executable")); err != nil || info.Mode().Perm() != 0751 {
		t.Fatalf("executable mode: %v, %v", info, err)
	}
	for name, want := range map[string]string{"link": "new", "added-link": "/absent"} {
		if got, err := os.Readlink(filepath.Join(delta, name)); err != nil || got != want {
			t.Fatalf("%s -> %q, %v; want %q", name, got, err, want)
		}
	}
}

func TestDeltaDirectoryModesAndTypeChanges(t *testing.T) {
	base, template, delta := t.TempDir(), t.TempDir(), t.TempDir()
	for _, root := range []string{base, template} {
		writeLayeredFile(t, root, "unchanged/keep", "same")
		writeLayeredFile(t, root, "parent/keep", "same")
		if err := os.Mkdir(filepath.Join(root, "empty"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	writeLayeredFile(t, template, "parent/nested/added", "new")
	writeLayeredFile(t, base, "to-file/sub/old", "old")
	writeLayeredFile(t, template, "to-file", "replacement")
	writeLayeredFile(t, base, "to-dir", "old")
	writeLayeredFile(t, template, "to-dir/new", "replacement")
	for _, root := range []string{base, template} {
		if err := os.Chmod(filepath.Join(root, "parent"), 0750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(template, "empty"), 0711); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildLayeredDelta(t.Context(), base, template, delta); err != nil {
		t.Fatal(err)
	}
	requireDeltaFile(t, delta, "parent/nested/added", "new")
	requireDeltaFile(t, delta, "to-file", "replacement")
	requireDeltaFile(t, delta, "to-dir/new", "replacement")
	requireNoDelta(t, delta, "unchanged", "parent/keep", ".wh.to-dir", ".wh.to-file")
	for name, mode := range map[string]os.FileMode{"empty": 0711, "parent": 0750} {
		if info, err := os.Stat(filepath.Join(delta, name)); err != nil || !info.IsDir() || info.Mode().Perm() != mode {
			t.Fatalf("directory %s: %v, %v", name, info, err)
		}
	}
}

func TestWhiteoutsAndDeterministicDeltaTar(t *testing.T) {
	base, template := t.TempDir(), t.TempDir()
	for _, name := range []string{"gone", "removed/sub/file", "marked", "part/deleted"} {
		writeLayeredFile(t, base, name, "old")
	}
	for _, root := range []string{base, template} {
		writeLayeredFile(t, root, "part/keep", "same")
	}
	writeLayeredFile(t, template, ".wh.marked", "")
	writeLayeredFile(t, template, ".wh.unseen", "")
	writeLayeredFile(t, template, "part/new", "contents")
	writeLayeredFile(t, template, "part-other", "sibling")
	if err := os.Symlink("part/new", filepath.Join(template, "link")); err != nil {
		t.Fatal(err)
	}
	var first []byte
	for i := range 2 {
		delta := t.TempDir()
		stats, err := BuildLayeredDelta(t.Context(), base, template, delta)
		if err != nil {
			t.Fatal(err)
		}
		if stats.Whiteouts != 5 || stats.OpaqueDirs != 0 {
			t.Fatalf("unexpected markers: %+v", stats)
		}
		for _, name := range []string{".wh.gone", ".wh.removed", ".wh.marked", ".wh.unseen", "part/.wh.deleted"} {
			requireDeltaFile(t, delta, name, "")
		}
		requireNoDelta(t, delta, "removed", "gone", "part/keep", "part/.wh..wh..opq")
		stamp := time.Unix(int64(100+i), 0)
		if err := os.Chtimes(filepath.Join(delta, "part/new"), stamp, stamp); err != nil {
			t.Fatal(err)
		}
		data := readDeltaTar(t, delta)
		if i == 0 {
			first = data
		} else if !bytes.Equal(first, data) {
			t.Fatal("tar changed across builds with different timestamps")
		}
	}
	var names []string
	tr := tar.NewReader(bytes.NewReader(first))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		switch h.Name {
		case "link":
			if h.Typeflag != tar.TypeSymlink || h.Linkname != "part/new" {
				t.Fatalf("bad symlink: %+v", h)
			}
		case "part":
			if h.Typeflag != tar.TypeDir {
				t.Fatalf("bad directory: %+v", h)
			}
		case "part/new", "part-other":
			want := map[string]string{"part/new": "contents", "part-other": "sibling"}[h.Name]
			if data, err := io.ReadAll(tr); err != nil || string(data) != want {
				t.Fatalf("tar %s = %q, %v", h.Name, data, err)
			}
		default:
			if h.Typeflag != tar.TypeReg || h.Size != 0 {
				t.Fatalf("bad whiteout: %+v", h)
			}
		}
	}
	want := []string{".wh.gone", ".wh.marked", ".wh.removed", ".wh.unseen", "link", "part", "part-other", "part/.wh.deleted", "part/new"}
	if !slices.Equal(names, want) {
		t.Fatalf("tar entries = %q; want %q", names, want)
	}
}

func TestOpaqueDirectories(t *testing.T) {
	base, template, delta := t.TempDir(), t.TempDir(), t.TempDir()
	for _, name := range []string{"replaced/old", "replaced/sub/old", "empty/old", "explicit/gone", "modified/item"} {
		writeLayeredFile(t, base, name, "old")
	}
	writeLayeredFile(t, template, "replaced/new", "new")
	writeLayeredFile(t, template, "modified/item", "new")
	if err := os.Mkdir(filepath.Join(template, "empty"), 0755); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{base, template} {
		writeLayeredFile(t, root, "explicit/sub/keep", "unchanged")
	}
	writeLayeredFile(t, template, "explicit/.wh..wh..opq", "")
	stats, err := BuildLayeredDelta(t.Context(), base, template, delta)
	if err != nil {
		t.Fatal(err)
	}
	if stats.OpaqueDirs != 4 || stats.Whiteouts != 0 {
		t.Fatalf("unexpected markers: %+v", stats)
	}
	for _, dir := range []string{"replaced", "empty", "explicit", "modified"} {
		requireDeltaFile(t, delta, dir+"/.wh..wh..opq", "")
	}
	requireDeltaFile(t, delta, "explicit/sub/keep", "unchanged")
	requireDeltaFile(t, delta, "replaced/new", "new")
	requireDeltaFile(t, delta, "modified/item", "new")
	requireNoDelta(t, delta, "replaced/.wh.old", "replaced/sub", "empty/.wh.old", "explicit/.wh.gone")
	tr := tar.NewReader(bytes.NewReader(readDeltaTar(t, delta)))
	var markers []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Base(h.Name) == ".wh..wh..opq" && h.Typeflag == tar.TypeReg && h.Size == 0 {
			markers = append(markers, filepath.Dir(h.Name))
		}
	}
	if !slices.Equal(markers, []string{"empty", "explicit", "modified", "replaced"}) {
		t.Fatalf("opaque directories in tar: %v", markers)
	}
}

func TestWhiteoutAndOpaqueNativeRoundTrip(t *testing.T) {
	for _, marker := range []string{".wh.removed", ".wh..wh..opq"} {
		t.Run(marker, func(t *testing.T) {
			base, template, delta := t.TempDir(), t.TempDir(), t.TempDir()
			writeLayeredFile(t, template, "dir/"+marker, "")
			writeLayeredFile(t, template, "dir/keep", "data")
			writeLayeredFile(t, base, "dir/keep", "data")
			before := readDeltaTar(t, template)
			err := ConvertDeltaToNative(t.Context(), template)
			if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.ENOTSUP) {
				requireDeltaFile(t, template, "dir/"+marker, "")
				t.Skipf("native marker not permitted: %v", err)
			}
			if err != nil {
				t.Fatal(err)
			}
			requireNoDelta(t, template, "dir/"+marker)
			if marker == ".wh.removed" {
				info, err := os.Lstat(filepath.Join(template, "dir/removed"))
				if err != nil || info.Mode()&os.ModeCharDevice == 0 || info.Sys().(*syscall.Stat_t).Rdev != 0 {
					t.Fatalf("not a 0/0 device: %v, %v", info, err)
				}
			} else {
				var buf [1]byte
				if n, err := syscall.Getxattr(filepath.Join(template, "dir"), "trusted.overlay.opaque", buf[:]); err != nil || n != 1 || buf[0] != 'y' {
					t.Fatalf("opaque xattr = %q, %v", buf, err)
				}
			}
			if !bytes.Equal(before, readDeltaTar(t, template)) {
				t.Fatal("native and OCI representations yielded different tar streams")
			}
			if _, err := BuildLayeredDelta(t.Context(), base, template, delta); err != nil {
				t.Fatal(err)
			}
			requireDeltaFile(t, delta, "dir/"+marker, "")
			if marker == ".wh..wh..opq" {
				requireDeltaFile(t, delta, "dir/keep", "data")
			} else {
				requireNoDelta(t, delta, "dir/keep")
			}
		})
	}
}

func TestLayeredDeltaCancellationAndExistingOutput(t *testing.T) {
	base, template, delta := t.TempDir(), t.TempDir(), t.TempDir()
	writeLayeredFile(t, template, "file", "new")
	writeLayeredFile(t, delta, "file", "original")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := BuildLayeredDelta(ctx, base, template, delta); !errors.Is(err, context.Canceled) {
		t.Fatalf("build: %v", err)
	}
	if _, _, err := WriteDeltaTar(ctx, template, io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatalf("tar: %v", err)
	}
	if _, err := BuildLayeredDelta(t.Context(), base, template, delta); err == nil {
		t.Fatal("accepted a dirty output directory")
	}
	requireDeltaFile(t, delta, "file", "original")
}

func TestPublishLayeredRootfs(t *testing.T) {
	base, template, out := t.TempDir(), t.TempDir(), t.TempDir()
	writeLayeredFile(t, base, "unchanged", "keep")
	writeLayeredFile(t, template, "unchanged", "keep")
	writeLayeredFile(t, template, "added", "new")
	digest := strings.Repeat("a", 64)
	m, err := PublishLayeredRootfs(t.Context(), base, template, digest, out)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(out, "delta.tar"))
	if err != nil {
		t.Fatal(err)
	}
	want := LayeredRootfsManifest{
		BaseID: digest, BaseSHA256: digest, DeltaSHA256: fmt.Sprintf("%x", sha256.Sum256(data)),
		DeltaBytes: int64(len(data)), OverlayLayout: OverlayLayout,
	}
	if got, err := ReadLayeredRootfsManifest(out); err != nil || got != want || m != want {
		t.Fatalf("published %+v, read %+v, want %+v: %v", m, got, want, err)
	}
	tr := tar.NewReader(bytes.NewReader(data))
	if h, err := tr.Next(); err != nil || h.Name != "added" {
		t.Fatalf("delta entry: %+v, %v", h, err)
	}
	if body, err := io.ReadAll(tr); err != nil || string(body) != "new" {
		t.Fatalf("delta payload: %q, %v", body, err)
	}
	if h, err := tr.Next(); err != io.EOF {
		t.Fatalf("unexpected delta entry: %+v, %v", h, err)
	}
}

func TestLayeredRootfsManifest(t *testing.T) {
	dir := t.TempDir()
	base := strings.Repeat("a", 64)
	m := LayeredRootfsManifest{
		BaseID: base, BaseSHA256: base, DeltaSHA256: strings.Repeat("b", 64),
		DeltaBytes: 2048, OverlayLayout: OverlayLayout,
	}
	if err := WriteLayeredRootfsManifest(dir, m); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "layered-rootfs.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	want := map[string]any{
		"base_id": base, "base_sha256": base, "delta_sha256": m.DeltaSHA256,
		"delta_bytes": float64(2048), "overlay_layout": "vda-base-ro+vdb-delta-ro+vdc-upper-rw",
	}
	if err := json.Unmarshal(data, &fields); err != nil || !reflect.DeepEqual(fields, want) {
		t.Fatalf("manifest fields: %v, %v", fields, err)
	}
	for name, breakField := range map[string]func(*LayeredRootfsManifest){
		"different base": func(m *LayeredRootfsManifest) { m.BaseID = m.DeltaSHA256 },
		"bad ID":         func(m *LayeredRootfsManifest) { m.BaseID, m.BaseSHA256 = "../bad", "../bad" },
		"uppercase":      func(m *LayeredRootfsManifest) { m.DeltaSHA256 = strings.ToUpper(m.DeltaSHA256) },
		"short digest":   func(m *LayeredRootfsManifest) { m.DeltaSHA256 = "abc" },
		"missing size":   func(m *LayeredRootfsManifest) { m.DeltaBytes = 0 },
		"negative size":  func(m *LayeredRootfsManifest) { m.DeltaBytes = -1 },
		"wrong layout":   func(m *LayeredRootfsManifest) { m.OverlayLayout = "vda-rw" },
	} {
		bad := m
		breakField(&bad)
		if bad.Validate() == nil || WriteLayeredRootfsManifest(dir, bad) == nil {
			t.Errorf("accepted %s", name)
		}
	}
	if got, err := ReadLayeredRootfsManifest(dir); err != nil || got != m {
		t.Fatalf("manifest round trip: %+v, %v", got, err)
	}
	for _, bad := range []string{
		strings.Replace(string(data), "{", `{"extra":true,`, 1), string(data) + "{}",
		strings.Replace(string(data), "2048", "0", 1),
	} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadLayeredRootfsManifest(dir); err == nil {
			t.Errorf("accepted invalid manifest %s", bad)
		}
	}
}

func TestLayeredDrivesAndBootArgs(t *testing.T) {
	data, err := json.Marshal(LayeredDrives("/base", "/delta", "/upper"))
	if err != nil {
		t.Fatal(err)
	}
	var drives []map[string]any
	want := []map[string]any{
		{"drive_id": "rootfs-base", "path_on_host": "/base", "is_root_device": false, "is_read_only": true},
		{"drive_id": "delta", "path_on_host": "/delta", "is_root_device": false, "is_read_only": true},
		{"drive_id": "upper", "path_on_host": "/upper", "is_root_device": false, "is_read_only": false},
	}
	if err := json.Unmarshal(data, &drives); err != nil || !reflect.DeepEqual(drives, want) {
		t.Fatalf("Firecracker drives: %s, %v", data, err)
	}
	args := strings.Fields(LayeredBootArgs())
	for _, arg := range []string{"root=/dev/vda", "ro", "rootfstype=ext4", "cellglen.overlay=1", "cellglen.lower=/dev/vdb:/dev/vda", "cellglen.upper=/dev/vdc"} {
		if !slices.Contains(args, arg) {
			t.Errorf("missing %s in %v", arg, args)
		}
	}
}

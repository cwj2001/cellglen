// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

type layerTestEntry struct {
	typ       byte
	name      string
	data      string
	target    string
	mode      int64
	exactMode bool
	uid       int
	gid       int
	format    tar.Format
	mtime     time.Time
}

var layerTestLimits = Limits{MaxLayerBytes: 1 << 20, MaxTotalBytes: 4 << 20, MaxFiles: 128}

func layerTestTar(t *testing.T, entries ...layerTestEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, e := range entries {
		if e.typ == 0 {
			e.typ = tar.TypeReg
		}
		if e.mode == 0 && !e.exactMode {
			e.mode = 0o644
			if e.typ == tar.TypeDir {
				e.mode = 0o755
			}
		}
		h := &tar.Header{
			Typeflag: e.typ, Name: e.name, Mode: e.mode, Linkname: e.target, Size: int64(len(e.data)),
			Uid: e.uid, Gid: e.gid, Format: e.format, ModTime: e.mtime,
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func layerTestRoot(t *testing.T, limits Limits) *extractor {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return &extractor{root: root, limits: limits}
}

func layerTestApply(t *testing.T, e *extractor, entries ...layerTestEntry) {
	t.Helper()
	if err := e.apply(t.Context(), bytes.NewReader(layerTestTar(t, entries...)), layerTar); err != nil {
		t.Fatal(err)
	}
}

func layerTestContents(t *testing.T, e *extractor, name, want string) {
	t.Helper()
	if got, err := e.root.ReadFile(name); err != nil || string(got) != want {
		t.Fatalf("read %q = %q, %v; want %q", name, got, err, want)
	}
}

func layerTestAbsent(t *testing.T, e *extractor, names ...string) {
	t.Helper()
	for _, name := range names {
		if _, err := e.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("lstat %q = %v; want not exist", name, err)
		}
	}
}

func TestLayerExtractWhiteoutsOnlyHideLowerEntries(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(fmt.Sprintf("markersLast=%t", late), func(t *testing.T) {
			e := layerTestRoot(t, layerTestLimits)
			layerTestApply(t, e,
				layerTestEntry{name: "tree/stale/nested", data: "lower"},
				layerTestEntry{name: "tree/reused/old", data: "lower"},
				layerTestEntry{name: "other/item", data: "lower"},
				layerTestEntry{name: "stable", data: "kept"},
				layerTestEntry{typ: tar.TypeSymlink, name: "alias", target: "tree"},
			)
			adds := []layerTestEntry{
				{name: "tree/reused/new", data: "upper"},
				{name: "other/item", data: "replacement"},
				{name: "alias/new", data: "new directory"},
			}
			markers := []layerTestEntry{
				{name: "tree/reused/.wh.old"},
				{name: "tree/.wh..wh..opq"},
				{name: "other/.wh.item"},
				{name: "alias/.wh.missing"},
				{name: ".wh.alias"},
				{name: "empty/opaque/.wh..wh..opq"},
			}
			entries := append(markers, adds...)
			if late {
				entries = append(adds, markers...)
			}
			layerTestApply(t, e, entries...)
			layerTestContents(t, e, "tree/reused/new", "upper")
			layerTestContents(t, e, "other/item", "replacement")
			layerTestContents(t, e, "stable", "kept")
			layerTestContents(t, e, "alias/new", "new directory")
			layerTestAbsent(t, e, "tree/stale", "tree/reused/old", "tree/reused/.wh.old", "tree/.wh..wh..opq", "other/.wh.item", ".wh.alias", "empty/opaque/.wh..wh..opq")
			if info, err := e.root.Stat("empty/opaque"); err != nil || !info.IsDir() {
				t.Fatalf("new opaque directory: %v, %v", info, err)
			}
		})
	}
}

func TestLayerExtractOpaqueRootAndPathReplacements(t *testing.T) {
	e := layerTestRoot(t, layerTestLimits)
	layerTestApply(t, e,
		layerTestEntry{name: "lower", data: "old"},
		layerTestEntry{name: "directory/child", data: "nested"},
		layerTestEntry{name: "plain", data: "plain file"},
		layerTestEntry{typ: tar.TypeDir, name: "sealed", mode: 0o6000},
		layerTestEntry{name: "sealed/child", data: "hidden"},
	)
	layerTestApply(t, e,
		layerTestEntry{name: "directory", data: "now a file"},
		layerTestEntry{typ: tar.TypeDir, name: "plain"},
		layerTestEntry{name: "plain/child", data: "now a directory"},
		layerTestEntry{name: ".wh.sealed"},
	)
	layerTestContents(t, e, "directory", "now a file")
	layerTestContents(t, e, "plain/child", "now a directory")
	layerTestAbsent(t, e, "sealed")
	layerTestApply(t, e,
		layerTestEntry{name: "final", data: "last"},
		layerTestEntry{name: ".wh..wh..opq"},
	)
	layerTestContents(t, e, "final", "last")
	layerTestAbsent(t, e, "lower", "directory", "plain")
	entries, err := os.ReadDir(e.root.Name())
	if err != nil || len(entries) != 1 || entries[0].Name() != "final" {
		t.Fatalf("root entries after opaque whiteout: %v, %v", entries, err)
	}
}

func TestLayerExtractPreservesSafeModesAndLinks(t *testing.T) {
	e := layerTestRoot(t, layerTestLimits)
	layerTestApply(t, e,
		layerTestEntry{typ: tar.TypeDir, name: "shared", mode: 0o7555},
		layerTestEntry{name: "shared/program", data: "binary", mode: 0o6751},
		layerTestEntry{typ: tar.TypeLink, name: "copy", target: "./shared/program", mode: 0o777},
		layerTestEntry{typ: tar.TypeSymlink, name: "shared/link", target: "../copy"},
		layerTestEntry{typ: tar.TypeChar, name: "device"},
		layerTestEntry{typ: tar.TypeBlock, name: "block"},
		layerTestEntry{typ: tar.TypeFifo, name: "fifo"},
	)
	for name, want := range map[string]os.FileMode{
		"shared": os.ModeDir | os.ModeSticky | 0o555, "shared/program": 0o751, "copy": 0o751,
	} {
		if info, err := e.root.Lstat(name); err != nil || info.Mode() != want {
			t.Fatalf("lstat %q: got %v, %v; want mode %v", name, info, err, want)
		}
	}
	target, err := e.root.Readlink("shared/link")
	if err != nil || target != "../copy" {
		t.Fatalf("symlink = %q, %v", target, err)
	}
	program, err := e.root.Stat("shared/program")
	if err != nil {
		t.Fatal(err)
	}
	copyInfo, err := e.root.Stat("copy")
	if err != nil || !os.SameFile(program, copyInfo) {
		t.Fatalf("hardlink does not share inode: %v, %v", copyInfo, err)
	}
	layerTestAbsent(t, e, "device", "block", "fifo")
	layerTestApply(t, e,
		layerTestEntry{typ: tar.TypeLink, name: "lower-link", target: "copy"},
		layerTestEntry{name: "shared/program", data: "new contents"},
	)
	layerTestContents(t, e, "shared/program", "new contents")
	layerTestContents(t, e, "lower-link", "binary")
	layerTestContents(t, e, "shared/link", "binary")
	if info, err := e.root.Stat("shared"); err != nil || info.Mode() != os.ModeDir|os.ModeSticky|0o555 {
		t.Fatalf("read-only directory mode not restored: %v, %v", info, err)
	}
	// Remove the read-only directory as an unprivileged test user as well.
	layerTestApply(t, e, layerTestEntry{name: ".wh.shared"})
}

func TestLayerExtractRejectsUnsafePaths(t *testing.T) {
	cases := []layerTestEntry{
		{name: "../outside"},
		{name: "/outside"},
		{name: "dir/../inside"},
		{name: `dir\file`},
		{name: "dir/.wh.inner/file"},
		{name: strings.Repeat("d/", layerMaxDepth) + "file"},
		{name: ".wh."},
		{name: ".wh.."},
		{name: ".wh..."},
		{name: ".wh..wh.hidden"},
		{name: ".wh.target", data: "not empty"},
		{typ: tar.TypeSymlink, name: ".wh.target", target: "kept"},
		{typ: tar.TypeSymlink, name: "link", target: `/outside\file`},
		{typ: tar.TypeSymlink, name: "a/link", target: "../../outside"},
		{typ: tar.TypeSymlink, name: "link", target: "link"},
		{typ: tar.TypeLink, name: "hard", target: "../outside"},
		{typ: tar.TypeLink, name: "hard", target: "/outside"},
		{typ: tar.TypeLink, name: "hard", target: "missing"},
		{typ: tar.TypeLink, name: "hard", target: "dir"},
		{typ: tar.TypeLink, name: "hard", target: "alias"},
		{typ: tar.TypeLink, name: "hard", target: "alias/kept"},
		{name: "alias/new", data: "must not be redirected"},
		{name: "alias/.wh.kept"},
		{name: "alias/nested/.wh..wh..opq"},
	}
	for i, entry := range cases {
		t.Run(fmt.Sprintf("%d_%s", i, entry.name), func(t *testing.T) {
			e := layerTestRoot(t, layerTestLimits)
			layerTestApply(t, e,
				layerTestEntry{name: "dir/kept", data: "before"},
				layerTestEntry{typ: tar.TypeSymlink, name: "alias", target: "dir"},
			)
			if err := e.apply(t.Context(), bytes.NewReader(layerTestTar(t, entry)), layerTar); err == nil {
				t.Fatal("accepted unsafe layer entry")
			}
			layerTestContents(t, e, "dir/kept", "before")
			layerTestAbsent(t, e, "dir/new")
		})
	}
}

func TestLayerExtractRejectsEscapeCreatedByLaterSymlink(t *testing.T) {
	e := layerTestRoot(t, layerTestLimits)
	layerTestApply(t, e, layerTestEntry{typ: tar.TypeSymlink, name: "indirect", target: "a/jump/../outside"})
	archive := layerTestTar(t, layerTestEntry{typ: tar.TypeSymlink, name: "a/jump", target: "/"})
	if err := e.apply(t.Context(), bytes.NewReader(archive), layerTar); err == nil || !strings.Contains(err.Error(), "escapes layer root") {
		t.Fatalf("later-layer escape error = %v", err)
	}
}

func TestLayerExtractNormalizesDistroSymlinks(t *testing.T) {
	type distroLink struct{ name, target, stored string }
	cases := []struct {
		name, file string
		links      []distroLink
	}{
		{"Alpine loader", "lib/libc.musl-x86_64.so.1", []distroLink{
			{"lib/ld-musl-x86_64.so.1", "/lib/libc.musl-x86_64.so.1", "libc.musl-x86_64.so.1"},
		}},
		{"Debian Ubuntu loader", "lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", []distroLink{
			{"lib64/ld-linux-x86-64.so.2", "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", "../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"},
		}},
		{"Debian Ubuntu alternatives", "usr/bin/vim.basic", []distroLink{
			{"usr/bin/editor", "/etc/alternatives/editor", "../../etc/alternatives/editor"},
			{"etc/alternatives/editor", "/usr/bin/vim.basic", "../../usr/bin/vim.basic"},
		}},
		{"RHEL CA bundle", "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", []distroLink{
			{"etc/pki/tls/certs/ca-bundle.crt", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "../../ca-trust/extracted/pem/tls-ca-bundle.pem"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := layerTestRoot(t, layerTestLimits)
			entries := []layerTestEntry{{name: tc.file, data: tc.name}}
			for _, link := range tc.links {
				entries = append(entries, layerTestEntry{typ: tar.TypeSymlink, name: link.name, target: link.target})
			}
			layerTestApply(t, e, entries...)
			for _, link := range tc.links {
				if got, err := e.root.Readlink(link.name); err != nil || got != link.stored {
					t.Fatalf("readlink %q = %q, %v; want %q", link.name, got, err, link.stored)
				}
				layerTestContents(t, e, link.name, tc.name)
				if got, err := os.ReadFile(filepath.Join(e.root.Name(), link.name)); err != nil || string(got) != tc.name {
					t.Fatalf("host read through %q = %q, %v", link.name, got, err)
				}
			}
		})
	}
}

func TestLayerExtractAbsoluteSymlinksClampAtRoot(t *testing.T) {
	e := layerTestRoot(t, layerTestLimits)
	layerTestApply(t, e,
		layerTestEntry{name: "payload", data: "guest root"},
		layerTestEntry{typ: tar.TypeSymlink, name: "root", target: "/"},
		layerTestEntry{typ: tar.TypeSymlink, name: "a/b/root", target: "//../.././"},
		layerTestEntry{typ: tar.TypeSymlink, name: "a/b/parent", target: "/a"},
		layerTestEntry{typ: tar.TypeSymlink, name: "a/b/current", target: "/a/b"},
		layerTestEntry{typ: tar.TypeSymlink, name: "a/b/file", target: "/../..//other/../payload"},
	)
	for name, want := range map[string]string{
		"root": ".", "a/b/root": "../..", "a/b/parent": "..", "a/b/current": ".", "a/b/file": "../../payload",
	} {
		if got, err := e.root.Readlink(name); err != nil || got != want {
			t.Fatalf("readlink %q = %q, %v; want %q", name, got, err, want)
		}
	}
	layerTestContents(t, e, "root/payload", "guest root")
	layerTestContents(t, e, "a/b/root/payload", "guest root")
	layerTestContents(t, e, "a/b/file", "guest root")
}

func TestLayerExtractSymlinkHopLimit(t *testing.T) {
	for _, repeated := range []bool{false, true} {
		t.Run(fmt.Sprintf("repeated=%t", repeated), func(t *testing.T) {
			e := layerTestRoot(t, layerTestLimits)
			entries := []layerTestEntry{{name: "payload", data: "kept"}}
			end := "last"
			if repeated {
				entries = append(entries,
					layerTestEntry{typ: tar.TypeSymlink, name: "bounce", target: "."},
					layerTestEntry{typ: tar.TypeSymlink, name: end, target: strings.Repeat("bounce/", 39) + "payload"},
				)
			} else {
				target := "payload"
				for i := range 40 {
					end = fmt.Sprintf("link%02d", i)
					entries = append(entries, layerTestEntry{typ: tar.TypeSymlink, name: end, target: target})
					target = end
				}
			}
			layerTestApply(t, e, entries...)
			if got, err := os.ReadFile(filepath.Join(e.root.Name(), end)); err != nil || string(got) != "kept" {
				t.Fatalf("read through 40 hops = %q, %v", got, err)
			}
			archive := layerTestTar(t, layerTestEntry{typ: tar.TypeSymlink, name: "extra", target: "/" + end})
			if err := e.apply(t.Context(), bytes.NewReader(archive), layerTar); err == nil || !strings.Contains(err.Error(), "too many hops") {
				t.Fatalf("41-hop resolution error = %v", err)
			}
		})
	}
}

func TestLayerExtractRejectsCycleCreatedByLaterSymlinks(t *testing.T) {
	e := layerTestRoot(t, layerTestLimits)
	layerTestApply(t, e, layerTestEntry{typ: tar.TypeSymlink, name: "first", target: "/dir/second"})
	archive := layerTestTar(t,
		layerTestEntry{typ: tar.TypeSymlink, name: "dir/second", target: "/third"},
		layerTestEntry{typ: tar.TypeSymlink, name: "third", target: "first"},
	)
	if err := e.apply(t.Context(), bytes.NewReader(archive), layerTar); err == nil || !strings.Contains(err.Error(), "loop") {
		t.Fatalf("later-layer cycle error = %v", err)
	}
}

func layerTestOwnership(t *testing.T, e *extractor, want ...FileOwnership) {
	t.Helper()
	if got := e.ownershipManifest(); !slices.Equal(got, want) {
		t.Fatalf("ownership = %+v; want %+v", got, want)
	}
}

func TestLayerExtractOwnershipAcrossLayers(t *testing.T) {
	e := layerTestRoot(t, layerTestLimits)
	layerTestOwnership(t, e, FileOwnership{Path: ".", Mode: 0o755}, FileOwnership{Path: RuntimeSpecFile, Mode: 0o600})
	layerTestApply(t, e,
		layerTestEntry{typ: tar.TypeDir, name: "./", uid: 31, gid: 32, mode: 0o7770},
		layerTestEntry{typ: tar.TypeDir, name: "opaque", uid: 41, gid: 42, mode: 0o1775},
		layerTestEntry{name: "opaque/old", uid: 43, gid: 44},
		layerTestEntry{name: "leaf", data: "old inode", uid: 51, gid: 52, mode: 0o6751},
		layerTestEntry{typ: tar.TypeLink, name: "alias", target: "leaf", uid: 99, gid: 98},
		layerTestEntry{name: "implicit/lower", uid: 61, gid: 62},
		layerTestEntry{name: "replace/child", uid: 71, gid: 72},
		layerTestEntry{typ: tar.TypeSymlink, name: "dead", target: "/leaf", uid: 81, gid: 82},
	)
	layerTestApply(t, e,
		layerTestEntry{name: "opaque/.wh..wh..opq"},
		layerTestEntry{name: "implicit/.wh.lower"},
		layerTestEntry{name: ".wh.dead"},
		layerTestEntry{name: "opaque/new", uid: 91, gid: 92},
		layerTestEntry{typ: tar.TypeLink, name: "alias2", target: "alias"},
		layerTestEntry{name: "leaf", data: "new inode", uid: 101, gid: 102, mode: 0o664},
		layerTestEntry{name: "implicit/upper", uid: 4294967294, gid: 4294967294, format: tar.FormatPAX},
		layerTestEntry{typ: tar.TypeSymlink, name: "replace", target: "/alias", uid: 111, gid: 112, mode: 0o7640},
	)
	layerTestOwnership(t, e,
		FileOwnership{Path: ".", UID: 31, GID: 32, Mode: os.ModeSticky | 0o770},
		FileOwnership{Path: RuntimeSpecFile, Mode: 0o600},
		FileOwnership{Path: "alias", UID: 51, GID: 52, Mode: 0o751},
		FileOwnership{Path: "alias2", UID: 51, GID: 52, Mode: 0o751},
		FileOwnership{Path: "implicit", Mode: 0o755},
		FileOwnership{Path: "implicit/upper", UID: 4294967294, GID: 4294967294, Mode: 0o644},
		FileOwnership{Path: "leaf", UID: 101, GID: 102, Mode: 0o664},
		FileOwnership{Path: "opaque", UID: 41, GID: 42, Mode: os.ModeSticky | 0o775},
		FileOwnership{Path: "opaque/new", UID: 91, GID: 92, Mode: 0o644},
		FileOwnership{Path: "replace", UID: 111, GID: 112, Mode: 0o640},
	)
	for _, name := range []string{"alias", "alias2", "replace"} {
		layerTestContents(t, e, name, "old inode")
	}
	info, err := e.root.Lstat("implicit/upper")
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	if st.Uid != uint32(os.Geteuid()) || st.Gid != uint32(os.Getegid()) {
		t.Fatalf("host UID:GID changed to %d:%d", st.Uid, st.Gid)
	}

	layerTestApply(t, e, layerTestEntry{name: ".wh..wh..opq"}, layerTestEntry{name: "last"})
	layerTestOwnership(t, e,
		FileOwnership{Path: ".", UID: 31, GID: 32, Mode: os.ModeSticky | 0o770},
		FileOwnership{Path: RuntimeSpecFile, Mode: 0o600},
		FileOwnership{Path: "last", Mode: 0o644},
	)
}

func TestLayerExtractRejectsInvalidOwnership(t *testing.T) {
	for _, tc := range []struct {
		name  string
		entry layerTestEntry
	}{
		{"negative UID", layerTestEntry{name: "regular", uid: -1, format: tar.FormatGNU}},
		{"negative PAX GID", layerTestEntry{typ: tar.TypeDir, name: ".", gid: -2, format: tar.FormatPAX}},
		{"reserved UID", layerTestEntry{typ: tar.TypeSymlink, name: "link", target: "file", uid: 4294967295, format: tar.FormatGNU}},
		{"reserved PAX GID", layerTestEntry{name: "f", gid: 4294967295, format: tar.FormatPAX}},
		{"oversized PAX UID", layerTestEntry{name: "f", uid: 4294967296, format: tar.FormatPAX}},
		{"oversized PAX GID", layerTestEntry{typ: tar.TypeFifo, name: "fifo", gid: 8589934593, format: tar.FormatPAX}},
		{"overflowing PAX UID", layerTestEntry{name: "f", uid: 4611686018427387904, format: tar.FormatPAX}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := layerTestRoot(t, layerTestLimits)
			archive := layerTestTar(t, tc.entry)
			if tc.name == "overflowing PAX UID" {
				// Only the PAX payload changes (no header checksum or sizes change).
				record := []byte("uid=4611686018427387904\n")
				offset := bytes.Index(archive, record)
				if offset < 0 {
					t.Fatal("missing PAX fixture record")
				}
				copy(archive[offset:], "uid=9999999999999999999\n")
			}
			if err := e.apply(t.Context(), bytes.NewReader(archive), layerTar); err == nil {
				t.Fatal("accepted out-of-range owner")
			}
			layerTestAbsent(t, e, "regular", "link", "f", "fifo")
		})
	}
}

func TestLayerExtractSpecialEntriesRemoveWithoutCreatingParents(t *testing.T) {
	e := layerTestRoot(t, layerTestLimits)
	layerTestApply(t, e,
		layerTestEntry{name: "stable", data: "keep"},
		layerTestEntry{name: "stale"},
		layerTestEntry{typ: tar.TypeSymlink, name: "link", target: "stable"},
		layerTestEntry{typ: tar.TypeDir, name: "tree", mode: 0o555},
		layerTestEntry{name: "tree/child"},
	)
	layerTestApply(t, e,
		layerTestEntry{typ: tar.TypeChar, name: "stale"},
		layerTestEntry{typ: tar.TypeBlock, name: "link"},
		layerTestEntry{typ: tar.TypeFifo, name: "tree"},
		layerTestEntry{typ: tar.TypeFifo, name: "missing/parent/fifo"},
		layerTestEntry{typ: tar.TypeFifo, name: "stable/fifo"},
		layerTestEntry{name: "new", data: "removed in replay order"},
		layerTestEntry{typ: tar.TypeChar, name: "new"},
		layerTestEntry{typ: tar.TypeBlock, name: "restored"},
		layerTestEntry{name: "restored", data: "after special entry"},
	)
	layerTestAbsent(t, e, "stale", "link", "tree", "missing", "new")
	layerTestContents(t, e, "stable", "keep")
	layerTestContents(t, e, "restored", "after special entry")
	layerTestOwnership(t, e,
		FileOwnership{Path: ".", Mode: 0o755},
		FileOwnership{Path: RuntimeSpecFile, Mode: 0o600},
		FileOwnership{Path: "restored", Mode: 0o644},
		FileOwnership{Path: "stable", Mode: 0o644},
	)
}

func TestLayerExtractSpecialEntriesRejectSymlinkAncestors(t *testing.T) {
	for _, typ := range []byte{tar.TypeChar, tar.TypeBlock, tar.TypeFifo} {
		t.Run(string(typ), func(t *testing.T) {
			e := layerTestRoot(t, layerTestLimits)
			layerTestApply(t, e,
				layerTestEntry{name: "dir/kept", data: "keep"},
				layerTestEntry{typ: tar.TypeSymlink, name: "alias", target: "/dir"},
			)
			archive := layerTestTar(t, layerTestEntry{typ: typ, name: "alias/kept"})
			if err := e.apply(t.Context(), bytes.NewReader(archive), layerTar); err == nil || !strings.Contains(err.Error(), "not a plain directory") {
				t.Fatalf("special entry through symlink error = %v", err)
			}
			layerTestContents(t, e, "dir/kept", "keep")
		})
	}
}

func layerTestModTime(t *testing.T, e *extractor, name string, want time.Time) {
	t.Helper()
	info, err := e.root.Lstat(name)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.ModTime(); !got.Equal(want) {
		t.Fatalf("modtime of %q = %v; want %v", name, got, want)
	}
}

func TestLayerExtractPreservesModTimes(t *testing.T) {
	e := layerTestRoot(t, layerTestLimits)
	rootTime := time.Unix(1500000000, 123456789)
	parentTime := rootTime.Add(time.Second)
	childTime := rootTime.Add(2 * time.Second)
	fileTime := rootTime.Add(3 * time.Second)
	oldTime := rootTime.Add(4 * time.Second)
	layerTestApply(t, e,
		layerTestEntry{typ: tar.TypeDir, name: ".", mtime: rootTime, format: tar.FormatPAX},
		layerTestEntry{typ: tar.TypeDir, name: "parent", mode: 0o555, mtime: parentTime, format: tar.FormatPAX},
		layerTestEntry{typ: tar.TypeDir, name: "parent/child", mtime: childTime, format: tar.FormatPAX},
		layerTestEntry{name: "parent/child/old", mtime: oldTime, format: tar.FormatPAX},
		layerTestEntry{name: "payload", mtime: fileTime, format: tar.FormatPAX},
		layerTestEntry{typ: tar.TypeDir, name: "replaced", mtime: oldTime, format: tar.FormatPAX},
	)
	layerTestModTime(t, e, ".", rootTime)
	layerTestModTime(t, e, "parent", parentTime)
	layerTestModTime(t, e, "parent/child", childTime)
	layerTestModTime(t, e, "parent/child/old", oldTime)
	layerTestModTime(t, e, "payload", fileTime)
	layerTestApply(t, e,
		layerTestEntry{name: "parent/child/.wh..wh..opq"},
		layerTestEntry{name: "parent/child/new", mtime: oldTime, format: tar.FormatPAX},
		layerTestEntry{name: "parent/sibling"},
		layerTestEntry{typ: tar.TypeSymlink, name: "replaced", target: "/payload", mtime: oldTime, format: tar.FormatPAX},
		layerTestEntry{typ: tar.TypeLink, name: "hard", target: "payload", mtime: oldTime, format: tar.FormatPAX},
	)
	layerTestModTime(t, e, ".", rootTime)
	layerTestModTime(t, e, "parent", parentTime)
	layerTestModTime(t, e, "parent/child", childTime)
	layerTestModTime(t, e, "parent/child/new", oldTime)
	layerTestModTime(t, e, "payload", fileTime)
	layerTestModTime(t, e, "hard", fileTime)
	layerTestAbsent(t, e, "parent/child/old")

	layerTestApply(t, e,
		layerTestEntry{typ: tar.TypeDir, name: "parent", mtime: oldTime, format: tar.FormatPAX},
		layerTestEntry{typ: tar.TypeDir, name: "parent/child", mtime: oldTime, format: tar.FormatPAX},
	)
	layerTestModTime(t, e, "parent", oldTime)
	layerTestModTime(t, e, "parent/child", oldTime)
	if err := writeRuntimeSpec(e.root, ImageRuntimeSpec{}, false); err != nil {
		t.Fatal(err)
	}
	if err := e.restoreRootModTime(); err != nil {
		t.Fatal(err)
	}
	layerTestModTime(t, e, ".", rootTime)
}

func TestLayerExtractRejectsReservedRootPaths(t *testing.T) {
	for _, name := range []string{RuntimeSpecFile, OwnershipFile} {
		for _, bad := range []layerTestEntry{
			{name: name},
			{typ: tar.TypeDir, name: "./" + name + "//."},
			{typ: tar.TypeSymlink, name: "./" + name, target: "file"},
			{name: "./" + name + "/./child"},
			{name: ".//.wh." + name},
			{name: name + "/.wh..wh..opq"},
			{name: name + "/.wh.child"},
		} {
			t.Run(bad.name, func(t *testing.T) {
				e := layerTestRoot(t, layerTestLimits)
				archive := layerTestTar(t, bad)
				if err := e.apply(t.Context(), bytes.NewReader(archive), layerTar); err == nil || !strings.Contains(err.Error(), "reserved rootfs path") {
					t.Fatalf("reserved path error = %v", err)
				}
				layerTestAbsent(t, e, name)
			})
		}
		e := layerTestRoot(t, layerTestLimits)
		layerTestApply(t, e, layerTestEntry{name: "dir/" + name, data: "not at root"})
		layerTestContents(t, e, "dir/"+name, "not at root")
		layerTestApply(t, e, layerTestEntry{name: "dir/.wh." + name})
		layerTestAbsent(t, e, "dir/"+name)
	}
}

func TestLayerExtractCountsImplicitDirectoriesAndWhiteouts(t *testing.T) {
	limits := layerTestLimits
	limits.MaxFiles = 4
	e := layerTestRoot(t, limits)
	layerTestApply(t, e, layerTestEntry{name: "a/b/file", data: "one"}, layerTestEntry{typ: tar.TypeDir, name: "a"})
	// Three actual paths (no double charge for the explicit a/ header), then
	// one whiteout, even though it removes three paths from the tree.
	layerTestApply(t, e, layerTestEntry{name: ".wh.a"})
	if err := e.apply(t.Context(), bytes.NewReader(layerTestTar(t, layerTestEntry{name: "new"})), layerTar); !errors.Is(err, errLayerFiles) {
		t.Fatalf("cumulative file count error = %v", err)
	}
	e = layerTestRoot(t, limits)
	data := layerTestTar(t, layerTestEntry{name: "a/b/c/d/e"})
	if err := e.apply(t.Context(), bytes.NewReader(data), layerTar); !errors.Is(err, errLayerFiles) {
		t.Fatalf("implicit directory count error = %v", err)
	}
}

func layerTestSparse(t *testing.T, logicalSize int) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	if err := w.WriteHeader(&tar.Header{Name: "sparse", Mode: 0o644, Format: tar.FormatGNU}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// Encode an old GNU regular file with no physical extents and a nonzero
	// logical size. Go's tar.Writer does not emit sparse entries itself.
	data := buf.Bytes()
	data[156] = tar.TypeGNUSparse
	copy(data[483:495], fmt.Sprintf("%011o\x00", logicalSize))
	copy(data[148:156], "        ")
	var sum int
	for _, b := range data[:512] {
		sum += int(b)
	}
	copy(data[148:156], fmt.Sprintf("%06o\x00 ", sum))
	return data
}

func TestLayerExtractCountsLogicalSparseBytes(t *testing.T) {
	const logicalSize = 4096
	sparse := layerTestSparse(t, logicalSize)
	limits := layerTestLimits
	limits.MaxLayerBytes = int64(len(sparse) + logicalSize)
	e := layerTestRoot(t, limits)
	if err := e.apply(t.Context(), bytes.NewReader(sparse), layerTar); err != nil {
		t.Fatal(err)
	}
	layerTestContents(t, e, "sparse", string(make([]byte, logicalSize)))
	limits.MaxLayerBytes--
	e = layerTestRoot(t, limits)
	if err := e.apply(t.Context(), bytes.NewReader(sparse), layerTar); !errors.Is(err, errLayerBytes) {
		t.Fatalf("expanded sparse file error = %v", err)
	}
}

func TestLayerExtractCountsTarMetadataAndCumulativePadding(t *testing.T) {
	// The path requires a PAX header and the regular payload has tar padding.
	data := layerTestTar(t, layerTestEntry{name: strings.Repeat("x", 110), data: "one"})
	padded := append(data, make([]byte, 513)...)
	limits := layerTestLimits
	limits.MaxLayerBytes = int64(len(padded) - 1)
	e := layerTestRoot(t, limits)
	if err := e.apply(t.Context(), bytes.NewReader(padded), layerTar); !errors.Is(err, errLayerBytes) {
		t.Fatalf("trailing padding error = %v", err)
	}
	limits.MaxLayerBytes++
	limits.MaxTotalBytes = int64(len(data) + len(padded) - 1)
	e = layerTestRoot(t, limits)
	if err := e.apply(t.Context(), bytes.NewReader(data), layerTar); err != nil {
		t.Fatal(err)
	}
	if err := e.apply(t.Context(), bytes.NewReader(padded), layerTar); !errors.Is(err, errLayerBytes) {
		t.Fatalf("cumulative byte limit error = %v", err)
	}
}

func layerTestCompress(t *testing.T, mediaType string, data []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	var w io.WriteCloser
	switch mediaType {
	case layerGzip, dockerLayerGzip:
		w = gzip.NewWriter(&out)
	case layerZstd:
		z, err := zstd.NewWriter(&out, zstd.WithEncoderConcurrency(1), zstd.WithEncoderCRC(true))
		if err != nil {
			t.Fatal(err)
		}
		w = z
	default:
		return data
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

type layerTestSource struct {
	*bytes.Reader
	cancel context.CancelFunc
	calls  int
}

func (r *layerTestSource) Read(p []byte) (int, error) {
	r.calls++
	if r.cancel != nil && r.calls == 2 {
		r.cancel()
	}
	return r.Reader.Read(p[:min(len(p), 97)])
}

func TestLayerExtractStreamsCompressionThroughTrailers(t *testing.T) {
	data := layerTestTar(t, layerTestEntry{name: "file", data: "payload"})
	padding := make([]byte, 300)
	for _, media := range []string{layerTar, dockerLayerTar, layerGzip, dockerLayerGzip, layerZstd} {
		t.Run(media, func(t *testing.T) {
			// Separate streams for gzip/zstd: the second member is wholly after
			// the tar terminator and still belongs to the descriptor body.
			encoded := append(layerTestCompress(t, media, data), layerTestCompress(t, media, padding)...)
			limits := layerTestLimits
			limits.MaxLayerBytes = int64(len(data) + len(padding))
			e := layerTestRoot(t, limits)
			source := &layerTestSource{Reader: bytes.NewReader(encoded)}
			if err := e.apply(t.Context(), source, media); err != nil {
				t.Fatal(err)
			}
			if source.Len() != 0 {
				t.Fatalf("blob has %d unread bytes", source.Len())
			}
			layerTestContents(t, e, "file", "payload")

			// Corrupt a checksum for compressed streams; turn raw padding
			// nonzero for uncompressed streams.
			encoded[len(encoded)-1] ^= 1
			e = layerTestRoot(t, limits)
			if err := e.apply(t.Context(), bytes.NewReader(encoded), media); err == nil {
				t.Fatal("accepted corrupt trailer")
			}
		})
	}
}

func TestLayerExtractRequiresCompleteTarTerminator(t *testing.T) {
	e := layerTestRoot(t, layerTestLimits)
	data := layerTestTar(t, layerTestEntry{name: "file", data: "payload"})
	if err := e.apply(t.Context(), bytes.NewReader(data[:len(data)-512]), layerTar); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated terminator error = %v", err)
	}
}

func TestLayerExtractCancellationInterruptsStreaming(t *testing.T) {
	data := layerTestTar(t, layerTestEntry{name: "file", data: strings.Repeat("payload", 512)})
	for _, media := range []string{layerTar, layerGzip, layerZstd} {
		t.Run(media, func(t *testing.T) {
			e := layerTestRoot(t, layerTestLimits)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			encoded := layerTestCompress(t, media, data)
			source := &layerTestSource{Reader: bytes.NewReader(encoded), cancel: cancel}
			if err := e.apply(ctx, source, media); !errors.Is(err, context.Canceled) {
				t.Fatalf("cancellation error = %v", err)
			}
			layerTestAbsent(t, e, "file")
		})
	}
}

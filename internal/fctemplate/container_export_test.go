package fctemplate

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func containerTar(t *testing.T, headers ...tar.Header) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, h := range headers {
		h.Mode = 0755
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(bytes.Repeat([]byte("x"), int(h.Size))); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestContainerExportBoundsBeforeExtraction(t *testing.T) {
	bin := t.TempDir()
	runtime := filepath.Join(bin, "runtime")
	if err := os.WriteFile(runtime, []byte("#!/bin/sh\ncat \"$EXPORT\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	// The archive root counts as a header but consumes no filesystem block.
	tiny := []tar.Header{{Name: ".", Typeflag: tar.TypeDir}}
	for i := 1; i <= 256; i++ {
		tiny = append(tiny, tar.Header{Name: fmt.Sprintf("empty-%d", i), Typeflag: tar.TypeReg})
	}
	for _, tc := range []struct {
		name      string
		files     []tar.Header
		forbidden string
	}{
		{"one oversized file", []tar.Header{{Name: "too-big", Size: MiB + 1}}, "too-big"},
		{"aggregate bytes", []tar.Header{{Name: "large", Size: MiB - 4096}, {Name: "overflow", Size: 4097}}, "overflow"},
		{"entries", tiny, "empty-256"},
		{"implicit directories", []tar.Header{{Name: strings.Repeat("d/", 256) + "child"}}, "d"},
		{"symlink traversal", []tar.Header{{Name: "link", Typeflag: tar.TypeSymlink, Linkname: ".."}, {Name: "link/escape", Size: 1}}, "link/escape"},
		{"parent traversal", []tar.Header{{Name: "../escape", Size: 1}}, "../escape"},
		{"device", []tar.Header{{Name: "device", Typeflag: tar.TypeChar}}, "device"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			tree := filepath.Join(base, "tree")
			if err := os.Mkdir(tree, 0700); err != nil {
				t.Fatal(err)
			}
			archive := filepath.Join(base, "export")
			if err := os.WriteFile(archive, containerTar(t, tc.files...), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("EXPORT", archive)
			if err := exportContainerTree(t.Context(), io.Discard, false, runtime, "image", tree, MiB); err == nil {
				t.Fatal("unbounded or unsafe export accepted")
			}
			// GNU tar can leave a regular placeholder for a deferred symlink.
			if _, err := os.Lstat(filepath.Join(tree, tc.forbidden)); !os.IsNotExist(err) && !errors.Is(err, syscall.ENOTDIR) {
				t.Fatalf("offending entry reached the extractor: %v", err)
			}
			if _, err := os.Lstat(filepath.Join(base, "escape")); !os.IsNotExist(err) {
				t.Fatalf("entry escaped the extraction tree: %v", err)
			}
		})
	}
}

func TestCopyContainerTreeRejectsBeforeWritingHeader(t *testing.T) {
	const budget = 3 * 4096
	for _, tc := range []struct {
		name     string
		accepted []tar.Header
		rejected tar.Header
	}{
		{"one oversized file", nil, tar.Header{Name: "too-big", Size: budget + 1}},
		{"aggregate bytes", []tar.Header{{Name: "large", Size: budget - 4096}}, tar.Header{Name: "overflow", Size: 4097}},
		// All three files fit; only the extra root header exceeds the entry count.
		{"entries", []tar.Header{{Name: ".", Typeflag: tar.TypeDir}, {Name: "first"}, {Name: "second"}}, tar.Header{Name: "third"}},
		{"implicit directories", nil, tar.Header{Name: "a/b/c/child"}},
		{"symlink traversal", []tar.Header{{Name: "link", Typeflag: tar.TypeSymlink, Linkname: ".."}}, tar.Header{Name: "link/escape", Size: 1}},
		{"parent traversal", nil, tar.Header{Name: "../escape", Size: 1}},
		{"device", nil, tar.Header{Name: "device", Typeflag: tar.TypeChar}},
		{"absolute path", nil, tar.Header{Name: "/escape"}},
		{"duplicate path", []tar.Header{{Name: "file"}}, tar.Header{Name: "./file"}},
		{"unknown hard link target", nil, tar.Header{Name: "link", Typeflag: tar.TypeLink, Linkname: "missing"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := containerTar(t, append(tc.accepted, tc.rejected)...)
			var out bytes.Buffer
			if err := copyContainerTree(t.Context(), &out, bytes.NewReader(src), budget); err == nil {
				t.Fatalf("accepted %q", tc.rejected.Name)
			}
			tr := tar.NewReader(&out)
			for _, want := range tc.accepted {
				if want.Name == "." {
					continue // The root header is stripped.
				}
				h, err := tr.Next()
				if err != nil || h.Name != want.Name || h.Size != want.Size {
					t.Fatalf("expected admitted entry %q, got %+v, %v", want.Name, h, err)
				}
			}
			// Next skips the last admitted payload, but needs only a header
			// (not the rejected payload) to expose a late bounds check.
			if h, err := tr.Next(); err != io.EOF {
				t.Fatalf("expected EOF before %q, got %+v, %v", tc.rejected.Name, h, err)
			}
		})
	}
}

func TestBuildRootfsUsesDiskWorkspaceAndBoundedExport(t *testing.T) {
	bin, base := t.TempDir(), t.TempDir()
	for name, script := range map[string]string{
		"sudo":      `shift; exec "$@"`,
		"docker":    `case "$1" in build) for last do :; done; printf '%s' "$last" >"$WORK_LOG";; export) cat "$EXPORT";; esac`,
		"mkfs.ext4": `cat "$4/bin/app" >"$5"`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\nset -eu\n"+script+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("WORK_LOG", filepath.Join(base, "path"))
	t.Setenv("EXPORT", filepath.Join(base, "export"))
	for name, data := range map[string][]byte{"init.sh": []byte("init"), "envd": []byte("guest"), "export": containerTar(t, tar.Header{Name: "bin/", Typeflag: tar.TypeDir}, tar.Header{Name: "bin/app", Size: 4})} {
		if err := os.WriteFile(filepath.Join(base, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	disk := filepath.Join(base, "rootfs.ext4")
	o := BuildOptions{ContainerRuntime: "docker", VCPUs: 1, Memory: 128, DiskMiB: 1, Source: base, Envd: filepath.Join(base, "envd"), DockerfileContent: "FROM alpine"}
	if err := BuildRootfs(t.Context(), o, disk); err != nil {
		t.Fatal(err)
	}
	work, err := os.ReadFile(os.Getenv("WORK_LOG"))
	if err != nil || filepath.Dir(string(work)) != base {
		t.Fatalf("work escaped disk workspace: %q, %v", work, err)
	}
	if _, err = os.Stat(string(work)); !os.IsNotExist(err) {
		t.Fatalf("work not reclaimed: %v", err)
	}
	if data, err := os.ReadFile(disk); err != nil || string(data) != "xxxx" {
		t.Fatalf("extracted disk payload = %q, %v", data, err)
	}
}

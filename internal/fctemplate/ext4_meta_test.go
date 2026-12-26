package fctemplate

import (
	"archive/tar"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/oci"
)

func TestExt4MetadataIndirectDirectory(t *testing.T) {
	mkfs := ext4Tool(t, "mkfs.ext4")
	tree := t.TempDir()
	owners := []oci.FileOwnership{{Path: ".", Mode: 0755}}
	// Over 12 1-KiB blocks of directory records, with classic indirect
	// pointers instead of extent trees and 32-byte block group descriptors.
	for n := range 80 {
		name := fmt.Sprintf("%03d-%s", n, strings.Repeat("f", 225))
		if err := os.WriteFile(filepath.Join(tree, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
		owners = append(owners, oci.FileOwnership{Path: name, Mode: 0600})
	}
	disk := filepath.Join(t.TempDir(), "disk")
	if err := createSparseDisk(disk, 32*MiB); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), mkfs, "-q", "-F", "-b", "1024", "-O", "^extent,^64bit,^inline_data,^dir_index", "-d", tree, disk).CombinedOutput(); err != nil {
		t.Fatalf("mkfs: %v: %s", err, out)
	}
	inodes, err := readExt4Metadata(t.Context(), disk, owners)
	if err != nil || len(inodes) != len(owners) {
		t.Fatalf("read %d inodes, want %d: %v", len(inodes), len(owners), err)
	}
	owners = append(owners, oci.FileOwnership{Path: "missing"})
	if _, err := readExt4Metadata(t.Context(), disk, owners); err == nil {
		t.Fatal("accepted a missing expected file")
	}
}

func TestExt4RejectsSilentPatchFailures(t *testing.T) {
	ext4Tool(t, "mkfs.ext4")
	o := testOCIOptions(t, tar.Header{Name: "private", Uid: 100000, Gid: 200000})
	o.UseOCI, o.ContainerRuntime = false, "oci"
	bin := t.TempDir()
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	for _, tc := range []struct{ script, want string }{
		{"exit 0", "metadata mismatch"},
		{"echo 'debugfs 1.46.5 (30-Dec-2021)' >&2; echo 'invalid field' >&2", "invalid field"},
		{"exit 2", "exit status 2"},
	} {
		if err := os.WriteFile(filepath.Join(bin, "debugfs"), []byte("#!/bin/sh\n"+tc.script+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
		work := t.TempDir()
		if err := BuildRootfs(t.Context(), o, filepath.Join(work, "disk")); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("expected %q, got %v", tc.want, err)
		}
		if entries, err := os.ReadDir(work); err != nil || len(entries) != 0 {
			t.Fatalf("failed build left workspace: %v, %v", entries, err)
		}
	}
}

func TestExt4CommandsOnlyChangeDifferingFields(t *testing.T) {
	var buf bytes.Buffer
	inodes := map[uint32]*ext4Inode{
		2:   {current: ext4Fields{mode: 040755}, want: ext4Fields{mode: 040755}},
		123: {current: ext4Fields{109000, 23, 040700}, want: ext4Fields{109000, 200000, 041777}},
	}
	if err := writeExt4Commands(t.Context(), &buf, inodes); err != nil {
		t.Fatal(err)
	}
	if got := buf.String(); got != "set_inode_field <123> gid 200000\nset_inode_field <123> mode 0041777\n" {
		t.Fatalf("unexpected debugfs batch: %q", got)
	}
}

func TestExt4LostAndFoundFromOCIImage(t *testing.T) {
	ext4Tool(t, "mkfs.ext4")
	ext4Tool(t, "debugfs")
	o := testOCIOptions(t,
		tar.Header{Name: "lost+found", Typeflag: tar.TypeDir, Mode: 0700, Uid: 0, Gid: 0},
		tar.Header{Name: "lost+found/keep", Typeflag: tar.TypeReg, Mode: 0600, Uid: 1000, Gid: 1000},
	)
	disk := filepath.Join(t.TempDir(), "disk")
	if err := BuildRootfs(t.Context(), o, disk); err != nil {
		t.Fatalf("BuildRootfs with OCI /lost+found failed: %v", err)
	}
	want := []oci.FileOwnership{
		{Path: ".", Mode: 0755},
		{Path: oci.RuntimeSpecFile, Mode: 0600},
		{Path: oci.EnvdInitFile, Mode: 0755},
		{Path: "lost+found", Mode: 0700, UID: 0, GID: 0},
		{Path: "lost+found/keep", Mode: 0600, UID: 1000, GID: 1000},
	}
	inodes, err := readExt4Metadata(t.Context(), disk, want)
	if err != nil {
		t.Fatalf("verify ext4 with OCI /lost+found: %v", err)
	}
	node := inodes[11]
	if node == nil || node.current != (ext4Fields{uid: 0, gid: 0, mode: 040700}) {
		t.Fatalf("lost+found inode 11 metadata mismatch: %+v", node)
	}
}

package fctemplate

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/oci"
	"github.com/cwj2001/cellglen/internal/ocitest"
)

func testEnvdELF(t *testing.T, machine elf.Machine, program elf.ProgType) []byte {
	t.Helper()
	var buf bytes.Buffer
	h := elf.Header64{Ident: [16]byte{0x7f, 'E', 'L', 'F', 2, 1, 1}, Type: uint16(elf.ET_EXEC), Machine: uint16(machine), Version: 1, Ehsize: 64, Phoff: 64, Phentsize: 56, Phnum: 1}
	p := elf.Prog64{Type: uint32(program), Flags: uint32(elf.PF_X | elf.PF_R), Filesz: 120, Memsz: 120}
	for _, field := range []any{h, p} {
		if err := binary.Write(&buf, binary.LittleEndian, field); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func testOCIOptions(t *testing.T, headers ...tar.Header) BuildOptions {
	t.Helper()
	var layer bytes.Buffer
	w := tar.NewWriter(&layer)
	for _, h := range headers {
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(bytes.Repeat([]byte{'x'}, int(h.Size))); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	reg := ocitest.New(t, layer.Bytes())
	client, err := oci.NewClient(oci.Options{CAFile: reg.CAFile, AllowPrivateNetworks: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	envd := filepath.Join(t.TempDir(), "envd")
	if err := os.WriteFile(envd, testEnvdELF(t, elf.EM_X86_64, elf.PT_LOAD), 0600); err != nil {
		t.Fatal(err)
	}
	return BuildOptions{UseOCI: true, OCIClient: client, BaseImage: reg.Image + "@" + reg.ManifestDigest, Envd: envd, VCPUs: 1, Memory: 128, DiskMiB: 32}
}

func TestOCIEnvdInjection(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	path := filepath.Join(t.TempDir(), "envd")
	for _, bad := range [][]byte{[]byte("#!/bin/sh"), testEnvdELF(t, elf.EM_AARCH64, elf.PT_LOAD), testEnvdELF(t, elf.EM_X86_64, elf.PT_INTERP)} {
		if err := os.WriteFile(path, bad, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := injectOCIEnvd(t.Context(), root, path); err == nil {
			t.Fatal("injected a non-static or non-amd64 init")
		}
	}
	good := testEnvdELF(t, elf.EM_X86_64, elf.PT_LOAD)
	if err := os.WriteFile(path, good, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if _, err := injectOCIEnvd(t.Context(), root, path+".link"); err == nil {
		t.Fatal("followed a source symlink")
	}
	digest, err := injectOCIEnvd(t.Context(), root, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	copied, err := root.ReadFile(oci.EnvdInitFile)
	if err != nil || !bytes.Equal(copied, good) || digest != fmt.Sprintf("%x", sha256.Sum256(copied)) {
		t.Fatalf("injected bytes or digest differ: %s, %v", digest, err)
	}
	if err := os.WriteFile(path, good, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := injectOCIEnvd(t.Context(), root, path); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrote an existing init: %v", err)
	}
}

func TestOCIRootfsRejectsUnsafeBootParents(t *testing.T) {
	for _, h := range []tar.Header{
		{Name: ".", Typeflag: tar.TypeDir, Uid: 1, Mode: 0755},
		{Name: ".", Typeflag: tar.TypeDir, Mode: 0775},
		{Name: "etc", Typeflag: tar.TypeDir, Uid: 42, Mode: 0500},
		{Name: "etc", Typeflag: tar.TypeDir, Mode: 0757},
		{Name: "etc", Typeflag: tar.TypeSymlink, Linkname: "elsewhere"},
	} {
		o := testOCIOptions(t, h)
		dir := t.TempDir()
		if err := BuildRootfs(t.Context(), o, filepath.Join(dir, "disk")); err == nil || !strings.Contains(err.Error(), "boot directory") {
			t.Fatalf("unsafe directory %+v: %v", h, err)
		}
		if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
			t.Fatalf("workspace leaked: %v, %v", left, err)
		}
	}
}

func ext4Tool(t *testing.T, name string) string {
	t.Helper()
	path, err := e2fsTool(name)
	if err != nil {
		t.Skipf("requires e2fsprogs: %v", err)
	}
	return path
}

func TestOCIExt4Rootfs(t *testing.T) {
	ext4Tool(t, "mkfs.ext4")
	debugfs, check := ext4Tool(t, "debugfs"), ext4Tool(t, "e2fsck")
	const raw = "locked/a 'quoted' \"file\"\nset_inode_field <2> uid 99\r 世界"
	o := testOCIOptions(t,
		tar.Header{Name: ".", Typeflag: tar.TypeDir, Mode: 0755},
		tar.Header{Name: "locked", Typeflag: tar.TypeDir, Mode: 0500, Uid: 100000, Gid: 200000},
		tar.Header{Name: raw, Size: 7, Mode: 0, Uid: 100000, Gid: 200000},
		tar.Header{Name: "linked", Typeflag: tar.TypeLink, Linkname: raw},
		tar.Header{Name: "tmp", Typeflag: tar.TypeDir, Mode: 01777},
		tar.Header{Name: "tmp/bin", Typeflag: tar.TypeSymlink, Linkname: "../linked", Mode: 0777, Uid: 100000, Gid: 200000},
	)
	bin, dir := t.TempDir(), t.TempDir()
	t.Setenv("REAL_DEBUGFS", debugfs)
	t.Setenv("COMMANDS", filepath.Join(bin, "commands"))
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	wrapper := "#!/bin/sh\nset -eu\n[ \"$1\" = -w ] && [ \"$2\" = -f ] || exit 1\ncat \"$3\" >\"$COMMANDS\"\nexec \"$REAL_DEBUGFS\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "debugfs"), []byte(wrapper), 0700); err != nil {
		t.Fatal(err)
	}
	disk := filepath.Join(dir, "disk")
	digest, err := buildRootfs(t.Context(), o, disk)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), check, "-fn", disk).CombinedOutput(); err != nil {
		t.Fatalf("inconsistent filesystem: %v\n%s", err, out)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 || files[0].Name() != "disk" {
		t.Fatalf("staging files left behind: %v, %v", files, err)
	}
	commands, err := os.ReadFile(os.Getenv("COMMANDS"))
	if err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile(`^set_inode_field <[0-9]+> (uid|gid|mode) (0[0-7]{6}|[0-9]+)$`)
	for line := range strings.Lines(string(commands)) {
		if !pattern.MatchString(strings.TrimSuffix(line, "\n")) {
			t.Fatalf("non-numeric command %q", line)
		}
	}
	want := []oci.FileOwnership{
		{Path: ".", Mode: 0755}, {Path: oci.RuntimeSpecFile, Mode: 0600}, {Path: oci.EnvdInitFile, Mode: 0755},
		{Path: "locked", Mode: 0500, UID: 100000, GID: 200000}, {Path: raw, UID: 100000, GID: 200000},
		{Path: "linked", UID: 100000, GID: 200000}, {Path: "tmp", Mode: os.ModeSticky | 0777},
		{Path: "tmp/bin", Mode: 0777, UID: 100000, GID: 200000},
	}
	inodes, err := readExt4Metadata(t.Context(), disk, want)
	if err != nil {
		t.Fatal(err)
	}
	if len(inodes) != len(want)-1 {
		t.Fatal("hardlink was not preserved")
	}
	for ino, node := range inodes {
		if node.current != node.want {
			t.Errorf("wrong inode %d: %+v", ino, node)
		}
		switch node.paths[0] {
		case "tmp":
			if node.current.mode != 041777 {
				t.Errorf("sticky directory: %o", node.current.mode)
			}
		case "tmp/bin":
			if node.current.mode != 0120777 {
				t.Errorf("symlink: %o", node.current.mode)
			}
		case "linked", raw:
			if len(node.paths) != 2 || node.current.mode != 0100000 || node.current.uid != 100000 || node.current.gid != 200000 {
				t.Errorf("hardlink metadata: %+v", node)
			}
		case oci.EnvdInitFile:
			data, err := exec.CommandContext(t.Context(), debugfs, "-R", fmt.Sprintf("cat <%d>", ino), disk).Output()
			if err != nil || !bytes.Equal(data, testEnvdELF(t, elf.EM_X86_64, elf.PT_LOAD)) || digest != fmt.Sprintf("%x", sha256.Sum256(data)) {
				t.Fatalf("guest init mismatch: %s, %v", digest, err)
			}
		}
	}
	want[5].GID = 1
	if _, err := readExt4Metadata(t.Context(), disk, want); err == nil {
		t.Fatal("accepted conflicting hardlink metadata")
	}
	if _, err := readExt4Metadata(t.Context(), disk, want[:4]); err == nil {
		t.Fatal("ignored unexpected ext4 paths")
	}
}

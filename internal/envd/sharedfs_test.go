// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package envd

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/sharedfs"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

// Two independent pipes: kernel <-> real FUSE loop, and guest <-> real
// CSFS server. No privileges, devices, external daemons or network required.
type fuseKernel struct {
	t        *testing.T
	conn     net.Conn
	server   *sharedfs.Server
	fuse     *sharedFuse
	root     string
	unique   uint64
	response []byte
}

func newTestSharedFuse(t *testing.T, ro bool, limit int) (*sharedFuse, *sharedfs.Server, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(root+"/seed", []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	manager, err := sharedfs.NewManager(sharedfs.Config{Enabled: true, Exports: []sharedfs.ExportConfig{{Name: "data", HostPath: root, MaxBytes: 8, MaxInodes: 4, MaxOpenFiles: limit, ReadOnly: ro}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { manager.Close() })
	s, err := manager.NewServer("vm", []firecracker.SharedDirMountSpec{{Name: "data", GuestPath: "/mnt/data"}})
	if err != nil {
		t.Fatal(err)
	}
	host, guest := net.Pipe()
	go s.ServeConn(host)
	client := sharedfs.NewClient(guest)
	effective, err := client.Hello("data")
	if err != nil || effective != ro {
		t.Fatalf("Hello: ro=%v err=%v", effective, err)
	}
	t.Cleanup(func() { client.Close() })
	return newSharedFuse(client, effective), s, root
}

func newFuseKernel(t *testing.T, ro bool) *fuseKernel {
	t.Helper()
	fs, s, root := newTestSharedFuse(t, ro, 0)
	client := fs.client
	kernel, dev := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer client.Close()
		defer dev.Close()
		fs.serve(dev)
	}()
	t.Cleanup(func() { kernel.Close(); client.Close(); <-done })
	return &fuseKernel{t: t, conn: kernel, server: s, fuse: fs, root: root, response: make([]byte, 16+sharedfs.MaxIOSize)}
}

func (k *fuseKernel) call(op uint32, node uint64, body []byte, want syscall.Errno) []byte {
	k.t.Helper()
	k.unique++
	b := make([]byte, 40+len(body))
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	binary.NativeEndian.PutUint32(b[4:], op)
	binary.NativeEndian.PutUint64(b[8:], k.unique)
	binary.NativeEndian.PutUint64(b[16:], node)
	copy(b[40:], body)
	if err := k.conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		k.t.Fatal(err)
	}
	if _, err := k.conn.Write(b); err != nil {
		k.t.Fatal(err)
	}
	if op == 2 || op == 42 {
		return nil
	}
	n, err := k.conn.Read(k.response)
	if err != nil {
		k.t.Fatalf("opcode %d: %v", op, err)
	}
	out := k.response[:n]
	if n < 16 || binary.NativeEndian.Uint32(out) != uint32(n) || binary.NativeEndian.Uint64(out[8:]) != k.unique {
		k.t.Fatalf("bad FUSE reply %x", out)
	}
	status := int32(binary.NativeEndian.Uint32(out[4:]))
	if status != -int32(want) || (status != 0 && n != 16) {
		k.t.Fatalf("opcode %d node %d: got %d, want %d", op, node, status, -int32(want))
	}
	return out[16:]
}

func (k *fuseKernel) init() {
	k.t.Helper()
	in := make([]byte, 64)
	binary.NativeEndian.PutUint32(in, 7)
	binary.NativeEndian.PutUint32(in[4:], 38)
	binary.NativeEndian.PutUint32(in[8:], 1<<20)
	binary.NativeEndian.PutUint32(in[12:], 0xffffffff)
	out := k.call(26, 0, in, 0)
	if len(out) != 64 || binary.NativeEndian.Uint32(out) != 7 || binary.NativeEndian.Uint32(out[4:]) != 31 || binary.NativeEndian.Uint32(out[20:]) != sharedfs.MaxIOSize || binary.NativeEndian.Uint32(out[12:])&(1<<16) != 0 {
		k.t.Fatalf("invalid INIT reply %x", out)
	}
}

func fuseFH(h uint64, size int) []byte {
	in := make([]byte, size)
	binary.NativeEndian.PutUint64(in, h)
	return in
}

func fuseIO(h, off uint64, count uint32) []byte {
	in := fuseFH(h, 40)
	binary.NativeEndian.PutUint64(in[8:], off)
	binary.NativeEndian.PutUint32(in[16:], count)
	return in
}

func createBody(name string) []byte {
	in := make([]byte, 16)
	binary.NativeEndian.PutUint32(in, unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|0x8000)
	binary.NativeEndian.PutUint32(in[4:], unix.S_IFREG|06755)
	return append(in, name+"\x00"...)
}

func TestSharedFSFUSEOpenFlags(t *testing.T) {
	k := newFuseKernel(t, false)
	k.init()
	node := fuseABI.Uint64(k.call(fuseLookup, fuseRoot, []byte("seed\x00"), 0))
	const hints = unix.O_NOATIME | unix.O_DIRECT | unix.O_NONBLOCK | unix.O_LARGEFILE | unix.O_CLOEXEC | unix.O_NOFOLLOW
	for _, flags := range []uint32{unix.O_NOATIME, unix.O_DIRECT, 0x8000, 0x20000, hints | unix.O_SYNC, hints | unix.O_DSYNC} {
		in := make([]byte, 8)
		fuseABI.PutUint32(in, flags)
		h := fuseABI.Uint64(k.call(fuseOpen, node, in, 0))
		if data := k.call(fuseRead, node, fuseIO(h, 0, 2), 0); string(data) != "ok" {
			t.Fatalf("flags %#x: read %q", flags, data)
		}
		k.call(fuseRelease, node, fuseFH(h, 24), 0)
	}
	for _, flags := range []uint32{unix.O_PATH, unix.O_ACCMODE, 1 << 31} {
		in := make([]byte, 8)
		fuseABI.PutUint32(in, flags)
		k.call(fuseOpen, node, in, unix.EINVAL)
	}
	create := createBody("file")
	fuseABI.PutUint32(create, unix.O_PATH|unix.O_CREAT)
	k.call(fuseCreate, fuseRoot, create, unix.EINVAL)
	fuseABI.PutUint32(create, hints|unix.O_CREAT|unix.O_EXCL|unix.O_APPEND|unix.O_RDWR)
	out := k.call(fuseCreate, fuseRoot, create, 0)
	id, h := fuseABI.Uint64(out), fuseABI.Uint64(out[128:])
	for _, ch := range []byte("ab") {
		k.call(fuseWrite, id, append(fuseIO(h, 0, 1), ch), 0)
	}
	if data := k.call(fuseRead, id, fuseIO(h, 0, 2), 0); string(data) != "ab" {
		t.Fatalf("append was not preserved: %q", data)
	}
	k.call(fuseRelease, id, fuseFH(h, 24), 0)
	k.call(fuseCreate, fuseRoot, create, unix.EEXIST)
}

func TestSharedFSFUSEStaleInodeBeforeMutation(t *testing.T) {
	k := newFuseKernel(t, false)
	k.init()
	id := fuseABI.Uint64(k.call(fuseLookup, fuseRoot, []byte("seed\x00"), 0))
	host, guest := net.Pipe()
	go k.server.ServeConn(host)
	other := sharedfs.NewClient(guest)
	defer other.Close()
	if _, err := other.Hello("data"); err != nil {
		t.Fatal(err)
	}
	h, _, err := other.Create("new", sharedfs.OpenFlagRdWr, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = other.Write(h, 0, []byte("safe")); err != nil {
		t.Fatal(err)
	}
	if err = other.Rename("new", "seed", 0); err != nil {
		t.Fatal(err)
	}
	open := make([]byte, 8)
	fuseABI.PutUint32(open, unix.O_WRONLY|unix.O_TRUNC)
	k.call(fuseOpen, id, open, unix.ESTALE)
	set := make([]byte, 88)
	fuseABI.PutUint32(set, sharedfs.SetMode|sharedfs.SetSize|sharedfs.SetMtime)
	k.call(fuseSetattr, id, set, unix.ESTALE)
	if data, err := other.Read(h, 0, 4); err != nil || string(data) != "safe" {
		t.Fatalf("stale mutation touched replacement: %q, %v", data, err)
	}
	fresh := fuseABI.Uint64(k.call(fuseLookup, fuseRoot, []byte("seed\x00"), 0))
	if fresh == id {
		t.Fatal("replacement retained stale node identity")
	}
	k.call(fuseOpen, fresh, open, 0)
	if data, err := other.Read(h, 0, 4); err != nil || len(data) != 0 {
		t.Fatalf("verified truncate: %q, %v", data, err)
	}
}

// The kernel discarded the request after dispatch. It will send neither a
// FORGET nor a RELEASE for the successful reply it never consumed.
type interruptedFuseDevice struct {
	*bytes.Reader
	status int32
}

func (d *interruptedFuseDevice) Write(p []byte) (int, error) {
	d.status = int32(fuseABI.Uint32(p[4:]))
	return 0, &os.PathError{Op: "write", Path: "/dev/fuse", Err: unix.ENOENT}
}

func TestSharedFSFUSEInterruptedReplies(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   uint32
		body []byte
	}{
		{"lookup", fuseLookup, []byte("seed\x00")},
		{"open", fuseOpen, make([]byte, 8)},
		{"opendir", fuseOpendir, make([]byte, 8)},
		{"create", fuseCreate, createBody("file")},
		{"mkdir", fuseMkdir, append(fuseFH(0755, 8), "sub\x00"...)},
		{"symlink", fuseSymlink, []byte("link\x00seed\x00")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs, _, _ := newTestSharedFuse(t, false, 1)
			fs.initialized = true
			a, err := fs.client.Lookup("seed")
			if err != nil {
				t.Fatal(err)
			}
			seed := fs.remember("seed", a.Ino)
			in := make([]byte, fuseInHeader+len(tc.body))
			fuseABI.PutUint32(in, uint32(len(in)))
			fuseABI.PutUint32(in[4:], tc.op)
			node := uint64(fuseRoot)
			if tc.op == fuseOpen {
				node = seed.id
			}
			fuseABI.PutUint64(in[16:], node)
			copy(in[fuseInHeader:], tc.body)
			dev := &interruptedFuseDevice{Reader: bytes.NewReader(in), status: -1}
			if err := fs.serve(dev); err != io.EOF || dev.status != 0 {
				t.Fatalf("interrupted successful reply: status=%d, loop error=%v", dev.status, err)
			}
			if len(fs.handles) != 0 || len(fs.nodes) != 2 || len(fs.paths) != 2 || seed.refs != 1 || seed.opens != 0 || fs.nodes[fuseRoot].opens != 0 {
				t.Fatalf("interrupted reply leaked a reference or handle: nodes=%v handles=%v seed=%+v", fs.nodes, fs.handles, seed)
			}
			if _, err := fs.client.Open("seed", sharedfs.OpenFlagRdOnly); err != nil {
				t.Fatalf("remote handle not released: %v", err)
			}
		})
	}
}

func TestSharedFSFUSERoundTrip(t *testing.T) {
	k := newFuseKernel(t, false)
	k.init()
	u64 := binary.NativeEndian.Uint64
	u32 := binary.NativeEndian.Uint32
	seed := k.call(1, 1, []byte("seed\x00"), 0)
	if len(seed) != 128 || u64(seed[48:]) != 2 {
		t.Fatalf("LOOKUP %x", seed)
	}
	k.call(1, 1, []byte("missing\x00"), unix.ENOENT)
	created := k.call(35, 1, createBody("item"), 0)
	if len(created) != 144 || u32(created[100:])&07000 != 0 || u32(created[136:])&1 == 0 {
		t.Fatalf("CREATE %x", created)
	}
	node, h := u64(created), u64(created[128:])
	if node <= 1 || h == 0 {
		t.Fatal("invalid inode or file handle")
	}
	written := k.call(16, node, append(fuseIO(h, 0, 6), "abcdef"...), 0)
	if len(written) != 8 || u32(written) != 6 {
		t.Fatalf("WRITE %x", written)
	}
	k.call(16, node, append(fuseIO(h, 6, 1), 'X'), unix.ENOSPC)
	if data := k.call(15, node, fuseIO(h, 1, 10), 0); string(data) != "bcdef" {
		t.Fatalf("READ %q", data)
	}
	k.call(25, node, fuseFH(h, 24), 0)
	k.call(20, node, fuseFH(h, 16), 0)
	dir := u64(k.call(27, 1, make([]byte, 8), 0))
	seen := make(map[string]bool)
	var cookie uint64
	for range 8 {
		page := k.call(28, 1, fuseIO(dir, cookie, 32), 0)
		if len(page) == 0 {
			break
		}
		if len(page) != 32 || u32(page[16:]) > 8 {
			t.Fatalf("READDIR frame %x", page)
		}
		name := string(page[24 : 24+u32(page[16:])])
		if seen[name] {
			t.Fatalf("repeated %q", name)
		}
		seen[name] = true
		cookie = u64(page[8:])
	}
	if !seen["seed"] || !seen["item"] {
		t.Fatalf("READDIR: %v", seen)
	}
	k.call(29, 1, fuseFH(dir, 24), 0)
	set := make([]byte, 88)
	binary.NativeEndian.PutUint32(set, 1|8|32|64)
	binary.NativeEndian.PutUint64(set[8:], h)
	binary.NativeEndian.PutUint64(set[16:], 7)
	binary.NativeEndian.PutUint64(set[40:], 123)
	binary.NativeEndian.PutUint32(set[60:], 456)
	binary.NativeEndian.PutUint32(set[68:], 07700)
	k.call(4, node, set, unix.ENOSPC)
	binary.NativeEndian.PutUint64(set[16:], 3)
	attr := k.call(4, node, set, 0)
	if len(attr) != 104 || u64(attr[24:]) != 3 || u64(attr[48:]) != 123 || u32(attr[68:]) != 456 || u32(attr[76:])&07777 != 0700 {
		t.Fatalf("SETATTR: %x", attr)
	}
	k.call(12, 1, append(fuseFH(1, 8), "item\x00renamed\x00"...), 0)
	k.call(1, 1, []byte("item\x00"), unix.ENOENT)
	if got := u64(k.call(1, 1, []byte("renamed\x00"), 0)); got != node {
		t.Fatalf("renamed node changed: %d", got)
	}
	if got := u64(k.call(3, node, make([]byte, 16), 0)[24:]); got != 3 {
		t.Fatal("GETATTR after rename")
	}
	k.call(34, node, make([]byte, 8), 0)
	k.call(18, node, fuseFH(h, 24), 0)
	h = u64(k.call(14, node, make([]byte, 8), 0))
	k.call(10, 1, []byte("renamed\x00"), 0)
	k.call(3, node, make([]byte, 16), unix.ESTALE)
	if data := k.call(15, node, fuseIO(h, 0, 8), 0); string(data) != "abc" {
		t.Fatal("unlinked open handle lost")
	}
	k.call(18, node, fuseFH(h, 24), 0)
	st := k.call(17, 1, nil, 0)
	if len(st) != 80 || u64(st[24:]) != 4 || u64(st[32:]) != 3 || u32(st[40:]) != 4096 {
		t.Fatalf("STATFS %x", st)
	}
	if _, err := os.Stat(k.root + "/renamed"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("host unlink: %v", err)
	}
	k.call(38, 0, nil, 0)
}

func TestSharedFSFUSESymlinkRoundTrip(t *testing.T) {
	k := newFuseKernel(t, false)
	k.init()
	const target = "../seed"
	dir := fuseABI.Uint64(k.call(9, 1, append(fuseFH(0755, 8), "dir\x00"...), 0))
	link := k.call(6, dir, []byte("link\x00"+target+"\x00"), 0)
	if len(link) != 128 || fuseABI.Uint32(link[100:])&unix.S_IFMT != unix.S_IFLNK || fuseABI.Uint64(link[48:]) != uint64(len(target)) {
		t.Fatalf("SYMLINK entry: %x", link)
	}
	id, ino := fuseABI.Uint64(link), fuseABI.Uint64(link[40:])
	if id <= 1 || ino == 0 {
		t.Fatalf("invalid SYMLINK node %d or inode %d", id, ino)
	}
	if got := k.call(5, id, nil, 0); string(got) != target {
		t.Fatalf("READLINK: got %q, want %q", got, target)
	}
	found := k.call(1, dir, []byte("link\x00"), 0)
	if len(found) != 128 || fuseABI.Uint64(found) != id || fuseABI.Uint64(found[40:]) != ino || fuseABI.Uint32(found[100:])&unix.S_IFMT != unix.S_IFLNK {
		t.Fatalf("LOOKUP symlink entry: %x", found)
	}

	h := fuseABI.Uint64(k.call(27, dir, make([]byte, 8), 0))
	page := k.call(28, dir, fuseIO(h, 0, 512), 0)
	seenLink := false
	for len(page) != 0 {
		if len(page) < 24 || fuseABI.Uint32(page[16:]) > 255 {
			t.Fatalf("bad READDIR record: %x", page)
		}
		n := int(fuseABI.Uint32(page[16:]))
		size := (24 + n + 7) &^ 7
		if size > len(page) {
			t.Fatalf("truncated READDIR record: %x", page)
		}
		if string(page[24:24+n]) == "link" {
			if seenLink || fuseABI.Uint64(page) != ino || fuseABI.Uint32(page[20:]) != unix.DT_LNK {
				t.Fatalf("bad symlink READDIR record: %x", page[:size])
			}
			seenLink = true
		}
		page = page[size:]
	}
	if !seenLink {
		t.Fatal("READDIR omitted symlink")
	}
	k.call(29, dir, fuseFH(h, 24), 0)

	k.call(12, dir, append(fuseFH(dir, 8), "link\x00moved\x00"...), 0)
	k.call(1, dir, []byte("link\x00"), unix.ENOENT)
	if renamed := fuseABI.Uint64(k.call(1, dir, []byte("moved\x00"), 0)); renamed != id {
		t.Fatalf("renamed node: got %d, want %d", renamed, id)
	}
	if got := k.call(5, id, nil, 0); string(got) != target {
		t.Fatalf("READLINK after rename: %q", got)
	}
	k.call(10, dir, []byte("moved\x00"), 0)
	k.call(1, dir, []byte("moved\x00"), unix.ENOENT)
	k.call(5, id, nil, unix.ESTALE)
	k.call(1, 1, []byte("seed\x00"), 0)
}

func TestSharedFSFUSESymlinkTimestamps(t *testing.T) {
	k := newFuseKernel(t, false)
	k.init()
	before, err := os.Stat(k.root + "/seed")
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"seed", "missing"} {
		name := "link-" + target
		link := k.call(fuseSymlink, fuseRoot, []byte(name+"\x00"+target+"\x00"), 0)
		id, ino := fuseABI.Uint64(link), fuseABI.Uint64(link[40:])
		set := make([]byte, 88)
		fuseABI.PutUint32(set, sharedfs.SetAtime|sharedfs.SetMtime)
		fuseABI.PutUint64(set[32:], 123)
		fuseABI.PutUint64(set[40:], 456)
		fuseABI.PutUint32(set[60:], 789)
		attr := k.call(fuseSetattr, id, set, 0)
		if fuseABI.Uint64(attr[16:]) != ino || fuseABI.Uint32(attr[76:])&unix.S_IFMT != unix.S_IFLNK {
			t.Fatalf("SETATTR returned the wrong inode for %s: %x", name, attr)
		}
		var st unix.Stat_t
		if err := unix.Lstat(k.root+"/"+name, &st); err != nil {
			t.Fatal(err)
		}
		if st.Atim.Nano() != 123e9 || st.Mtim.Nano() != 456e9+789 {
			t.Fatalf("%s timestamps: atime=%v mtime=%v", name, st.Atim, st.Mtim)
		}
	}
	if after, err := os.Stat(k.root + "/seed"); err != nil || !before.ModTime().Equal(after.ModTime()) {
		t.Fatalf("symlink SETATTR changed seed: %v, %v", after, err)
	}
}

func TestSharedFSFUSEReadlinkStaleInode(t *testing.T) {
	k := newFuseKernel(t, false)
	k.init()
	id := fuseABI.Uint64(k.call(6, 1, []byte("link\x00seed\x00"), 0))
	host, guest := net.Pipe()
	go k.server.ServeConn(host)
	other := sharedfs.NewClient(guest)
	defer other.Close()
	if _, err := other.Hello("data"); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Symlink("replacement", "./seed"); err != nil {
		t.Fatal(err)
	}
	if err := other.Rename("replacement", "link", 0); err != nil {
		t.Fatal(err)
	}
	// Test before LOOKUP invalidates the locally cached path.
	k.call(5, id, nil, unix.ESTALE)
	fresh := fuseABI.Uint64(k.call(1, 1, []byte("link\x00"), 0))
	if fresh == id {
		t.Fatal("replacement retained stale node identity")
	}
	if got := k.call(5, fresh, nil, 0); string(got) != "./seed" {
		t.Fatalf("READLINK of replacement: %q", got)
	}
	k.call(5, id, nil, unix.ESTALE)
}

func TestSharedFSFUSESymlinkValidation(t *testing.T) {
	k := newFuseKernel(t, false)
	k.init()
	for _, body := range []string{
		"", "link", "link\x00", "link\x00seed", "link\x00\x00",
		"link\x00seed\x00trailing", "link\x00seed\x00\x00", "link\x00se\x00ed\x00",
		"\x00seed\x00", ".\x00seed\x00", "..\x00seed\x00", "a/b\x00seed\x00", "a\\b\x00seed\x00",
	} {
		k.call(6, 1, []byte(body), unix.EINVAL)
	}
	k.call(6, 1, []byte(strings.Repeat("a", 256)+"\x00seed\x00"), unix.ENAMETOOLONG)
	k.call(6, 1, []byte("link\x00"+strings.Repeat("a", sharedfs.MaxPathSize+1)+"\x00"), unix.ENAMETOOLONG)
	k.call(6, 42, []byte("link\x00seed\x00"), unix.ESTALE)
	k.call(5, 42, nil, unix.ESTALE)
	for _, target := range []string{"/seed", "../seed", "dir/../../seed"} {
		k.call(6, 1, []byte("link\x00"+target+"\x00"), unix.EXDEV)
	}
	k.call(1, 1, []byte("link\x00"), unix.ENOENT)

	id := fuseABI.Uint64(k.call(6, 1, []byte("link\x00seed\x00"), 0))
	k.call(5, id, []byte{0}, unix.EINVAL)
}

func TestSharedFSFUSEDirectoryRenameAndForget(t *testing.T) {
	k := newFuseKernel(t, false)
	k.init()
	u64 := binary.NativeEndian.Uint64
	mkdir := fuseFH(0755, 8)
	dir := u64(k.call(9, 1, append(mkdir, "dir\x00"...), 0))
	created := k.call(35, dir, createBody("child"), 0)
	child, h := u64(created), u64(created[128:])
	if u64(k.call(1, dir, []byte("child\x00"), 0)) != child {
		t.Fatal("lookup changed inode")
	}
	k.call(2, child, fuseFH(1, 8), 0)
	k.call(18, child, fuseFH(h, 24), 0)
	k.call(3, child, make([]byte, 16), 0)
	rename := fuseFH(1, 16)
	binary.NativeEndian.PutUint32(rename[8:], unix.RENAME_NOREPLACE)
	k.call(45, 1, append(rename, "dir\x00seed\x00"...), unix.EEXIST)
	k.call(45, 1, append(rename, "dir\x00new\x00"...), 0)
	k.call(3, child, make([]byte, 16), 0)
	_, err := os.Stat(k.root + "/new/child")
	if err != nil {
		t.Fatal(err)
	}
	k.call(10, dir, []byte("child\x00"), 0)
	k.call(11, 1, []byte("new\x00"), 0)
	batch := make([]byte, 40)
	binary.NativeEndian.PutUint32(batch, 2)
	binary.NativeEndian.PutUint64(batch[8:], dir)
	binary.NativeEndian.PutUint64(batch[16:], 1)
	binary.NativeEndian.PutUint64(batch[24:], child)
	binary.NativeEndian.PutUint64(batch[32:], 1)
	k.call(42, 0, batch, 0)
	k.call(3, child, make([]byte, 16), unix.ESTALE)
	seed := u64(k.call(1, 1, []byte("seed\x00"), 0))
	k.call(2, seed, fuseFH(1, 8), 0)
	k.call(3, seed, make([]byte, 16), unix.ESTALE)
	if seed == u64(k.call(1, 1, []byte("seed\x00"), 0)) {
		t.Fatal("reused forgotten node ID")
	}
}

func TestSharedFSFUSEProtocolAndReadOnly(t *testing.T) {
	k := newFuseKernel(t, true)
	k.call(1, 1, []byte("seed\x00"), unix.EPROTO)
	k.call(26, 0, []byte{7}, unix.EPROTO)
	if got := k.call(26, 0, fuseFH(8, 8), 0); len(got) != 8 || binary.NativeEndian.Uint32(got) != 7 {
		t.Fatalf("major negotiation %x", got)
	}
	k.init()
	k.call(26, 0, make([]byte, 16), unix.EPROTO)
	for _, op := range []uint32{8, 13, 22, 999} {
		k.call(op, 1, nil, unix.ENOSYS)
	}
	for _, name := range []string{"", "..\x00", "a/b\x00", "a\x00b\x00", "missing-nul"} {
		k.call(1, 1, []byte(name), unix.EINVAL)
	}
	node := binary.NativeEndian.Uint64(k.call(1, 1, []byte("seed\x00"), 0))
	k.call(6, 1, []byte("link\x00seed\x00"), unix.EROFS)
	k.call(1, 1, []byte("link\x00"), unix.ENOENT)
	if err := os.Symlink("seed", k.root+"/existing"); err != nil {
		t.Fatal(err)
	}
	link := binary.NativeEndian.Uint64(k.call(1, 1, []byte("existing\x00"), 0))
	if got := k.call(5, link, nil, 0); string(got) != "seed" {
		t.Fatalf("READLINK on read-only mount: %q", got)
	}
	k.call(35, 1, createBody("file"), unix.EROFS)
	k.call(4, node, make([]byte, 88), unix.EROFS)
	k.call(10, 1, []byte("seed\x00"), unix.EROFS)
	k.call(14, node, fuseFH(unix.O_WRONLY, 8), unix.EROFS)
	k.call(34, node, fuseFH(unix.W_OK, 8), unix.EROFS)
	h := binary.NativeEndian.Uint64(k.call(14, node, make([]byte, 8), 0))
	k.call(16, node, append(fuseIO(h, 0, 1), 'x'), unix.EROFS)
	k.call(15, node, fuseIO(h, 0, sharedfs.MaxIOSize+1), unix.EINVAL)
	k.call(15, node, fuseFH(h, 8), unix.EINVAL)
	if data := k.call(15, node, fuseIO(h, 0, 2), 0); string(data) != "ok" {
		t.Fatal("read-only contents changed")
	}
	if err := k.server.Close(); err != nil {
		t.Fatal(err)
	}
	k.call(15, node, fuseIO(h, 0, 2), unix.EIO)
	k.call(1, 1, []byte("seed\x00"), unix.EIO)
}

func TestSharedFSBootstrapGuards(t *testing.T) {
	s, handler, user := newTestServer(t)
	post := func(method, token, name, body string, want int) {
		t.Helper()
		r := httptest.NewRequest(method, "/bootstrap/sharedfs-v1", strings.NewReader(body))
		r.Header.Set(accessTokenHeader, token)
		if name != "" {
			r.SetBasicAuth(name, "")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("bootstrap: got %d, want %d", w.Code, want)
		}
	}
	const valid = `{"mounts":[{"name":"data","guestPath":"/mnt/data"}]}`
	post(http.MethodPost, testTokenA, "root", valid, 401)
	initTestServer(t, handler, testTokenA, user, t.TempDir(), nil)
	post(http.MethodGet, testTokenA, "root", valid, 405)
	post(http.MethodPost, testTokenB, "root", valid, 401)
	post(http.MethodPost, testTokenA, "", valid, 401)
	post(http.MethodPost, testTokenA, "user", valid, 401)
	for _, body := range []string{
		"null", "{}", valid + valid, `{"mounts":[]}`,
		`{"mounts":[{"hostPath":"/var","name":"x","guestPath":"/mnt"}]}`,
		`{"mounts":[{"name":"x","guestPath":"/etc/x"}]}`,
		`{"mounts":[{"name":"x","guestPath":"/mnt","subPath":"host-only"}]}`,
		`{"mounts":[{"name":"x","mountID":"a","guestPath":"/x"},{"name":"x","mountID":"a","guestPath":"/y"}]}`,
		`{"mounts":[{"name":"x","mountID":"a","guestPath":"/x"},{"name":"x","mountID":"b","guestPath":"/x/y"}]}`,
	} {
		post(http.MethodPost, testTokenA, "root", body, 400)
	}
	post(http.MethodPost, testTokenA, "root", strings.Repeat("x", 512<<10+1), 413)
	post(http.MethodPost, testTokenA, "root", valid, 409) // no VSOCK
	if err := s.ShutdownSharedFS(); err != nil {
		t.Fatal(err)
	}
}

// Use the real reconnect path but no device unmount for the pipe-backed kernel.
type sharedMountProbe struct {
	*sharedFuseMount
	closed int
}

func (m *sharedMountProbe) Close() error {
	m.closed++
	return m.client.Close()
}

func postSharedFS(t *testing.T, handler http.Handler, body string, want int) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/bootstrap/sharedfs-v1", strings.NewReader(body))
	r.Header.Set(accessTokenHeader, testTokenA)
	r.SetBasicAuth("root", "")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("sharedfs bootstrap: got %d, want %d", w.Code, want)
	}
}

func TestSharedFSSameExportBootstrapAndReconnect(t *testing.T) {
	specs := []firecracker.SharedDirMountSpec{
		{Name: "projects", MountID: "src", GuestPath: "/workspace", SubPath: "team/source"},
		{Name: "projects", MountID: "docs", GuestPath: "/documents", SubPath: "team/documents", ReadOnly: true},
	}
	root := t.TempDir()
	for _, spec := range specs {
		dir := root + "/" + spec.SubPath
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir+"/"+spec.MountID, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	manager, err := sharedfs.NewManager(sharedfs.Config{Enabled: true, Exports: []sharedfs.ExportConfig{{Name: "projects", HostPath: root}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { manager.Close() })
	host, err := manager.NewServer("vm", specs)
	if err != nil {
		t.Fatal(err)
	}
	s, handler, user := newTestServer(t, func(c *Config) { c.VsockPort = firecracker.DefaultEnvdVsockPort })
	initTestServer(t, handler, testTokenA, user, t.TempDir(), nil)

	// Replace only the device mount and VSOCK transport, not Hello or rebind.
	dial := func(context.Context) (net.Conn, error) {
		conn, guest := net.Pipe()
		go host.ServeConn(conn)
		return guest, nil
	}
	var probes []*sharedMountProbe
	attach := func(ctx context.Context, spec firecracker.SharedDirMountSpec) (sharedMount, error) {
		m := &sharedFuseMount{spec: spec, dial: dial}
		client, ro, err := m.openClient(ctx)
		if err != nil {
			return nil, err
		}
		m.client, m.fs = client, newSharedFuse(client, ro)
		probe := &sharedMountProbe{sharedFuseMount: m}
		probes = append(probes, probe)
		return probe, nil
	}
	bootstrap := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.handleBootstrapSharedFS(w, r, attach)
	})
	const mounts = `"mounts":[{"name":"projects","mountID":"src","guestPath":"/workspace"},{"name":"projects","mountID":"docs","guestPath":"/documents","readOnly":true}]}`
	const reconnect = `{"reconnect":true,` + mounts
	postSharedFS(t, bootstrap, "{"+mounts, http.StatusNoContent)
	if len(probes) != len(specs) {
		t.Fatalf("attached %d mounts, want %d", len(probes), len(specs))
	}
	check := func() {
		t.Helper()
		for i, m := range probes {
			if _, err := m.fs.client.Lookup(specs[i].MountID); err != nil || m.fs.readOnly != specs[i].ReadOnly {
				t.Fatalf("%s: read-only=%v lookup=%v", specs[i].GuestPath, m.fs.readOnly, err)
			}
		}
	}
	check()
	old := []*sharedfs.Client{probes[0].client, probes[1].client}
	postSharedFS(t, handler, strings.Replace(reconnect, `"src"`, `"other"`, 1), http.StatusConflict)
	postSharedFS(t, handler, reconnect, http.StatusNoContent)
	check()
	for _, c := range old {
		if _, err := c.Statfs(); err == nil {
			t.Fatal("reconnect left an old stream active")
		}
	}
}

func TestSharedFSHandlerRebindsOnlyOriginalGrants(t *testing.T) {
	// Firecracker images turn off MMDS but enable the envd VSOCK port.
	s, handler, user := newTestServer(t, func(c *Config) {
		c.IsNotFC, c.VsockPort = true, firecracker.DefaultEnvdVsockPort
	})
	initTestServer(t, handler, testTokenA, user, t.TempDir(), nil)
	k := newFuseKernel(t, true)
	k.init()
	node := fuseABI.Uint64(k.call(fuseLookup, fuseRoot, []byte("seed\x00"), 0))
	old := fuseABI.Uint64(k.call(fuseOpen, node, make([]byte, 8), 0))
	spec := firecracker.SharedDirMountSpec{Name: "data", GuestPath: "/mnt/data", ReadOnly: true}
	dials := 0
	mount := &sharedMountProbe{sharedFuseMount: &sharedFuseMount{
		spec: spec, fs: k.fuse, client: k.fuse.client,
		dial: func(context.Context) (net.Conn, error) {
			dials++
			host, guest := net.Pipe()
			go k.server.ServeConn(host)
			return guest, nil
		},
	}}
	s.sharedMounts = &sharedMountGroup{
		specs:  []firecracker.SharedDirMountSpec{spec},
		mounts: []sharedMount{mount},
	}
	const mounts = `"mounts":[{"name":"data","guestPath":"/mnt/data","readOnly":true}]}`
	for _, change := range [][2]string{{"\"data\"", "\"other\""}, {"/mnt/data", "/mnt/other"}, {"true", "false"}} {
		postSharedFS(t, handler, "{"+strings.Replace(mounts, change[0], change[1], 1), http.StatusConflict)
	}
	if dials != 0 {
		t.Fatal("changed grants reached transport")
	}
	for n, body := range []string{"{" + mounts, "{" + mounts, `{"reconnect":true,` + mounts} {
		previous := mount.client
		postSharedFS(t, handler, body, http.StatusNoContent)
		if dials != n+1 || mount.closed != 0 {
			t.Fatalf("dials=%d unmounts=%d", dials, mount.closed)
		}
		if _, err := previous.Statfs(); err == nil {
			t.Fatal("old stream still active")
		}
		current := fuseABI.Uint64(k.call(fuseOpen, node, make([]byte, 8), 0))
		if got := string(k.call(fuseRead, node, fuseIO(current, 0, 2), 0)); got != "ok" {
			t.Fatalf("new stream read %q", got)
		}
		k.call(fuseRead, node, fuseIO(old, 0, 2), unix.EBADF)
		old = current
	}
	s.Close()
	if mount.closed != 1 {
		t.Fatalf("closed %d times", mount.closed)
	}
}

func TestSharedFSMountpointNoSymlinks(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, root+"/alias"); err != nil {
		t.Fatal(err)
	}
	if fd, err := sharedMountpoint(root + "/alias/hidden"); err == nil {
		unix.Close(fd)
		t.Fatal("followed mountpoint symlink")
	}
	if _, err := os.Stat(outside + "/hidden"); !os.IsNotExist(err) {
		t.Fatal("wrote outside mountpoint")
	}
	fd, err := sharedMountpoint(root + "/a/b")
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if st, err := os.Stat(root + "/a/b"); err != nil || !st.IsDir() {
		t.Fatalf("mountpoint: %v", err)
	}
}

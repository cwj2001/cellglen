// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestFilesUploadAtomicReplacement(t *testing.T) {
	_, h, user := newTestServer(t)
	dir := t.TempDir()
	initTestServer(t, h, testTokenA, user, dir, nil)
	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "link")
	checkpointOK(t, os.WriteFile(target, []byte("original"), 0o640))
	if os.Geteuid() == 0 {
		checkpointOK(t, os.Chown(target, 12345, 12346))
	}
	checkpointOK(t, os.Chmod(target, 0o640|os.ModeSetuid|os.ModeSetgid))
	err := unix.Setxattr(target, xattrNamespacePrefix+"old", []byte("old metadata"), 0)
	hasXattrs := !errors.Is(err, unix.ENOTSUP)
	if hasXattrs {
		checkpointOK(t, err)
	}
	checkpointOK(t, os.Symlink("target", link))
	before, err := os.Stat(target)
	checkpointOK(t, err)

	var payload bytes.Buffer
	zw := gzip.NewWriter(&payload)
	_, err = io.WriteString(zw, "replacement")
	checkpointOK(t, err)
	checkpointOK(t, zw.Close())
	// The inflater yields the contents and then rejects the checksum.
	payload.Bytes()[payload.Len()-8] ^= 0x80
	route := "/files?path=" + url.QueryEscape(link)
	r := doReq(t, h, http.MethodPost, route, testTokenA, &payload, map[string]string{"Content-Encoding": "gzip"})
	if r.Code != http.StatusBadRequest {
		t.Fatalf("bad gzip upload: %d %s", r.Code, r.Body)
	}
	checkFileContents(t, target, "original")
	failed, err := os.Stat(target)
	checkpointOK(t, err)
	if !os.SameFile(before, failed) || before.Mode() != failed.Mode() {
		t.Fatalf("failed upload changed the target or its mode: %v -> %v", before.Mode(), failed.Mode())
	}
	if hasXattrs && readE2BMetadata(target)["old"] != "old metadata" {
		t.Fatal("failed upload changed the target xattrs")
	}
	checkNoUploadTemps(t, dir)

	var headers map[string]string
	if hasXattrs {
		headers = map[string]string{"X-Metadata-New": "new metadata"}
	}
	r = doReq(t, h, http.MethodPost, route, testTokenA, strings.NewReader("replacement"), headers)
	if r.Code != http.StatusOK {
		t.Fatalf("valid overwrite: %d %s", r.Code, r.Body)
	}
	checkFileContents(t, target, "replacement")
	pointed, err := os.Readlink(link)
	checkpointOK(t, err)
	if pointed != "target" {
		t.Fatalf("symlink now points to %q", pointed)
	}
	after, err := os.Stat(target)
	checkpointOK(t, err)
	orig, replaced := before.Sys().(*syscall.Stat_t), after.Sys().(*syscall.Stat_t)
	if replaced.Uid != orig.Uid || replaced.Gid != orig.Gid || after.Mode() != 0o640 {
		t.Fatalf("replacement owner or safe mode changed: %d:%d %v", replaced.Uid, replaced.Gid, after.Mode())
	}
	if hasXattrs {
		if meta := readE2BMetadata(target); len(meta) != 1 || meta["new"] != "new metadata" {
			t.Fatalf("replacement metadata: %+v", meta)
		}
	}
	checkNoUploadTemps(t, dir)
}

func TestAtomicFileChownFailure(t *testing.T) {
	for _, tc := range []struct {
		name         string
		existing     bool
		moveOverLink bool
		fuse         bool
		chownErr     error
		probeErr     error
		publish      bool
	}{
		{name: "new FUSE file with EPERM", fuse: true, chownErr: unix.EPERM, publish: true},
		{name: "new FUSE file with ENOTSUP", fuse: true, chownErr: unix.ENOTSUP, publish: true},
		{name: "new FUSE file replacing symlink", moveOverLink: true, fuse: true, chownErr: unix.EPERM, publish: true},
		{name: "existing FUSE file with EPERM", existing: true, fuse: true, chownErr: unix.EPERM},
		{name: "existing FUSE file with ENOTSUP", existing: true, fuse: true, chownErr: unix.ENOTSUP},
		{name: "new local file", chownErr: unix.EPERM},
		{name: "other chown error on FUSE", fuse: true, chownErr: unix.EIO},
		{name: "filesystem probe fails", fuse: true, chownErr: unix.EPERM, probeErr: unix.EIO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "target")
			var before os.FileInfo
			if tc.existing {
				checkpointOK(t, os.WriteFile(path, []byte("original"), 0o600))
				var err error
				before, err = os.Stat(path)
				checkpointOK(t, err)
			}
			if tc.moveOverLink {
				checkpointOK(t, os.Symlink("unrelated", path))
			}
			out, err := newAtomicFile(path, !tc.moveOverLink, 0o600, uint32(os.Geteuid()), uint32(os.Getegid()))
			checkpointOK(t, err)
			t.Cleanup(func() {
				out.cleanup()
				checkNoUploadTemps(t, dir)
			})
			_, err = io.WriteString(out.file, "staged")
			checkpointOK(t, err)
			// Simulate a requested owner different from the staging inode's owner,
			// without requiring a real chown or a FUSE mount.
			info, err := out.file.Stat()
			checkpointOK(t, err)
			out.uid = int(info.Sys().(*syscall.Stat_t).Uid ^ 1)
			err = out.publishWithOwnership(nil, !tc.existing, func(f *os.File, _, _ int) error {
				return &os.PathError{Op: "chown", Path: f.Name(), Err: tc.chownErr}
			}, func(_ int, st *unix.Statfs_t) error {
				st.Type = unix.TMPFS_MAGIC
				if tc.fuse {
					st.Type = unix.FUSE_SUPER_MAGIC
				}
				return tc.probeErr
			})
			switch {
			case tc.publish:
				checkpointOK(t, err)
				checkFileContents(t, path, "staged")
				if tc.moveOverLink {
					if _, err := os.Lstat(filepath.Join(dir, "unrelated")); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("move followed a symlink: %v", err)
					}
				}
			case !errors.Is(err, tc.chownErr):
				t.Fatalf("publish error = %v, want %v", err, tc.chownErr)
			case tc.existing:
				after, err := os.Stat(path)
				checkpointOK(t, err)
				if !os.SameFile(before, after) {
					t.Fatal("failed chown replaced the original inode")
				}
				checkFileContents(t, path, "original")
			default:
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("failed chown left a target: stat error = %v", err)
				}
			}
		})
	}
}

func TestFilesComposeFailureKeepsDestinationAndSources(t *testing.T) {
	_, h, user := newTestServer(t)
	dir := t.TempDir()
	initTestServer(t, h, testTokenA, user, dir, nil)
	part, dst, alias := filepath.Join(dir, "part"), filepath.Join(dir, "dst"), filepath.Join(dir, "alias")
	checkpointOK(t, os.WriteFile(part, []byte("part"), 0o600))
	checkpointOK(t, os.WriteFile(dst, []byte("destination"), 0o600))
	checkpointOK(t, os.Symlink("dst", alias))
	body := fmt.Sprintf(`{"source_paths":[%q,%q],"destination":%q}`, part, alias, dst)
	r := doReq(t, h, http.MethodPost, "/files/compose", testTokenA, strings.NewReader(body), nil)
	if r.Code != http.StatusBadRequest {
		t.Fatalf("compose destination alias: %d %s", r.Code, r.Body)
	}
	checkFileContents(t, dst, "destination")
	checkFileContents(t, part, "part")
	if target, err := os.Readlink(alias); err != nil || target != "dst" {
		t.Fatalf("compose failure modified source symlink: %q, %v", target, err)
	}
	checkNoUploadTemps(t, dir)
}

func TestFilesUploadRejectsDirectorySpellingWithoutRead(t *testing.T) {
	_, h, user := newTestServer(t)
	dir := t.TempDir()
	initTestServer(t, h, testTokenA, user, dir, nil)
	target := filepath.Join(dir, "target")
	checkpointOK(t, os.WriteFile(target, []byte("original"), 0o600))
	checkpointOK(t, os.Symlink("target/", filepath.Join(dir, "relative-link")))
	checkpointOK(t, os.Symlink("relative-link", filepath.Join(dir, "link-chain")))
	checkpointOK(t, os.Symlink(filepath.Join(dir, "missing")+"/", filepath.Join(dir, "absolute-link")))

	for _, tc := range []struct{ name, path string }{
		{"root", "/"},
		{"cleaned root", "/tmp/.."},
		{"existing file", "target/"},
		{"missing file", "new-parent/file/"},
		{"symlink chain", "link-chain"},
		{"dangling absolute symlink", "absolute-link"},
	} {
		for _, encoding := range []string{"identity", "gzip"} {
			t.Run(tc.name+"/"+encoding, func(t *testing.T) {
				r := doReq(t, h, http.MethodPost, "/files?path="+url.QueryEscape(tc.path), testTokenA,
					unreadUpload{t}, map[string]string{"Content-Encoding": encoding})
				if r.Code != http.StatusBadRequest {
					t.Fatalf("upload: status=%d body=%s", r.Code, r.Body)
				}
				checkFileContents(t, target, "original")
				checkNoUploadTemps(t, dir)
				if _, err := os.Lstat(filepath.Join(dir, "new-parent")); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("invalid upload created a parent: %v", err)
				}
			})
		}
	}
}

type unreadUpload struct{ t *testing.T }

func (r unreadUpload) Read([]byte) (int, error) {
	r.t.Error("invalid upload attempted to read its body")
	return 0, io.ErrUnexpectedEOF
}

func TestNewAtomicFileRejectsEmptyLeafBeforeStaging(t *testing.T) {
	dir := t.TempDir()
	dirLink := filepath.Join(dir, "dir-link")
	checkpointOK(t, os.Symlink(dir+"/", dirLink))
	missingParentLink := filepath.Join(dir, "missing-parent-link")
	checkpointOK(t, os.Symlink("missing/target/", missingParentLink))

	for _, path := range []string{dir + "/", filepath.Join(dir, "missing") + "/", dirLink, missingParentLink} {
		out, err := newAtomicFile(path, true, 0o600, uint32(os.Geteuid()), uint32(os.Getegid()))
		if out != nil {
			out.cleanup()
			t.Errorf("%q returned a staging file for an empty leaf", path)
		}
		if !errors.Is(err, errInvalidFileTarget) {
			t.Errorf("%q error = %v, want invalid file target", path, err)
		}
	}
	checkNoUploadTemps(t, dir)
}

func TestFilesComposeRejectsDirectoryDestination(t *testing.T) {
	for _, tc := range []struct{ name, dest string }{
		{"root", "/"},
		{"trailing slash", "dst/"},
		{"trailing slash on missing destination", "new-parent/result/"},
		{"destination symlink chain", "dst-chain"},
		{"dangling destination symlink", "missing-link"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, h, user := newTestServer(t)
			dir := t.TempDir()
			initTestServer(t, h, testTokenA, user, dir, nil)
			part, dst := filepath.Join(dir, "part"), filepath.Join(dir, "dst")
			checkpointOK(t, os.WriteFile(part, []byte("source"), 0o600))
			checkpointOK(t, os.WriteFile(dst, []byte("destination"), 0o600))
			checkpointOK(t, os.Symlink("missing/", filepath.Join(dir, "missing-link")))
			checkpointOK(t, os.Symlink(dst+"/", filepath.Join(dir, "dst-link")))
			checkpointOK(t, os.Symlink("dst-link", filepath.Join(dir, "dst-chain")))
			// Observe content reads and even transient named staging files,
			// not just leftovers after the handler's cleanup.
			fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
			checkpointOK(t, err)
			t.Cleanup(func() { _ = unix.Close(fd) })
			_, err = unix.InotifyAddWatch(fd, part, unix.IN_ACCESS)
			checkpointOK(t, err)
			_, err = unix.InotifyAddWatch(fd, dir, unix.IN_CREATE)
			checkpointOK(t, err)

			body := fmt.Sprintf(`{"source_paths":["part"],"destination":%q}`, tc.dest)
			r := doReq(t, h, http.MethodPost, "/files/compose", testTokenA, strings.NewReader(body), nil)
			if r.Code != http.StatusBadRequest {
				t.Errorf("compose: status=%d body=%s", r.Code, r.Body)
			}
			var events [4096]byte
			if n, err := unix.Read(fd, events[:]); !errors.Is(err, unix.EAGAIN) {
				t.Errorf("invalid compose read source contents or created a file: inotify read = %d, %v", n, err)
			}
			checkFileContents(t, part, "source")
			checkFileContents(t, dst, "destination")
			checkNoUploadTemps(t, dir)
			if _, err := os.Lstat(filepath.Join(dir, "new-parent")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("invalid compose created a parent: %v", err)
			}
		})
	}
}

func TestFilesUploadRejectsSpecialAndLinkedTargets(t *testing.T) {
	_, h, user := newTestServer(t)
	dir := t.TempDir()
	initTestServer(t, h, testTokenA, user, dir, nil)
	fifo := filepath.Join(dir, "fifo")
	target, alias := filepath.Join(dir, "target"), filepath.Join(dir, "hardlink")
	checkpointOK(t, syscall.Mkfifo(fifo, 0o600))
	checkpointOK(t, os.WriteFile(target, []byte("keep"), 0o600))
	checkpointOK(t, os.Link(target, alias))
	for _, path := range []string{fifo, alias} {
		r := doReq(t, h, http.MethodPost, "/files?path="+url.QueryEscape(path), testTokenA, strings.NewReader("no"), nil)
		if r.Code != http.StatusBadRequest {
			t.Fatalf("invalid file target: %d %s", r.Code, r.Body)
		}
	}
	checkFileContents(t, target, "keep")
	checkFileContents(t, alias, "keep")
	info, err := os.Lstat(fifo)
	checkpointOK(t, err)
	if info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatal("upload replaced the FIFO")
	}
	checkNoUploadTemps(t, dir)
}

type interruptedUpload struct{ started bool }

func (r *interruptedUpload) Read(p []byte) (int, error) {
	if !r.started {
		r.started = true
		return copy(p, "fully staged prefix"), nil
	}
	fmt.Fprintln(os.Stdout, "STAGED")
	<-time.After(time.Minute) // The parent kills envd while the upload is in progress.
	return 0, io.EOF
}

func TestFilesUploadCrashLeavesOriginal(t *testing.T) {
	const crashChildPath = "CELLGLEN_TEST_CRASH_UPLOAD_PATH"
	if path := os.Getenv(crashChildPath); path != "" {
		var s Server
		_, _, err := s.writeUploadedStream(path, UserInfo{UID: uint32(os.Getuid()), GID: uint32(os.Getgid())}, &interruptedUpload{}, nil, false)
		t.Fatalf("upload returned before interruption: %v", err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "target")
	checkpointOK(t, os.WriteFile(path, []byte("original"), 0o600))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestFilesUploadCrashLeavesOriginal$")
	cmd.Env = append(os.Environ(), crashChildPath+"="+path)
	stdout, err := cmd.StdoutPipe()
	checkpointOK(t, err)
	checkpointOK(t, cmd.Start())
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "STAGED\n" {
		cancel()
		_ = cmd.Wait()
		t.Fatalf("child did not stage a prefix: %q, %v", line, err)
	}
	// Save the observed contents but always reap the child before asserting.
	during, readErr := os.ReadFile(path)
	killErr := cmd.Process.Kill()
	waitErr := cmd.Wait()
	checkpointOK(t, killErr)
	if waitErr == nil || readErr != nil || string(during) != "original" {
		t.Fatalf("before publication: got %q, read=%v wait=%v", during, readErr, waitErr)
	}
	checkFileContents(t, path, "original")
}

func checkNoUploadTemps(t *testing.T, dir string) {
	t.Helper()
	temps, err := filepath.Glob(filepath.Join(dir, ".cellglen-write-*"))
	checkpointOK(t, err)
	if len(temps) != 0 {
		t.Fatalf("upload temporaries left behind: %v", temps)
	}
}

func checkFileContents(t testing.TB, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil || string(data) != want {
		t.Fatalf("contents of %s: got %q (%v), want %q", path, data, err, want)
	}
}

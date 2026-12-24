// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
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
	checkpointOK(t, unix.Setxattr(target, xattrNamespacePrefix+"old", []byte("old metadata"), 0))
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
	if !os.SameFile(before, failed) || before.Mode() != failed.Mode() || readE2BMetadata(target)["old"] != "old metadata" {
		t.Fatalf("failed upload changed the target or its metadata: %v -> %v", before.Mode(), failed.Mode())
	}
	checkNoUploadTemps(t, dir)

	r = doReq(t, h, http.MethodPost, route, testTokenA, strings.NewReader("replacement"), map[string]string{"X-Metadata-New": "new metadata"})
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
	if meta := readE2BMetadata(target); len(meta) != 1 || meta["new"] != "new metadata" {
		t.Fatalf("replacement metadata: %+v", meta)
	}
	checkNoUploadTemps(t, dir)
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
		_, _, err := s.writeUploadedStream(path, UserInfo{UID: uint32(os.Getuid()), GID: uint32(os.Getgid())}, &interruptedUpload{}, nil)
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

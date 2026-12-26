package cli

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/cwj2001/cellglen/internal/envd"
)

const transferSandbox = "sbx-transfer"
const transferToken = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func transferTestHandle(t *testing.T, h *opsTestHarness) string {
	t.Helper()
	path := filepath.Join(h.dir, "transfer-handle.json")
	if err := savePrivate(path, handle{
		Version: 1, ClusterID: "cluster-ops", ManagementOrigin: h.server.URL, DataOrigin: h.server.URL,
		SandboxID: transferSandbox, Token: transferToken,
	}); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCLIFileTransferRoundTrip(t *testing.T) {
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	remote := t.TempDir()
	srv := envd.NewServer(envd.Config{IsNotFC: true})
	t.Cleanup(srv.Close)
	guest := srv.Handler()
	init, err := json.Marshal(map[string]any{
		"accessToken": transferToken, "defaultUser": account.Username,
		"defaultWorkdir": remote,
	})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	guest.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/init", bytes.NewReader(init)))
	if w.Code != http.StatusNoContent {
		t.Fatalf("envd init: %d: %s", w.Code, w.Body)
	}
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("E2b-Sandbox-Id") != transferSandbox || r.Header.Get("E2b-Sandbox-Port") != "49983" {
			http.Error(w, "incorrect guest route", http.StatusBadRequest)
			return
		}
		guest.ServeHTTP(w, r)
	})
	handlePath := transferTestHandle(t, h)
	local := filepath.Join(h.dir, "public")
	if err := os.Mkdir(local, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(local, 0o755); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("binary\x00payload"), (1<<20)/len("binary\x00payload")+1)
	source := filepath.Join(local, "input")
	if err := os.WriteFile(source, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) {
		t.Helper()
		args = append(args, "--handle", handlePath, "--user", account.Username)
		if exit, result, diag := h.runJSON(args...); exit != 0 {
			t.Fatalf("%v: exit=%d, result=%v, stderr=%s", args, exit, result, diag)
		}
	}
	assertFile := func(path string, want []byte) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(data, want) {
			t.Fatalf("read %s = %d bytes, %v; want %d exact bytes", path, len(data), err, len(want))
		}
	}
	run("file", "put", transferSandbox, "single", "--input", source)
	assertFile(filepath.Join(remote, "single"), payload)
	empty := filepath.Join(local, "empty")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	run("file", "put", transferSandbox, "single", "--input", empty)
	assertFile(filepath.Join(remote, "single"), nil)
	if err := os.Symlink("input", filepath.Join(local, "link")); err != nil {
		t.Fatal(err)
	}
	run("file", "push", transferSandbox, local, "tree")
	assertFile(filepath.Join(remote, "tree", "input"), payload)
	pulled := filepath.Join(h.dir, "pulled")
	run("file", "pull", transferSandbox, "tree", pulled)
	assertFile(filepath.Join(pulled, "input"), payload)
	assertFile(filepath.Join(pulled, "empty"), nil)
	if target, err := os.Readlink(filepath.Join(pulled, "link")); err != nil || target != "input" {
		t.Fatalf("pulled link = %q, %v", target, err)
	}
	if err := os.Symlink(remote, filepath.Join(local, "unsafe")); err != nil {
		t.Fatal(err)
	}
	if exit, result, diag := h.runJSON("file", "push", transferSandbox, local, "unsafe-tree", "--handle", handlePath, "--user", account.Username); exit == 0 {
		t.Fatalf("unsafe push reported success: result=%v stderr=%s", result, diag)
	}
	if _, err := os.Lstat(filepath.Join(remote, "unsafe-tree", "unsafe")); !os.IsNotExist(err) {
		t.Fatalf("unsafe push published an absolute link: %v", err)
	}
}

func TestCLIFilePutRefusesLinksAndSpecialFiles(t *testing.T) {
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("invalid local file reached the data plane")
		w.WriteHeader(http.StatusInternalServerError)
	})
	handlePath := transferTestHandle(t, h)
	if err := os.WriteFile(filepath.Join(h.dir, "real"), []byte("do not upload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(h.dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".", filepath.Join(h.dir, "parent-link")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(h.dir, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"link", "parent-link/real", "fifo"} {
		exit, result, diag := h.runJSON("file", "put", transferSandbox, "remote", "--input", filepath.Join(h.dir, source), "--handle", handlePath)
		if exit != 2 {
			t.Fatalf("file put %s: exit=%d result=%v stderr=%s", source, exit, result, diag)
		}
	}
}

func TestCLIFilePullRejectsErrorTrailerAfterCompleteTar(t *testing.T) {
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-tar")
		w.Header().Set("Trailer", "X-Cellglen-Tar-Error")
		tw := tar.NewWriter(w)
		if err := tw.WriteHeader(&tar.Header{Name: "entry", Mode: 0600, Size: 2}); err != nil {
			t.Error(err)
			return
		}
		if _, err := tw.Write([]byte("ok")); err != nil {
			t.Error(err)
			return
		}
		if err := tw.Close(); err != nil {
			t.Error(err)
			return
		}
		if r.URL.Query().Get("path") == "failed" {
			w.Header().Set("X-Cellglen-Tar-Error", "archive failed")
		}
	})
	handle := transferTestHandle(t, h)
	for _, remote := range []string{"failed", "complete"} {
		dir := filepath.Join(h.dir, remote)
		exit, result, diag := h.runJSON("file", "pull", transferSandbox, remote, dir, "--handle", handle)
		if got, err := os.ReadFile(filepath.Join(dir, "entry")); err != nil || string(got) != "ok" {
			t.Fatalf("archive not extracted: %q, %v", got, err)
		}
		data, _ := result["data"].(map[string]any)
		problem, _ := result["error"].(map[string]any)
		if remote == "failed" {
			if exit != 8 || problem["code"] != "archive_download_incomplete" || data["partialOutput"] != dir {
				t.Fatalf("error trailer not reported: exit=%d result=%v diag=%s", exit, result, diag)
			}
		} else if exit != 0 || data["output"] != dir {
			t.Fatalf("complete archive refused: exit=%d result=%v diag=%s", exit, result, diag)
		}
	}
}

func TestCLIFilePullRejectsUnsafeOrIncompleteArchives(t *testing.T) {
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != http.MethodGet || q.Get("format") != "tar" || r.Header.Get("X-Access-Token") != transferToken {
			http.Error(w, "incorrect tar request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/x-tar")
		tw := tar.NewWriter(w)
		hdr := tar.Header{Mode: 0o644, Name: q.Get("path")}
		switch hdr.Name {
		case "traversal":
			hdr.Name = "../outside"
		case "link":
			hdr.Typeflag, hdr.Linkname = tar.TypeSymlink, "/etc/passwd"
		case "device":
			hdr.Typeflag = tar.TypeChar
		case "oversized":
			hdr.Size = 64<<20 + 1
		case "interrupted":
			hdr.Size = 1
		}
		if err := tw.WriteHeader(&hdr); err != nil {
			t.Error(err)
			return
		}
		if hdr.Size == 0 {
			if err := tw.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	handlePath := transferTestHandle(t, h)
	for _, scenario := range []string{"traversal", "link", "device", "oversized", "interrupted"} {
		path := filepath.Join(h.dir, scenario)
		exit, result, diag := h.runJSON("file", "pull", transferSandbox, scenario, path, "--handle", handlePath)
		data, _ := result["data"].(map[string]any)
		if exit != 8 || data["partialOutput"] != path {
			t.Fatalf("file pull %s: exit=%d result=%v stderr=%s", scenario, exit, result, diag)
		}
	}
	if _, err := os.Lstat(filepath.Join(h.dir, "outside")); !os.IsNotExist(err) {
		t.Fatalf("archive wrote outside output directory: %v", err)
	}
}

// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func countSelfInotifyFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, e := range entries {
		link, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if err != nil {
			continue
		}
		if link == "anon_inode:inotify" || link == "anon_inode:[inotify]" {
			count++
		}
	}
	return count
}

func TestGetFilesRejectsNonRegularFiles(t *testing.T) {
	srv, h, user := newTestServer(t)
	root := t.TempDir()
	initTestServer(t, h, testTokenA, user, root, nil)
	fifo := filepath.Join(root, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()
	client := ts.Client()
	client.Timeout = 2 * time.Second
	for _, path := range []string{fifo, "/dev/zero"} {
		entry, err := srv.statEntry(path)
		if err != nil || entry.Type != FileTypeUnspecified {
			t.Fatalf("stat %s: entry=%+v err=%v", path, entry, err)
		}
		req, err := http.NewRequest(http.MethodGet, ts.URL+"/files?path="+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(accessTokenHeader, testTokenA)
		resp, err := client.Do(req)
		if err != nil {
			// Release a stuck FIFO open so the server can shut down on failure.
			if f, openErr := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); openErr == nil {
				f.Close()
			}
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("GET %s: status=%d, want 400", path, resp.StatusCode)
		}
	}
}

type growingFileResponse struct {
	*httptest.ResponseRecorder
	appendFile func()
}

func (w growingFileResponse) WriteHeader(status int) {
	w.ResponseRecorder.WriteHeader(status)
	w.appendFile()
}

func TestGetFilesIdentityLengthBoundsGrowingFile(t *testing.T) {
	_, h, user := newTestServer(t)
	root := t.TempDir()
	initTestServer(t, h, testTokenA, user, root, nil)
	path := filepath.Join(root, "growing")
	if err := os.WriteFile(path, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := growingFileResponse{httptest.NewRecorder(), func() {
		if _, err := f.WriteString("def"); err != nil {
			t.Fatal(err)
		}
	}}
	req := httptest.NewRequest(http.MethodGet, "/files?path=growing", nil)
	req.Header.Set(accessTokenHeader, testTokenA)
	req.Header.Set("Accept-Encoding", "identity")
	h.ServeHTTP(w, req)
	resp := w.Result()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength != 3 || w.Body.String() != "abc" {
		t.Fatalf("GET: status=%d length=%d body=%q; want 200, 3, abc", resp.StatusCode, resp.ContentLength, w.Body.String())
	}
}

func TestGetFilesPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read mode-000 files")
	}
	_, h, user := newTestServer(t)
	root := t.TempDir()
	initTestServer(t, h, testTokenA, user, root, nil)
	if err := os.WriteFile(filepath.Join(root, "private"), nil, 0); err != nil {
		t.Fatal(err)
	}
	if r := doReq(t, h, http.MethodGet, "/files?path=private", testTokenA, nil, nil); r.Code != http.StatusForbidden {
		t.Fatalf("GET unreadable file: status=%d, want 403", r.Code)
	}
}

func TestFilesystemLifecycleAndStatContract(t *testing.T) {
	_, h, curUser := newTestServer(t)
	root := t.TempDir()
	initTestServer(t, h, testTokenA, curUser, root, nil)

	rpc := func(method string, payload any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(payload)
		return doReq(t, h, http.MethodPost, "/filesystem.Filesystem/"+method, testTokenA, bytes.NewReader(raw), map[string]string{
			"Content-Type": "application/json",
		})
	}

	// MakeDir: new -> 200; repeat -> 409 already_exists; file collision -> 400 invalid_argument.
	dirPath := filepath.Join(root, "items")
	rMake := rpc("MakeDir", map[string]any{"path": dirPath})
	if rMake.Code != http.StatusOK {
		t.Fatalf("MakeDir status=%d body=%s", rMake.Code, rMake.Body.String())
	}
	rDup := rpc("MakeDir", map[string]any{"path": dirPath})
	if rDup.Code != http.StatusConflict || !strings.Contains(rDup.Body.String(), `"already_exists"`) {
		t.Fatalf("duplicate MakeDir status=%d body=%s", rDup.Code, rDup.Body.String())
	}

	collision := filepath.Join(root, "file.txt")
	if err := os.WriteFile(collision, []byte("hello"), 0o640); err != nil {
		t.Fatal(err)
	}
	if r := rpc("MakeDir", map[string]any{"path": collision}); r.Code != http.StatusBadRequest {
		t.Fatalf("MakeDir on file status=%d want 400", r.Code)
	}
	if r := rpc("ListDir", map[string]any{"path": collision}); r.Code != http.StatusBadRequest {
		t.Fatalf("ListDir on file status=%d want 400", r.Code)
	}

	// Stat regular file, empty mode-0 file, symlink, and missing path.
	emptyPath := filepath.Join(dirPath, "empty")
	if err := os.WriteFile(emptyPath, nil, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(emptyPath, 0o600) })

	linkPath := filepath.Join(dirPath, "link")
	if err := os.Symlink(collision, linkPath); err != nil {
		t.Fatal(err)
	}

	rStat := rpc("Stat", map[string]any{"path": collision})
	if rStat.Code != http.StatusOK {
		t.Fatalf("Stat status=%d body=%s", rStat.Code, rStat.Body.String())
	}
	var statResp struct {
		Entry EntryInfo `json:"entry"`
	}
	if err := json.Unmarshal(rStat.Body.Bytes(), &statResp); err != nil {
		t.Fatal(err)
	}
	if statResp.Entry.Name != "file.txt" || statResp.Entry.Type != FileTypeFile ||
		statResp.Entry.Size != 5 || statResp.Entry.Mode != 0o640 ||
		statResp.Entry.Permissions != "-rw-r-----" || statResp.Entry.Owner == "" || statResp.Entry.Group == "" {
		t.Fatalf("unexpected Stat entry: %+v", statResp.Entry)
	}

	rEmpty := rpc("Stat", map[string]any{"path": emptyPath})
	var emptyResp struct {
		Entry EntryInfo `json:"entry"`
	}
	_ = json.Unmarshal(rEmpty.Body.Bytes(), &emptyResp)
	if emptyResp.Entry.Mode != 0 || emptyResp.Entry.Permissions != "----------" {
		t.Fatalf("unexpected mode-0 Stat entry: %+v", emptyResp.Entry)
	}

	rLink := rpc("Stat", map[string]any{"path": linkPath})
	var linkResp struct {
		Entry EntryInfo `json:"entry"`
	}
	_ = json.Unmarshal(rLink.Body.Bytes(), &linkResp)
	if !linkResp.Entry.IsSymlink || linkResp.Entry.SymlinkTarget == nil || *linkResp.Entry.SymlinkTarget != collision || linkResp.Entry.Type != FileTypeFile || !strings.HasPrefix(linkResp.Entry.Permissions, "l") {
		t.Fatalf("unexpected symlink Stat entry: %+v", linkResp.Entry)
	}

	if rMiss := rpc("Stat", map[string]any{"path": filepath.Join(root, "missing")}); rMiss.Code != http.StatusNotFound {
		t.Fatalf("missing Stat status=%d want 404", rMiss.Code)
	}

	// ListDir depth=1 vs depth=2.
	nestedDir := filepath.Join(dirPath, "child")
	_ = os.MkdirAll(nestedDir, 0o755)
	_ = os.WriteFile(filepath.Join(nestedDir, "grandchild.txt"), []byte("g"), 0o644)

	rList1 := rpc("ListDir", map[string]any{"path": dirPath, "depth": 1})
	var list1 ListDirResponse
	_ = json.Unmarshal(rList1.Body.Bytes(), &list1)
	if len(list1.Entries) != 3 {
		t.Fatalf("depth=1 entries=%d want 3", len(list1.Entries))
	}

	rList2 := rpc("ListDir", map[string]any{"path": dirPath, "depth": 2})
	var list2 ListDirResponse
	_ = json.Unmarshal(rList2.Body.Bytes(), &list2)
	if len(list2.Entries) != 4 {
		t.Fatalf("depth=2 entries=%d want 4", len(list2.Entries))
	}

	// Protobuf binary codec roundtrip on Stat.
	protoReq := (&PathRequest{Path: collision}).marshalProto()
	rProto := doReq(t, h, http.MethodPost, "/filesystem.Filesystem/Stat", testTokenA, bytes.NewReader(protoReq), map[string]string{
		"Content-Type": "application/proto",
	})
	if rProto.Code != http.StatusOK || rProto.Header().Get("Content-Type") != "application/proto" || rProto.Body.Len() == 0 {
		t.Fatalf("proto Stat failed: status=%d ct=%s len=%d", rProto.Code, rProto.Header().Get("Content-Type"), rProto.Body.Len())
	}

	// Move + missing Move 404.
	moved := filepath.Join(root, "moved-dir")
	if r := rpc("Move", map[string]any{"source": nestedDir, "destination": moved}); r.Code != http.StatusOK {
		t.Fatalf("Move status=%d body=%s", r.Code, r.Body.String())
	}
	if _, err := os.Stat(filepath.Join(moved, "grandchild.txt")); err != nil {
		t.Fatal("moved directory missing grandchild")
	}
	if r := rpc("Move", map[string]any{"source": filepath.Join(root, "absent"), "destination": filepath.Join(root, "dst")}); r.Code != http.StatusNotFound {
		t.Fatalf("missing Move status=%d want 404", r.Code)
	}

	// Remove non-empty dir + idempotent Remove on already-absent path.
	if r := rpc("Remove", map[string]any{"path": moved}); r.Code != http.StatusOK {
		t.Fatalf("Remove status=%d", r.Code)
	}
	if r := rpc("Remove", map[string]any{"path": moved}); r.Code != http.StatusOK {
		t.Fatalf("idempotent Remove status=%d want 200", r.Code)
	}
}

func TestWatchDirStreamingAndPollingWithKernelFDReclamation(t *testing.T) {
	_, h, curUser := newTestServer(t)
	root := t.TempDir()
	initTestServer(t, h, testTokenA, curUser, root, nil)
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	baselineFDs := countSelfInotifyFDs(t)

	// 1. Streaming WatchDir (recursive + includeEntry)
	watchRoot := filepath.Join(root, "stream-watch")
	if err := os.MkdirAll(filepath.Join(watchRoot, "existing-sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	watchReqBody, _ := json.Marshal(map[string]any{
		"path":         watchRoot,
		"recursive":    true,
		"includeEntry": true,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/filesystem.Filesystem/WatchDir", bytes.NewReader(connectFrame(watchReqBody)))
	req.Header.Set("Content-Type", "application/connect+json")
	req.Header.Set("X-Access-Token", testTokenA)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}

	// First frame must be StartEvent{}.
	fl, rawStart, err := readConnectFrame(resp.Body, "")
	if err != nil || fl != 0 || string(rawStart) != `{"start":{}}` {
		t.Fatalf("unexpected watch start frame: flags=%d raw=%q err=%v", fl, string(rawStart), err)
	}
	if active := countSelfInotifyFDs(t); active != baselineFDs+1 {
		t.Fatalf("expected +1 inotify fd while WatchDir active, baseline=%d active=%d", baselineFDs, active)
	}

	type fsEv struct {
		Name  string     `json:"name"`
		Type  string     `json:"type"`
		Entry *EntryInfo `json:"entry"`
	}
	evCh := make(chan fsEv, 64)
	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		for {
			f, raw, err := readConnectFrame(resp.Body, "")
			if err != nil || f&connectFlagEndStream != 0 {
				return
			}
			var wrapper struct {
				Filesystem *fsEv `json:"filesystem"`
			}
			if json.Unmarshal(raw, &wrapper) == nil && wrapper.Filesystem != nil {
				evCh <- *wrapper.Filesystem
			}
		}
	}()

	waitEvent := func(wantName, wantType string) fsEv {
		t.Helper()
		deadline := time.After(4 * time.Second)
		for {
			select {
			case ev := <-evCh:
				if ev.Name == wantName && ev.Type == wantType {
					return ev
				}
			case <-deadline:
				t.Fatalf("timed out waiting for watch event %s %s", wantType, wantName)
			}
		}
	}

	// Create, write, chmod, rename, remove + dynamic nested subdir!
	f1 := filepath.Join(watchRoot, "a.txt")
	_ = os.WriteFile(f1, []byte("v1"), 0o600)
	evC := waitEvent("a.txt", "EVENT_TYPE_CREATE")
	if evC.Entry == nil || evC.Entry.Type != FileTypeFile {
		t.Fatalf("includeEntry missing on create: %+v", evC)
	}
	_ = os.WriteFile(f1, []byte("v1+v2"), 0o600)
	waitEvent("a.txt", "EVENT_TYPE_WRITE")
	_ = os.Chmod(f1, 0o640)
	waitEvent("a.txt", "EVENT_TYPE_CHMOD")
	f2 := filepath.Join(watchRoot, "b.txt")
	_ = os.Rename(f1, f2)
	waitEvent("a.txt", "EVENT_TYPE_RENAME")
	waitEvent("b.txt", "EVENT_TYPE_CREATE")
	_ = os.Remove(f2)
	waitEvent("b.txt", "EVENT_TYPE_REMOVE")

	// Dynamically created nested directory must automatically be watched!
	dynDir := filepath.Join(watchRoot, "dyn-sub")
	_ = os.Mkdir(dynDir, 0o755)
	waitEvent("dyn-sub", "EVENT_TYPE_CREATE")
	_ = os.WriteFile(filepath.Join(dynDir, "nested.txt"), []byte("ok"), 0o644)
	waitEvent("dyn-sub/nested.txt", "EVENT_TYPE_CREATE")

	// Cancel stream and verify inotify FD is reclaimed cleanly!
	cancel()
	_ = resp.Body.Close()
	<-streamDone

	reclaimed := false
	for i := 0; i < 40; i++ {
		if countSelfInotifyFDs(t) == baselineFDs {
			reclaimed = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !reclaimed {
		t.Fatalf("WatchDir leaked inotify FD: baseline=%d current=%d", baselineFDs, countSelfInotifyFDs(t))
	}

	// 2. Polling Watcher (CreateWatcher / GetWatcherEvents / RemoveWatcher + FD reclamation)
	pollRoot := filepath.Join(root, "poll-watch")
	_ = os.MkdirAll(pollRoot, 0o755)

	rCreate := doReq(t, h, http.MethodPost, "/filesystem.Filesystem/CreateWatcher", testTokenA, strings.NewReader(`{"path":"`+pollRoot+`"}`), map[string]string{"Content-Type": "application/json"})
	if rCreate.Code != http.StatusOK {
		t.Fatalf("CreateWatcher status=%d body=%s", rCreate.Code, rCreate.Body.String())
	}
	var created WatcherIDMessage
	_ = json.Unmarshal(rCreate.Body.Bytes(), &created)
	if created.WatcherID == "" {
		t.Fatal("empty watcherId")
	}
	if active := countSelfInotifyFDs(t); active != baselineFDs+1 {
		t.Fatalf("expected +1 inotify fd while polling watcher active, baseline=%d active=%d", baselineFDs, active)
	}

	_ = os.WriteFile(filepath.Join(pollRoot, "item.txt"), []byte("data"), 0o644)
	var sawCreate bool
	for i := 0; i < 40 && !sawCreate; i++ {
		rGet := doReq(t, h, http.MethodPost, "/filesystem.Filesystem/GetWatcherEvents", testTokenA, strings.NewReader(`{"watcherId":"`+created.WatcherID+`"}`), map[string]string{"Content-Type": "application/json"})
		if rGet.Code != http.StatusOK {
			t.Fatalf("GetWatcherEvents status=%d", rGet.Code)
		}
		if strings.Contains(rGet.Body.String(), `"item.txt"`) && strings.Contains(rGet.Body.String(), `"EVENT_TYPE_CREATE"`) {
			sawCreate = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !sawCreate {
		t.Fatal("polling watcher missed create event")
	}

	// Second immediate drain must be empty (destructive queue drain).
	rEmpty := doReq(t, h, http.MethodPost, "/filesystem.Filesystem/GetWatcherEvents", testTokenA, strings.NewReader(`{"watcherId":"`+created.WatcherID+`"}`), map[string]string{"Content-Type": "application/json"})
	if rEmpty.Code != http.StatusOK || strings.TrimSpace(rEmpty.Body.String()) != "{}" {
		t.Fatalf("expected empty drained batch, got %d %q", rEmpty.Code, rEmpty.Body.String())
	}

	// RemoveWatcher synchronously closes inotify FD; subsequent Get/Remove return 404 not_found.
	rRem := doReq(t, h, http.MethodPost, "/filesystem.Filesystem/RemoveWatcher", testTokenA, strings.NewReader(`{"watcherId":"`+created.WatcherID+`"}`), map[string]string{"Content-Type": "application/json"})
	if rRem.Code != http.StatusOK || strings.TrimSpace(rRem.Body.String()) != "{}" {
		t.Fatalf("RemoveWatcher status=%d body=%s", rRem.Code, rRem.Body.String())
	}
	if after := countSelfInotifyFDs(t); after != baselineFDs {
		t.Fatalf("RemoveWatcher did not synchronously reclaim inotify FD: baseline=%d after=%d", baselineFDs, after)
	}
	if rAfterGet := doReq(t, h, http.MethodPost, "/filesystem.Filesystem/GetWatcherEvents", testTokenA, strings.NewReader(`{"watcherId":"`+created.WatcherID+`"}`), map[string]string{"Content-Type": "application/json"}); rAfterGet.Code != http.StatusNotFound {
		t.Fatalf("GetWatcherEvents after RemoveWatcher status=%d want 404", rAfterGet.Code)
	}
	if rAfterRem := doReq(t, h, http.MethodPost, "/filesystem.Filesystem/RemoveWatcher", testTokenA, strings.NewReader(`{"watcherId":"`+created.WatcherID+`"}`), map[string]string{"Content-Type": "application/json"}); rAfterRem.Code != http.StatusNotFound {
		t.Fatalf("duplicate RemoveWatcher status=%d want 404", rAfterRem.Code)
	}
}

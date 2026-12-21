// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

const checkpointRoute = "/workspace/checkpoints"

func TestServerWorkspaceCheckpoints(t *testing.T) {
	root := t.TempDir()
	_, h, user := newTestServer(t, func(cfg *Config) { cfg.WorkspaceCheckpointRoot = root })
	if r := doReq(t, h, "GET", checkpointRoute, "", nil, nil); r.Code != 401 {
		t.Fatalf("pre-init list: got %d, want 401", r.Code)
	}
	initTestServer(t, h, testTokenA, user, root, nil)
	for _, tc := range []struct{ method, suffix string }{
		{"POST", ""}, {"GET", ""}, {"POST", "/save/restore"}, {"DELETE", "/save"},
	} {
		r := doReq(t, h, tc.method, checkpointRoute+tc.suffix, "", nil, nil)
		if r.Code != 401 {
			t.Errorf("unauthenticated %s %s: got %d, want 401", tc.method, tc.suffix, r.Code)
		}
	}
	request := func(method, suffix, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := doReq(t, h, method, checkpointRoute+suffix, testTokenA, strings.NewReader(body), nil)
		if r.Code != want || want == 204 && r.Body.Len() != 0 {
			t.Fatalf("%s %s: got %d %s, want %d", method, suffix, r.Code, r.Body, want)
		}
		return r
	}
	for _, tc := range []struct{ method, suffix, allow string }{
		{"PUT", "", "GET, POST"}, {"POST", "/save", "DELETE"}, {"DELETE", "/save/restore", "POST"},
	} {
		if got := request(tc.method, tc.suffix, "", 405).Header().Get("Allow"); got != tc.allow {
			t.Errorf("%s %s: Allow = %q, want %q", tc.method, tc.suffix, got, tc.allow)
		}
	}
	const input = `{"name":"save"}`
	padded := input + strings.Repeat(" ", 4096-len(input))
	for _, body := range []string{"{", input + "{}", padded + " ", `{"name":".bad"}`} {
		request("POST", "", body, 400)
	}
	request("POST", "/a%2Fb/restore", "", 400)
	request("DELETE", "/.bad", "", 400)
	request("POST", "/save/unknown", "", 404)
	for _, bad := range []string{"relative", root + "/./dir"} {
		request("POST", "", fmt.Sprintf(`{"name":"save","rootPath":%q}`, bad), 400)
		query := "?rootPath=" + url.QueryEscape(bad)
		request("GET", query, "", 400)
		request("POST", "/save/restore"+query, "", 400)
		request("DELETE", "/save"+query, "", 400)
	}

	other := filepath.Join(t.TempDir(), "second workspace")
	query := "?rootPath=" + url.QueryEscape(other)
	request("GET", query, "", 500)
	checkpointOK(t, os.Mkdir(other, 0o700))
	for _, tc := range []struct{ dir, body, query string }{
		{root, padded, ""},
		{other, fmt.Sprintf(`{"name":"save","rootPath":%q}`, other), query},
	} {
		file := filepath.Join(tc.dir, "file")
		checkpointOK(t, os.WriteFile(file, []byte("original"), 0o600))
		var saved WorkspaceCheckpoint
		checkpointOK(t, json.Unmarshal(request("POST", "", tc.body, 201).Body.Bytes(), &saved))
		var list map[string][]WorkspaceCheckpoint
		checkpointOK(t, json.Unmarshal(request("GET", tc.query, "", 200).Body.Bytes(), &list))
		if saved.Name != "save" || saved.CreatedAt.IsZero() || !slices.Equal(list["checkpoints"], []WorkspaceCheckpoint{saved}) {
			t.Fatalf("created %+v, listed %+v", saved, list)
		}
		if tc.query != "" {
			request("POST", "/save/restore", "", 404)
		}
		checkpointOK(t, os.WriteFile(file, []byte("changed"), 0o600))
		request("POST", "/save/restore"+tc.query, "", 204)
		data, err := os.ReadFile(file)
		checkpointOK(t, err)
		if string(data) != "original" {
			t.Fatalf("restored %s: %q", file, data)
		}
		request("DELETE", "/save"+tc.query, "", 204)
		request("POST", "/save/restore"+tc.query, "", 404)
		request("DELETE", "/save"+tc.query, "", 404)
	}
}

func TestServerWorkspaceCheckpointsConcurrent(t *testing.T) {
	root := t.TempDir()
	_, h, user := newTestServer(t, func(cfg *Config) { cfg.WorkspaceCheckpointRoot = root })
	initTestServer(t, h, testTokenA, user, root, nil)
	checkpointOK(t, os.WriteFile(filepath.Join(root, "file"), []byte("stable"), 0o600))
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			name := fmt.Sprintf("save-%d", i)
			body := fmt.Sprintf(`{"name":%q}`, name)
			if i%2 == 0 {
				body = fmt.Sprintf(`{"name":%q,"rootPath":%q}`, name, root)
			}
			if r := doReq(t, h, "POST", checkpointRoute, testTokenA, strings.NewReader(body), nil); r.Code != 201 {
				t.Errorf("create %s: %d %s", name, r.Code, r.Body)
				return
			}
			r := doReq(t, h, "GET", checkpointRoute, testTokenA, nil, nil)
			var list map[string][]WorkspaceCheckpoint
			if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &list) != nil || !slices.ContainsFunc(list["checkpoints"], func(c WorkspaceCheckpoint) bool { return c.Name == name }) {
				t.Errorf("list after creating %s: %d %s", name, r.Code, r.Body)
			}
		})
	}
	wg.Wait()
}

// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/guestproxy"
)

func TestGetFilesTarRoundTrip(t *testing.T) {
	_, h, user := newTestServer(t)
	root := t.TempDir()
	initTestServer(t, h, testTokenA, user, root, nil)
	project := filepath.Join(root, "project")
	if err := os.MkdirAll(filepath.Join(project, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "run"), []byte("hello"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../run", filepath.Join(project, "sub", "link")); err != nil {
		t.Fatal(err)
	}
	for _, encoding := range []string{"identity", "gzip"} {
		t.Run(encoding, func(t *testing.T) {
			res := doReq(t, h, http.MethodGet, "/files?format=tar&path=project", testTokenA, nil,
				map[string]string{"Accept-Encoding": encoding})
			if res.Code != http.StatusOK || res.Header().Get("Content-Type") != "application/x-tar" {
				t.Fatalf("archive status=%d type=%q: %s", res.Code, res.Header().Get("Content-Type"), res.Body)
			}
			var src io.Reader = res.Body
			if encoding == "gzip" {
				if res.Header().Get("Content-Encoding") != "gzip" {
					t.Fatal("gzip negotiation was ignored")
				}
				gz, err := gzip.NewReader(src)
				if err != nil {
					t.Fatal(err)
				}
				defer gz.Close()
				src = gz
			}
			dest := t.TempDir()
			if err := ExtractTarArchive(src, dest, TarExtractLimits{}); err != nil {
				t.Fatal(err)
			}
			if b, err := os.ReadFile(filepath.Join(dest, "run")); err != nil || string(b) != "hello" {
				t.Fatalf("downloaded data = %q, %v", b, err)
			}
			if info, err := os.Stat(filepath.Join(dest, "run")); err != nil || info.Mode().Perm() != 0o700 {
				t.Fatalf("downloaded mode: %v, %v", info, err)
			}
			if target, err := os.Readlink(filepath.Join(dest, "sub", "link")); err != nil || target != "../run" {
				t.Fatalf("downloaded link = %q, %v", target, err)
			}
		})
	}
}

func TestGetFilesTarRejectsUnsafeOrOversizeTrees(t *testing.T) {
	limits := TarExtractLimits{MaxFiles: 4, MaxFileBytes: 4, MaxTotalBytes: 6, MaxPathDepth: 2}
	_, h, user := newTestServer(t, func(cfg *Config) { cfg.TarExtractLimits = limits })
	root := t.TempDir()
	initTestServer(t, h, testTokenA, user, root, nil)
	for _, tc := range []struct {
		name   string
		files  map[string]string
		links  map[string]string
		fifo   bool
		tooBig bool
	}{
		{name: "file bytes", files: map[string]string{"too-large": "12345"}, tooBig: true},
		{name: "total bytes", files: map[string]string{"first": "1234", "second": "1234"}, tooBig: true},
		{name: "file count", files: map[string]string{"a": "", "b": "", "c": "", "d": "", "e": ""}, tooBig: true},
		{name: "path depth", files: map[string]string{"a/b/c": ""}},
		{name: "nonportable path", files: map[string]string{`a\b`: ""}},
		{name: "absolute symlink", links: map[string]string{"link": "/etc/passwd"}},
		{name: "parent symlink", links: map[string]string{"link": "../outside"}},
		{name: "escaping symlink chain", links: map[string]string{"a/link": "..", "a/escape": "link/../outside"}},
		{name: "special file", fifo: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp(root, "tree-")
			if err != nil {
				t.Fatal(err)
			}
			leafPath := func(name string) string {
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				return path
			}
			for name, content := range tc.files {
				if err := os.WriteFile(leafPath(name), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			for name, target := range tc.links {
				if err := os.Symlink(target, leafPath(name)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.fifo {
				if err := syscall.Mkfifo(leafPath("fifo"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			res := doReq(t, h, http.MethodGet, "/files?format=tar&path="+url.QueryEscape(dir), testTokenA, nil, nil)
			wantStatus := http.StatusBadRequest
			wantTrailer := "cannot archive directory"
			if tc.tooBig {
				wantStatus = http.StatusRequestEntityTooLarge
				wantTrailer = "tar download exceeds archive limits"
			}
			if res.Code != http.StatusOK {
				if res.Code != wantStatus {
					t.Fatalf("response: status=%d want=%d body=%s", res.Code, wantStatus, res.Body)
				}
				return
			}
			resp := res.Result()
			defer resp.Body.Close()
			if trailer := resp.Trailer.Get(tarDownloadErrorTrailer); trailer != wantTrailer {
				t.Fatalf("partial archive trailer = %q; want %q", trailer, wantTrailer)
			}
			if err := ExtractTarArchive(resp.Body, t.TempDir(), TarExtractLimits{}); err == nil {
				t.Fatal("partial archive was finalized despite a rejection")
			}
		})
	}
}

func TestGetFilesTarAccessAndRootValidation(t *testing.T) {
	_, h, user := newTestServer(t)
	root := t.TempDir()
	initTestServer(t, h, testTokenA, user, root, nil)
	if err := os.WriteFile(filepath.Join(root, "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	const base = "/files?format=tar"
	expires := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	q := url.Values{
		"format": {"tar"}, "path": {"."}, "signature_expiration": {expires},
		"signature": {guestproxy.SignFileHMAC(testTokenA, ".", "read", "", expires)},
	}
	for _, tc := range []struct {
		target, token string
		want          int
	}{
		{base + "&path=.", "", http.StatusUnauthorized},
		{"/files?" + q.Encode(), "", http.StatusUnauthorized},
		{base + "&path=.", testTokenB, http.StatusUnauthorized},
		{base + "&path=file", testTokenA, http.StatusBadRequest},
		{base + "&path=link", testTokenA, http.StatusBadRequest},
		{base + "&path=link/link", testTokenA, http.StatusBadRequest},
		{base + "&path=missing", testTokenA, http.StatusNotFound},
		{base + "&path=.&path=.", testTokenA, http.StatusBadRequest},
		{base + "&path=.&format=tar", testTokenA, http.StatusBadRequest},
	} {
		res := doReq(t, h, http.MethodGet, tc.target, tc.token, nil, nil)
		if res.Code != tc.want {
			t.Errorf("%s: got %d want %d: %s", tc.target, res.Code, tc.want, res.Body)
		}
	}
}

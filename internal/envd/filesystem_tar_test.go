// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/cwj2001/cellglen/internal/guestproxy"
)

func gzipTarUpload(t *testing.T, parts ...[]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	g := gzip.NewWriter(&b)
	for _, part := range parts {
		if _, err := g.Write(part); err != nil {
			t.Fatal(err)
		}
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestPostFilesExtractTarWorkdirs(t *testing.T) {
	base := t.TempDir()
	workdir, guestHome := filepath.Join(base, "work"), filepath.Join(base, "guest")
	uid, gid := os.Geteuid(), os.Getegid()
	if uid == 0 {
		uid, gid = 12345, 23456
	}
	passwd := filepath.Join(base, "passwd")
	accounts := fmt.Sprintf("default:x:%d:%d::%s:/bin/sh\nguest:x:%d:%d::%s:/bin/sh\n",
		os.Geteuid(), os.Getegid(), filepath.Join(base, "unused-home"), uid, gid, guestHome)
	if err := os.WriteFile(passwd, []byte(accounts), 0o600); err != nil {
		t.Fatal(err)
	}
	_, h, _ := newTestServer(t, func(cfg *Config) { cfg.PasswdPath = passwd })
	initTestServer(t, h, testTokenA, "default", workdir, nil)
	archive := limitsTar(t,
		tar.Header{Name: "project", Typeflag: tar.TypeDir, Mode: 0o700},
		tar.Header{Name: "project/bin/run", Size: 3, Mode: 0o700},
		tar.Header{Name: "project/runner", Typeflag: tar.TypeSymlink, Linkname: "bin/run"},
	)
	for _, tc := range []struct {
		name, query, dest string
		gzip              bool
	}{
		{"default workdir", "", workdir, false},
		{"selected user home", "&username=guest", guestHome, false},
		{"explicit relative path", "&username=guest&path=uploads/nested", filepath.Join(guestHome, "uploads/nested"), true},
		{"trailing slash on directory", "&username=guest&path=uploads/trailing/", filepath.Join(guestHome, "uploads/trailing"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := archive
			headers := map[string]string{"Content-Type": "application/x-tar"}
			if tc.gzip {
				body = gzipTarUpload(t, archive, make([]byte, 4096)) // Standard tar block padding.
				headers["Content-Encoding"] = "gzip"
			}
			res := doReq(t, h, http.MethodPost, "/files?extract=tar"+tc.query, testTokenA, bytes.NewReader(body), headers)
			if res.Code != http.StatusOK {
				t.Fatalf("extract: status=%d body=%s", res.Code, res.Body)
			}
			var entries []restFileEntry
			if err := json.Unmarshal(res.Body.Bytes(), &entries); err != nil || len(entries) != 1 ||
				entries[0].Path != tc.dest || entries[0].Type != "directory" {
				t.Fatalf("extract response: %s (decode error %v)", res.Body, err)
			}
			if data, err := os.ReadFile(filepath.Join(tc.dest, "project/runner")); err != nil || string(data) != "xxx" {
				t.Fatalf("read archived symlink: %q, %v", data, err)
			}
			for _, item := range []string{".", "project", "project/bin", "project/bin/run", "project/runner"} {
				info, err := os.Lstat(filepath.Join(tc.dest, item))
				if err != nil {
					t.Fatal(err)
				}
				if (item == "project" || item == "project/bin/run") && info.Mode().Perm() != 0o700 {
					t.Errorf("%s mode = %v, want 0700", item, info.Mode().Perm())
				}
				if tc.query != "" && os.Geteuid() == 0 {
					st := info.Sys().(*syscall.Stat_t)
					if st.Uid != uint32(uid) || st.Gid != uint32(gid) {
						t.Errorf("%s owner = %d:%d, want %d:%d", item, st.Uid, st.Gid, uid, gid)
					}
				}
			}
		})
	}
	requireTarAbsent(t, filepath.Join(base, "unused-home"), filepath.Join(workdir, "uploads"))
}

func TestPostFilesExtractTarRejectsInvalidOptions(t *testing.T) {
	_, h, user := newTestServer(t)
	root := t.TempDir()
	initTestServer(t, h, testTokenA, user, root, nil)
	archive := limitsTar(t, tar.Header{Name: "written", Size: 1})
	for _, tc := range []struct {
		name, query, header string
		values              []string
		status              int
	}{
		{"empty extract", "extract=&path=written", "", nil, http.StatusBadRequest},
		{"unknown extract", "extract=zip&path=written", "", nil, http.StatusBadRequest},
		{"malformed extract", "extract=%ZZ&path=written", "", nil, http.StatusBadRequest},
		{"multiple extract options", "extract=tar&extract=tar", "", nil, http.StatusBadRequest},
		{"multiple paths", "extract=tar&path=written&path=other", "", nil, http.StatusBadRequest},
		{"empty path", "extract=tar&path=", "", nil, http.StatusBadRequest},
		{"invalid path", "extract=tar&path=foo%00bar", "", nil, http.StatusBadRequest},
		{"multiple usernames", "extract=tar&username=one&username=two", "", nil, http.StatusBadRequest},
		{"metadata", "extract=tar", "X-Metadata-Example", []string{"value"}, http.StatusBadRequest},
		{"multipart", "extract=tar", "Content-Type", []string{"multipart/form-data; boundary=test"}, http.StatusUnsupportedMediaType},
		{"invalid content type", "extract=tar", "Content-Type", []string{"invalid", "application/x-tar"}, http.StatusBadRequest},
		{"unknown encoding", "extract=tar", "Content-Encoding", []string{"br"}, http.StatusUnsupportedMediaType},
		{"stacked encodings", "extract=tar", "Content-Encoding", []string{"gzip, identity"}, http.StatusUnsupportedMediaType},
		{"multiple encoding fields", "extract=tar", "Content-Encoding", []string{"gzip", "gzip"}, http.StatusUnsupportedMediaType},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/files?"+tc.query, bytes.NewReader(archive))
			req.Header.Set(accessTokenHeader, testTokenA)
			for _, value := range tc.values {
				req.Header.Add(tc.header, value)
			}
			res := httptest.NewRecorder()
			h.ServeHTTP(res, req)
			if res.Code != tc.status {
				t.Fatalf("status=%d want=%d, body=%s", res.Code, tc.status, res.Body)
			}
			requireTarAbsent(t, filepath.Join(root, "written"), filepath.Join(root, "other"))
		})
	}
}

func TestPostFilesExtractTarRejectsUnsafePaths(t *testing.T) {
	_, h, user := newTestServer(t)
	base := t.TempDir()
	root, outside := filepath.Join(base, "work"), filepath.Join(base, "outside")
	for _, dir := range []string{root, outside} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	initTestServer(t, h, testTokenA, user, root, nil)
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, query string
		header      tar.Header
	}{
		{"traversal", "", tar.Header{Name: "../outside/written", Size: 1}},
		{"existing symlink parent", "", tar.Header{Name: "escape/written", Size: 1}},
		{"escaping archive symlink", "", tar.Header{Name: "bad", Typeflag: tar.TypeSymlink, Linkname: "../outside"}},
		{"symlink destination ancestor", "&path=escape/new", tar.Header{Name: "written", Size: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := doReq(t, h, http.MethodPost, "/files?extract=tar"+tc.query, testTokenA,
				bytes.NewReader(limitsTar(t, tc.header)), nil)
			if res.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want=400, body=%s", res.Code, res.Body)
			}
			requireTarAbsent(t, filepath.Join(outside, "written"), filepath.Join(outside, "new"), filepath.Join(root, "bad"))
		})
	}
}

func TestPostFilesExtractTarInterruptedOverwrite(t *testing.T) {
	_, h, user := newTestServer(t)
	dir := t.TempDir()
	initTestServer(t, h, testTokenA, user, dir, nil)
	path := filepath.Join(dir, "file")
	if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive := limitsTar(t, tar.Header{Name: "file", Size: 4})
	for _, tc := range []struct {
		err    error
		status int
	}{
		{io.EOF, http.StatusBadRequest},
		{context.Canceled, http.StatusBadRequest},
		{syscall.ENOSPC, http.StatusInsufficientStorage},
	} {
		body := io.MultiReader(bytes.NewReader(archive[:512+2]), iotest.ErrReader(tc.err))
		res := doReq(t, h, http.MethodPost, "/files?extract=tar", testTokenA, body, nil)
		if res.Code != tc.status {
			t.Fatalf("%v: status=%d, body=%s", tc.err, res.Code, res.Body)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != "original" {
			t.Fatalf("%v: original changed: %q, %v", tc.err, got, err)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
			t.Fatalf("%v: partial file left behind: %v, %v", tc.err, entries, err)
		}
	}
}

func TestPostFilesExtractTarBodyLimits(t *testing.T) {
	limits := TarExtractLimits{MaxFiles: 2, MaxFileBytes: 4, MaxTotalBytes: 6}
	_, h, user := newTestServer(t, func(cfg *Config) { cfg.TarExtractLimits = limits })
	root := t.TempDir()
	initTestServer(t, h, testTokenA, user, root, nil)
	first := tar.Header{Name: "first", Size: 4}
	extra := tar.Header{Name: "extra", Size: 4}
	archive := limitsTar(t, first)
	brokenGzip := gzipTarUpload(t, archive)
	brokenGzip[len(brokenGzip)-8] ^= 0xff // Corrupt the CRC after a valid tar end marker.
	padding := make([]byte, 3<<20)        // Exceeds the configured stream budget, not the wire budget under gzip.
	for _, tc := range []struct {
		name, encoding string
		body           []byte
		status         int
	}{
		{"empty", "", nil, http.StatusBadRequest},
		{"invalid_tar", "", bytes.Repeat([]byte{'x'}, 512), http.StatusBadRequest},
		{"truncated_entry", "", limitsTar(t, extra)[:512+2], http.StatusBadRequest},
		{"missing_end_marker", "", archive[:len(archive)-512], http.StatusBadRequest},
		{"invalid_gzip", "gzip", archive, http.StatusBadRequest},
		{"bad_gzip_crc", "gzip", brokenGzip, http.StatusBadRequest},
		{"trailing_data", "", append(bytes.Clone(archive), 'x'), http.StatusBadRequest},
		{"file_size", "", limitsTar(t, tar.Header{Name: "extra", Size: 5}), http.StatusRequestEntityTooLarge},
		{"logical_total", "gzip", gzipTarUpload(t, limitsTar(t, first, extra)), http.StatusRequestEntityTooLarge},
		{"entry_count", "", limitsTar(t, tar.Header{Name: "one"}, tar.Header{Name: "two"}, extra), http.StatusRequestEntityTooLarge},
		{"gzip_padding_bomb", "gzip", gzipTarUpload(t, archive, padding), http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := map[string]string{}
			if tc.encoding != "" {
				headers["Content-Encoding"] = tc.encoding
			}
			res := doReq(t, h, http.MethodPost, "/files?extract=tar&path="+tc.name,
				testTokenA, bytes.NewReader(tc.body), headers)
			if res.Code != tc.status {
				t.Fatalf("status=%d want=%d, body=%s", res.Code, tc.status, res.Body)
			}
			requireTarAbsent(t, filepath.Join(root, tc.name, "extra"))
		})
	}

	t.Run("streamed raw size", func(t *testing.T) {
		left := bytes.NewReader(padding)
		body := io.MultiReader(bytes.NewReader(archive), left) // No Content-Length.
		res := doReq(t, h, http.MethodPost, "/files?extract=tar&path=streamed", testTokenA, body, nil)
		if res.Code != http.StatusRequestEntityTooLarge || left.Len() == 0 {
			t.Fatalf("oversized stream status=%d, unread bytes=%d, body=%s", res.Code, left.Len(), res.Body)
		}
	})

	t.Run("streamed compressed size", func(t *testing.T) {
		// Empty gzip members can consume wire bytes without advancing the tar stream.
		var b bytes.Buffer
		g := gzip.NewWriter(&b)
		g.Extra = padding[:65535]
		if err := g.Close(); err != nil {
			t.Fatal(err)
		}
		left := bytes.NewReader(bytes.Repeat(b.Bytes(), len(padding)/b.Len()+1))
		body := io.MultiReader(bytes.NewReader(gzipTarUpload(t, archive)), left)
		res := doReq(t, h, http.MethodPost, "/files?extract=tar&path=wire", testTokenA, body,
			map[string]string{"Content-Encoding": "gzip"})
		if res.Code != http.StatusRequestEntityTooLarge || left.Len() == 0 {
			t.Fatalf("oversized gzip wire stream status=%d, unread bytes=%d, body=%s", res.Code, left.Len(), res.Body)
		}
	})
}

func TestPostFilesExtractTarRequiresAccessToken(t *testing.T) {
	_, h, user := newTestServer(t)
	root := t.TempDir()
	initTestServer(t, h, testTokenA, user, root, nil)
	dest := filepath.Join(root, "signed")
	expires := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	q := url.Values{
		"path":                 {dest},
		"signature":            {guestproxy.SignFileHMAC(testTokenA, dest, "write", "", expires)},
		"signature_expiration": {expires},
	}
	signed := "/files?" + q.Encode()
	archive := limitsTar(t, tar.Header{Name: "written", Size: 1})
	for _, tc := range []struct{ target, token string }{
		{"/files?extract=tar", ""},
		{signed + "&extract=tar", ""},
		{signed + "&extract=tar", testTokenB},
	} {
		res := doReq(t, h, http.MethodPost, tc.target, tc.token, bytes.NewReader(archive), nil)
		if res.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d: %s", res.Code, res.Body)
		}
		requireTarAbsent(t, dest, filepath.Join(root, "written"))
	}

	// Without extraction, the same signed URL is still a single-file upload,
	// with no automatic extraction based on media type or archive content.
	res := doReq(t, h, http.MethodPost, signed, "", bytes.NewReader(archive), map[string]string{"Content-Type": "application/x-tar"})
	if res.Code != http.StatusOK {
		t.Fatalf("signed single-file upload status=%d: %s", res.Code, res.Body)
	}
	if data, err := os.ReadFile(dest); err != nil || !bytes.Equal(data, archive) {
		t.Fatalf("signed upload did not preserve tar bytes: %v", err)
	}
	requireTarAbsent(t, filepath.Join(root, "written"))
}

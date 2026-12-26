// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func TestNumericUserWithoutAccountDatabase(t *testing.T) {
	dir := t.TempDir()
	db := userDB{passwdPath: filepath.Join(dir, "passwd"), groupPath: filepath.Join(dir, "group")}
	for _, tc := range []struct {
		name     string
		uid, gid uint32
	}{{"1000", 1000, 1000}, {"1000:1000", 1000, 1000}, {"65532:42", 65532, 42}, {"0", 0, 0}, {"0:0", 0, 0}} {
		u, err := db.lookupUser(tc.name)
		if err != nil || u.UID != tc.uid || u.GID != tc.gid || u.Username != fmt.Sprint(tc.uid) || u.HomeDir != "/" || !slices.Equal(u.Groups, []uint32{tc.gid}) {
			t.Errorf("lookupUser(%q) = %+v, %v", tc.name, u, err)
		}
	}
	for _, name := range []string{"user", "unknown:1000", "", ":1000", "1000:", "1000:abc", "1000:1:2", "-1", "+1", "4294967295", "4294967296", "1:4294967295", "1:4294967296", "1:2\n"} {
		if _, err := db.lookupUser(name); err == nil {
			t.Errorf("accepted invalid or unknown user %q", name)
		}
	}
	db.passwdPath = dir
	for _, name := range []string{"1000:1000", "root", "root:root", "root:0"} {
		if _, err := db.lookupUser(name); !errors.Is(err, syscall.EISDIR) {
			t.Errorf("lookupUser(%q) through a passwd I/O error: %v", name, err)
		}
	}
}

func TestNamedRootAccountResolution(t *testing.T) {
	dir := t.TempDir()
	db := userDB{passwdPath: filepath.Join(dir, "passwd"), groupPath: filepath.Join(dir, "group")}
	rootSelectors := []string{"root", "root:root", "root:0"}
	if err := os.WriteFile(db.groupPath, []byte("root:x:55:\nextra:x:88:root\n"), 0600); err != nil {
		t.Fatal(err)
	}

	for _, name := range rootSelectors {
		u, err := db.lookupUser(name)
		if err != nil || u.UID != 0 || u.GID != 0 || u.Username != "root" || u.HomeDir != "/root" || !slices.Equal(u.Groups, []uint32{0}) {
			t.Errorf("lookupUser(%q) without passwd = %+v, %v", name, u, err)
		}
	}
	for _, name := range []string{"Root", "root:extra", "root:55", "root:00", "root:"} {
		if _, err := db.lookupUser(name); err == nil {
			t.Errorf("synthesized unsupported selector %q", name)
		}
	}

	if err := os.WriteFile(db.passwdPath, []byte("app:x:1000:1000::/app:/bin/sh\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range rootSelectors {
		if _, err := db.lookupUser(name); err == nil {
			t.Errorf("synthesized %q despite an existing passwd file", name)
		}
	}

	if err := os.WriteFile(db.passwdPath, []byte("root:x:0:77::/custom-root:/bin/sh\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		groups []uint32
	}{{"root", []uint32{77, 88}}, {"root:root", []uint32{55}}, {"root:0", []uint32{0}}, {"root:extra", []uint32{88}}} {
		u, err := db.lookupUser(tc.name)
		if err != nil || u.UID != 0 || u.GID != tc.groups[0] || u.Username != "root" || u.HomeDir != "/custom-root" || u.Shell != "/bin/sh" || !slices.Equal(u.Groups, tc.groups) {
			t.Errorf("lookupUser(%q) with real root = %+v, %v", tc.name, u, err)
		}
	}
}

func TestSupplementalGroupDatabaseErrors(t *testing.T) {
	dir := t.TempDir()
	db := userDB{passwdPath: filepath.Join(dir, "passwd"), groupPath: filepath.Join(dir, "group")}
	if err := os.WriteFile(db.passwdPath, []byte("app:x:1000:77::/app:/bin/sh\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if u, err := db.lookupUser("app"); err != nil || !slices.Equal(u.Groups, []uint32{77}) {
		t.Fatalf("missing group file: %+v, %v", u, err)
	}

	if err := os.WriteFile(db.groupPath, []byte("extra:x:88:app\n"+strings.Repeat("x", bufio.MaxScanTokenSize)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if u, err := db.lookupUser("app"); !errors.Is(err, bufio.ErrTooLong) || len(u.Groups) != 0 {
		t.Errorf("scanner failure leaked partial membership: %+v, %v", u, err)
	}
	if u, err := db.lookupUser("app:99"); err != nil || !slices.Equal(u.Groups, []uint32{99}) {
		t.Errorf("explicit numeric group required a supplemental scan: %+v, %v", u, err)
	}

	db.groupPath = dir
	if u, err := db.lookupUser("app"); !errors.Is(err, syscall.EISDIR) || len(u.Groups) != 0 {
		t.Errorf("group read failure: %+v, %v", u, err)
	}
	db.groupPath = filepath.Join(dir, "group-loop")
	if err := os.Symlink("group-loop", db.groupPath); err != nil {
		t.Fatal(err)
	}
	if u, err := db.lookupUser("app"); !errors.Is(err, syscall.ELOOP) || len(u.Groups) != 0 {
		t.Errorf("group open failure: %+v, %v", u, err)
	}
}

func TestImageUserWithPasswdAndExplicitGroup(t *testing.T) {
	dir := t.TempDir()
	db := userDB{passwdPath: filepath.Join(dir, "passwd"), groupPath: filepath.Join(dir, "group")}
	if err := os.WriteFile(db.passwdPath, []byte("1000:x:0:0::/root:/bin/sh\napp:x:1000:77::/srv:/bin/false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(db.groupPath, []byte("invalid:x:4294967295:app\nextra:x:88:app\nteam:x:99:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		groups []uint32
	}{{"1000", []uint32{77, 88}}, {"app", []uint32{77, 88}}, {"1000:1000", []uint32{1000}}, {"app:team", []uint32{99}}} {
		u, err := db.lookupUser(tc.name)
		if err != nil || u.UID != 1000 || u.Username != "app" || u.HomeDir != "/srv" || u.GID != tc.groups[0] || !slices.Equal(u.Groups, tc.groups) {
			t.Errorf("%q: %+v, %v", tc.name, u, err)
		}
		s := &Server{defUser: tc.name, defWorkdir: "/project"}
		if s.resolveBaseDir(u) != "/project" {
			t.Errorf("lost working directory for %q", tc.name)
		}
	}
	if u, err := db.lookupUser("5000"); err != nil || u.UID != 5000 || u.GID != 5000 {
		t.Fatalf("missing numeric entry: %+v, %v", u, err)
	}
}

func TestDistrolessRootExecAfterWorkerInit(t *testing.T) {
	dir := t.TempDir()
	s := NewServer(Config{
		IsNotFC: true, DefaultUser: "root", DefaultEnvs: map[string]string{},
		PasswdPath: filepath.Join(dir, "passwd"), GroupPath: filepath.Join(dir, "group"),
		CgroupRoot: dir,
	})
	defer s.Close()
	h := s.Handler()
	const initBody = `{"accessToken":"` + testTokenA + `","defaultUser":"user","defaultWorkdir":"/home/user"}`
	if r := doReq(t, h, http.MethodPost, "/init", "", strings.NewReader(initBody), nil); r.Code != http.StatusNoContent {
		t.Fatalf("/init: status=%d result=%s", r.Code, r.Body)
	}

	const body = `{"process":{"cmd":"/bin/sh","args":["-c","printf '%s:%s' \"$USER\" \"$HOME\""],"cwd":"/"}}`
	for _, name := range []string{"", "root", "root:root", "root:0"} {
		r := doReq(t, h, http.MethodPost, "/exec?username="+url.QueryEscape(name), testTokenA, strings.NewReader(body), nil)
		var result CommandOutputResult
		if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &result) != nil || result.ExitCode != 0 || string(result.Stdout) != "root:/root" {
			t.Errorf("/exec as %q: status=%d result=%s", name, r.Code, r.Body)
		}
	}
	for _, name := range []string{"missing", "root:99"} {
		r := doReq(t, h, http.MethodPost, "/exec?username="+url.QueryEscape(name), testTokenA, strings.NewReader(body), nil)
		if r.Code != http.StatusUnauthorized {
			t.Errorf("/exec as %q: status=%d result=%s", name, r.Code, r.Body)
		}
	}
}

func TestDistrolessImageExecAfterWorkerInit(t *testing.T) {
	dir := t.TempDir()
	s, h, _ := newTestServer(t, func(cfg *Config) {
		cfg.PasswdPath = filepath.Join(dir, "absent-passwd")
		cfg.GroupPath = filepath.Join(dir, "absent-group")
		cfg.DefaultUser, cfg.DefaultWorkdir = "1000:1000", "/tmp"
		cfg.DefaultEnvs = map[string]string{"IMAGE_VAR": "from-image", "OVERRIDE": "image", "USER": "wrong"}
		cfg.CgroupRoot = dir
	})
	initTestServer(t, h, testTokenA, "user", "/home/user", map[string]string{"OVERRIDE": "from-init"})
	u, err := s.resolveRPCUser(httptest.NewRequest(http.MethodPost, "/", nil))
	if err != nil || u.UID != 1000 || u.GID != 1000 || s.resolveBaseDir(u) != "/tmp" {
		t.Fatalf("worker defaults displaced image: %+v, %v", u, err)
	}
	// In a root guest the process must actually drop credentials. In native
	// (non-root) test runs envd can only launch as the caller's real UID/GID.
	uid, gid := os.Geteuid(), os.Getegid()
	if uid == 0 {
		uid, gid = 1000, 1000
	}
	body := `{"process":{"cmd":"/bin/sh","args":["-c","printf '%s:%s:%s:%s:%s:%s:%s' \"$USER\" \"$HOME\" \"$PWD\" \"$IMAGE_VAR\" \"$OVERRIDE\" \"$(/usr/bin/id -u)\" \"$(/usr/bin/id -g)\""]}}`
	r := doReq(t, h, http.MethodPost, "/exec", testTokenA, strings.NewReader(body), nil)
	var result CommandOutputResult
	want := fmt.Sprintf("1000:/:/tmp:from-image:from-init:%d:%d", uid, gid)
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &result) != nil || result.ExitCode != 0 || string(result.Stdout) != want {
		t.Fatalf("/exec status=%d result=%s, want stdout %q", r.Code, r.Body, want)
	}
}

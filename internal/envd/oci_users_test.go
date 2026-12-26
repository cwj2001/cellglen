// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestNumericUserWithoutAccountDatabase(t *testing.T) {
	dir := t.TempDir()
	db := userDB{passwdPath: filepath.Join(dir, "passwd"), groupPath: filepath.Join(dir, "group")}
	for _, tc := range []struct {
		name     string
		uid, gid uint32
	}{{"1000", 1000, 1000}, {"1000:1000", 1000, 1000}, {"65532:42", 65532, 42}, {"0:0", 0, 0}} {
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
	if _, err := db.lookupUser("1000:1000"); err == nil {
		t.Fatal("synthesized through a passwd I/O error")
	}
}

func TestImageUserWithPasswdAndExplicitGroup(t *testing.T) {
	dir := t.TempDir()
	db := userDB{passwdPath: filepath.Join(dir, "passwd"), groupPath: filepath.Join(dir, "group")}
	if err := os.WriteFile(db.passwdPath, []byte("1000:x:0:0::/root:/bin/sh\napp:x:1000:77::/srv:/bin/false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(db.groupPath, []byte("extra:x:88:app\nteam:x:99:\n"), 0600); err != nil {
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

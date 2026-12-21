// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"os"
	"os/user"
	"path/filepath"
	"testing"
)

func TestAfterRestoreHookRequiresSyncedThaw(t *testing.T) {
	const stage = "/bootstrap/after-restore-v1"
	const hook = `{"argv":["/usr/bin/touch","restored file"],"timeoutMs":1000}`
	g := newRuntimeSyncGuest(t)
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	g.cgroups = newCgroupManager(t.TempDir())
	initTestServer(t, g.Handler(), testTokenA, current.Username, dir, nil)
	g.post(t, stage, testTokenB, hook, 401)
	g.post(t, stage, testTokenA, hook, 409)
	g.post(t, "/freeze", testTokenA, "", 204)
	g.post(t, stage, testTokenA, `{"argv":["/bin/true"],"timeoutMs":60001}`, 400)
	g.post(t, stage, testTokenA, hook, 204)
	g.post(t, stage, testTokenA, hook, 409)
	g.post(t, "/unfreeze", testTokenA, "", 204)
	marker := filepath.Join(dir, "restored file")
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("hook ran on original guest: %v", err)
	}
	g.post(t, "/freeze", testTokenA, "", 204)
	g.post(t, stage, testTokenA, hook, 204)
	g.post(t, "/identity/rotate", testTokenA, `{"accessToken":"`+testTokenB+`"}`, 204)
	g.post(t, runtimeSyncEndpoint, testTokenB, `{"entropySeedBase64":"AQID","rotateIdentity":true}`, 204)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("hook ran before thaw: %v", err)
	}
	g.post(t, "/unfreeze", testTokenB, "", 204)
	if err := os.Remove(marker); err != nil {
		t.Fatalf("hook did not run after restore: %v", err)
	}
	g.post(t, "/unfreeze", testTokenB, "", 204)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("hook ran again: %v", err)
	}
	for _, bad := range []string{`{"argv":["/bin/false"],"timeoutMs":1000}`, `{"argv":["/bin/sleep","5"],"timeoutMs":50}`} {
		g.post(t, "/freeze", testTokenB, "", 204)
		g.post(t, stage, testTokenB, bad, 204)
		g.post(t, runtimeSyncEndpoint, testTokenB, `{"entropySeedBase64":"AQID"}`, 204)
		g.post(t, "/unfreeze", testTokenB, "", 500)
	}
}

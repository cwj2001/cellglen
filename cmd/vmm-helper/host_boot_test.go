package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSocketCheckRequiresListeningUnixSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "helper.sock")
	if err := socketCheck([]string{"--socket", path}); err == nil {
		t.Fatal("missing socket reported ready")
	}
	if err := os.WriteFile(path, []byte("not a socket"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := socketCheck([]string{"--socket=" + path}); err == nil || !strings.Contains(err.Error(), "not a Unix socket") {
		t.Fatalf("ordinary file should fail socket identity: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ln.SetUnlinkOnClose(false)
	if err := socketCheck([]string{"--socket=" + path}); err != nil {
		t.Fatalf("listening socket not ready: %v", err)
	}
	if err := socketCheck([]string{"--socket", path, "unexpected"}); err == nil {
		t.Fatal("surplus arguments accepted")
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("socket inode should remain after close: %v", err)
	}
	if err := socketCheck([]string{"--socket", path}); err == nil || !strings.Contains(err.Error(), "connect") {
		t.Fatalf("stale socket must fail the connection probe: %v", err)
	}
}

func TestBootPrepareRejectsDelegatedSudo(t *testing.T) {
	for _, tc := range []struct {
		uid, euid int
		sudoUID   string
	}{
		{1000, 0, ""}, {0, 1000, ""}, {0, 0, "1000"}, {0, 0, "not-a-uid"},
	} {
		if err := requireBootAdministrator(tc.uid, tc.euid, tc.sudoUID); err == nil {
			t.Errorf("boot-prepare accepts delegated credentials %+v", tc)
		}
	}
	t.Setenv("SUDO_UID", "1000")
	if err := bootPrepare([]string{"--policy", "/etc/cellglen/does-not-exist"}); err == nil || !strings.Contains(err.Error(), "not delegated sudo") {
		t.Fatalf("a delegated root command should reject before reading policy: %v", err)
	}
}

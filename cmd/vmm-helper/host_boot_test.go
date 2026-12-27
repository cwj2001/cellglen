package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/hostboot"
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

func TestLoadBootConfigFallback(t *testing.T) {
	const policyPath = "/etc/node-vmm/vmm-helper.json"
	legacy := hostboot.Config{Version: 1, ParentQuotaUS: 1234000, PeriodUS: 50000}
	for _, tc := range []struct {
		name, override, meminfo, wantError string
		cfg                                hostboot.Config
		configErr                          error
		wantMax, wantHigh                  uint64
	}{
		{name: "existing legacy policy stays untouched", cfg: legacy},
		{name: "missing implicit config sizes using physical RAM", configErr: os.ErrNotExist, meminfo: "MemTotal: 8388608 kB\n", wantMax: 7 << 30, wantHigh: (7 << 30) * 95 / 100},
		{name: "tiny host fallback", configErr: os.ErrNotExist, meminfo: "MemTotal: 5242879 kB\n"},
		{name: "fallback requires valid MemTotal", configErr: os.ErrNotExist, meminfo: "MemFree: 3145728 kB\n", wantError: "missing MemTotal"},
		{name: "fallback requires readable meminfo", configErr: os.ErrNotExist, wantError: "read /proc/meminfo"},
		{name: "explicit missing is not fallback", override: "/etc/node-vmm/custom-boot.json", configErr: os.ErrNotExist, wantError: "read host boot config"},
		{name: "inaccessible config is not fallback", configErr: os.ErrPermission, wantError: "read host boot config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadBootConfig(policyPath, tc.override, 8, func(path string) (hostboot.Config, error) {
				wantPath := tc.override
				if wantPath == "" {
					wantPath = "/etc/node-vmm/host-boot.json"
				}
				if path != wantPath {
					t.Fatalf("looked up %s, want %s", path, wantPath)
				}
				return tc.cfg, tc.configErr
			}, func(path string) ([]byte, error) {
				if path != "/proc/meminfo" || tc.configErr != os.ErrNotExist || tc.override != "" {
					t.Fatalf("unexpected fallback read: %s", path)
				}
				if tc.meminfo == "" {
					return nil, os.ErrNotExist
				}
				return []byte(tc.meminfo), nil
			})
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("expected %q, got %v", tc.wantError, err)
				}
				return
			}
			want := legacy
			if tc.configErr != nil {
				page := uint64(os.Getpagesize())
				want = hostboot.Config{
					Version: 1, ParentQuotaUS: 800000, PeriodUS: 100000,
					ParentMemoryMaxBytes: tc.wantMax, ParentMemoryHighBytes: tc.wantHigh / page * page,
				}
			}
			if err != nil || cfg != want {
				t.Fatalf("boot config = %+v (%v), want %+v", cfg, err, want)
			}
		})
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

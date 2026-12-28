package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/hostboot"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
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

func TestSocketCheckPing(t *testing.T) {
	t.Setenv("SUDO_UID", "")
	oldUID := socketCheckExpectedUID
	t.Cleanup(func() { socketCheckExpectedUID = oldUID })
	for _, tc := range []struct {
		name, timeout, output, wantErr string
		ok, sendFD, wrongPeer, stall   bool
	}{
		{name: "valid", ok: true, output: "pong\n"},
		{name: "upper bound", timeout: "30s", ok: true, output: "pong\n"},
		{name: "refusal", output: "pong\n", wantErr: "invalid helper ping response"},
		{name: "inexact pong", ok: true, output: "pong", wantErr: "invalid helper ping response"},
		{name: "trailing data", ok: true, output: "pong\n\n", wantErr: "invalid helper ping response"},
		{name: "unexpected FD", ok: true, output: "pong\n", sendFD: true, wantErr: "invalid helper ping response"},
		{name: "wrong peer", wrongPeer: true, wantErr: "peer UID"},
		{name: "stalled frame", timeout: "100ms", stall: true, wantErr: "read helper ping"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socketCheckExpectedUID = uint32(os.Geteuid())
			if tc.wrongPeer {
				socketCheckExpectedUID++
			}
			path := filepath.Join(shortSocketDir(t), "probe.sock")
			ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			var reader, writer *os.File
			if tc.sendFD {
				reader, writer, err = os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				defer reader.Close()
				defer writer.Close()
			}
			serve := func() error {
				conn, err := ln.AcceptUnix()
				if err != nil {
					return err
				}
				defer conn.Close()
				if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					return err
				}
				if tc.wrongPeer {
					if n, err := conn.Read(make([]byte, 1)); n != 0 || err != io.EOF {
						return fmt.Errorf("probe sent data before verifying peer: %d, %v", n, err)
					}
					return nil
				}
				req, input, err := firecracker.ReadHelperRPCRequest(conn)
				if err != nil || req.Verb != "ping" || len(req.Args) != 0 || len(input) != 0 {
					return fmt.Errorf("expected empty ping, got %+v, %q, %v", req, input, err)
				}
				if tc.stall {
					// Start the response but withhold the rest until the probe disconnects.
					if _, err := conn.Write([]byte{0}); err != nil {
						return err
					}
					if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
						return fmt.Errorf("probe did not disconnect: %v", err)
					}
					return nil
				}
				return firecracker.WriteHelperRPCResponse(conn, firecracker.HelperRPCResponse{OK: tc.ok}, []byte(tc.output), writer)
			}
			if err := ln.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- serve() }()
			args := []string{"--socket=" + path, "--ping"}
			if tc.timeout != "" {
				args = append(args, "--timeout="+tc.timeout)
			}
			start := time.Now()
			err = socketCheck(args)
			elapsed := time.Since(start)
			if serverErr := <-done; serverErr != nil {
				t.Fatal(serverErr)
			}
			_ = ln.Close()
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("socket-check: %v, want %q", err, tc.wantErr)
			}
			if tc.stall && (!errors.Is(err, os.ErrDeadlineExceeded) || elapsed >= time.Second) {
				t.Fatalf("probe failed to enforce --timeout=100ms: %v after %v", err, elapsed)
			}
			if tc.sendFD {
				_ = writer.Close()
				_ = reader.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := reader.Read(make([]byte, 1)); err != io.EOF {
					t.Fatalf("probe leaked the received descriptor: %v", err)
				}
			}
		})
	}
}

func TestSocketCheckPingsDaemonWithoutPolicy(t *testing.T) {
	t.Setenv("SUDO_UID", "")
	oldUID := socketCheckExpectedUID
	socketCheckExpectedUID = uint32(os.Geteuid())
	t.Cleanup(func() { socketCheckExpectedUID = oldUID })
	srv := newDaemonPingFixture(t, unix.Ucred{Uid: 0, Gid: 10001})
	path := startTestDaemonListener(t, srv)
	if err := socketCheck([]string{"--socket=" + path, "--ping"}); err != nil {
		t.Fatalf("sidecar probe failed before node policy was cached: %v", err)
	}
}

func TestSocketCheckTimeoutAndDelegation(t *testing.T) {
	t.Setenv("SUDO_UID", "")
	for _, timeout := range []string{"0", "-1s", "99ms", "30.001s", "bogus"} {
		err := socketCheck([]string{"--socket=/does/not/exist", "--ping", "--timeout=" + timeout})
		if err == nil || !strings.Contains(err.Error(), "timeout") {
			t.Errorf("invalid timeout %q reached socket lookup: %v", timeout, err)
		}
	}
	t.Setenv("SUDO_UID", "1000")
	err := socketCheck([]string{"--socket=/does/not/exist", "--ping"})
	if os.Geteuid() == 0 {
		if err == nil || !strings.Contains(err.Error(), "delegated sudo") {
			t.Fatalf("delegated root probe reached socket lookup: %v", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unprivileged probe rejected before socket lookup: %v", err)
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
		{name: "missing implicit config with swap", configErr: os.ErrNotExist, meminfo: "MemTotal: 8388608 kB\nSwapTotal: 4194304 kB\n", wantMax: 7 << 30, wantHigh: (7 << 30) * 95 / 100},
		{name: "without swap", configErr: os.ErrNotExist, meminfo: "MemTotal: 8388608 kB\nSwapTotal: 0 kB\n", wantMax: 7 << 30},
		{name: "kernel omits swap", configErr: os.ErrNotExist, meminfo: "MemTotal: 8388608 kB\n", wantMax: 7 << 30},
		{name: "duplicate zero swap", configErr: os.ErrNotExist, meminfo: "MemTotal: 8388608 kB\nSwapTotal: 0 kB\nSwapTotal: 0 kB\n", wantError: "SwapTotal"},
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

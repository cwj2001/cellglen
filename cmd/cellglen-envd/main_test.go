// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestVersionFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"cellglen-envd", "-version"}, &stdout, &stderr); err != nil {
		t.Fatalf("run(-version): %v", err)
	}
	got := strings.TrimSpace(stdout.String())
	if got != version {
		t.Fatalf("got %q want %q", got, version)
	}
	if !core.ValidEnvdVersion(got) {
		t.Fatalf("version %q rejected by core.ValidEnvdVersion", got)
	}
}

func TestInitAliasRefusesNonPID1BeforeListening(t *testing.T) {
	if os.Getpid() == 1 {
		t.Skip("requires a non-init test process")
	}
	for _, name := range []string{"/init", "/usr/local/bin/cellglen-init"} {
		var stdout, stderr bytes.Buffer
		code := runMain([]string{name, "-port=0"}, &stdout, &stderr)
		if code != 1 || !strings.Contains(stderr.String(), "PID 1") {
			t.Errorf("%s: exit status %d, stderr %q; want PID 1 refusal", name, code, stderr.String())
		}
	}
}

func TestEmptyArgv(t *testing.T) {
	if os.Getpid() == 1 {
		t.Skip("requires a non-init test process")
	}
	var stdout, stderr bytes.Buffer
	code := runMain(nil, &stdout, &stderr)
	if code != 1 || stdout.Len() != 0 || stderr.String() != "missing program name in argv\n" {
		t.Fatalf("empty argv: exit status %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
}

func TestDaemonShutdownSignals(t *testing.T) {
	const signalEnv = "CELLGLEN_TEST_SHUTDOWN_SIGNAL"
	if value := os.Getenv(signalEnv); value != "" {
		num, err := strconv.Atoi(value)
		if err != nil {
			t.Fatal(err)
		}
		if os.Getpid() == 1 {
			t.Fatal("refusing to signal PID 1")
		}
		// Exercise actual signal delivery in an isolated subprocess while
		// selecting PID 1 policy, without invoking mounts or poweroff.
		initCtx, stopInit := daemonContext(1)
		if err := syscall.Kill(os.Getpid(), syscall.Signal(num)); err != nil {
			t.Fatal(err)
		}
		stopInit()
		if initCtx.Err() != nil {
			t.Fatalf("signal stopped init: %v", initCtx.Err())
		}
		ctx, stop := daemonContext(os.Getpid())
		defer stop()
		if err := syscall.Kill(os.Getpid(), syscall.Signal(num)); err != nil {
			t.Fatal(err)
		}
		<-ctx.Done()
		if ctx.Err() != context.Canceled {
			t.Fatalf("shutdown context: %v", ctx.Err())
		}
		return
	}
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			// A regression may terminate the subprocess, never the test runner.
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDaemonShutdownSignals$")
			cmd.Env = append(os.Environ(), signalEnv+"="+strconv.Itoa(int(sig)))
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s did not trigger graceful shutdown: %v\n%s", sig, err, output)
			}
		})
	}
}

func TestParseArgsCompatibilityWithInitSh(t *testing.T) {
	opts, err := parseArgs([]string{"-isnotfc", "-port", "49983", "-cgroup-root", "/sys/fs/cgroup"})
	if err != nil {
		t.Fatalf("parseArgs failed on init.sh flags: %v", err)
	}
	if !opts.isNotFC || opts.port != 49983 || opts.cgroupRoot != "/sys/fs/cgroup" || opts.vsockPort != 0 || opts.vsockOnly {
		t.Fatalf("unexpected parsed opts: %+v", opts)
	}
	if _, err := parseArgs([]string{"-port", "70000"}); err == nil {
		t.Fatal("expected error for out-of-range port")
	}
	if _, err := parseArgs([]string{"extra-positional"}); err == nil {
		t.Fatal("expected error for positional argument")
	}
}

func TestParseArgsWorkloadPidsMax(t *testing.T) {
	for _, tc := range []struct {
		name  string
		args  []string
		want  int
		valid bool
	}{
		{"default", nil, 0, true},
		{"zero", []string{"-workload-pids-max", "0"}, 0, true},
		{"below minimum", []string{"-workload-pids-max=31"}, 0, false},
		{"minimum", []string{"-workload-pids-max", "32"}, 32, true},
		{"maximum", []string{"-workload-pids-max=1048576"}, 1048576, true},
		{"above maximum", []string{"-workload-pids-max=1048577"}, 0, false},
		{"negative", []string{"-workload-pids-max=-1"}, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseArgs(tc.args)
			if (err == nil) != tc.valid || tc.valid && got.workloadPidsMax != tc.want {
				t.Fatalf("workloadPidsMax=%d, err=%v; want %d, valid=%t", got.workloadPidsMax, err, tc.want, tc.valid)
			}
		})
	}
}

func TestParseArgsVsock(t *testing.T) {
	for _, tc := range []struct {
		args []string
		port uint
		only bool
	}{
		{nil, 0, false},
		{[]string{"-vsock-port", "1"}, 1, false},
		{[]string{"-vsock-port=49983", "-vsock-only"}, 49983, true},
		{[]string{"-vsock-port", "0xfffffffe"}, 0xfffffffe, false},
	} {
		opts, err := parseArgs(tc.args)
		if err != nil || opts.vsockPort != tc.port || opts.vsockOnly != tc.only {
			t.Errorf("parseArgs(%v) = %+v, %v", tc.args, opts, err)
		}
	}
	for _, args := range [][]string{
		{"-vsock-only"}, {"-vsock-only", "-vsock-port=0"}, {"-vsock-port=0"},
		{"-vsock-port=-1"}, {"-vsock-port=0xffffffff"}, {"-vsock-port=4294967296"},
	} {
		if _, err := parseArgs(args); err == nil {
			t.Errorf("parseArgs(%v) succeeded", args)
		}
	}
}

func TestListenFirstServeAndGracefulShutdown(t *testing.T) {
	// Reserve an ephemeral free port, release it, and boot cellglen-envd on it.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	var stdout, stderr bytes.Buffer
	go func() {
		done <- run(ctx, []string{"envd", "-isnotfc", "-port", fmt.Sprintf("%d", port), "-cgroup-root", t.TempDir()}, &stdout, &stderr)
	}()

	client := &http.Client{Timeout: time.Second}
	url := fmt.Sprintf("http://127.0.0.1:%d/health", port)
	var healthy bool
	for i := 0; i < 60; i++ {
		resp, err := client.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusNoContent && resp.Header.Get("X-Envd-Version") == version {
				healthy = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !healthy {
		cancel()
		t.Fatalf("cellglen-envd never answered /health (err=%v)", <-done)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("shutdown returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cellglen-envd did not shut down cleanly")
	}
}

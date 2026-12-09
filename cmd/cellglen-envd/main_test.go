// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestVersionFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"-version"}, &stdout, &stderr); err != nil {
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

func TestParseArgsCompatibilityWithInitSh(t *testing.T) {
	opts, err := parseArgs([]string{"-isnotfc", "-port", "49983", "-cgroup-root", "/sys/fs/cgroup"})
	if err != nil {
		t.Fatalf("parseArgs failed on init.sh flags: %v", err)
	}
	if !opts.isNotFC || opts.port != 49983 || opts.cgroupRoot != "/sys/fs/cgroup" {
		t.Fatalf("unexpected parsed opts: %+v", opts)
	}
	if _, err := parseArgs([]string{"-port", "70000"}); err == nil {
		t.Fatal("expected error for out-of-range port")
	}
	if _, err := parseArgs([]string{"extra-positional"}); err == nil {
		t.Fatal("expected error for positional argument")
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
		done <- run(ctx, []string{"-isnotfc", "-port", fmt.Sprintf("%d", port), "-cgroup-root", t.TempDir()}, &stdout, &stderr)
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

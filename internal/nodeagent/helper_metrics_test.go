package nodeagent

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestWriteHelperMetricsOmitsUnavailableDaemon(t *testing.T) {
	for _, tc := range []struct {
		name, helper, socket string
	}{
		{"unconfigured", "", filepath.Join(t.TempDir(), "absent.sock")},
		{"disabled", "/usr/local/bin/vmm-helper", "off"},
		{"offline", "/usr/local/bin/vmm-helper", filepath.Join(t.TempDir(), "absent.sock")},
		{"invalid override", "/usr/local/bin/vmm-helper", "relative.sock"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(firecracker.HelperDaemonSocketEnv, tc.socket)
			a := &Agent{}
			a.cfg.Worker.Helper = tc.helper
			var out bytes.Buffer
			out.WriteString("already_rendered 1\n")
			if err := a.writeHelperMetrics(t.Context(), &out); err != nil || out.String() != "already_rendered 1\n" {
				t.Fatalf("optional collector changed the scrape: %q, err=%v", out.String(), err)
			}
		})
	}
}

func TestWriteHelperMetricsDaemonScrape(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("a real daemon socket peer must have UID 0")
	}
	for _, tc := range []struct {
		name, reply, rpcError string
		stall                 bool
	}{
		{name: "renders aggregate counts", reply: `{"warmPoolDepth":7,"warmPoolHits":19,"warmPoolMisses":5,"prepare":24,"prepareErrors":3,"teardown":12,"teardownErrors":2,"netUpdate":21,"activeSlots":11}`},
		{name: "older daemon", rpcError: `unknown verb "stats": private endpoint /root/secret`},
		{name: "stalled daemon", stall: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp("/tmp", "cg-hm-*")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			sock := filepath.Join(dir, "helper.sock")
			ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			deadline := time.Now().Add(2 * time.Second)
			if err := ln.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				done <- func() error {
					conn, err := ln.AcceptUnix()
					if err != nil {
						return err
					}
					defer conn.Close()
					if err := conn.SetDeadline(deadline); err != nil {
						return err
					}
					req, input, err := firecracker.ReadHelperRPCRequest(conn)
					if err != nil {
						return err
					}
					if req.Verb != "stats" || len(req.Args) != 0 || len(input) != 0 {
						return fmt.Errorf("unexpected scrape request %+v, input %q", req, input)
					}
					if tc.stall {
						var b [1]byte
						if _, err := conn.Read(b[:]); !errors.Is(err, io.EOF) {
							return fmt.Errorf("scraper did not close timed-out RPC: %v", err)
						}
						return nil
					}
					return firecracker.WriteHelperRPCResponse(conn, firecracker.HelperRPCResponse{OK: tc.rpcError == "", Error: tc.rpcError}, []byte(tc.reply), nil)
				}()
			}()
			t.Setenv(firecracker.HelperDaemonSocketEnv, sock)
			a := &Agent{}
			a.cfg.Worker.Helper = "/usr/local/bin/vmm-helper"
			var out bytes.Buffer
			if err := a.writeHelperMetrics(t.Context(), &out); err != nil {
				t.Errorf("writeHelperMetrics: %v", err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if tc.reply == "" {
				if out.Len() != 0 {
					t.Fatalf("unsupported/unavailable daemon produced output %q", out.String())
				}
				return
			}
			for _, sample := range []string{
				"warm_pool_depth 7", "warm_pool_hits_total 19", "warm_pool_misses_total 5",
				"prepare_total 24", "prepare_errors_total 3", "teardown_total 12",
				"teardown_errors_total 2", "net_update_total 21", "active_slots 11",
			} {
				if !strings.Contains(out.String(), "\ncellglen_vmm_helper_"+sample+"\n") {
					t.Errorf("helper metrics missing unlabelled sample %q: %s", sample, out.String())
				}
			}
		})
	}
}

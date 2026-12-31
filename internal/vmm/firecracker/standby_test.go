package firecracker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestTemplateSnapshotID(t *testing.T) {
	digest := strings.Repeat("ab09", 16)
	if !IsTemplateSnapshotID("template-" + digest) {
		t.Fatal("canonical template rejected")
	}
	for _, id := range []string{"snapshot", digest, "template-" + digest[1:], "template-" + digest + "0", "template-" + strings.ToUpper(digest), "template-" + digest + "\n"} {
		if IsTemplateSnapshotID(id) {
			t.Errorf("non-template %q accepted", id)
		}
	}
}

func TestDecodeClaimConfiguration(t *testing.T) {
	for _, input := range []string{"", "{}", `{"driveRateLimit":{"opsPerSec":20,"fastRefillOps":true}}`} {
		cfg, err := DecodeClaimConfiguration([]byte(input))
		var want *DriveRateLimit
		if strings.Contains(input, "opsPerSec") {
			want = &DriveRateLimit{OpsPerSec: 20, FastRefillOps: true}
		}
		if err != nil || !reflect.DeepEqual(cfg.DriveRateLimit, want) {
			t.Errorf("claim input %q: %+v, %v", input, cfg, err)
		}
	}
	for _, input := range []string{
		`null`, `[]`, `{} {}`, `{"volumeSlots":1}`, `{"DriveRateLimit":{}}`, `{"driveRateLimit":null}`,
		`{"driveRateLimit":{},"driveRateLimit":{"opsPerSec":20}}`, `{"driveRateLimit":{"opsPerSec":1}}`,
		`{"driveRateLimit":{"opsPerSec":20,"fastRefillBytes":true}}`, `{"driveRateLimit":{"opsPerSec":10,"opsPerSec":20}}`,
		`{"driveRateLimit":{"opsPerSec":20,"other":1}}`, strings.Repeat(" ", 4<<10) + "{}",
	} {
		if _, err := DecodeClaimConfiguration([]byte(input)); err == nil {
			t.Errorf("accepted invalid claim input %.80q", input)
		}
	}
}

func TestDriverPrepareStandby(t *testing.T) {
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	d, _, disk, _ := uffdRestoreFixture(t)
	id := "template-" + strings.Repeat("b", 64)
	dir := filepath.Join(d.Root, "snapshots", id)
	snap := Snapshot{State: filepath.Join(dir, "snapshot.state"), Mem: filepath.Join(dir, "snapshot.mem"), VolumeSlots: 2,
		Vsock: &VsockConfig{GuestCID: 3, UDSPath: JailVsockSock}, ReadOnlyDrives: []string{"/images/tools"}}
	for _, failBoot := range []bool{false, true} {
		t.Run(fmt.Sprintf("boot-failure=%t", failBoot), func(t *testing.T) {
			daemon, calls := startMockHelperDaemon(t, func(req HelperRPCRequest, input []byte) mockRPCResult {
				want := []string{"--id", "vm", "--slot", "9"}
				switch req.Verb {
				case "spawn":
					cfg, err := DecodeSpawnConfiguration(input)
					if err != nil || !reflect.DeepEqual(cfg, snap.spawnConfiguration()) || !slices.Equal(req.Args, append(want, "--no-nic", "--snapshot", id, "--group", "run-1")) {
						t.Errorf("wrong standby spawn: %v %q %v", req.Args, input, err)
					}
					return mockRPCResult{resp: HelperRPCResponse{OK: true}, output: []byte(`{"PID":123,"StartTicks":456}`)}
				case "boot":
					if !slices.Equal(req.Args, append(want, "--mode", "standby", "--pid", "123", "--start-ticks", "456")) || len(input) != 0 {
						t.Errorf("wrong standby boot: %v %q", req.Args, input)
					}
					if failBoot {
						return mockRPCResult{drop: true}
					}
					return mockRPCResult{resp: HelperRPCResponse{OK: true}}
				default:
					t.Errorf("unexpected helper dispatch %q", req.Verb)
					return mockRPCResult{}
				}
			})
			t.Setenv(HelperDaemonSocketEnv, daemon)
			run, err := d.PrepareStandby(t.Context(), "vm", snap, disk, Network{Slot: 9}, Placement{Name: "run-1"})
			if (err != nil) != failBoot || run != (RunIdentity{PID: 123, StartTicks: 456}) || calls.Load() != 2 {
				t.Fatalf("prepare: birth=%+v calls=%d err=%v", run, calls.Load(), err)
			}
		})
	}
	daemon, calls := startMockHelperDaemon(t, func(HelperRPCRequest, []byte) mockRPCResult { return mockRPCResult{drop: true} })
	t.Setenv(HelperDaemonSocketEnv, daemon)
	for _, invalid := range []string{"capture", "missing memory", "network", "missing slot", "volume", "sharedfs", "missing vsock", "rewind"} {
		s, n := snap, Network{Slot: 9}
		switch invalid {
		case "capture":
			s.State = filepath.Join(d.Root, "snapshots/snap/snapshot.state")
			s.Mem = filepath.Join(d.Root, "snapshots/snap/snapshot.mem")
		case "missing memory":
			s.Mem = ""
		case "network":
			n.Namespace = "cgvm-9"
		case "missing slot":
			n.Slot = 0
		case "volume":
			s.VolumePaths = []string{"/image"}
		case "sharedfs":
			s.SharedFSSock = filepath.Join(d.Root, "vms/vm/sharedfs.sock")
		case "missing vsock":
			s.Vsock = nil
		case "rewind":
			s.Rewind = true
		}
		if _, err := d.PrepareStandby(t.Context(), "vm", s, disk, n, Placement{}); err == nil || calls.Load() != 0 {
			t.Fatalf("invalid standby %s dispatched: %v", invalid, err)
		}
	}
}

func TestDriverStandbySpawnACKSurvivesForegroundCancellation(t *testing.T) {
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	d, _, disk, _ := uffdRestoreFixture(t)
	dir := filepath.Join(d.Root, "snapshots", "template-"+strings.Repeat("b", 64))
	snap := Snapshot{State: filepath.Join(dir, "snapshot.state"), Mem: filepath.Join(dir, "snapshot.mem"),
		Vsock: &VsockConfig{GuestCID: 3, UDSPath: JailVsockSock}}
	operation, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	foreground, preempt := context.WithCancel(operation)
	defer preempt()
	daemon, calls := startMockHelperDaemon(t, func(req HelperRPCRequest, _ []byte) mockRPCResult {
		if req.Verb != "spawn" {
			t.Errorf("dispatched %q after foreground cancellation", req.Verb)
			return mockRPCResult{drop: true}
		}
		preempt()
		return mockRPCResult{resp: HelperRPCResponse{OK: true}, output: []byte(`{"PID":123,"StartTicks":456}`)}
	})
	t.Setenv(HelperDaemonSocketEnv, daemon)
	ctx := WithStandbySpawnACKContext(foreground, operation)
	run, err := d.PrepareStandby(ctx, "vm", snap, disk, Network{Slot: 9}, Placement{})
	if !errors.Is(err, context.Canceled) || SpawnACKLost(err) || run != (RunIdentity{PID: 123, StartTicks: 456}) || calls.Load() != 1 {
		t.Fatalf("foreground cancellation lost the dispatched birth: birth=%+v calls=%d err=%v", run, calls.Load(), err)
	}
}

func TestListEntriesRequiresUnambiguousDisposition(t *testing.T) {
	d := testDriver(t)
	t.Setenv(HelperDaemonSocketEnv, "off")
	const prepared = `{"id":"vm","slot":2,"run":{"PID":123,"StartTicks":456},"alive":true,"uffd":false,"namespace":"","executionStarted":false,"standbyState":"prepared"}`
	t.Setenv("TEST_LIST", `[`+prepared+`,{"executionStarted":false,"standbyState":"claiming"},{"executionStarted":true,"standbyState":""}]`)
	entries, err := d.ListEntries(t.Context())
	if err != nil || len(entries) != 3 || entries[0].StandbyState != StandbyPrepared || entries[0].Run != (RunIdentity{PID: 123, StartTicks: 456}) ||
		entries[1].StandbyState != StandbyClaiming || !entries[2].ExecutionStarted {
		t.Fatalf("valid inventory: %+v, %v", entries, err)
	}
	for _, invalid := range []string{
		`null`, `{"standbyState":""}`, `{"executionStarted":false}`,
		`{"executionStarted":null,"standbyState":""}`, `{"executionStarted":false,"standbyState":null}`,
		`{"executionStarted":true,"standbyState":"prepared"}`, `{"executionStarted":true,"standbyState":"claiming"}`,
		`{"executionStarted":false,"standbyState":"claimed"}`, `{"executionStarted":false,"standbyState":"","extra":1}`,
		`{"executionStarted":true,"executionStarted":false,"standbyState":""}`,
		`{"executionStarted":false,"standbyState":"claiming","standbyState":"prepared"}`,
		`{"executionStarted":false,"standbyState":"","ExecutionStarted":true}`,
		`{"executionStarted":false,"standbyState":"","run":{"PID":123,"PID":234}}`,
		`{"executionStarted":false,"standbyState":"","pager":{"unknown":1}}`,
	} {
		t.Setenv("TEST_LIST", `[`+prepared+`,`+invalid+`]`)
		if got, err := d.ListEntries(t.Context()); err == nil || got != nil {
			t.Errorf("accepted ambiguous inventory row %s: %+v, %v", invalid, got, err)
		}
	}
	t.Setenv("TEST_LIST", `null`)
	if got, err := d.ListEntries(t.Context()); err == nil || got != nil {
		t.Fatalf("null inventory treated as empty: %+v, %v", got, err)
	}
}

func TestClaimStandbyRequiresPositiveProof(t *testing.T) {
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	driver := Driver{Root: t.TempDir(), Helper: "/test/helper"}
	run := RunIdentity{PID: 234, StartTicks: 1<<63 + 1}
	cfg := ClaimConfiguration{DriveRateLimit: &DriveRateLimit{OpsPerSec: 20, FastRefillOps: true}}
	for _, tc := range []struct {
		name     string
		result   mockRPCResult
		rejected bool
	}{
		{"success", mockRPCResult{resp: HelperRPCResponse{OK: true}}, false},
		{"proof", mockRPCResult{resp: HelperRPCResponse{Error: "drive refused"}, output: []byte(ClaimRejectionProof)}, true},
		{"lost reply", mockRPCResult{drop: true}, false},
		{"busy", mockRPCResult{resp: HelperRPCResponse{Error: "helper daemon busy"}}, false},
		{"message only", mockRPCResult{resp: HelperRPCResponse{Error: ClaimRejectionProof}}, false},
		{"wrong verb proof", mockRPCResult{resp: HelperRPCResponse{Error: "refused"}, output: []byte(SpawnRejectionProof)}, false},
		{"extra output", mockRPCResult{resp: HelperRPCResponse{Error: "refused"}, output: []byte(ClaimRejectionProof + "!")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			daemon, calls := startMockHelperDaemon(t, func(req HelperRPCRequest, input []byte) mockRPCResult {
				want := []string{"--id", "vm", "--slot", "7", "--pid", "234", "--start-ticks", "9223372036854775809"}
				if req.Verb != "claim-resume" || !slices.Equal(req.Args, want) || string(input) != `{"driveRateLimit":{"opsPerSec":20,"fastRefillOps":true}}` {
					t.Errorf("claim lost birth or budget: %+v %q", req, input)
				}
				return tc.result
			})
			t.Setenv(HelperDaemonSocketEnv, daemon)
			err := driver.ClaimStandby(t.Context(), "vm", 7, run, cfg)
			if (err == nil) != tc.result.resp.OK || ClaimRejected(err) != tc.rejected || calls.Load() != 1 {
				t.Fatalf("claim: %v, rejected=%t calls=%d", err, ClaimRejected(err), calls.Load())
			}
			if tc.rejected {
				var response *HelperDaemonError
				if !errors.As(err, &response) || !ClaimRejected(fmt.Errorf("activate: %w", err)) {
					t.Fatalf("lost typed rejection or original error: %v", err)
				}
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	t.Setenv(HelperDaemonSocketEnv, filepath.Join(driver.Root, "absent.sock"))
	if err := driver.ClaimStandby(ctx, "vm", 7, run, cfg); !errors.Is(err, context.Canceled) || ClaimRejected(err) {
		t.Fatalf("cancelled claim: %v", err)
	}
}

func TestClaimStandbyCLIProof(t *testing.T) {
	bin := t.TempDir()
	t.Setenv(HelperDaemonSocketEnv, "off")
	t.Setenv("PATH", bin)
	uffdMust(t, os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\nprintf '%s' \"$PROOF\"\nexit \"$STATUS\"\n"), 0700))
	d := Driver{Root: bin, Helper: filepath.Join(bin, "helper")}
	for _, tc := range []struct {
		proof, status string
		rejected      bool
	}{{ClaimRejectionProof, "1", true}, {ClaimRejectionProof, "2", false}, {SpawnRejectionProof, "1", false}, {"", "1", false}} {
		t.Setenv("PROOF", tc.proof)
		t.Setenv("STATUS", tc.status)
		err := d.ClaimStandby(t.Context(), "vm", 1, RunIdentity{PID: 123, StartTicks: 456}, ClaimConfiguration{})
		if err == nil || ClaimRejected(err) != tc.rejected {
			t.Fatalf("output %q exit %s: %v", tc.proof, tc.status, err)
		}
	}
}

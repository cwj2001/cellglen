package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"golang.org/x/sys/unix"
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

func networkedClaimConfig(t *testing.T) ClaimConfiguration {
	t.Helper()
	receipt := policyReceipt(t)
	return ClaimConfiguration{
		DriveRateLimit:   &DriveRateLimit{OpsPerSec: 20, FastRefillOps: true},
		NetworkRateLimit: &NetworkRateLimitConfig{TX: &TokenBucketLimit{BytesPerSec: 1 << 20, BurstBytes: 1 << 19}},
		ExpectedReceipt:  &receipt,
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
	want := networkedClaimConfig(t)
	wire, err := json.Marshal(want)
	uffdMust(t, err)
	got, err := DecodeClaimConfiguration(wire)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("networked configuration: got %+v, want %+v, err %v", got, want, err)
	}
	for _, input := range []string{
		`null`, `[]`, `{} {}`, `{"volumeSlots":1}`, `{"DriveRateLimit":{}}`, `{"driveRateLimit":null}`,
		`{"driveRateLimit":{},"driveRateLimit":{"opsPerSec":20}}`, `{"driveRateLimit":{"opsPerSec":1}}`,
		`{"driveRateLimit":{"opsPerSec":20,"fastRefillBytes":true}}`, `{"driveRateLimit":{"opsPerSec":10,"opsPerSec":20}}`,
		`{"driveRateLimit":{"opsPerSec":20,"other":1}}`, strings.Repeat(" ", 4<<10) + "{}",
		`{"networkRateLimit":null}`, `{"NetworkRateLimit":{"tx":{"opsPerSec":20}}}`, `{"networkRateLimit":{}}`,
		`{"networkRateLimit":{"tx":{"bytesPerSec":1}}}`, `{"networkRateLimit":{"tx":null}}`,
		`{"networkRateLimit":{"tx":{"OpsPerSec":20}}}`, `{"networkRateLimit":{"tx":{"opsPerSec":20,"opsPerSec":30}}}`,
		`{"networkRateLimit":{"tx":{"opsPerSec":20}},"networkRateLimit":{"rx":{"opsPerSec":20}}}`,
		`{"expectedReceipt":null}`, `{"expectedReceipt":{}}`,
		strings.Replace(string(wire), `"expectedReceipt":`, `"ExpectedReceipt":`, 1),
		strings.Replace(string(wire), `"namespaceDevice":4,`, "", 1),
		strings.Replace(string(wire), `"namespaceDevice":4`, `"namespaceDevice":4,"namespaceDevice":5`, 1),
		strings.Replace(string(wire), `"namespaceDevice":4`, `"namespaceDevice":null`, 1),
		strings.Replace(string(wire), `"namespaceDevice":4`, `"NamespaceDevice":4`, 1),
		strings.Replace(string(wire), `"namespaceDevice":4`, `"namespaceDevice":4,"other":true`, 1),
		strings.Replace(string(wire), `"generation":1`, `"generation":0`, 1),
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
	for _, tc := range []struct {
		name                      string
		networked, cold, failBoot bool
	}{
		{name: "air-gapped standby"},
		{name: "air-gapped standby boot failure", failBoot: true},
		{name: "networked standby", networked: true},
		{name: "networked standby boot failure", networked: true, failBoot: true},
		{name: "air-gapped ordinary load", cold: true},
		{name: "networked ordinary load", networked: true, cold: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, s := Network{Slot: 9}, snap
			if tc.networked {
				n, s.Vsock = Network{Namespace: "cgvm-9"}, nil
			}
			daemon, calls := startMockHelperDaemon(t, func(req HelperRPCRequest, input []byte) mockRPCResult {
				want := []string{"--id", "vm", "--slot", "9"}
				switch req.Verb {
				case "spawn":
					cfg, err := DecodeSpawnConfiguration(input)
					if !tc.networked {
						want = append(want, "--no-nic")
					}
					if err != nil || !reflect.DeepEqual(cfg, s.spawnConfiguration()) || !slices.Equal(req.Args, append(want, "--snapshot", id, "--group", "run-1")) {
						t.Errorf("wrong snapshot spawn: %v %q %v", req.Args, input, err)
					}
					return mockRPCResult{resp: HelperRPCResponse{OK: true}, output: []byte(`{"PID":123,"StartTicks":456}`)}
				case "boot":
					if tc.cold {
						want = append(want, "--mode", "load")
					} else {
						want = append(want, "--mode", "standby", "--pid", "123", "--start-ticks", "456")
					}
					if !slices.Equal(req.Args, want) || len(input) != 0 {
						t.Errorf("wrong snapshot boot: %v %q", req.Args, input)
					}
					if tc.failBoot {
						return mockRPCResult{drop: true}
					}
					return mockRPCResult{resp: HelperRPCResponse{OK: true}}
				default:
					t.Errorf("unexpected helper dispatch %q", req.Verb)
					return mockRPCResult{}
				}
			})
			t.Setenv(HelperDaemonSocketEnv, daemon)
			restore := d.PrepareStandby
			if tc.cold {
				restore = d.Restore
			}
			run, err := restore(t.Context(), "vm", s, disk, n, Placement{Name: "run-1"})
			if (err != nil) != tc.failBoot || run != (RunIdentity{PID: 123, StartTicks: 456}) || calls.Load() != 2 {
				t.Fatalf("restore: birth=%+v calls=%d err=%v", run, calls.Load(), err)
			}
		})
	}
	daemon, calls := startMockHelperDaemon(t, func(HelperRPCRequest, []byte) mockRPCResult { return mockRPCResult{drop: true} })
	t.Setenv(HelperDaemonSocketEnv, daemon)
	for _, invalid := range []string{"capture", "missing memory", "mixed slot", "network with vsock", "network with invalid namespace", "missing slot", "volume", "sharedfs", "missing vsock", "rewind"} {
		s, n := snap, Network{Slot: 9}
		switch invalid {
		case "capture":
			s.State = filepath.Join(d.Root, "snapshots/snap/snapshot.state")
			s.Mem = filepath.Join(d.Root, "snapshots/snap/snapshot.mem")
		case "missing memory":
			s.Mem = ""
		case "mixed slot":
			n.Namespace, s.Vsock = "cgvm-9", nil
		case "network with vsock":
			n = Network{Namespace: "cgvm-9"}
		case "network with invalid namespace":
			n, s.Vsock = Network{Namespace: "cgvm-0"}, nil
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
	cfg := networkedClaimConfig(t)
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
				got, err := DecodeClaimConfiguration(input)
				if req.Verb != "claim-resume" || !slices.Equal(req.Args, want) || err != nil || !reflect.DeepEqual(got, cfg) {
					t.Errorf("claim lost birth, budget, or receipt: %+v %q (%v)", req, input, err)
				}
				return tc.result
			})
			t.Setenv(HelperDaemonSocketEnv, daemon)
			err := driver.ClaimStandby(t.Context(), "vm", 7, run, cfg)
			if (err == nil) != tc.result.resp.OK || ClaimRejected(err) != tc.rejected || ClaimNotDispatched(err) || calls.Load() != 1 {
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
	if err := driver.ClaimStandby(ctx, "vm", 7, run, cfg); !errors.Is(err, context.Canceled) || !ClaimNotDispatched(err) || ClaimRejected(err) {
		t.Fatalf("cancelled claim: %v", err)
	}
}

func standbyCLI(t *testing.T) (*Driver, func(*testing.T, string, []string) []byte) {
	t.Helper()
	bin := t.TempDir()
	t.Setenv(HelperDaemonSocketEnv, "off")
	t.Setenv("PATH", bin)
	argsPath, inputPath := filepath.Join(bin, "args"), filepath.Join(bin, "input")
	t.Setenv("STANDBY_TEST_ARGS", argsPath)
	t.Setenv("STANDBY_TEST_INPUT", inputPath)
	t.Setenv("STANDBY_TEST_OUTPUT", "")
	t.Setenv("STANDBY_TEST_ERROR", "")
	t.Setenv("STANDBY_TEST_STATUS", "0")
	const script = `#!/bin/sh
printf '%s\n' "$@" > "$STANDBY_TEST_ARGS"
/bin/cat > "$STANDBY_TEST_INPUT"
printf '%s' "$STANDBY_TEST_OUTPUT"
printf '%s' "$STANDBY_TEST_ERROR" >&2
exit "$STANDBY_TEST_STATUS"
`
	uffdMust(t, os.WriteFile(filepath.Join(bin, "sudo"), []byte(script), 0700))
	d := &Driver{Root: bin, Helper: filepath.Join(bin, "helper")}
	return d, func(t *testing.T, verb string, args []string) []byte {
		t.Helper()
		got, err := os.ReadFile(argsPath)
		uffdMust(t, err)
		want := strings.Join(append([]string{"-n", d.Helper, verb}, args...), "\n") + "\n"
		if string(got) != want {
			t.Fatalf("sudo args %q, want %q", got, want)
		}
		data, err := os.ReadFile(inputPath)
		uffdMust(t, err)
		return data
	}
}

func TestClaimStandbyCLIProof(t *testing.T) {
	d, request := standbyCLI(t)
	cfg := networkedClaimConfig(t)
	for _, tc := range []struct {
		proof, status string
		rejected      bool
	}{{ClaimRejectionProof, "1", true}, {ClaimRejectionProof, "2", false}, {SpawnRejectionProof, "1", false}, {"", "1", false}, {"", "0", false}} {
		t.Setenv("STANDBY_TEST_OUTPUT", tc.proof)
		t.Setenv("STANDBY_TEST_STATUS", tc.status)
		err := d.ClaimStandby(t.Context(), "vm", 1, RunIdentity{PID: 123, StartTicks: 456}, cfg)
		if (err == nil) != (tc.status == "0") || ClaimNotDispatched(err) || ClaimRejected(err) != tc.rejected {
			t.Fatalf("output %q exit %s: %v", tc.proof, tc.status, err)
		}
		data := request(t, "claim-resume", []string{"--id", "vm", "--slot", "1", "--pid", "123", "--start-ticks", "456"})
		got, err := DecodeClaimConfiguration(data)
		if err != nil || !reflect.DeepEqual(got, cfg) {
			t.Fatalf("wrong CLI claim configuration: %s (%v)", data, err)
		}
	}
}

func TestClaimStandbyNoDispatch(t *testing.T) {
	run := RunIdentity{PID: 123, StartTicks: 456}
	check := func(t *testing.T, err, cause error) {
		t.Helper()
		if err == nil || ClaimRejected(err) || !ClaimNotDispatched(fmt.Errorf("activate: %w", err)) || !errors.Is(err, cause) {
			t.Fatalf("expected only a typed no-dispatch error wrapping %v, got %v", cause, err)
		}
	}
	t.Run("sudo unavailable", func(t *testing.T) {
		t.Setenv(HelperDaemonSocketEnv, "off")
		t.Setenv("PATH", t.TempDir())
		d := Driver{Helper: "/test/helper"}
		check(t, d.ClaimStandby(t.Context(), "vm", 1, run, ClaimConfiguration{}), exec.ErrNotFound)
	})
	t.Run("invalid configuration before start", func(t *testing.T) {
		d, _ := standbyCLI(t)
		for _, cfg := range []ClaimConfiguration{
			{DriveRateLimit: &DriveRateLimit{OpsPerSec: 1}},
			{NetworkRateLimit: &NetworkRateLimitConfig{}},
			{ExpectedReceipt: &NetworkReceipt{}},
		} {
			err := d.ClaimStandby(t.Context(), "vm", 1, run, cfg)
			if !ClaimNotDispatched(err) || ClaimRejected(err) {
				t.Errorf("invalid configuration was not rejected locally: %+v: %v", cfg, err)
			}
		}
		if _, err := os.Stat(filepath.Join(d.Root, "args")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid configuration reached sudo: %v", err)
		}
	})
	t.Run("CLI canceled before start", func(t *testing.T) {
		d, _ := standbyCLI(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		check(t, d.ClaimStandby(ctx, "vm", 1, run, ClaimConfiguration{}), context.Canceled)
		if _, err := os.Stat(filepath.Join(d.Root, "args")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("canceled claim started sudo: %v", err)
		}
	})
	t.Run("daemon connect failure", func(t *testing.T) {
		t.Setenv(HelperDaemonSocketEnv, filepath.Join(t.TempDir(), "daemon.sock"))
		setHelperDaemonDialContextForTest(t, func(context.Context, string, string) (net.Conn, error) {
			return nil, unix.ENOTSOCK
		})
		d := Driver{Helper: "/test/helper"}
		check(t, d.ClaimStandby(t.Context(), "vm", 1, run, ClaimConfiguration{}), unix.ENOTSOCK)
	})
	t.Run("daemon send failed before first byte", func(t *testing.T) {
		client, _ := newUnixConnPair(t)
		uffdMust(t, client.CloseWrite())
		setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
		t.Setenv(HelperDaemonSocketEnv, client.RemoteAddr().String())
		setHelperDaemonDialContextForTest(t, func(context.Context, string, string) (net.Conn, error) {
			return client, nil
		})
		d := Driver{Helper: "/test/helper"}
		check(t, d.ClaimStandby(t.Context(), "vm", 1, run, ClaimConfiguration{}), unix.EPIPE)
	})
	t.Run("daemon canceled after request", func(t *testing.T) {
		setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		daemon, _ := startMockHelperDaemon(t, func(HelperRPCRequest, []byte) mockRPCResult {
			cancel()
			// Return no ACK. The client may discover cancellation or EOF first,
			// but it cannot report this request as never dispatched.
			return mockRPCResult{drop: true}
		})
		t.Setenv(HelperDaemonSocketEnv, daemon)
		d := Driver{Helper: "/test/helper"}
		if err := d.ClaimStandby(ctx, "vm", 1, run, ClaimConfiguration{}); err == nil || ClaimRejected(err) || ClaimNotDispatched(err) {
			t.Fatalf("post-dispatch cancellation misclassified: %v", err)
		}
	})
}

func TestClaimStandbyNetworkWaitsAfterDispatch(t *testing.T) {
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	returned := make(chan struct{})
	daemon, calls := startMockHelperDaemon(t, func(req HelperRPCRequest, _ []byte) mockRPCResult {
		if req.Verb != "net-claim" {
			t.Errorf("unexpected helper verb %q", req.Verb)
		}
		// The full request is on the daemon side; cancellation cannot
		// release either permit while the replacement is still in flight.
		cancel()
		select {
		case <-returned:
			t.Error("net-claim returned before the daemon replied")
		case <-time.After(60 * time.Millisecond):
		}
		if len(networkMutations.create) != 1 || len(networkMutations.all) != 1 {
			t.Error("net-claim released its mutation permits before the reply")
		}
		return mockRPCResult{resp: HelperRPCResponse{Error: "standby drift"}, output: []byte(ClaimRejectionProof)}
	})
	t.Setenv(HelperDaemonSocketEnv, daemon)
	d := Driver{Helper: "/test/helper"}
	_, err := d.ClaimStandbyNetwork(ctx, "vm", 7, RunIdentity{PID: 234, StartTicks: 456}, NetworkPlan{Policy: policyCapture(t)})
	close(returned)
	if !ClaimRejected(err) || ClaimNotDispatched(err) || calls.Load() != 1 {
		t.Fatalf("lost terminal rejection after cancellation: calls=%d err=%v", calls.Load(), err)
	}
	if len(networkMutations.create) != 0 || len(networkMutations.all) != 0 {
		t.Fatal("net-claim retained mutation permits after the reply")
	}
}

func TestClaimStandbyNetworkTransports(t *testing.T) {
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	plan := NetworkPlan{
		Policy: policyCapture(t), PublishedTCP: []uint16{443}, PublishedTCPRanges: []egress.PortRange{{6000, 6100}},
		RequestedConnLimit: &egress.ConnLimit{MaxConcurrentConns: 128, NewConnsPerSecond: 7},
	}
	want := NetworkResult{
		Namespace: "cgvm-7", Tap: "tap0", GuestMAC: "06:00:ac:1e:00:02",
		Guest: GuestNetwork{Slot: 7, PolicyDigest: plan.Policy.Digest}, Receipt: policyReceipt(t),
	}
	wire, err := json.Marshal(want)
	uffdMust(t, err)
	valid := string(wire)
	checkPlan := func(t *testing.T, input []byte) {
		t.Helper()
		got, err := DecodeNetworkPlan(input)
		if err != nil || got.Policy.Digest != plan.Policy.Digest ||
			!slices.Equal(got.PublishedTCP, plan.PublishedTCP) || !slices.Equal(got.PublishedTCPRanges, plan.PublishedTCPRanges) ||
			got.RequestedConnLimit == nil || *got.RequestedConnLimit != *plan.RequestedConnLimit {
			t.Errorf("wrong tenant network claim: %s (%v)", input, err)
		}
	}
	for _, tc := range []struct {
		name, output, stderr string
		status               string
		rejected             bool
	}{
		{name: "success", output: valid},
		{name: "exact proof", output: ClaimRejectionProof, status: "1", rejected: true},
		{name: "proof on success", output: ClaimRejectionProof},
		{name: "only diagnostic", stderr: ClaimRejectionProof, status: "1"},
		{name: "wrong proof", output: SpawnRejectionProof, status: "1"},
		{name: "proof with extra bytes", output: ClaimRejectionProof + " ", status: "1"},
		{name: "wrong namespace", output: strings.Replace(valid, `"cgvm-7"`, `"cgvm-8"`, 1)},
		{name: "wrong guest slot", output: strings.Replace(valid, `"slot":7`, `"slot":8`, 1)},
		{name: "wrong policy", output: strings.ReplaceAll(valid, plan.Policy.Digest, strings.Repeat("2", 64))},
		{name: "extra guest field", output: strings.Replace(valid, `"slot":7`, `"slot":7,"extra":true`, 1)},
		{name: "duplicate receipt field", output: strings.Replace(valid, `"generation":1`, `"generation":1,"generation":1`, 1)},
		{name: "missing receipt field", output: strings.Replace(valid, `"namespaceDevice":4,`, "", 1)},
		{name: "stale generation", output: strings.Replace(valid, `"generation":1`, `"generation":2`, 1)},
		{name: "trailing JSON", output: valid + "{}"},
	} {
		for _, transport := range []string{"CLI", "daemon"} {
			t.Run(tc.name+"/"+transport, func(t *testing.T) {
				d := &Driver{Helper: "/test/helper"}
				args := []string{"--id", "vm", "--slot", "7", "--pid", "234", "--start-ticks", "9223372036854775809"}
				run := RunIdentity{PID: 234, StartTicks: 1<<63 + 1}
				const verb = "net-claim"
				var request func(*testing.T, string, []string) []byte
				if transport == "CLI" {
					d, request = standbyCLI(t)
					t.Setenv("STANDBY_TEST_OUTPUT", tc.output)
					t.Setenv("STANDBY_TEST_ERROR", tc.stderr)
					if tc.status != "" {
						t.Setenv("STANDBY_TEST_STATUS", tc.status)
					}
				} else {
					daemon, _ := startMockHelperDaemon(t, func(req HelperRPCRequest, input []byte) mockRPCResult {
						if req.Verb != verb || !slices.Equal(req.Args, args) {
							t.Errorf("wrong helper request: %+v", req)
						}
						checkPlan(t, input)
						return mockRPCResult{resp: HelperRPCResponse{OK: tc.status == "", Error: tc.stderr}, output: []byte(tc.output)}
					})
					t.Setenv(HelperDaemonSocketEnv, daemon)
				}
				got, err := d.ClaimStandbyNetwork(t.Context(), "vm", 7, run, plan)
				if all, create := len(networkMutations.all), len(networkMutations.create); all != 0 || create != 0 {
					t.Errorf("network claim leaked permits: all=%d create=%d", all, create)
				}
				if tc.name == "success" {
					if err != nil || got != want {
						t.Fatalf("network claim = %+v, %v; want %+v", got, err, want)
					}
				} else if err == nil || got != (NetworkResult{}) || ClaimRejected(err) != tc.rejected || ClaimNotDispatched(err) {
					t.Fatalf("network claim result=%+v rejected=%t no-dispatch=%t: %v", got, ClaimRejected(err), ClaimNotDispatched(err), err)
				}
				if request != nil {
					checkPlan(t, request(t, verb, args))
				}
			})
		}
	}
}

func TestDeadSlotCleanupTransports(t *testing.T) {
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	for _, tc := range []struct {
		verb        string
		run         RunIdentity
		pid, ticks  string
		helperError string
	}{
		{verb: "net-down", run: RunIdentity{PID: 234, StartTicks: 1<<63 + 1}, pid: "234", ticks: "9223372036854775809"},
		{verb: "net-down", pid: "0", ticks: "0"},
		{verb: "net-down", pid: "0", ticks: "0", helperError: "slot birth changed"},
		{verb: "clean", run: RunIdentity{PID: 234, StartTicks: 456}, pid: "234", ticks: "456"},
		{verb: "clean", pid: "0", ticks: "0"},
	} {
		for _, transport := range []string{"CLI", "daemon"} {
			t.Run(fmt.Sprintf("%s/%s/pid=%s/refused=%t", tc.verb, transport, tc.pid, tc.helperError != ""), func(t *testing.T) {
				d := &Driver{Helper: "/test/helper"}
				args := []string{"--id", "vm", "--slot", "7", "--pid", tc.pid, "--start-ticks", tc.ticks}
				var request func(*testing.T, string, []string) []byte
				if transport == "CLI" {
					d, request = standbyCLI(t)
					if tc.helperError != "" {
						t.Setenv("STANDBY_TEST_STATUS", "1")
						t.Setenv("STANDBY_TEST_ERROR", tc.helperError)
					}
				} else {
					daemon, calls := startMockHelperDaemon(t, func(req HelperRPCRequest, input []byte) mockRPCResult {
						if req.Verb != tc.verb || !slices.Equal(req.Args, args) || len(input) != 0 {
							t.Errorf("wrong dead cleanup request: %+v %q", req, input)
						}
						return mockRPCResult{resp: HelperRPCResponse{OK: tc.helperError == "", Error: tc.helperError}}
					})
					t.Setenv(HelperDaemonSocketEnv, daemon)
					t.Cleanup(func() {
						if calls.Load() != 1 {
							t.Errorf("cleanup used %d helper connections, want 1", calls.Load())
						}
					})
				}
				cleanup := d.DownDeadNetwork
				if tc.verb == "clean" {
					cleanup = d.CleanDeadSlot
				}
				for _, invalid := range []RunIdentity{{PID: 123}, {StartTicks: 456}, {PID: 1, StartTicks: 456}, {PID: -1, StartTicks: 456}} {
					if err := cleanup(t.Context(), "vm", 7, invalid); err == nil {
						t.Errorf("accepted incomplete or invalid birth %+v", invalid)
					}
				}
				if transport == "CLI" {
					if _, err := os.Stat(filepath.Join(d.Root, "args")); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("invalid birth reached sudo: %v", err)
					}
				}
				err := cleanup(t.Context(), "vm", 7, tc.run)
				if (err == nil) != (tc.helperError == "") || (tc.helperError != "" && !strings.Contains(err.Error(), tc.helperError)) {
					t.Fatalf("dead cleanup: %v", err)
				}
				if request != nil && len(request(t, tc.verb, args)) != 0 {
					t.Fatal("dead cleanup unexpectedly sent request body")
				}
			})
		}
	}
}

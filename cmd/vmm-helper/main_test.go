package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && (os.Args[1] == "capture-copy" || os.Args[1] == "jail") {
		if err := mainErr(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	// Root fixtures mount state trees. Keep every test mount out of the host
	// and existing service mount namespaces, including when an assertion fails.
	if os.Geteuid() == 0 {
		if os.Getenv("VMM_HELPER_TEST_MOUNT_NS") != "1" {
			cmd := exec.Command(os.Args[0], os.Args[1:]...)
			cmd.Env = append(os.Environ(), "VMM_HELPER_TEST_MOUNT_NS=1")
			cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			if err := cmd.Run(); err != nil {
				if exit, ok := err.(*exec.ExitError); ok {
					os.Exit(exit.ExitCode())
				}
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			os.Exit(0)
		}
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	os.Exit(m.Run())
}

func TestAddressesDistinctPointToPointPairs(t *testing.T) {
	for _, tt := range []struct {
		n          int
		host, peer string
	}{{1, "10.200.0.2", "10.200.0.3"}, {128, "10.200.1.0", "10.200.1.1"}, {32767, "10.200.255.254", "10.200.255.255"}} {
		host, peer, e := addresses(tt.n)
		if e != nil || host != tt.host || peer != tt.peer {
			t.Fatalf("%d: %s %s %v", tt.n, host, peer, e)
		}
	}
	for _, n := range []int{-1, 0, 32768} {
		if _, _, e := addresses(n); e == nil {
			t.Fatalf("accepted %d", n)
		}
	}
}

func TestRemoveNetworkArtifactRequiresConfirmedAbsence(t *testing.T) {
	removeErr := errors.New("delete failed")
	probeErr := errors.New("observation unavailable")
	type observation struct {
		present bool
		err     error
	}
	for _, tc := range []struct {
		name         string
		observations []observation
		removeErr    error
		wantRemove   bool
		wantErr      error
	}{
		{"already-absent", []observation{{}}, removeErr, false, nil},
		{"initial-probe-failed", []observation{{err: probeErr}}, nil, false, probeErr},
		{"deleted", []observation{{present: true}}, nil, true, nil},
		{"absent-after-failed-delete", []observation{{present: true}, {}}, removeErr, true, nil},
		{"present-after-failed-delete", []observation{{present: true}, {present: true}}, removeErr, true, removeErr},
		{"failed-probe-after-failed-delete", []observation{{present: true}, {err: probeErr}}, removeErr, true, probeErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probes, removed := 0, false
			err := removeNetworkArtifact(func() (bool, error) {
				if probes == len(tc.observations) {
					t.Fatal("unexpected extra absence probe")
				}
				observation := tc.observations[probes]
				probes++
				return observation.present, observation.err
			}, func() error {
				removed = true
				return tc.removeErr
			})
			if !errors.Is(err, tc.wantErr) || removed != tc.wantRemove || probes != len(tc.observations) {
				t.Fatalf("cleanup: err=%v removed=%v probes=%d", err, removed, probes)
			}
			if tc.name == "failed-probe-after-failed-delete" && !errors.Is(err, removeErr) {
				t.Fatal("lost original deletion error")
			}
		})
	}
}

func TestInterfaceProbeAcceptsOnlyDeviceAbsence(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		present bool
		absent  bool
	}{
		{"present", nil, true, false},
		{"no-device", unix.ENODEV, false, true},
		{"no-address", unix.ENXIO, false, true},
		{"wrapped-no-device", fmt.Errorf("query: %w", unix.ENODEV), false, true},
		{"interrupted", unix.EINTR, false, false},
		{"permission-denied", unix.EPERM, false, false},
		{"invalid-query", unix.EINVAL, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			present, err := interfaceProbeResult(tc.err)
			if present != tc.present || (err == nil) != (tc.present || tc.absent) || err != nil && !errors.Is(err, tc.err) {
				t.Fatalf("probe: present=%v err=%v", present, err)
			}
		})
	}
}

func TestInterfaceExistsUsesTargetedQuery(t *testing.T) {
	if present, err := interfaceExists("lo"); err != nil || !present {
		t.Fatalf("loopback query: present=%v err=%v", present, err)
	}
	if present, err := interfaceExists("cgprobe-absent"); err != nil || present {
		t.Fatalf("missing-device query: present=%v err=%v", present, err)
	}
	if present, err := interfaceExists("interface-name-exceeds-IFNAMSIZ"); err == nil || present {
		t.Fatalf("invalid query accepted as absence: present=%v err=%v", present, err)
	}
}

func TestNetworkSetupAndChildrenStayInPrivateNamespace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("network namespaces require root")
	}
	name := fmt.Sprintf("cgsetup-test-%d", os.Getpid())
	if out, err := exec.Command("ip", "netns", "add", name).CombinedOutput(); err != nil {
		t.Fatalf("create private namespace: %v: %s", err, out)
	}
	t.Cleanup(func() {
		if out, err := exec.Command("ip", "netns", "del", name).CombinedOutput(); err != nil {
			t.Errorf("remove private namespace: %v: %s", err, out)
		}
	})
	target, err := os.Stat("/run/netns/" + name)
	if err != nil {
		t.Fatal(err)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	threadNS := fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid())
	host, err := os.Stat(threadNS)
	if err != nil {
		t.Fatal(err)
	}
	refused := errors.New("setup refused")
	for _, result := range []error{nil, refused} {
		err := inNetworkNamespace(name, func() error {
			inside, err := os.Stat(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()))
			if err != nil || !os.SameFile(target, inside) {
				return fmt.Errorf("setup escaped private namespace: %w", err)
			}
			out, err := exec.Command("readlink", "/proc/self/ns/net").Output()
			if err != nil {
				return err
			}
			want := fmt.Sprintf("net:[%d]", target.Sys().(*syscall.Stat_t).Ino)
			if strings.TrimSpace(string(out)) != want {
				return errors.New("setup child escaped private namespace")
			}
			return result
		})
		if !errors.Is(err, result) {
			t.Fatalf("setup result: %v, want %v", err, result)
		}
		after, err := os.Stat(threadNS)
		if err != nil || !os.SameFile(host, after) {
			t.Fatalf("setup changed caller namespace: %v", err)
		}
	}
}

func TestHostNFTScriptsUseStaticPrefixAndOnDemandPrerouting(t *testing.T) {
	init := hostInitNFTScript()
	if !strings.Contains(init, `add rule inet cellglen_vmm vmnat_slots meta nfproto ipv4 iifname "cgv*" masquerade`) ||
		strings.Contains(init, "add set") || strings.Contains(init, "flush chain") {
		t.Fatalf("unexpected static masquerade:\n%s", init)
	}
	noLocals := hostUpNFTScript(7, "cgv7", "10.200.0.14", nil)
	if noLocals != "destroy chain inet cellglen_vmm vm_7\n" {
		t.Fatalf("unexpected cleanup:\n%s", noLocals)
	}
	withLocals := hostUpNFTScript(7, "cgv7", "10.200.0.14", []uint16{9000})
	if strings.Contains(withLocals, "vmnat_") || !strings.Contains(withLocals, "add chain inet cellglen_vmm vm_7") ||
		!strings.Contains(withLocals, `add rule inet cellglen_vmm vm_7 iifname "cgv7" ip daddr 10.200.0.14 tcp dport 9000 dnat ip to 127.0.0.1:9000`) {
		t.Fatalf("unexpected DNAT:\n%s", withLocals)
	}
	down := hostDownNFTScript(7)
	if !strings.Contains(down, "destroy chain inet cellglen_vmm vm_7") ||
		!strings.Contains(down, "destroy chain inet cellglen_vmm vmnat_7") ||
		strings.Contains(down, hostNATChainName) || strings.Contains(down, legacyHostNATSet) {
		t.Fatalf("unexpected teardown:\n%s", down)
	}
}

func TestHostNATPrefixObservationIsolatedPerSlot(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not installed")
	}
	if !privateTestNetNS(t) {
		return
	}
	t.Setenv(nftBackendEnv, "cli")
	h := &authority{teardown: &asyncTeardown{}}
	first := state{Index: 1}
	second := state{Index: 2, HostStoragePorts: []uint16{9000}}
	digest := func(slot state) []byte {
		t.Helper()
		sum := sha256.New()
		_, err := h.observeHostNAT(sum, slot, false)
		nftRequire(t, err)
		return sum.Sum(nil)
	}
	nftRequire(t, h.upHostNAT(false, first, "10.200.0.2"))
	baseline := digest(first)
	nftRequire(t, h.upHostNAT(false, second, "10.200.0.4"))
	digest(second)
	if !bytes.Equal(digest(first), baseline) {
		t.Fatal("sibling DNAT changed CLI digest")
	}
	nftRequire(t, h.downHostNAT(false, second))
	if _, err := observeNFT("chain", "inet", vmmTableName, "vm_2"); err == nil || !bytes.Equal(digest(first), baseline) {
		t.Fatal("sibling down left DNAT or changed CLI digest")
	}
	for range 2 {
		nftRequire(t, nft(hostDownNFTScript(1)))
	}
	if !bytes.Equal(digest(first), baseline) {
		t.Fatal("repeated teardown changed static NAT")
	}
	for _, change := range []string{
		"flush chain inet cellglen_vmm vmnat_slots",
		"add rule inet cellglen_vmm vmnat_slots accept",
		"delete chain inet cellglen_vmm vmnat_slots",
		"delete table inet cellglen_vmm",
	} {
		nftRequire(t, nft(change+"\n"))
		if _, err := h.observeHostNAT(sha256.New(), first, false); err == nil || h.hostNATReady.Load() {
			t.Fatalf("CLI accepted %q or retained readiness", change)
		}
		nftRequire(t, h.upHostNAT(false, first, "10.200.0.2"))
		if !bytes.Equal(digest(first), baseline) {
			t.Fatalf("CLI failed to recover after %q", change)
		}
	}
}

func TestParsePublishedGuestPorts(t *testing.T) {
	atLimit := make([]string, egress.MaxRules)
	for i := range atLimit {
		atLimit[i] = "8080"
	}
	for _, tt := range []struct {
		name   string
		guest  []string
		legacy []string
		want   []uint16
		err    string
	}{
		{name: "none"},
		{name: "guest", guest: []string{"65535", "1", "49983"}, want: []uint16{1, 49983, 65535}},
		{name: "legacy", legacy: []string{"1:65535", "65535:1"}, want: []uint16{1, 65535}},
		{name: "combined duplicates", guest: []string{"49983", "8080", "49983"}, legacy: []string{"25000:8080", "25001:8443", "25002:8443"}, want: []uint16{8080, 8443, 49983}},
		{name: "at limit", guest: atLimit, want: []uint16{8080}},
		{name: "over combined limit", guest: atLimit, legacy: []string{"25000:8080"}, err: "too many published ports"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parsePublishedGuestPorts(tt.guest, tt.legacy)
			if tt.err != "" {
				if err == nil || err.Error() != tt.err {
					t.Fatalf("error = %v, want %q", err, tt.err)
				}
			} else if err != nil || !slices.Equal(got, tt.want) {
				t.Fatalf("ports = %v, error = %v; want %v", got, err, tt.want)
			}
		})
	}
	for _, p := range []string{"", "-1", "0", "65536", "abc", "8080:80"} {
		if _, err := parsePublishedGuestPorts([]string{p}, nil); err == nil {
			t.Errorf("accepted invalid --guest-port %q", p)
		}
	}
	for _, p := range []string{"49983", ":49983", "20000:", "-1:49983", "0:49983", "65536:49983", "host:49983", "20000:-1", "20000:0", "20000:65536", "20000:guest", "20000:49983:80"} {
		if _, err := parsePublishedGuestPorts(nil, []string{p}); err == nil {
			t.Errorf("accepted invalid --host-port %q", p)
		}
	}
}

func TestNamespaceNATScriptPublishesOnlyGuestTCPPorts(t *testing.T) {
	published, err := parsePublishedGuestPorts([]string{"49983", "8080"}, []string{"25000:8080", "25001:443"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := networkConfig()
	inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	request, err := prepareNetwork(cfg, 1, firecracker.NetworkRequest{}, inventory)
	nftRequire(t, err)
	plan, err := compileNetwork(cfg, 1, request, inventory, published)
	nftRequire(t, err)
	host, peer, err := addresses(1)
	nftRequire(t, err)
	nat, err := buildNamespaceNATIR(plan, host, peer, published, nil, nil, request.Policy)
	nftRequire(t, err)
	script := namespacePlanScript(plan, nat)
	var got []string
	for line := range strings.SplitSeq(script, "\n") {
		if strings.Contains(line, "dnat") {
			got = append(got, line)
		}
	}
	var want []string
	for _, p := range []uint16{443, 8080, 49983} {
		want = append(want, fmt.Sprintf(`iifname "uplink" ip daddr %s tcp dport %d dnat ip to %s:%d;`, peer, p, plan.IR.Forward.Guest4, p))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("published DNAT rules = %q, want %q", got, want)
	}
}

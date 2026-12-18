package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/cwj2001/cellglen/internal/egress"
	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "capture-copy" {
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

func TestHostNFTScriptsUseSharedSetAndOnDemandPrerouting(t *testing.T) {
	noLocals := hostUpNFTScript(7, "cgv7", "10.200.0.14", nil)
	if strings.Contains(noLocals, "add chain inet cellglen_vmm vm_7") {
		t.Fatalf("unexpected vm_7 chain when no host storage ports configured:\n%s", noLocals)
	}
	if !strings.Contains(noLocals, "destroy chain inet cellglen_vmm vm_7") ||
		!strings.Contains(noLocals, `add set inet cellglen_vmm vmnat_ifaces { type ifname; }`) ||
		!strings.Contains(noLocals, `add rule inet cellglen_vmm vmnat_slots meta nfproto ipv4 iifname @vmnat_ifaces masquerade`) ||
		!strings.Contains(noLocals, `add element inet cellglen_vmm vmnat_ifaces { "cgv7" }`) {
		t.Fatalf("hostUpNFTScript(no locals) missing expected O(1) NAT rules:\n%s", noLocals)
	}

	withLocals := hostUpNFTScript(7, "cgv7", "10.200.0.14", []uint16{9000})
	if !strings.Contains(withLocals, "add chain inet cellglen_vmm vm_7") ||
		!strings.Contains(withLocals, `add rule inet cellglen_vmm vm_7 iifname "cgv7" ip daddr 10.200.0.14 tcp dport 9000 dnat ip to 127.0.0.1:9000`) {
		t.Fatalf("hostUpNFTScript(with locals) missing vm_7 dnat rule:\n%s", withLocals)
	}

	downScript := hostDownNFTScript(7, "cgv7")
	if !strings.Contains(downScript, `destroy element inet cellglen_vmm vmnat_ifaces { "cgv7" }`) ||
		!strings.Contains(downScript, "destroy chain inet cellglen_vmm vm_7") ||
		!strings.Contains(downScript, "destroy chain inet cellglen_vmm vmnat_7") {
		t.Fatalf("hostDownNFTScript missing cleanup statements:\n%s", downScript)
	}
}

func TestHostNATSetObservationIsolatedPerSlot(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not installed")
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("unshare not installed")
	}
	if os.Getenv("VMM_HELPER_TEST_NFT_USERNS") != "1" {
		probe := exec.Command("unshare", "-Urn", "true")
		probe.Env = append(os.Environ(), "LC_ALL=C")
		if out, err := probe.CombinedOutput(); err != nil {
			msg := string(out)
			if strings.Contains(msg, "Operation not permitted") || (strings.Contains(msg, "uid_map") && strings.Contains(msg, "EPERM")) {
				t.Skipf("unprivileged userns unavailable: %s", out)
			}
			t.Fatalf("userns prerequisite probe failed: %v\n%s", err, out)
		}

		cmd := exec.Command("unshare", "-Urn", os.Args[0], "-test.run=^TestHostNATSetObservationIsolatedPerSlot$")
		cmd.Env = append(os.Environ(), "VMM_HELPER_TEST_NFT_USERNS=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("userns nft test failed: %v\n%s", err, out)
		}
		return
	}

	if err := nft(hostUpNFTScript(1, "cgv1", "10.200.0.2", nil)); err != nil {
		t.Fatalf("slot 1 up: %v", err)
	}
	chain1, err := observeNFT("chain", "inet", "cellglen_vmm", hostNATChainName)
	if err != nil {
		t.Fatalf("observe chain after slot 1: %v", err)
	}
	elem1, err := observeHostNATElement("cgv1")
	if err != nil {
		t.Fatalf("observe cgv1 after slot 1: %v", err)
	}

	// Bring up slot 2 and tear down slot 2; slot 1's observed chain and element MUST stay identical.
	if err := nft(hostUpNFTScript(2, "cgv2", "10.200.0.4", nil)); err != nil {
		t.Fatalf("slot 2 up: %v", err)
	}
	chainAfter2, err := observeNFT("chain", "inet", "cellglen_vmm", hostNATChainName)
	if err != nil || string(chainAfter2) != string(chain1) {
		t.Fatalf("shared chain digest changed on sibling up: err=%v\nbefore=%s\nafter=%s", err, chain1, chainAfter2)
	}
	elem1After2, err := observeHostNATElement("cgv1")
	if err != nil || string(elem1After2) != string(elem1) {
		t.Fatalf("cgv1 element changed on sibling up: err=%v\nbefore=%s\nafter=%s", err, elem1, elem1After2)
	}

	if err := nft(hostDownNFTScript(2, "cgv2")); err != nil {
		t.Fatalf("slot 2 down: %v", err)
	}
	if _, err := observeHostNATElement("cgv2"); err == nil {
		t.Fatal("cgv2 still present after hostDownNFTScript")
	}
	elem1AfterDown2, err := observeHostNATElement("cgv1")
	if err != nil || string(elem1AfterDown2) != string(elem1) {
		t.Fatalf("cgv1 element changed on sibling down: err=%v", err)
	}

	// Retried teardown on slot 1 must succeed idempotently.
	if err := nft(hostDownNFTScript(1, "cgv1")); err != nil {
		t.Fatalf("slot 1 down: %v", err)
	}
	if err := nft(hostDownNFTScript(1, "cgv1")); err != nil {
		t.Fatalf("slot 1 repeated down: %v", err)
	}
	if _, err := observeHostNATElement("cgv1"); err == nil {
		t.Fatal("cgv1 still present after down")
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
	script, err := namespaceNATScript(egress.RulesetPlan{}, "10.200.0.2", "10.200.0.3", published, nil, nil, egress.Captured{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for line := range strings.SplitSeq(script, "\n") {
		if strings.Contains(line, "dnat") {
			got = append(got, line)
		}
	}
	want := []string{
		`iifname "uplink" ip daddr 10.200.0.3 tcp dport 443 dnat ip to 172.30.0.2:443;`,
		`iifname "uplink" ip daddr 10.200.0.3 tcp dport 8080 dnat ip to 172.30.0.2:8080;`,
		`iifname "uplink" ip daddr 10.200.0.3 tcp dport 49983 dnat ip to 172.30.0.2:49983;`,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("published DNAT rules = %q, want %q", got, want)
	}
}

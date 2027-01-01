package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func standbyJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	uffdMust(t, err)
	return string(data)
}

func standbyIPv6(c *firecracker.JailConfig, enabled bool) {
	c.Egress.IPv6.Enabled = enabled
	c.NetworkIPv6 = nil
	if enabled {
		c.NetworkIPv6 = &firecracker.RoutedIPv6{GuestPrefix: netip.MustParsePrefix("2001:db8:100::/48"), UplinkPrefix: netip.MustParsePrefix("2001:db8:200::/112")}
	}
}

func (f *standbyFixture) plan(t *testing.T, selection egress.Selection) firecracker.NetworkPlan {
	t.Helper()
	inv, err := f.h.listHostAddresses()
	uffdMust(t, err)
	p, err := prepareNetwork(f.h.config, f.s.Index, firecracker.NetworkRequest{Request: egress.Request{Native: &selection}}, inv)
	uffdMust(t, err)
	return p
}

// Real slot file, monitor socket, process birth and compiled network. Only
// the privileged kernel operations are replaced, as in the net-up tests.
func networkedStandby(t *testing.T, ipv6 bool) *standbyFixture {
	t.Helper()
	f := newStandbyFixture(t)
	f.vmConfig = `{"network-interfaces":[{"iface_id":"eth0","host_dev_name":"tap0"}]}`
	h, s := f.h, &f.s
	kernel := newFakeSlotNetwork()
	kernel.ns[s.Index] = 19
	h.bootID, h.netOps = "00112233-4455-6677-8899-aabbccddeeff", kernel.ops()
	h.netOps.replaceSlotNS = func(before state, plan egress.RulesetPlan, nat namespaceNATIR, native bool) error {
		stored, err := h.loadSlot(before.Index, nil)
		if err != nil || !stored.NetworkClaiming || stored.NetworkClaimed || stored.ClaimAttempted || stored.ExecutionStarted ||
			stored.StandbyState != firecracker.StandbyPrepared || stored.Receipt != before.Receipt || isAnonymousStandbyPolicy(stored) != nil {
			return errors.Join(errors.New("missing durable anonymous claim fence before replacement"), err)
		}
		if native {
			_, err = lowerNamespaceIRNetlink(plan.IR, nat)
		} else if namespacePlanScript(plan, nat) == "" {
			return errors.New("empty replacement")
		}
		return err
	}
	standbyIPv6(&h.config, ipv6)
	p := f.plan(t, egress.Selection{Mode: egress.Deny})
	inv, err := h.listHostAddresses()
	uffdMust(t, err)
	plan, err := compileNetwork(h.config, s.Index, p, inv, nil)
	uffdMust(t, err)
	s.AirGapped, s.SpawnConfiguration.Vsock, s.Policy = false, nil, &p.Policy
	if ipv6 {
		s.NetworkIPv6 = new(*h.config.NetworkIPv6)
	}
	s.EgressAudit = new(h.config.AuditSettings())
	s.Receipt = firecracker.NetworkReceipt{Version: 1, Generation: 1, Birth: "anonymous", BootID: h.bootID,
		NamespaceDevice: 7, NamespaceInode: 19, CompilerVersion: plan.CompilerVersion, PolicyDigest: p.Policy.Digest}
	s.recordNetworkPlan(plan)
	uffdMust(t, h.issueNetworkReceipt(s, io.Discard, namespaceProjection{}))
	return f
}

func (f *standbyFixture) prepared(t *testing.T) {
	t.Helper()
	f.s.StandbyState = firecracker.StandbyPrepared
	uffdMust(t, f.h.save(f.s))
}

func TestAnonymousStandbyPolicy(t *testing.T) {
	f := networkedStandby(t, true)
	uffdMust(t, isAnonymousStandbyPolicy(f.s))
	if !f.s.Policy.IPv6 || egress.ValidateCaptured(*f.s.Policy) != nil {
		t.Fatal("anonymous deny changed the signed IPv6 ceiling")
	}
	for name, alter := range map[string]func(*state){
		"missing":           func(s *state) { s.Policy = nil },
		"implicit":          func(s *state) { s.Policy.Request.Native = nil },
		"allow":             func(s *state) { s.Policy.Request.Native = &egress.Selection{Mode: egress.Allow} },
		"rules":             func(s *state) { s.Policy.Effective = []egress.Rule{{}} },
		"domains":           func(s *state) { s.Policy.Domains = []egress.DomainRule{{}} },
		"DNS":               func(s *state) { s.Policy.DNS = []egress.Rule{{}} },
		"infrastructure":    func(s *state) { s.Policy.Infrastructure = []egress.Rule{{}} },
		"protected":         func(s *state) { s.Policy.ProtectedAllow = []egress.Rule{{}} },
		"protected domains": func(s *state) { s.Policy.DomainProtectedAllow = []egress.Rule{{}} },
		"broker hosts":      func(s *state) { s.Policy.BrokerHosts = []string{"example.com"} },
		"credential routes": func(s *state) {
			s.Policy.Request.Native = &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"repo"}}
		},
		"TCP":          func(s *state) { s.PublishedTCP = []uint16{443} },
		"ranges":       func(s *state) { s.PublishedTCPRanges = []egress.PortRange{{1, 65535}} },
		"storage":      func(s *state) { s.HostStoragePorts = []uint16{443} },
		"broker ports": func(s *state) { s.CredentialBrokerPorts = []uint16{443} },
		"restore":      func(s *state) { s.Restore = true },
	} {
		s, p := f.s, *f.s.Policy
		s.Policy = &p
		alter(&s)
		if isAnonymousStandbyPolicy(s) == nil {
			t.Errorf("accepted %s on an anonymous network", name)
		}
	}
}

func TestNetworkedStandbyBootRefusesNonAnonymousOrMismatchedDevices(t *testing.T) {
	for name, config := range map[string]string{
		"missing": `{}`, "wrong interface": `{"network-interfaces":[{"iface_id":"eth1","host_dev_name":"tap0"}]}`,
		"wrong tap": `{"network-interfaces":[{"iface_id":"eth0","host_dev_name":"tap1"}]}`,
		"extra NIC": `{"network-interfaces":[{"iface_id":"eth0","host_dev_name":"tap0"},{}]}`,
		"vsock":     `{"network-interfaces":[{"iface_id":"eth0","host_dev_name":"tap0"}],"vsock":{"guest_cid":3}}`,
		"claiming":  "", "claimed": "", "published": "", "drift": "",
	} {
		t.Run(name, func(t *testing.T) {
			f := networkedStandby(t, false)
			switch name {
			case "claiming":
				f.s.NetworkClaiming = true
			case "claimed":
				f.s.NetworkClaimed = true
			case "published":
				f.s.PublishedTCP = []uint16{80}
			case "drift":
				f.s.Receipt.EnforcementDigest = strings.Repeat("a", 64)
			default:
				f.vmConfig = config
			}
			uffdMust(t, f.h.save(f.s))
			f.serve(t, nil)
			if err := f.dispatch(t, "boot", standbyBootArgs(f.s.VMM), ""); err == nil {
				t.Fatal("unsafe standby boot succeeded")
			}
			f.checkDisposition(t, "", false, false)
			if config == "" {
				f.expectCalls(t)
			} else {
				f.expectCalls(t, "PUT /snapshot/load", "PATCH /drives/rootfs", "PATCH /drives/vol0", "PATCH /drives/vol1", "PATCH /drives/ro0", "GET /vm/config")
			}
		})
	}
}

func TestNetworkedStandbyClaimThroughResume(t *testing.T) {
	for _, tc := range []struct {
		backend string
		ipv6    bool
	}{{"cli", false}, {"netlink", true}} {
		t.Run(tc.backend, func(t *testing.T) {
			t.Setenv(nftBackendEnv, tc.backend)
			f := networkedStandby(t, tc.ipv6)
			f.serve(t, nil)
			uffdMust(t, f.dispatch(t, "boot", standbyBootArgs(f.s.VMM), ""))
			boot := f.expectCalls(t, "PUT /snapshot/load", "PATCH /drives/rootfs", "PATCH /drives/vol0", "PATCH /drives/vol1", "PATCH /drives/ro0", "GET /vm/config")
			assertMonitorJSON(t, boot[0].body, `{"mem_backend":{"backend_path":"/restore/snapshot.mem","backend_type":"File"},"network_overrides":[{"host_dev_name":"tap0","iface_id":"eth0"}],"resume_vm":false,"snapshot_path":"/restore/snapshot.state","track_dirty_pages":true}`)
			anon := f.checkDisposition(t, firecracker.StandbyPrepared, false, true)
			f.checkSockets(t, false)
			// All grants, limits and audit settings must be resolved at claim, not fill.
			c := &f.h.config
			c.Egress.Mode = egress.Allowlist
			c.Egress.Rules = []egress.Rule{endpointRule("198.51.101.11", 443)}
			c.Egress.Domains = []egress.DomainRule{{Domain: "api.example.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}}
			c.Egress.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
			c.EgressAudit = &firecracker.EgressAuditConfig{Group: 57, DeniedEventsPerSecond: 84}
			c.MaxDomainSetElements = 513
			c.NetworkConnLimit = &egress.ConnLimit{MaxConcurrentConns: 32}
			plan := f.plan(t, egress.Selection{Mode: egress.Allowlist, Rules: c.Egress.Rules, Domains: c.Egress.Domains})
			plan.PublishedTCP, plan.PublishedTCPRanges = []uint16{1, 49983, 65535}, []egress.PortRange{{8080, 8090}}
			plan.RequestedConnLimit = &egress.ConnLimit{MaxConcurrentConns: 64, NewConnsPerSecond: 7}
			var claim firecracker.ClaimConfiguration
			wantNIC := `{"iface_id":"eth0","rx_rate_limiter":` + resetLimiter + `,"tx_rate_limiter":` + resetLimiter + `}`
			if tc.ipv6 {
				c.NetworkRateLimit = &firecracker.NetworkRateLimitConfig{RX: &firecracker.TokenBucketLimit{BytesPerSec: 10 << 20}, TX: &firecracker.TokenBucketLimit{OpsPerSec: 150}}
				claim.NetworkRateLimit = &firecracker.NetworkRateLimitConfig{RX: &firecracker.TokenBucketLimit{BytesPerSec: 5 << 20}, TX: &firecracker.TokenBucketLimit{OpsPerSec: 200}}
				wantNIC = `{"iface_id":"eth0","rx_rate_limiter":{"bandwidth":{"refill_time":100,"size":524288},"ops":{"refill_time":0,"size":0}},"tx_rate_limiter":{"bandwidth":{"refill_time":0,"size":0},"ops":{"refill_time":100,"size":15}}}`
			}
			driver := f.driver(t, f.daemon(t))
			result, err := driver.ClaimStandbyNetwork(t.Context(), anon.ID, anon.Index, anon.VMM, plan)
			uffdMust(t, err)
			claimed := f.checkDisposition(t, firecracker.StandbyPrepared, false, true)
			f.expectCalls(t)
			f.checkSockets(t, false)
			r := result.Receipt
			if r.Validate() != nil || r != claimed.Receipt || r.Birth == anon.Receipt.Birth || r.Generation != 1 || r.EgressGeneration != 0 ||
				r.BootID != anon.Receipt.BootID || r.NamespaceDevice != anon.Receipt.NamespaceDevice || r.NamespaceInode != anon.Receipt.NamespaceInode ||
				r.PolicyDigest != plan.Policy.Digest || r.PlanDigest == anon.Receipt.PlanDigest || result.Guest.Validate(anon.Index, plan.Policy) != nil ||
				!claimed.NetworkClaimed || claimed.NetworkClaiming || claimed.ClaimAttempted || claimed.EnforcementDigestFormat != tc.backend ||
				!slices.Equal(claimed.PublishedTCP, plan.PublishedTCP) || !slices.Equal(claimed.PublishedTCPRanges, plan.PublishedTCPRanges) ||
				!reflect.DeepEqual(claimed.EgressAudit, c.EgressAudit) || !reflect.DeepEqual(claimed.RequestedConnLimit, plan.RequestedConnLimit) ||
				!reflect.DeepEqual(claimed.ConnLimit, &egress.ConnLimit{MaxConcurrentConns: 32, NewConnsPerSecond: 7, NewConnsBurst: 32}) || claimed.MaxDomainSetElements != 513 {
				t.Fatalf("incorrect committed network: %+v result=%+v", claimed, result)
			}
			if _, err := driver.ClaimStandbyNetwork(t.Context(), anon.ID, anon.Index, anon.VMM, plan); err == nil || firecracker.ClaimRejected(err) {
				t.Fatalf("repeat net-claim: %v", err)
			}
			claim.ExpectedReceipt = &r
			uffdMust(t, driver.ClaimStandby(t.Context(), anon.ID, anon.Index, anon.VMM, claim))
			calls := f.expectCalls(t, "PATCH /drives/rootfs", "PATCH /drives/vol0", "PATCH /drives/vol1", "PATCH /drives/ro0", "PATCH /network-interfaces/eth0", "PATCH /vm")
			assertMonitorJSON(t, calls[4].body, wantNIC)
			for _, call := range calls {
				before := call.before
				if before.Receipt != r || !before.NetworkClaimed || !before.ClaimAttempted || before.ExecutionStarted || (before.StandbyState == firecracker.StandbyClaiming) != (call.request == "PATCH /vm") {
					t.Fatalf("%s crossed the durable resume boundary: %+v", call.request, before)
				}
			}
			s := f.checkDisposition(t, "", true, true)
			if s.ClaimAttempted || s.NetworkClaimed || s.NetworkClaiming || s.Receipt != r || !reflect.DeepEqual(s.SpawnConfiguration.NetworkRateLimit, claim.NetworkRateLimit) {
				t.Fatalf("incorrect execution record: %+v", s)
			}
		})
	}
}

func TestNetClaimRejectsDriftOnlyAfterProvingPrivateMonitor(t *testing.T) {
	for _, failure := range []string{"namespace", "digest", "receipt", "binary", "anonymous", "geometry", "enable IPv6", "disable IPv6", "guest prefix", "uplink prefix", "unrecorded prefixes", "unconfigured prefixes", "replacement", "socket and drift"} {
		t.Run(failure, func(t *testing.T) {
			ipv6Drift := strings.HasSuffix(failure, "IPv6") || strings.Contains(failure, "prefix")
			f := networkedStandby(t, ipv6Drift && failure != "enable IPv6" || failure == "socket and drift")
			f.serve(t, nil)
			switch failure {
			case "namespace":
				f.s.Receipt.NamespaceInode++
			case "digest":
				f.s.Receipt.EnforcementDigest = strings.Repeat("a", 64)
			case "receipt":
				f.s.Receipt.PlanDigest = "invalid"
			case "binary":
				f.s.BinaryStamp.Size++
			case "anonymous":
				f.s.PublishedTCP = []uint16{443}
			case "geometry":
				f.s.SpawnConfiguration.SharedFSSock = "/shared.sock"
			case "enable IPv6", "disable IPv6":
				standbyIPv6(&f.h.config, !f.s.Policy.IPv6)
			case "guest prefix":
				f.h.config.NetworkIPv6.GuestPrefix = netip.MustParsePrefix("2001:db8:300::/48")
			case "uplink prefix":
				f.h.config.NetworkIPv6.UplinkPrefix = netip.MustParsePrefix("2001:db8:400::/112")
			case "unrecorded prefixes":
				f.s.NetworkIPv6 = nil
			case "unconfigured prefixes":
				f.h.config.NetworkIPv6 = nil
			case "replacement":
				f.h.netOps.replaceSlotNS = func(state, egress.RulesetPlan, namespaceNATIR, bool) error { return unix.EIO }
			case "socket and drift":
				f.h.config.NetworkIPv6.GuestPrefix = netip.MustParsePrefix("2001:db8:300::/48")
				uffdMust(t, os.Chmod(f.api, 0660))
				f.h.netOps.computeDigest = func(state, bool) (string, error) {
					t.Error("inspected network before socket proof")
					return "", unix.EIO
				}
			}
			if failure != "replacement" {
				f.h.netOps.replaceSlotNS = func(state, egress.RulesetPlan, namespaceNATIR, bool) error {
					t.Fatal("drift reached network replacement")
					return nil
				}
			}
			f.prepared(t)
			p := firecracker.NetworkPlan{Policy: *f.s.Policy}
			if failure == "guest prefix" || failure == "uplink prefix" || strings.HasSuffix(failure, "IPv6") {
				// A freshly admitted request cannot make a stale installation safe.
				p = f.plan(t, egress.Selection{Mode: egress.Deny})
			}
			err := f.dispatch(t, "net-claim", standbyClaimArgs(f.s.VMM), standbyJSON(t, p))
			private := failure != "socket and drift"
			if err == nil || (rejectionOutput("net-claim", err) == firecracker.ClaimRejectionProof) != private {
				t.Fatalf("incorrect rejection proof: %v", err)
			}
			if ipv6Drift && !errors.Is(err, errBootPolicyChanged) {
				t.Fatalf("IPv6 drift treated as tenant refusal: %v", err)
			}
			s := f.checkDisposition(t, firecracker.StandbyPrepared, false, !private)
			if s.NetworkClaimed || s.NetworkClaiming != (failure == "replacement") || s.Receipt != f.s.Receipt {
				t.Fatalf("unexpected mutation after drift: %+v", s)
			}
			f.expectCalls(t)
		})
	}
}

func TestNetUpRecordsInstalledIPv6Prefixes(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	standbyIPv6(&h.config, true)
	want := *h.config.NetworkIPv6
	digest := h.netOps.computeDigest
	h.netOps.computeDigest = func(s state, native bool) (string, error) {
		if s.NetworkIPv6 == nil || *s.NetworkIPv6 != want || s.NetworkIPv6 == h.config.NetworkIPv6 {
			t.Fatalf("net-up did not snapshot independent prefixes: %v", s.NetworkIPv6)
		}
		return digest(s, native)
	}
	const slot = 2
	inventory, err := h.listHostAddresses()
	uffdMust(t, err)
	plan, err := prepareNetwork(h.config, slot, firecracker.NetworkRequest{}, inventory)
	uffdMust(t, err)
	input := standbyJSON(t, plan)
	uffdMust(t, h.dispatchVerb(t.Context(), h.gid, "net-up", []string{"--id", "vm", "--slot", "2"},
		func() ([]byte, error) { return []byte(input), nil }, io.Discard))
	h.config.NetworkIPv6.UplinkPrefix = netip.MustParsePrefix("2001:db8:400::/112")
	s, err := h.loadSlot(slot, nil)
	uffdMust(t, err)
	if s.NetworkIPv6 == nil || *s.NetworkIPv6 != want {
		t.Fatalf("slot lost installed IPv6 prefixes after policy rotation: %v, want %v", s.NetworkIPv6, want)
	}
}

func TestSpawnStandbySlotRequiresFullNetworkTeardown(t *testing.T) {
	for _, flag := range []struct {
		name string
		set  func(*state)
	}{
		{"prepared", func(s *state) { s.StandbyState = firecracker.StandbyPrepared }},
		{"consuming", func(s *state) { s.StandbyState = firecracker.StandbyClaiming }},
		{"network replacement", func(s *state) { s.NetworkClaiming = true }},
		{"network published", func(s *state) { s.NetworkClaimed = true }},
		{"drive patch", func(s *state) { s.ClaimAttempted = true }},
	} {
		t.Run(flag.name, func(t *testing.T) {
			f := networkedStandby(t, false)
			h := f.h
			args := standbyClaimArgs(f.s.VMM)[:4]
			configuration := standbyJSON(t, f.s.SpawnConfiguration)
			plan := standbyJSON(t, firecracker.NetworkPlan{Policy: *f.s.Policy})
			flag.set(&f.s)
			uffdMust(t, h.save(f.s))
			uffdMust(t, f.dispatch(t, "kill", args, ""))

			refuse := func() {
				t.Helper()
				err := f.dispatch(t, "spawn", args, configuration)
				if err == nil || err.Error() != "standby slot requires net-down before spawn" {
					t.Fatalf("standby custody did not fence spawn: %v", err)
				}
			}
			refuse()
			uffdMust(t, f.dispatch(t, "clean", args, ""))
			if _, err := os.Stat(filepath.Join(h.vms.Name(), f.s.ID)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("clean did not remove the jail: %v", err)
			}
			refuse()
			uffdMust(t, f.dispatch(t, "net-down", args, ""))
			uffdMust(t, f.dispatch(t, "net-up", args, plan))
			// The fresh reservation must reach ordinary network inspection
			// instead of inheriting the retired standby's spawn fence.
			h.netOps.computeDigest = func(state, bool) (string, error) { return "", unix.EIO }
			if err := f.dispatch(t, "spawn", args, configuration); !errors.Is(err, unix.EIO) {
				t.Fatalf("replacement reservation could not reach spawn inspection: %v", err)
			}
		})
	}
}

func TestNetworkedStandbyUsesCurrentStandalonePolicy(t *testing.T) {
	if os.Geteuid() != 0 && !privateTestNetNS(t) {
		return
	}
	t.Setenv(nftBackendEnv, "")
	f := networkedStandby(t, true)
	h := f.h
	cfg := h.config
	cfg.NFTBackend = "netlink"
	h.config.NFTBackend = "cli"
	h.config.NetworkIPv6 = new(*cfg.NetworkIPv6)
	h.config.NetworkIPv6.GuestPrefix = netip.MustParsePrefix("2001:db8:300::/48")
	stale := *h.config.NetworkIPv6
	h.policyHeld = false
	previous := jailConfigPath
	t.Cleanup(func() { jailConfigPath = previous })
	jailConfigPath = filepath.Join(t.TempDir(), "policy.json")
	atomicWriteFile(t, jailConfigPath, []byte(standbyJSON(t, cfg)))

	f.serve(t, func(call standbyCall) int {
		if call.request == "PATCH /vm" {
			// Stop at the monitor boundary; a test user namespace may not
			// map the node UID that would own the socket after resume.
			return http.StatusBadRequest
		}
		return 0
	})
	args := standbyClaimArgs(f.s.VMM)
	uffdMust(t, f.dispatch(t, "boot", standbyBootArgs(f.s.VMM), ""))
	f.expectCalls(t, "PUT /snapshot/load", "PATCH /drives/rootfs", "PATCH /drives/vol0", "PATCH /drives/vol1", "PATCH /drives/ro0", "GET /vm/config")
	replace := h.netOps.replaceSlotNS
	h.netOps.replaceSlotNS = func(s state, p egress.RulesetPlan, nat namespaceNATIR, native bool) error {
		if !native {
			t.Fatal("replacement used stale NFT backend")
		}
		return replace(s, p, nat, native)
	}
	input := standbyJSON(t, firecracker.NetworkPlan{Policy: *f.s.Policy})
	var out bytes.Buffer
	uffdMust(t, h.dispatchVerb(t.Context(), h.gid, "net-claim", args, func() ([]byte, error) { return []byte(input), nil }, &out))
	var result firecracker.NetworkResult
	uffdMust(t, json.Unmarshal(out.Bytes(), &result))
	want := firecracker.GuestIPv6{Address: netip.MustParsePrefix("2001:db8:100:2::2/64"), Gateway: netip.MustParseAddr("2001:db8:100:2::1")}
	if result.Guest.IPv6 == nil || *result.Guest.IPv6 != want {
		t.Fatalf("claim published stale guest IPv6: %v, want %v", result.Guest.IPv6, want)
	}
	s := f.checkDisposition(t, firecracker.StandbyPrepared, false, true)
	if s.EnforcementDigestFormat != digestFormatNetlink {
		t.Fatalf("claim issued receipt with stale backend: %q", s.EnforcementDigestFormat)
	}
	claim := firecracker.ClaimConfiguration{ExpectedReceipt: &result.Receipt}
	if err := f.dispatch(t, "claim-resume", args, standbyJSON(t, claim)); err == nil || rejectionOutput("claim-resume", err) != "" {
		t.Fatalf("resume did not reach the monitor's non-replayable failure: %v", err)
	}
	f.expectCalls(t, "PATCH /drives/rootfs", "PATCH /drives/vol0", "PATCH /drives/vol1", "PATCH /drives/ro0", "PATCH /network-interfaces/eth0", "PATCH /vm")
	f.checkDisposition(t, firecracker.StandbyClaiming, false, false)
	if h.config.NFTBackend != "cli" || *h.config.NetworkIPv6 != stale {
		t.Fatal("standalone policy evaluation mutated the shared authority config")
	}
}

func TestNetClaimRefusalsLeavePausedBirthForRetirement(t *testing.T) {
	f := networkedStandby(t, false)
	f.prepared(t)
	f.serve(t, nil)
	f.h.netOps.replaceSlotNS = func(state, egress.RulesetPlan, namespaceNATIR, bool) error {
		t.Fatal("invalid request reached replacement")
		return nil
	}
	args := standbyClaimArgs(f.s.VMM)
	refuse := func(verb string, args []string, input string) {
		t.Helper()
		err := f.dispatch(t, verb, args, input)
		if err == nil || rejectionOutput(verb, err) != "" {
			t.Fatalf("%s authorized or replayable: %v", verb, err)
		}
	}
	valid := firecracker.NetworkPlan{Policy: *f.s.Policy}
	data := standbyJSON(t, valid)
	for i := 0; i < len(args); i += 2 {
		refuse("net-claim", slices.Delete(slices.Clone(args), i, i+2), data)
	}
	stale := f.s.VMM
	stale.StartTicks++
	refuse("net-claim", standbyClaimArgs(stale), data)
	refuse("net-update", args[:4], data)
	refuse("claim-resume", args, standbyJSON(t, firecracker.ClaimConfiguration{ExpectedReceipt: &f.s.Receipt}))
	refuse("net-claim", args, strings.TrimSuffix(data, "}")+`,"publishedTCP":[65536]}`)
	for _, invalid := range []firecracker.NetworkPlan{
		{Policy: valid.Policy, Restore: true}, {Policy: valid.Policy, HostStoragePorts: []uint16{443}},
		{Policy: valid.Policy, CredentialBrokerPorts: []uint16{443}}, {Policy: valid.Policy, PublishedTCP: []uint16{0}},
		{Policy: valid.Policy, PublishedTCP: slices.Repeat([]uint16{443}, egress.MaxRules+1)},
		{Policy: valid.Policy, PublishedTCPRanges: []egress.PortRange{{443, 80}}},
	} {
		refuse("net-claim", args, standbyJSON(t, invalid))
	}
	f.h.config.Egress.Mode = egress.Allow
	allow := f.plan(t, egress.Selection{Mode: egress.Allow})
	f.h.config.Egress.Mode = egress.Deny
	refuse("net-claim", args, standbyJSON(t, allow))
	f.h.config.Egress.CredentialRoutes = []string{"github"}
	broker := f.plan(t, egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"github"}})
	refuse("net-claim", args, standbyJSON(t, broker))
	s := f.checkDisposition(t, firecracker.StandbyPrepared, false, true)
	if s.NetworkClaiming || s.NetworkClaimed || s.ClaimAttempted || s.Receipt != f.s.Receipt {
		t.Fatalf("tenant refusal consumed a claim: %+v", s)
	}
	f.expectCalls(t)
}

func TestNetClaimPublicationFences(t *testing.T) {
	for _, failure := range []string{"intent save", "after replacement", "response lost"} {
		t.Run(failure, func(t *testing.T) {
			f := networkedStandby(t, false)
			f.prepared(t)
			f.serve(t, nil)
			h := f.h
			h.digestCache = map[int]verifiedDigestEntry{f.s.Index: {birth: f.s.Receipt.Birth}}
			if failure == "intent save" {
				uffdMust(t, os.Mkdir(filepath.Join(h.slots.Name(), "2.json.tmp"), 0700))
			}
			replacements := 0
			replace := h.netOps.replaceSlotNS
			h.netOps.replaceSlotNS = func(s state, p egress.RulesetPlan, nat namespaceNATIR, native bool) error {
				replacements++
				if _, ok := h.digestCache[s.Index]; ok {
					t.Fatal("stale digest cached during replacement")
				}
				if failure == "after replacement" {
					h.netOps.computeDigest = func(state, bool) (string, error) { return "", unix.EIO }
				}
				return replace(s, p, nat, native)
			}
			plan := firecracker.NetworkPlan{Policy: *f.s.Policy, PublishedTCP: []uint16{49983}}
			input := standbyJSON(t, plan)
			args := standbyClaimArgs(f.s.VMM)
			reader, out := io.Pipe()
			uffdMust(t, reader.Close())
			defer out.Close()
			err := h.dispatchVerb(t.Context(), h.gid, "net-claim", args, func() ([]byte, error) { return []byte(input), nil }, out)
			if err == nil || rejectionOutput("net-claim", err) != "" {
				t.Fatalf("publication error yielded a replay proof: %v", err)
			}
			s := f.checkDisposition(t, firecracker.StandbyPrepared, false, true)
			if failure == "intent save" {
				if replacements != 0 || s.NetworkClaiming || s.NetworkClaimed {
					t.Fatalf("failed intent touched nftables: %+v", s)
				}
				return
			}
			committed := failure == "response lost"
			if s.NetworkClaimed != committed || s.NetworkClaiming == committed || (s.Receipt.Birth != f.s.Receipt.Birth) != committed {
				t.Fatalf("wrong transaction boundary: %+v", s)
			}
			if err := f.dispatch(t, "net-claim", args, input); err == nil || replacements != 1 {
				t.Fatalf("claim replayed after lost publication: %v", err)
			}
			if !committed {
				if err := f.dispatch(t, "claim-resume", args, standbyJSON(t, firecracker.ClaimConfiguration{ExpectedReceipt: &s.Receipt})); err == nil || rejectionOutput("claim-resume", err) != "" {
					t.Fatalf("interrupted replacement authorized resume: %v", err)
				}
			}
			f.checkDisposition(t, firecracker.StandbyPrepared, false, true)
			f.expectCalls(t)
		})
	}
}

func TestNetworkClaimResumeProofs(t *testing.T) {
	for _, failure := range []string{"missing receipt", "other receipt", "drift", "nonprivate and drift", "ceiling", "eth0", "resume"} {
		t.Run(failure, func(t *testing.T) {
			f := networkedStandby(t, false)
			f.prepared(t)
			f.serve(t, func(c standbyCall) int {
				if failure == "eth0" && c.request == "PATCH /network-interfaces/eth0" || failure == "resume" && c.request == "PATCH /vm" {
					return http.StatusBadRequest
				}
				return 0
			})
			args := standbyClaimArgs(f.s.VMM)
			uffdMust(t, f.dispatch(t, "net-claim", args, standbyJSON(t, firecracker.NetworkPlan{Policy: *f.s.Policy})))
			s := f.checkDisposition(t, firecracker.StandbyPrepared, false, true)
			claim := firecracker.ClaimConfiguration{ExpectedReceipt: &s.Receipt}
			switch failure {
			case "missing receipt":
				claim.ExpectedReceipt = nil
			case "other receipt":
				claim.ExpectedReceipt = &f.s.Receipt
			case "drift":
				f.h.netOps.computeDigest = func(state, bool) (string, error) { return strings.Repeat("a", 64), nil }
			case "nonprivate and drift":
				uffdMust(t, os.Chmod(f.api, 0660))
				f.h.netOps.computeDigest = func(state, bool) (string, error) { t.Error("inspected before socket proof"); return "", unix.EIO }
			case "ceiling":
				f.h.config.Egress.Mode = egress.Allow
			}
			err := f.dispatch(t, "claim-resume", args, standbyJSON(t, claim))
			proof := failure != "missing receipt" && failure != "nonprivate and drift" && failure != "resume"
			if err == nil || (rejectionOutput("claim-resume", err) == firecracker.ClaimRejectionProof) != proof {
				t.Fatalf("unexpected resume proof: %v", err)
			}
			var calls []string
			if failure == "eth0" || failure == "resume" {
				calls = []string{"PATCH /drives/rootfs", "PATCH /drives/vol0", "PATCH /drives/vol1", "PATCH /drives/ro0", "PATCH /network-interfaces/eth0"}
			}
			if failure == "resume" {
				s.StandbyState = firecracker.StandbyClaiming
				calls = append(calls, "PATCH /vm")
			}
			stored := f.checkDisposition(t, s.StandbyState, false, failure == "missing receipt")
			if !stored.NetworkClaimed || stored.ClaimAttempted != (len(calls) != 0) {
				t.Fatalf("lost claim fence: %+v", stored)
			}
			f.expectCalls(t, calls...)
		})
	}
}

func TestAirGappedStandbyRefusesNetworkClaims(t *testing.T) {
	f := newStandbyFixture(t)
	f.prepared(t)
	f.serve(t, nil)
	args := standbyClaimArgs(f.s.VMM)
	if err := f.dispatch(t, "net-claim", args, ""); err == nil || rejectionOutput("net-claim", err) != "" {
		t.Fatalf("air-gapped net-claim: %v", err)
	}
	network := networkedStandby(t, false)
	for _, claim := range []firecracker.ClaimConfiguration{
		{NetworkRateLimit: &firecracker.NetworkRateLimitConfig{TX: &firecracker.TokenBucketLimit{OpsPerSec: 120}}},
		{ExpectedReceipt: &network.s.Receipt},
	} {
		if err := f.dispatch(t, "claim-resume", args, standbyJSON(t, claim)); err == nil || rejectionOutput("claim-resume", err) != "" {
			t.Fatalf("air-gapped network override: %v", err)
		}
	}
	f.checkDisposition(t, firecracker.StandbyPrepared, false, true)
	f.expectCalls(t)
}

func TestReplaceNamespacePlan(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "transaction")
	t.Setenv("PATH", dir)
	t.Setenv("TRANSACTION", path)
	uffdMust(t, os.WriteFile(filepath.Join(dir, "nft"), []byte("#!/bin/sh\n[ \"$*\" = '-f -' ] || exit 1\n/bin/cat >> \"$TRANSACTION\"\n"), 0700))
	scenario, _ := domainNFTScenario(t, 1)
	for _, native := range []bool{false, true} {
		if err := ReplaceNamespacePlan(egress.RulesetPlan{}, namespaceNATIR{}, native); err == nil {
			t.Fatal("empty replacement succeeded")
		}
		if err := ReplaceNamespacePlan(scenario.plan, namespaceNATIR{Prerouting: []namespaceDNATRuleIR{{}}}, native); err == nil {
			t.Fatal("invalid DNAT reached installer")
		}
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid plan dispatched a delete-only transaction: %v", err)
	}
	uffdMust(t, ReplaceNamespacePlan(scenario.plan, scenario.nat, false))
	got, err := os.ReadFile(path)
	uffdMust(t, err)
	want := "delete table inet cellglen_vmm\ndelete table inet cellglen_egress\ndelete table arp cellglen_egress\n" + scenario.script()
	if !bytes.Equal(got, []byte(want)) {
		t.Fatalf("unexpected replacement transaction: %s", got)
	}
}

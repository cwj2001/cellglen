package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressdns"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/net/dns/dnsmessage"
)

func domainUpdateSlot(t *testing.T, h *authority) (*queryTestHarness, firecracker.NetworkPlan, domainQueryDeps) {
	t.Helper()
	q := newQueryTestHarness(t)
	h.config.Egress = q.cfg.Egress
	inventory, err := h.listHostAddresses()
	nftRequire(t, err)
	plan, err := prepareNetwork(h.config, 1, firecracker.NetworkRequest{Request: egress.Request{Internet: new(true)}}, inventory)
	nftRequire(t, err)
	plan.PublishedTCP = []uint16{49983}
	nftRequire(t, upSlot(h, q.slotState.ID, plan, io.Discard))
	s, err := h.load(1)
	nftRequire(t, err)
	s.VMM = q.slotState.VMM
	nftRequire(t, h.save(s))
	deps := q.deps()
	deps.loadRecord, deps.inspectNet, deps.leaseDeps.saveState = h.recordFor, h.inspectDomainSetCapacity, h.save
	deps.jailConfig = func() firecracker.JailConfig { return h.config }
	return q, plan, deps
}

func TestPublishedPortsRetainDomainFilterAndRefresh(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	h.config.MaxDomainSetElements = 1024
	q, plan, deps := domainUpdateSlot(t, h)
	h.config.MaxDomainSetElements = 513
	load := func() state {
		t.Helper()
		s, err := h.load(1)
		nftRequire(t, err)
		return s
	}
	query := func(r firecracker.NetworkReceipt) error {
		wire, err := json.Marshal(firecracker.DomainDNSRequest{Version: 1, Receipt: r, ExecutionCutoff: q.now.Add(time.Minute),
			Query: makeGuestQuery(t, 42, "api.example.com", dnsmessage.TypeA)})
		nftRequire(t, err)
		req, err := firecracker.DecodeDomainDNSRequest(wire)
		nftRequire(t, err)
		resp, err := runDomainDNSQuery(t.Context(), q.slotState.ID, 1, req, deps.fixedAuthority)
		if err == nil && (resp.RCode != 0 || !resp.LeaseExpiresAt.After(q.now)) {
			t.Fatal("unconfirmed DNS refresh")
		}
		return err
	}
	nftRequire(t, query(load().Receipt))
	before := load()
	if before.DomainLeases == nil || len(before.DomainLeases.Committed) != 1 {
		t.Fatal("missing initial lease")
	}
	var update namespaceUpdate
	h.netOps.updateSlotNS = func(_ int, u namespaceUpdate) error { update = u; return nil }
	publish := func(port uint16) {
		t.Helper()
		plan.PublishedTCPRanges = []egress.PortRange{{port, port + 10}}
		var result bytes.Buffer
		nftRequire(t, h.dispatchVerb(t.Context(), h.gid, "net-update", []string{"--id", before.ID, "--slot", "1"},
			func() ([]byte, error) { return json.Marshal(plan) }, &result))
		var r firecracker.NetworkResult
		nftRequire(t, json.Unmarshal(result.Bytes(), &r))
		if r.Receipt != load().Receipt || r.Receipt.FilterGeneration() != before.Receipt.Generation {
			t.Fatal("receipt and installed filter epoch diverged")
		}
	}
	publish(8000)
	after := load()
	if after.Receipt.Generation != 2 || after.Receipt.PlanDigest == before.Receipt.PlanDigest ||
		after.MaxDomainSetElements != 1024 || update.plan.DomainSets[0].MaxSize != 1024 ||
		!reflect.DeepEqual(after.DomainLeases, before.DomainLeases) || !slices.Equal(after.PublishedTCPRanges, plan.PublishedTCPRanges) {
		t.Fatal("publication dropped leases, did not change ports or failed to advance the receipt")
	}
	script := update.script()
	if strings.Contains(script, "table inet cellglen_egress\n") || strings.Contains(script, "chain guest") ||
		!strings.Contains(script, "flush chain inet cellglen_egress forward") || !strings.Contains(script, "8000-8010") ||
		!strings.Contains(script, "ct mark & 0xffff0000 == 0x00010000 ct state established accept") ||
		!strings.Contains(script, "dnat ip to") {
		t.Fatalf("CLI update revoked existing outbound flows or missed ingress: %s", script)
	}
	spec, err := update.lower()
	nftRequire(t, err)
	if len(spec.tables) != 1 || spec.tables[0].Name != vmmTableName || spec.flush == nil ||
		spec.flush.Table.Name != egressdns.NFTTableName || spec.flush.Name != "forward" || len(spec.counters) != 0 {
		t.Fatal("native batch would replace the egress table or leave stale forward rules")
	}
	for _, set := range spec.sets {
		if !set.set.Anonymous {
			t.Fatalf("native publication touches named set %q", set.set.Name)
		}
	}
	requireNFTInspection(t, h, after)
	audit, err := h.handleAuditRules(after.ID, 1)
	nftRequire(t, err)
	if audit.Receipt != after.Receipt || !slices.Equal(audit.Rules, update.plan.Rules) {
		t.Fatal("audit did not bind the new receipt to the original rules")
	}
	if err := query(before.Receipt); err == nil || err.Error() != "DNS receipt superseded by port publication" {
		t.Fatalf("stale DNS request must be refused without an integrity fence: %v", err)
	}
	// The query already proved the exact receipt under lock before its
	// upstream exchange. Another publication must not fence the live VM.
	q.now = q.now.Add(time.Second)
	q.onUpstream = func(query []byte) ([]byte, error) {
		publish(9000)
		return makeUpstreamAReply(query, [4]byte{198, 51, 100, 77}, 60), nil
	}
	nftRequire(t, query(after.Receipt))
	refreshed := load()
	if refreshed.Receipt.Generation != 3 || len(refreshed.DomainLeases.Committed) != 1 ||
		!refreshed.DomainLeases.Committed[0].ExpiresAt.After(before.DomainLeases.Committed[0].ExpiresAt) {
		t.Fatal("DNS refresh overwrote the publication or lost the lease")
	}
	requireNFTInspection(t, h, refreshed)

	inv, err := h.listHostAddresses()
	nftRequire(t, err)
	deny, err := prepareNetwork(h.config, 1, firecracker.NetworkRequest{Request: egress.Request{Internet: new(false)}}, inv)
	nftRequire(t, err)
	nftRequire(t, h.updateNet(before.ID, 1, deny, io.Discard))
	revoked := load()
	spec, err = update.lower()
	nftRequire(t, err)
	if revoked.DomainLeases != nil || revoked.MaxDomainSetElements != 0 || revoked.Receipt.PolicyDigest == before.Receipt.PolicyDigest ||
		revoked.Receipt.FilterGeneration() != 4 || spec.flush != nil || len(spec.tables) != 3 ||
		!strings.Contains(update.script(), "flush table inet cellglen_egress") ||
		!slices.Equal(revoked.PublishedTCPRanges, refreshed.PublishedTCPRanges) {
		t.Fatal("real policy change did not revoke the old filter and leases while retaining ingress")
	}
	requireNFTInspection(t, h, revoked)
}

func TestNetworkUpdateConnLimitRotation(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	input := slotPlan(t, h)
	nftRequire(t, upSlot(h, "tenant", input, io.Discard))
	var last namespaceUpdate
	h.netOps.updateSlotNS = func(_ int, u namespaceUpdate) error {
		last = u
		_, err := u.lower()
		return err
	}
	declared := &egress.ConnLimit{NewConnsPerSecond: 50}
	resolved := &egress.ConnLimit{NewConnsPerSecond: 50, NewConnsBurst: 100}
	count := &egress.ConnLimit{MaxConcurrentConns: 256}
	for _, tc := range []struct {
		name       string
		current    *egress.ConnLimit
		publish    []uint16
		want       *egress.ConnLimit
		generation uint32
	}{
		{"publish-legacy", declared, []uint16{8080}, nil, 1},
		{"enable", declared, nil, resolved, 3},
		{"equivalent-explicit", resolved, nil, resolved, 3},
		{"equivalent-default", declared, nil, resolved, 3},
		{"publish-limited", nil, []uint16{9090}, resolved, 3},
		{"change", count, nil, count, 7},
		{"disable", nil, nil, nil, 8},
	} {
		h.config.NetworkConnLimit = tc.current
		input.PublishedTCP = tc.publish
		nftRequire(t, h.updateNet("tenant", 1, input, io.Discard))
		s, err := h.load(1)
		nftRequire(t, err)
		if s.Receipt.FilterGeneration() != tc.generation || !reflect.DeepEqual(s.ConnLimit, tc.want) ||
			!reflect.DeepEqual(last.plan.ConnLimit, tc.want) {
			t.Fatalf("%s: filter %d, slot=%+v, plan=%+v; want filter %d, limit %+v",
				tc.name, s.Receipt.FilterGeneration(), s.ConnLimit, last.plan.ConnLimit, tc.generation, tc.want)
		}
		rotate := s.Receipt.Generation == tc.generation
		if last.publicationOnly == rotate || strings.Contains(last.script(), "chain guest {") != rotate {
			t.Fatalf("%s: guest chain replacement disagrees with filter generation", tc.name)
		}
		requireNFTInspection(t, h, s)
	}
}

func TestNetworkUpdateBrokerPortsRotateFilter(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	h.config.Egress = brokerTestJailConfig().Egress
	inv, err := h.listHostAddresses()
	nftRequire(t, err)
	plan, err := prepareNetwork(h.config, 1, firecracker.NetworkRequest{Request: egress.Request{Native: &egress.Selection{
		Mode: egress.Deny, CredentialRoutes: []string{"github"},
	}}}, inv)
	nftRequire(t, err)
	plan.CredentialBrokerPorts = []uint16{443, 19443}
	nftRequire(t, upSlot(h, "tenant", plan, io.Discard))
	var last namespaceUpdate
	h.netOps.updateSlotNS = func(_ int, u namespaceUpdate) error { last = u; return nil }
	plan.PublishedTCP = []uint16{49983}
	plan.CredentialBrokerPorts = nil
	nftRequire(t, h.updateNet("tenant", 1, plan, io.Discard))
	if !last.publicationOnly || !strings.Contains(last.script(), "tcp dport 19443 dnat") {
		t.Fatal("publication discarded the retained broker port")
	}
	plan.CredentialBrokerPorts = []uint16{443}
	nftRequire(t, h.updateNet("tenant", 1, plan, io.Discard))
	if last.publicationOnly || strings.Contains(last.script(), "tcp dport 19443 dnat") || last.plan.IR.Guest.Generation != 3 {
		t.Fatal("broker change kept previously authorized flows")
	}
}

func TestNetworkUpdateIntentRecovery(t *testing.T) {
	for _, fault := range []string{"before-intent", "before-commit", "lost-ack", "final-save", "legacy", "resize", "policy-change", "conn-limit", "clear-limit", "missing-marker", "extra-transaction", "replaced-namespace"} {
		t.Run(fault, func(t *testing.T) {
			h, network := slotNetworkFixture(t)
			h.config.MaxDomainSetElements = 1024
			if fault == "legacy" {
				h.config.MaxDomainSetElements = egress.LegacyDomainSetElements
			} else {
				h.config.NetworkConnLimit = &egress.ConnLimit{MaxConcurrentConns: 256}
			}
			_, plan, _ := domainUpdateSlot(t, h)
			before, err := h.load(1)
			nftRequire(t, err)
			wantCapacity := h.config.MaxDomainSetElements
			if fault == "legacy" {
				before.MaxDomainSetElements = 0 // Only the receipt identifies the original size.
			}
			h.config.MaxDomainSetElements = 513
			before.DomainLeases = &domainLeaseJournal{Committed: []domainLeaseEntry{{SetName: "cg_d4_0000", Family: "ipv4",
				Address: netip.MustParseAddr("198.51.100.77"), Domain: "api.example.com", Timeout: time.Minute, ExpiresAt: time.Now().UTC().Add(time.Minute)}}}
			nftRequire(t, h.save(before))
			if fault == "policy-change" {
				inv, err := h.listHostAddresses()
				nftRequire(t, err)
				plan, err = prepareNetwork(h.config, 1, firecracker.NetworkRequest{Request: egress.Request{Internet: new(false)}}, inv)
				nftRequire(t, err)
			}
			plan.PublishedTCP = []uint16{8080, 49983}
			wantPorts, wantLimit := plan.PublishedTCP, before.ConnLimit
			h.config.NetworkConnLimit = &egress.ConnLimit{NewConnsPerSecond: 80}
			resolved := &egress.ConnLimit{NewConnsPerSecond: 80, NewConnsBurst: 160}
			switch fault {
			case "policy-change":
				// Even with a simultaneous publication, a filter change adopts
				// current limits; the new default-deny policy has no sets.
				wantCapacity, wantLimit = 0, resolved
			case "resize":
				h.config.NetworkConnLimit = before.ConnLimit
				plan.PublishedTCP = nil // Egress replacement preserves the old ports.
				wantPorts, wantCapacity = before.PublishedTCP, h.config.MaxDomainSetElements
			case "conn-limit", "clear-limit":
				// A budget change alone must rotate the filter and revoke leases.
				h.config.MaxDomainSetElements = before.MaxDomainSetElements
				plan.PublishedTCP = nil
				wantPorts, wantLimit = before.PublishedTCP, resolved
				if fault == "clear-limit" {
					h.config.NetworkConnLimit, wantLimit = nil, nil
				}
			}
			revision := uint32(11)
			marker := ""
			digest := before.Receipt.EnforcementDigest
			h.netOps.slotNFTRevision = func(_ int, want string) (uint32, error) {
				if want != "" && marker != want {
					return 0, errNFTMismatch
				}
				return revision, nil
			}
			h.netOps.computeDigest = func(state, bool) (string, error) { return digest, nil }
			tmp := filepath.Join(h.slots.Name(), stateName(1)+".tmp")
			if fault == "before-intent" {
				nftRequire(t, os.Mkdir(tmp, 0700))
			}
			calls := 0
			h.netOps.updateSlotNS = func(n int, update namespaceUpdate) error {
				calls++
				onDisk, err := h.loadSlot(n, nil)
				nftRequire(t, err)
				if onDisk.PendingNetwork == nil || onDisk.PendingNetwork.Marker != update.marker || onDisk.Receipt != before.Receipt ||
					onDisk.MaxDomainSetElements != before.MaxDomainSetElements || onDisk.PendingNetwork.MaxDomainSetElements != wantCapacity {
					t.Fatal("namespace mutation before durable intent")
				}
				if !reflect.DeepEqual(onDisk.ConnLimit, before.ConnLimit) || !reflect.DeepEqual(onDisk.PendingNetwork.ConnLimit, wantLimit) ||
					onDisk.PendingNetwork.UpdateConnLimit != (fault == "conn-limit" || fault == "clear-limit") {
					t.Fatal("durable intent lost the installed or proposed guest budget")
				}
				if fault != "before-commit" {
					revision++
					marker, digest = update.marker, strings.Repeat("e", 64)
				}
				if fault == "final-save" {
					nftRequire(t, os.Mkdir(tmp, 0700))
					return nil
				}
				return errors.New("interrupted net-update")
			}
			if err := h.updateNet(before.ID, 1, plan, io.Discard); err == nil {
				t.Fatal("injected failure was lost")
			}
			if fault == "before-intent" || fault == "final-save" {
				nftRequire(t, os.Remove(tmp))
			}
			if fault == "before-intent" && calls != 0 {
				t.Fatal("failed intent publication changed the namespace")
			}
			// Reopen the directory with no cache or in-memory pending state.
			reloaded, err := network.open(h.slots.Name())
			nftRequire(t, err)
			defer reloaded.close()
			reloaded.config, reloaded.netOps = h.config, h.netOps
			reloaded.config.MaxDomainSetElements = 128
			reloaded.config.NetworkConnLimit = &egress.ConnLimit{MaxConcurrentConns: 512}
			switch fault {
			case "missing-marker":
				marker = ""
			case "extra-transaction":
				revision++
			case "replaced-namespace":
				network.ns[1]++
			}
			var out bytes.Buffer
			err = reloaded.dispatchVerb(t.Context(), h.gid, "net-inspect", []string{"--id", before.ID, "--slot", "1"}, nil, &out)
			if fault == "missing-marker" || fault == "extra-transaction" || fault == "replaced-namespace" {
				raw, readErr := reloaded.loadSlot(1, nil)
				nftRequire(t, readErr)
				if err == nil || raw.PendingNetwork == nil || raw.Receipt != before.Receipt || out.Len() != 0 {
					t.Fatal("unproved installation was accepted")
				}
				nftRequire(t, reloaded.dispatchVerb(t.Context(), h.gid, "status", []string{"--id", before.ID, "--slot", "1"}, nil, io.Discard))
				return
			}
			nftRequire(t, err)
			after, err := reloaded.loadSlot(1, nil)
			nftRequire(t, err)
			var receipt firecracker.NetworkReceipt
			nftRequire(t, json.Unmarshal(out.Bytes(), &receipt))
			if after.PendingNetwork != nil || receipt != after.Receipt || receipt.EnforcementDigest != digest || calls > 1 {
				t.Fatal("recovery replayed the effect or failed to publish one matching receipt")
			}
			if revision == 11 {
				if after.Receipt != before.Receipt || !slices.Equal(after.PublishedTCP, before.PublishedTCP) {
					t.Fatal("uncommitted publication was adopted")
				}
			} else if after.Receipt.Generation != 2 || !slices.Equal(after.PublishedTCP, wantPorts) || after.Receipt.PolicyDigest != plan.Policy.Digest {
				t.Fatal("committed publication was not adopted")
			}
			if after.MaxDomainSetElements != wantCapacity {
				t.Fatalf("recovered capacity %d, want %d", after.MaxDomainSetElements, wantCapacity)
			}
			if !reflect.DeepEqual(after.ConnLimit, wantLimit) {
				t.Fatalf("recovered budget %+v, want %+v", after.ConnLimit, wantLimit)
			}
			if fault == "policy-change" || fault == "resize" || fault == "conn-limit" || fault == "clear-limit" {
				if after.DomainLeases != nil || receipt.FilterGeneration() != 2 {
					t.Fatal("revoked leases survived crash recovery")
				}
			} else if receipt.FilterGeneration() != before.Receipt.FilterGeneration() || !reflect.DeepEqual(after.DomainLeases, before.DomainLeases) {
				t.Fatal("recovery discarded live leases or changed their filter epoch")
			}
			requireNFTInspection(t, reloaded, after)
		})
	}
}

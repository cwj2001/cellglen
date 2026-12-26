package main

import (
	"errors"
	"strings"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/google/nftables"
)

type namespaceRulesetSpec struct {
	tables   []*nftables.Table
	chains   []*nftables.Chain
	counters []*nftables.CounterObj
	sets     []namespaceSet
	rules    []*nftables.Rule
}

type namespaceSet struct {
	set        *nftables.Set
	elements   []nftables.SetElement
	beforeRule int
}

// Some nft versions accept "create table ... { ... }" but silently omit
// the nested objects. Keep the exclusive guard and the ordinary table body
// as separate commands within the same atomic batch.
var freshNamespaceScript = strings.NewReplacer(
	"add table inet cellglen_egress\nflush table inet cellglen_egress\n", "create table inet cellglen_egress\n",
	"add table arp cellglen_egress\nflush table arp cellglen_egress\n", "create table arp cellglen_egress\n",
	"add table inet cellglen_vmm\nflush table inet cellglen_vmm\n", "create table inet cellglen_vmm\n",
)

// InstallFreshNamespacePlan rejects existing managed tables. Callers must
// already hold custody and have verified the new or never-claimed namespace.
func InstallFreshNamespacePlan(plan egress.RulesetPlan, nat namespaceNATIR, native bool) error {
	if native {
		return ApplyNamespacePlanNetlink(plan, nat, true)
	}
	return nft(freshNamespaceScript.Replace(namespacePlanScript(plan, nat)))
}

func replaceNamespacePlan(plan egress.RulesetPlan, nat namespaceNATIR, native bool) error {
	if native {
		return ApplyNamespacePlanNetlink(plan, nat, false)
	}
	// A flush can retain named timeout sets and their previous capacity.
	// Replace the egress table atomically, just as the native transaction does.
	return nft(strings.Replace(namespacePlanScript(plan, nat), "flush table inet cellglen_egress\n",
		"delete table inet cellglen_egress\nadd table inet cellglen_egress\n", 1))
}

// ApplyNamespacePlanNetlink installs the compiler's typed projection directly.
func ApplyNamespacePlanNetlink(plan egress.RulesetPlan, nat namespaceNATIR, exclusive bool) error {
	spec, err := lowerNamespaceIRNetlink(plan.IR, nat)
	if err != nil {
		return err
	}
	conn, err := newNFTWriter()
	if err != nil {
		return err
	}
	defer conn.CloseLasting()
	return applyNamespaceRulesetNetlink(conn, spec, exclusive)
}

func applyNamespaceRulesetNetlink(conn *nftables.Conn, spec *namespaceRulesetSpec, exclusive bool) error {
	for _, t := range spec.tables {
		if exclusive {
			// nftables v0.3.0 emits NEWTABLE with NLM_F_EXCL, not NLM_F_CREATE.
			conn.CreateTable(t)
		} else {
			// FlushTable only removes rules. Also replace sets, leases, chains and counters.
			conn.AddTable(t)
			conn.DelTable(t)
			conn.AddTable(t)
		}
	}
	// Both paths commit the complete ruleset as one transaction.
	for _, c := range spec.chains {
		conn.AddChain(c)
	}
	for _, counter := range spec.counters {
		conn.AddObj(counter)
	}
	sets := spec.sets
	for i, r := range spec.rules {
		for len(sets) != 0 && sets[0].beforeRule == i {
			if err := conn.AddSet(sets[0].set, sets[0].elements); err != nil {
				return err
			}
			sets = sets[1:]
		}
		conn.AddRule(r)
	}
	if len(sets) != 0 {
		return errors.New("unbound nft set")
	}
	return conn.Flush()
}

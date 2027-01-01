package main

import (
	"errors"
	"strings"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressdns"
	"github.com/google/nftables"
)

type namespaceRulesetSpec struct {
	flush    *nftables.Chain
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

// ReplaceNamespacePlan replaces all three attested tables in one transaction.
// Unlike live updates, the standby claim is fenced on disk, not by a marker.
func ReplaceNamespacePlan(plan egress.RulesetPlan, nat namespaceNATIR, native bool) error {
	if native {
		return ApplyNamespacePlanNetlink(plan, nat, false)
	}
	body := namespacePlanScript(plan, nat)
	if body == "" {
		return errors.New("refusing empty standby network replacement")
	}
	return nft("delete table inet cellglen_vmm\ndelete table inet cellglen_egress\ndelete table arp cellglen_egress\n" + body)
}

type namespaceUpdate struct {
	plan            egress.RulesetPlan
	nat             namespaceNATIR
	marker          string
	publicationOnly bool
}

// The inert marker chain is part of the same transaction as DNAT. Replacing
// the NAT table removes the previous marker, including on the CLI backend.
func (u namespaceUpdate) script() string {
	prefix := "delete table inet cellglen_vmm\n"
	if u.publicationOnly {
		u.plan.NamespaceNFT = u.plan.IR.RenderForwardUpdate()
	} else {
		// A flush retains named sets, their leases and the previous capacity.
		// Delete and recreate the tables in the same batch as the marker.
		prefix += "delete table inet cellglen_egress\ndelete table arp cellglen_egress\n"
	}
	body := namespacePlanScript(u.plan, u.nat)
	if body == "" {
		return ""
	}
	return prefix + body + "add chain inet cellglen_vmm " + u.marker + "\n"
}

func (u namespaceUpdate) lower() (*namespaceRulesetSpec, error) {
	var spec *namespaceRulesetSpec
	if u.publicationOnly {
		if err := u.plan.IR.ValidateHeader(); err != nil {
			return nil, err
		}
		// Reference the existing hook; only the NAT table goes into tables
		// (the list of tables to delete and recreate).
		b := namespaceLowerer{table: &nftables.Table{Family: nftables.TableFamilyINet, Name: egressdns.NFTTableName}}
		b.chain = &nftables.Chain{Table: b.table, Name: "forward"}
		b.spec.flush = b.chain
		if err := b.forward(u.plan.IR); err != nil {
			return nil, err
		}
		if err := b.nat(u.nat); err != nil {
			return nil, err
		}
		spec = &b.spec
	} else {
		var err error
		spec, err = lowerNamespaceIRNetlink(u.plan.IR, u.nat)
		if err != nil {
			return nil, err
		}
	}
	nat := spec.tables[len(spec.tables)-1]
	spec.chains = append(spec.chains, &nftables.Chain{Table: nat, Name: u.marker})
	return spec, nil
}

func (u namespaceUpdate) apply(native bool) error {
	if !native {
		return nft(u.script())
	}
	spec, err := u.lower()
	if err != nil {
		return err
	}
	return installNamespaceSpec(spec, false)
}

// ApplyNamespacePlanNetlink installs the compiler's typed projection directly.
func ApplyNamespacePlanNetlink(plan egress.RulesetPlan, nat namespaceNATIR, exclusive bool) error {
	spec, err := lowerNamespaceIRNetlink(plan.IR, nat)
	if err != nil {
		return err
	}
	return installNamespaceSpec(spec, exclusive)
}

func installNamespaceSpec(spec *namespaceRulesetSpec, exclusive bool) error {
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
	if spec.flush != nil {
		conn.FlushChain(spec.flush)
	}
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

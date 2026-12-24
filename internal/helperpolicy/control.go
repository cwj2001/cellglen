package helperpolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// All pre-upgrade slots in a state directory shared one audit profile: the
// old publisher required a drain on every change. Save that profile once,
// not on each replacement (.previous can rotate while a slot is still live).
const legacyAuditName = "legacy-egress-audit.json"

func LegacyAudit(stateDir string) (*firecracker.EgressAuditConfig, error) {
	raw, err := readPolicy(filepath.Join(stateDir, legacyAuditName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var audit firecracker.EgressAuditConfig
	if json.Unmarshal(raw, &audit) != nil || audit.Group == 0 || audit.DeniedEventsPerSecond == 0 || audit.DeniedEventsPerSecond > 10000 {
		return nil, errors.New("invalid legacy slot audit profile")
	}
	return &audit, nil
}

func openLegacyAuditToPin(stateDir string) (*os.File, error) {
	dir, err := open(stateDir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if _, err := protected(dir, true); err != nil {
		dir.Close()
		return nil, err
	}
	if saved, err := LegacyAudit(stateDir); err != nil || saved != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

func pinLegacyAudit(old firecracker.JailConfig) error {
	dir, err := openLegacyAuditToPin(old.StateDir)
	if err != nil || dir == nil {
		return err
	}
	defer dir.Close()
	raw, err := json.Marshal(old.AuditSettings())
	if err != nil {
		return err
	}
	return publish(dir, filepath.Join(old.StateDir, legacyAuditName), nil, raw)
}

func needsLegacyAudit(path string, old, proposed firecracker.JailConfig) bool {
	return path == firecracker.JailConfigPath && old.StateDir == proposed.StateDir &&
		old.AuditSettings() != proposed.AuditSettings()
}

// Only publication to the installed root authority changes host networking.
// Fence the union before the rename; retire old destinations only after the
// new file is durable. An interrupted publication can over-block, never expose
// a destination protected by the current file. The next daemon open reconciles it.
func publishPolicy(pinned *os.File, path string, previous, data []byte, old, proposed firecracker.JailConfig) error {
	if path != firecracker.JailConfigPath || old.StateDir == "" {
		return publish(pinned, path, previous, data)
	}
	if needsLegacyAudit(path, old, proposed) {
		if err := pinLegacyAudit(old); err != nil {
			return err
		}
	}
	if slices.Equal(old.ControlAddresses, proposed.ControlAddresses) && slices.Equal(old.ControlCIDRs, proposed.ControlCIDRs) {
		return publish(pinned, path, previous, data)
	}
	if err := installControls(old, proposed); err != nil {
		return fmt.Errorf("protect control inventory before publication: %w", err)
	}
	if err := publish(pinned, path, previous, data); err != nil {
		return err
	}
	if err := InstallControlFilter(proposed); err != nil {
		return fmt.Errorf("policy published; previous control protections still retained: %w", err)
	}
	return nil
}

// InstallControlFilter reconciles the host guard under the shared root policy
// lock. It is independent of NAT and the immutable per-slot receipt: even
// established guest-originated flows and existing DNS leases hit this guard.
func InstallControlFilter(c firecracker.JailConfig) error {
	return installControls(c)
}

func installControls(configs ...firecracker.JailConfig) error {
	var prefixes []netip.Prefix
	for _, c := range configs {
		addresses, err := c.ControlInventory()
		if err != nil {
			return err
		}
		prefixes = append(prefixes, c.ControlCIDRs...)
		for _, a := range addresses {
			prefixes = append(prefixes, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	slices.SortFunc(prefixes, netip.Prefix.Compare)
	conn, err := nftables.New(nftables.WithSockOptions(func(c *netlink.Conn) error {
		if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			c.Close()
			return err
		}
		return nil
	}))
	if err != nil {
		return err
	}
	// Add/delete/add is atomic for both first install and replacement, and
	// clears stale sets as well as rules without touching cellglen_vmm.
	table := &nftables.Table{Name: "cellglen_control", Family: nftables.TableFamilyINet}
	conn.AddTable(table)
	conn.DelTable(table)
	conn.AddTable(table)
	chain := conn.AddChain(&nftables.Chain{Table: table, Name: "guest", Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookPrerouting, Priority: nftables.ChainPriorityMangle, Policy: new(nftables.ChainPolicyAccept)})
	// Match the host NAT cgv* interface prefix, after conntrack and before
	// DNAT. Replies to published services are not guest-initiated traffic.
	conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte("cgv")},
		&expr.Verdict{Kind: expr.VerdictReturn},
	}})
	conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{
		&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{1}},
		&expr.Verdict{Kind: expr.VerdictReturn},
	}})
	for _, family := range []struct {
		name   string
		proto  byte
		offset uint32
		key    nftables.SetDatatype
	}{
		{"controls4", unix.NFPROTO_IPV4, 16, nftables.TypeIPAddr},
		{"controls6", unix.NFPROTO_IPV6, 24, nftables.TypeIP6Addr},
	} {
		elems := controlIntervals(prefixes, family.proto == unix.NFPROTO_IPV4)
		if len(elems) == 0 {
			continue
		}
		// Explicit transaction-local IDs avoid the library's global allocator.
		set := &nftables.Set{Table: table, Name: family.name, ID: uint32(family.proto), KeyType: family.key, Interval: true}
		if err := conn.AddSet(set, elems); err != nil {
			return err
		}
		conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family.proto}},
			&expr.Payload{Base: expr.PayloadBaseNetworkHeader, Offset: family.offset, Len: family.key.Bytes, DestRegister: 1},
			&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
			&expr.Verdict{Kind: expr.VerdictDrop},
		}})
	}
	return conn.Flush()
}

// Convert sorted canonical prefixes into disjoint half-open nft intervals.
// The last address of a family has no successor, so its range stays open.
func controlIntervals(prefixes []netip.Prefix, ipv4 bool) []nftables.SetElement {
	var elements []nftables.SetElement
	var last netip.Addr
	for _, p := range prefixes {
		start := p.Addr()
		if start.Is4() != ipv4 {
			continue
		}
		if !last.IsValid() {
			elements = append(elements, nftables.SetElement{Key: make([]byte, start.BitLen()/8), IntervalEnd: true})
		} else if start.Compare(last) <= 0 {
			// The broader prefix sorts first and contains this entire prefix.
			continue
		} else if end := last.Next(); end != start {
			elements = append(elements, nftables.SetElement{Key: end.AsSlice(), IntervalEnd: true})
		}
		if !last.IsValid() || last.Next() != start {
			elements = append(elements, nftables.SetElement{Key: start.AsSlice()})
		}
		b := start.AsSlice()
		for i := p.Bits(); i < start.BitLen(); i++ {
			b[i/8] |= 1 << (7 - i%8)
		}
		last, _ = netip.AddrFromSlice(b)
	}
	if end := last.Next(); end.IsValid() {
		elements = append(elements, nftables.SetElement{Key: end.AsSlice(), IntervalEnd: true})
	}
	return elements
}

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"net/netip"
	"slices"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressdns"
	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

var (
	errNFTMismatch    = errors.New("installed network policy mismatch")
	errNFTUnavailable = errors.New("nft projection inspection unavailable")
	errNFTBounds      = errors.New("nft observation exceeds bounds")
)

func (h *authority) enforcementDigestNetlink(s state) (string, error) {
	sum := sha256.New()
	if err := inNetworkNamespace(namespace(s.Index), func() error {
		conn, err := newNFTReader()
		if err != nil {
			return err
		}
		defer conn.CloseLasting()
		digest, err := observeNamespaceRulesetNetlink(conn, s, egressdns.ReadSetElementsNetlink, time.Now)
		if err != nil {
			return err
		}
		sum.Write(digest)
		return nil
	}); err != nil {
		return "", err
	}
	if err := h.withHostNFTLock(unix.LOCK_SH, func() error {
		conn, err := newNFTReader()
		if err != nil {
			return err
		}
		defer conn.CloseLasting()
		digest, err := observeHostNATNetlink(conn, s.Index, veth(s.Index), len(s.HostStoragePorts) > 0)
		if err != nil {
			return err
		}
		sum.Write(digest)
		return nil
	}); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// Frame each field by kind and length; expressions and rules are never
// sorted. Only kernel allocation IDs and mutable statistics are discarded.
type nftProjection struct {
	sum                   hash.Hash
	anonymous             map[string][]byte
	rules, elements, size int
}

func (p *nftProjection) field(kind string, data []byte) {
	p.sum.Write([]byte(kind))
	p.sum.Write([]byte{0})
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(data)))
	p.sum.Write(size[:])
	p.sum.Write(data)
	p.size += len(kind) + 5 + len(data)
}

func (p *nftProjection) metadata(kind string, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	p.field(kind, b)
	return nil
}

// A set of successful multipart dumps must also describe one generation.
// Don't issue a receipt for a mixture of two different installed policies.
func (c *nftReader) generation() (uint32, error) {
	m, err := nftMessage(unix.NFT_MSG_GETGEN, nftables.TableFamilyUnspecified, 0, netlink.NewAttributeEncoder())
	if err != nil {
		return 0, err
	}
	msgs, err := c.wire.Execute(m)
	if err != nil {
		return 0, err
	}
	if len(msgs) != 1 || len(msgs[0].Data) < 4 || msgs[0].Header.Type != unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWGEN {
		return 0, errNFTUnavailable
	}
	ad, err := netlink.NewAttributeDecoder(msgs[0].Data[4:])
	if err != nil {
		return 0, err
	}
	ad.ByteOrder = binary.BigEndian
	for ad.Next() {
		if ad.Type() == unix.NFTA_GEN_ID {
			return ad.Uint32(), ad.Err()
		}
	}
	return 0, errNFTUnavailable
}

func observeNamespaceRulesetNetlink(conn *nftReader, s state, readSet egressdns.SetElementReader, clock func() time.Time) ([]byte, error) {
	gen, err := conn.generation()
	if err != nil {
		return nil, err
	}
	tables, err := conn.ListTables()
	if err != nil {
		return nil, err
	}
	var managed [3]*nftables.Table
	for _, t := range tables {
		var index int
		switch {
		case t.Family == nftables.TableFamilyINet && t.Name == egressdns.NFTTableName:
			index = 0
		case t.Family == nftables.TableFamilyARP && t.Name == egressdns.NFTTableName:
			index = 1
		case t.Family == nftables.TableFamilyINet && t.Name == vmmTableName:
			index = 2
		default:
			return nil, errNFTMismatch
		}
		if managed[index] != nil {
			return nil, errNFTMismatch
		}
		t.Use = 0
		managed[index] = t
	}
	if len(tables) != len(managed) {
		return nil, errNFTUnavailable
	}
	chains, err := conn.ListChains()
	if err != nil {
		return nil, err
	}
	if len(chains) > 64 {
		return nil, errNFTBounds
	}
	if clock == nil {
		clock = time.Now
	}
	p := nftProjection{sum: sha256.New(), anonymous: make(map[string][]byte)}
	for _, table := range managed {
		if err := p.metadata("table", table); err != nil {
			return nil, err
		}
		objects, err := conn.GetObjects(table)
		if err != nil {
			return nil, err
		}
		if len(objects) > 8 {
			return nil, errNFTBounds
		}
		for _, obj := range objects {
			counter, ok := obj.(*nftables.CounterObj)
			if !ok || counter.Table == nil || counter.Table.Name != table.Name || counter.Table.Family != table.Family {
				return nil, errNFTMismatch
			}
			p.field("counter", []byte(counter.Name))
		}
		flows, err := conn.ListFlowtables(table)
		if err != nil {
			return nil, err
		}
		if len(flows) != 0 {
			return nil, errNFTMismatch
		}
		if err := p.tableSets(conn, table, s, readSet, clock); err != nil {
			return nil, err
		}
		for _, chain := range chains {
			if chain.Table.Name == table.Name && chain.Table.Family == table.Family {
				if err := p.chain(conn, chain); err != nil {
					return nil, err
				}
			}
		}
		if len(p.anonymous) != 0 {
			return nil, errNFTMismatch
		}
	}
	if end, err := conn.generation(); err != nil || gen != end {
		return nil, errNFTUnavailable
	}
	return p.sum.Sum(nil), nil
}

func (p *nftProjection) tableSets(conn *nftReader, table *nftables.Table, s state, readSet egressdns.SetElementReader, clock func() time.Time) error {
	sets, err := conn.GetSets(table)
	if err != nil {
		return err
	}
	if len(sets) > 2*egress.MaxExpansion+64 {
		return errNFTBounds
	}
	var expected map[string]egress.DomainSetSpec
	var allowed map[string]map[netip.Addr]domainLeaseBound
	if table.Name == egressdns.NFTTableName && table.Family == nftables.TableFamilyINet && s.Policy != nil && len(s.Policy.Domains) > 0 {
		specs, err := egress.ProjectDomainSets(*s.Policy)
		if err != nil {
			return err
		}
		expected = make(map[string]egress.DomainSetSpec, len(specs))
		for _, spec := range specs {
			expected[spec.Name] = spec
		}
		allowed = s.DomainLeases.allowedBounds()
	}
	for _, set := range sets {
		set.ID = 0
		if spec, ok := expected[set.Name]; ok {
			key := nftables.TypeIPAddr
			if spec.Family == "ipv6" {
				key = nftables.TypeIP6Addr
			}
			if set.KeyType != key || !set.HasTimeout || set.Timeout != 0 || set.Interval || set.Dynamic || set.Constant || set.Anonymous || set.IsMap || set.Concatenation || set.Size != spec.MaxSize {
				return errors.New("generated domain set metadata mismatch")
			}
			if readSet == nil {
				return errors.New("precise netlink reader required for domain sets")
			}
			if err := validateDomainSetElements(spec, allowed[set.Name], readSet, clock); err != nil {
				return err
			}
			delete(expected, set.Name)
			if err := p.metadata("domain", set); err != nil {
				return err
			}
			continue
		}
		if egress.ValidDomainSetName(set.Name) {
			return errors.New("unrecorded generated domain set in egress table")
		}
		elems, err := conn.GetSetElements(set)
		if err != nil {
			return err
		}
		p.elements += len(elems)
		if p.elements > 2*egress.MaxExpansion*egress.MaxPortRanges {
			return errNFTBounds
		}
		for i := range elems {
			if len(elems[i].Key) == 0 {
				return errNFTUnavailable
			}
			if elems[i].Counter != nil {
				elems[i].Counter = &expr.Counter{}
			}
		}
		slices.SortFunc(elems, func(a, b nftables.SetElement) int {
			if cmp := bytes.Compare(a.Key, b.Key); cmp != 0 {
				return cmp
			}
			return bytes.Compare(a.KeyEnd, b.KeyEnd)
		})
		name := set.Name
		if set.Anonymous {
			set.Name = ""
		}
		data, err := json.Marshal(struct {
			Set      *nftables.Set
			Elements []nftables.SetElement
		}{set, elems})
		if err != nil {
			return err
		}
		if set.Anonymous {
			p.anonymous[name] = data
		} else {
			p.field("set", data)
		}
		if p.size > maxNFTRulesetBytes {
			return errNFTBounds
		}
	}
	if len(expected) != 0 {
		return errors.New("missing expected generated domain set")
	}
	return nil
}

func observeHostNATNetlink(conn *nftReader, n int, iface string, locals bool) ([]byte, error) {
	table, err := conn.ListTableOfFamily(vmmTableName, nftables.TableFamilyINet)
	if err != nil {
		return nil, err
	}
	table.Use = 0
	p := nftProjection{sum: sha256.New()}
	observe := func(name string) error {
		chain, err := conn.ListChain(table, name)
		if err != nil {
			return err
		}
		return p.chain(conn, chain)
	}
	if locals {
		if err := observe(fmt.Sprintf("vm_%d", n)); err != nil {
			return nil, err
		}
	}
	if err := observe(hostNATChainName); err != nil {
		return nil, err
	}
	set, err := conn.GetSetByName(table, hostNATSetName)
	if err != nil {
		return nil, err
	}
	if set.KeyType != nftables.TypeIFName || set.Anonymous || set.Interval || set.Dynamic || set.IsMap || set.HasTimeout || set.Concatenation {
		return nil, errNFTMismatch
	}
	set.ID = 0
	if err := p.metadata("set", set); err != nil {
		return nil, err
	}
	key := ifnameBytes(iface)
	if err := conn.hostNATElement(key); err != nil {
		return nil, err
	}
	p.field("slot", key)
	return p.sum.Sum(nil), nil
}

func (p *nftProjection) chain(conn *nftReader, chain *nftables.Chain) error {
	if err := p.metadata("chain", chain); err != nil {
		return err
	}
	a := netlink.NewAttributeEncoder()
	a.String(unix.NFTA_RULE_TABLE, chain.Table.Name)
	a.String(unix.NFTA_RULE_CHAIN, chain.Name)
	msg, err := nftMessage(unix.NFT_MSG_GETRULE, chain.Table.Family, netlink.Dump, a)
	if err != nil {
		return err
	}
	rules, err := conn.wire.Execute(msg)
	if err != nil {
		return err
	}
	p.rules += len(rules)
	if p.rules > 3*egress.MaxExpansion+64 {
		return errNFTBounds
	}
	for _, rule := range rules {
		if rule.Header.Type != unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWRULE || rule.Header.Flags&unix.NLM_F_DUMP_INTR != 0 || len(rule.Data) < 4 || nftables.TableFamily(rule.Data[0]) != chain.Table.Family {
			return errNFTUnavailable
		}
		p.field("rule", nil)
		ad, err := netlink.NewAttributeDecoder(rule.Data[4:])
		if err != nil {
			return err
		}
		for ad.Next() {
			switch ad.Type() {
			case unix.NFTA_RULE_TABLE:
				if ad.String() != chain.Table.Name {
					return errNFTUnavailable
				}
			case unix.NFTA_RULE_CHAIN:
				if ad.String() != chain.Name {
					return errNFTUnavailable
				}
			case unix.NFTA_RULE_HANDLE, unix.NFTA_RULE_POSITION, unix.NFTA_RULE_PAD:
			case unix.NFTA_RULE_EXPRESSIONS:
				ad.Nested(p.expressions)
			default:
				p.field(fmt.Sprintf("rule:%d", ad.Type()), ad.Bytes())
			}
		}
		if err := ad.Err(); err != nil {
			return err
		}
		if p.size > maxNFTRulesetBytes {
			return errNFTBounds
		}
	}
	return nil
}

// Hash the kernel's complete expression encoding rather than round-tripping
// it through expr.Unmarshal: unsupported kinds/flags must not disappear from
// the identity. Only counters and lookup references need normalization.
func (p *nftProjection) expressions(list *netlink.AttributeDecoder) error {
	for list.Next() {
		if list.Type() != unix.NFTA_LIST_ELEM {
			return errNFTUnavailable
		}
		list.Do(func(raw []byte) error {
			ad, err := netlink.NewAttributeDecoder(raw)
			if err != nil {
				return err
			}
			if !ad.Next() || ad.Type() != unix.NFTA_EXPR_NAME {
				return errNFTUnavailable
			}
			switch ad.String() {
			case "counter":
				p.field("inline-counter", nil)
			case "lookup":
				if !ad.Next() || ad.Type() != unix.NFTA_EXPR_DATA {
					return errNFTUnavailable
				}
				p.field("lookup", nil)
				ad.Nested(p.lookup)
				if ad.Next() {
					return errNFTUnavailable
				}
			default:
				p.field("expression", raw)
			}
			return ad.Err()
		})
	}
	return list.Err()
}

func (p *nftProjection) lookup(ad *netlink.AttributeDecoder) error {
	for ad.Next() {
		switch ad.Type() {
		case unix.NFTA_LOOKUP_SET_ID:
		case unix.NFTA_LOOKUP_SET:
			name := ad.String()
			if set, ok := p.anonymous[name]; ok {
				p.field("anonymous", set)
				delete(p.anonymous, name)
			} else {
				p.field("named", []byte(name))
			}
		default:
			p.field(fmt.Sprintf("lookup:%d", ad.Type()), ad.Bytes())
		}
	}
	return ad.Err()
}

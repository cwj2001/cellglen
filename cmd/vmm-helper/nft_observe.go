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
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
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

type verifiedDigestEntry struct {
	birth             string
	generation        uint32
	policyDigest      string
	planDigest        string
	nsDev, nsIno      uint64
	nsNFTGen          uint32
	hostNFTGen        uint32
	hasLocals         bool
	digestFormat      string
	enforcementDigest string
}

func (h *authority) invalidateDigestCache(n int) {
	h.digestMu.Lock()
	delete(h.digestCache, n)
	h.digestMu.Unlock()
}

func currentNFTGeneration() (uint32, error) {
	conn, err := newNFTReader()
	if err != nil {
		return 0, err
	}
	defer conn.CloseLasting()
	return conn.generation()
}

// A single GETGEN is atomic; unlike a multipart projection it doesn't need
// to exclude other slots' NAT commits. Any uncertainty requires a full dump.
func (h *authority) cachedEnforcementDigest(s state, ns *os.File, st unix.Stat_t) (string, bool) {
	h.digestMu.Lock()
	entry, ok := h.digestCache[s.Index]
	h.digestMu.Unlock()
	r := &s.Receipt
	if !ok || entry.digestFormat != s.EnforcementDigestFormat ||
		entry.birth != r.Birth || entry.generation != r.Generation ||
		entry.policyDigest != r.PolicyDigest || entry.planDigest != r.PlanDigest ||
		entry.hasLocals != (len(s.HostStoragePorts) > 0) || entry.enforcementDigest != r.EnforcementDigest ||
		entry.nsDev != uint64(st.Dev) || entry.nsIno != st.Ino {
		return "", false
	}
	var gen uint32
	err := inPinnedNetworkNamespace(ns, func() error {
		var err error
		gen, err = currentNFTGeneration()
		return err
	})
	if err != nil || gen != entry.nsNFTGen {
		return "", false
	}
	gen, err = currentNFTGeneration()
	if err != nil || gen != entry.hostNFTGen {
		return "", false
	}
	return entry.enforcementDigest, true
}

func (h *authority) enforcementDigestNetlink(s state) (string, error) {
	// Both the generation probe and the full dump use this exact inode.
	ns, err := absolute(netnsDir+"/"+namespace(s.Index), unix.O_RDONLY)
	if err != nil {
		return "", err
	}
	defer ns.Close()
	st, err := statFile(ns)
	if err != nil {
		return "", err
	}
	r := &s.Receipt
	sameNS := r.NamespaceInode == 0 || r.NamespaceDevice == uint64(st.Dev) && r.NamespaceInode == st.Ino
	// Lease deadlines and dynamic elements must be checked on every read.
	cacheable := r.Birth != "" && s.DomainLeases == nil
	if cacheable && sameNS && r.EnforcementDigest != "" {
		if digest, ok := h.cachedEnforcementDigest(s, ns, st); ok {
			return digest, nil
		}
	}

	p := namespaceProjection{dev: uint64(st.Dev), ino: st.Ino}
	if err := inPinnedNetworkNamespace(ns, func() error {
		return h.readNamespaceProjection(s, &p)
	}); err != nil {
		return "", err
	}
	return h.finishNetlinkDigest(s, p)
}

// Only the namespace half can be read during net-up. The host projection
// must still be taken after DNAT publication, under the host NFT lock.
type namespaceProjection struct {
	dev, ino uint64
	gen      uint32
	digest   []byte
}

func (h *authority) readNamespaceProjection(s state, p *namespaceProjection) error {
	readSet, err := h.domainSetReader(s)
	if err != nil {
		return err
	}
	conn, err := newNFTReader()
	if err != nil {
		return err
	}
	defer conn.CloseLasting()
	h.digestDumps.Add(1)
	p.digest, p.gen, err = observeNamespaceRulesetNetlink(conn, s, readSet, time.Now)
	return err
}

func (h *authority) finishNetlinkDigest(s state, p namespaceProjection) (string, error) {
	r := &s.Receipt
	if r.NamespaceInode != 0 && (r.NamespaceDevice != p.dev || r.NamespaceInode != p.ino) {
		return "", errors.New("network namespace identity mismatch")
	}
	sum := sha256.New()
	sum.Write(p.digest)
	hostGen, err := h.observeHostNAT(sum, s, true)
	if err != nil {
		return "", err
	}
	digest := hex.EncodeToString(sum.Sum(nil))
	if r.Birth != "" && s.DomainLeases == nil {
		entry := verifiedDigestEntry{
			birth: r.Birth, generation: r.Generation, policyDigest: r.PolicyDigest, planDigest: r.PlanDigest,
			nsDev: p.dev, nsIno: p.ino, nsNFTGen: p.gen, hostNFTGen: hostGen,
			hasLocals: len(s.HostStoragePorts) > 0, digestFormat: s.EnforcementDigestFormat, enforcementDigest: digest,
		}
		h.digestMu.Lock()
		if h.digestCache == nil {
			h.digestCache = make(map[int]verifiedDigestEntry)
		}
		h.digestCache[s.Index] = entry
		h.digestMu.Unlock()
	}
	return digest, nil
}

// Never shared across authorities. Only a stable, fully verified projection
// of the common table + masquerade rule may populate this entry.
type hostNATKey struct {
	dev, ino        uint64
	bootID, version string
}

type verifiedHostNAT struct {
	key    hostNATKey
	gen    uint32
	digest []byte
}

type hostNATCache struct {
	entry atomic.Pointer[verifiedHostNAT]
	fill  sync.Mutex
}

func (c *hostNATCache) observe(key hostNATKey, probe func() (uint32, error), dump func() ([]byte, uint32, error)) ([]byte, uint32, error) {
	cached := c.entry.Load()
	if cached != nil && cached.key == key {
		if gen, err := probe(); err == nil && gen == cached.gen {
			return cached.digest, gen, nil
		}
	}
	// Coalesce a burst of misses without serializing generation hits. A
	// waiting reader must still prove freshness after taking the fill lock.
	c.fill.Lock()
	defer c.fill.Unlock()
	if newer := c.entry.Load(); newer != nil && newer != cached && newer.key == key {
		if gen, err := probe(); err == nil && gen == newer.gen {
			return newer.digest, gen, nil
		}
	}
	c.entry.Store(nil)
	digest, gen, err := dump()
	if err == nil {
		c.entry.Store(&verifiedHostNAT{key: key, gen: gen, digest: digest})
	}
	return digest, gen, err
}

// Bind the namespace identity and the lasting netlink socket to the very
// same thread. A missing identity disables reuse, not mandatory readback.
func (h *authority) readHostNAT(index int, locals bool) ([]byte, uint32, error) {
	var st unix.Stat_t
	runtime.LockOSThread()
	identified := !locals && unix.Stat("/proc/thread-self/ns/net", &st) == nil
	conn, err := newNFTReader()
	runtime.UnlockOSThread()
	if err != nil {
		return nil, 0, err
	}
	defer conn.CloseLasting()
	dump := func() ([]byte, uint32, error) { return observeHostNATNetlink(conn, index, locals) }
	if !identified {
		return dump()
	}
	key := hostNATKey{dev: uint64(st.Dev), ino: st.Ino, bootID: h.bootID, version: "netlink/masquerade-v1"}
	return h.hostProjection.observe(key, conn.generation, dump)
}

func (h *authority) observeHostNAT(sum hash.Hash, s state, native bool) (uint32, error) {
	var hostGen uint32
	err := h.withHostNFTLock(unix.LOCK_SH, func() (err error) {
		defer func() {
			if err != nil {
				h.hostProjection.entry.Store(nil)
				h.hostNATReady.Store(false)
			}
		}()
		locals := len(s.HostStoragePorts) > 0
		if !native {
			return observeHostNATCLI(sum, s.Index, locals)
		}
		digest, gen, err := h.readHostNAT(s.Index, locals)
		if err != nil {
			return err
		}
		hostGen = gen
		sum.Write(digest)
		return nil
	})
	return hostGen, err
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

func (conn *nftReader) stableProjection(dump func() ([]byte, error)) ([]byte, uint32, error) {
	gen, err := conn.generation()
	if err != nil {
		return nil, 0, err
	}
	digest, err := dump()
	if end, e := conn.generation(); e != nil || gen != end {
		return nil, 0, errNFTUnavailable
	}
	if err != nil {
		return nil, 0, err
	}
	return digest, gen, nil
}

func observeNamespaceRulesetNetlink(conn *nftReader, s state, readSet egressdns.SetElementReader, clock func() time.Time) ([]byte, uint32, error) {
	return conn.stableProjection(func() ([]byte, error) {
		return conn.namespaceRuleset(s, readSet, clock)
	})
}

func (conn *nftReader) namespaceRuleset(s state, readSet egressdns.SetElementReader, clock func() time.Time) ([]byte, error) {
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
			if set.KeyType != key || !set.HasTimeout || set.Timeout != 0 || set.Interval || set.Dynamic || set.Constant || set.Anonymous || set.IsMap || set.Concatenation ||
				!s.matchesDomainSetSize(int64(set.Size)) {
				return errors.New("generated domain set metadata mismatch")
			}
			spec.MaxSize = set.Size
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

func observeHostNATNetlink(conn *nftReader, n int, locals bool) ([]byte, uint32, error) {
	return conn.stableProjection(func() ([]byte, error) {
		return conn.hostNATProjection(n, locals)
	})
}

func (conn *nftReader) hostNATProjection(n int, locals bool) ([]byte, error) {
	table, err := conn.ListTableOfFamily(vmmTableName, nftables.TableFamilyINet)
	if err != nil {
		return nil, err
	}
	if table.Flags != 0 {
		return nil, errNFTMismatch
	}
	table.Use = 0 // sibling DNAT chains are not part of this slot's receipt
	p := nftProjection{sum: sha256.New()}
	if err := p.metadata("table", table); err != nil {
		return nil, err
	}
	if locals {
		chain, err := conn.ListChain(table, fmt.Sprintf("vm_%d", n))
		if err != nil {
			return nil, err
		}
		if err := p.chain(conn, chain); err != nil {
			return nil, err
		}
	}
	chain, err := conn.ListChain(table, hostNATChainName)
	if err != nil {
		return nil, err
	}
	raw, err := conn.hostNATRule(chain)
	if err != nil {
		return nil, err
	}
	p.field(hostNATChainName, raw)
	return p.sum.Sum(nil), nil
}

// Verify the wire expressions, not GetRules: the latter silently drops
// unknown expressions. A newly minted receipt must reject drift too.
func (conn *nftReader) hostNATRule(chain *nftables.Chain) ([]byte, error) {
	if chain.Type != nftables.ChainTypeNAT || chain.Hooknum == nil || *chain.Hooknum != *nftables.ChainHookPostrouting ||
		chain.Priority == nil || *chain.Priority != *nftables.ChainPriorityNATSource ||
		chain.Policy == nil || *chain.Policy != nftables.ChainPolicyAccept {
		return nil, errNFTMismatch
	}
	rules, err := conn.chainRules(chain)
	if err != nil {
		return nil, err
	}
	if len(rules) != 1 {
		return nil, errNFTMismatch
	}
	ad, err := netlink.NewAttributeDecoder(rules[0].Data[4:])
	if err != nil {
		return nil, err
	}
	var raw []byte
	for ad.Next() {
		switch ad.Type() {
		case unix.NFTA_RULE_TABLE:
			if ad.String() != vmmTableName {
				return nil, errNFTMismatch
			}
		case unix.NFTA_RULE_CHAIN:
			if ad.String() != hostNATChainName {
				return nil, errNFTMismatch
			}
		case unix.NFTA_RULE_HANDLE, unix.NFTA_RULE_POSITION, unix.NFTA_RULE_PAD:
		case unix.NFTA_RULE_EXPRESSIONS:
			if raw != nil {
				return nil, errNFTMismatch
			}
			raw = ad.Bytes()
			ad.Nested(checkHostNATExpressions)
		default:
			return nil, errNFTMismatch
		}
	}
	if err := ad.Err(); err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, errNFTMismatch
	}
	return raw, nil
}

func checkHostNATExpressions(list *netlink.AttributeDecoder) error {
	if list.Len() != len(hostNATExprs) {
		return errNFTMismatch
	}
	list.ByteOrder = binary.BigEndian
	for _, want := range hostNATExprs {
		if !list.Next() || list.Type() != unix.NFTA_LIST_ELEM {
			return errNFTMismatch
		}
		list.Nested(func(e *netlink.AttributeDecoder) error {
			if e.Len() != 2 || !e.Next() || e.Type() != unix.NFTA_EXPR_NAME {
				return errNFTMismatch
			}
			name := e.String()
			if !e.Next() || e.Type() != unix.NFTA_EXPR_DATA {
				return errNFTMismatch
			}
			e.Nested(func(data *netlink.AttributeDecoder) error {
				u32 := func(key uint16, value uint32) bool {
					return data.Next() && data.Type() == key && data.Uint32() == value
				}
				switch x := want.(type) {
				case *expr.Meta:
					if name != "meta" || data.Len() != 2 || !u32(unix.NFTA_META_KEY, uint32(x.Key)) || !u32(unix.NFTA_META_DREG, x.Register) {
						return errNFTMismatch
					}
				case *expr.Cmp:
					if name != "cmp" || data.Len() != 3 || !u32(unix.NFTA_CMP_SREG, x.Register) || !u32(unix.NFTA_CMP_OP, uint32(x.Op)) ||
						!data.Next() || data.Type() != unix.NFTA_CMP_DATA {
						return errNFTMismatch
					}
					data.Nested(func(value *netlink.AttributeDecoder) error {
						if value.Len() != 1 || !value.Next() || value.Type() != unix.NFTA_DATA_VALUE || !bytes.Equal(value.Bytes(), x.Data) {
							return errNFTMismatch
						}
						return nil
					})
				case *expr.Masq:
					if name != "masq" || data.Len() != 0 {
						return errNFTMismatch
					}
				default:
					return errNFTMismatch
				}
				return data.Err()
			})
			return e.Err()
		})
	}
	return list.Err()
}

func (conn *nftReader) chainRules(chain *nftables.Chain) ([]netlink.Message, error) {
	a := netlink.NewAttributeEncoder()
	a.String(unix.NFTA_RULE_TABLE, chain.Table.Name)
	a.String(unix.NFTA_RULE_CHAIN, chain.Name)
	msg, err := nftMessage(unix.NFT_MSG_GETRULE, chain.Table.Family, netlink.Dump, a)
	if err != nil {
		return nil, err
	}
	rules, err := conn.wire.Execute(msg)
	if err != nil {
		return nil, err
	}
	for _, rule := range rules {
		if rule.Header.Type != unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWRULE || rule.Header.Flags&unix.NLM_F_DUMP_INTR != 0 || len(rule.Data) < 4 || nftables.TableFamily(rule.Data[0]) != chain.Table.Family {
			return nil, errNFTUnavailable
		}
	}
	return rules, nil
}

func (p *nftProjection) chain(conn *nftReader, chain *nftables.Chain) error {
	if err := p.metadata("chain", chain); err != nil {
		return err
	}
	rules, err := conn.chainRules(chain)
	if err != nil {
		return err
	}
	p.rules += len(rules)
	if p.rules > 3*egress.MaxExpansion+64 {
		return errNFTBounds
	}
	for _, rule := range rules {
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

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressdns"
	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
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

// InstallFreshNamespace rejects existing managed tables. Callers must already
// hold custody and have verified the newly made or never-claimed namespace.
func InstallFreshNamespace(script string, native bool) error {
	if !native {
		return nft(freshNamespaceScript.Replace(script))
	}
	return applyNamespaceScriptNetlink(script, true)
}

func applyNamespaceScriptNetlink(script string, exclusive bool) error {
	spec, err := parseNamespaceNFTScript(script)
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

// This is a recognizer for the two private renderers, NOT a general nft
// interpreter. Consume the whole projection in compiler order. Every fixed
// rule is paired with its lowering below; variable rules match complete
// lines, including marks, verdicts and audit identities. A missing rule,
// changed directive or extra line invalidates the entire plan before I/O.
type namespaceParser struct {
	spec                    namespaceRulesetSpec
	rest                    string
	line                    int
	err                     error
	table                   *nftables.Table
	chain                   *nftables.Chain
	domains                 map[string]*nftables.Set
	guest4, guest6, uplink6 netip.Addr
	generation              uint32
	group                   uint16
	preserve                bool
	published               []string
}

func parseNamespaceNFTScript(script string) (*namespaceRulesetSpec, error) {
	if len(script) == 0 || len(script) > maxNFTRulesetBytes {
		return nil, errors.New("invalid namespace nft script size")
	}
	p := namespaceParser{rest: script, domains: make(map[string]*nftables.Set)}
	p.startTable(nftables.TableFamilyINet, egressdns.NFTTableName)
	for _, name := range []string{"denied_packets", "audit_suppressed", "allowed_flows"} {
		p.expect("counter " + name + " {}")
		p.spec.counters = append(p.spec.counters, &nftables.CounterObj{Table: p.table, Name: name})
	}
	p.domainSets()
	if p.peek() == "chain neighbor {" {
		p.guest6 = p.neighbor("neighbor")
		p.uplink6 = p.neighbor("uplink_neighbor")
	}
	p.denied()
	p.guest()
	p.filterHooks()
	p.expect("}")
	p.arp()
	p.nat()
	if p.err != nil {
		return nil, p.err
	}
	if p.rest != "" || len(p.domains) != 0 {
		return nil, errors.New("unexpected trailing nft input or unreferenced domain set")
	}
	return &p.spec, nil
}

func (p *namespaceParser) peek() string {
	if p.err != nil {
		return ""
	}
	line, _, _ := strings.Cut(p.rest, "\n")
	return strings.TrimSpace(line)
}

func (p *namespaceParser) take() string {
	line, rest, _ := strings.Cut(p.rest, "\n")
	p.rest = rest
	p.line++
	return strings.TrimSpace(line)
}

func (p *namespaceParser) fail(what string) {
	if p.err == nil {
		p.err = fmt.Errorf("invalid namespace nft script at line %d: %s", p.line, what)
	}
}

func (p *namespaceParser) expect(want string) {
	if p.err == nil && p.take() != want {
		p.fail("expected " + want)
	}
}

func (p *namespaceParser) match(pattern *regexp.Regexp) []string {
	if p.err != nil {
		return nil
	}
	m := pattern.FindStringSubmatch(p.take())
	if m == nil {
		p.fail("unexpected directive or rule")
	}
	return m
}

func (p *namespaceParser) positive(text string, max uint32) uint32 {
	v, err := strconv.ParseUint(text, 10, 32)
	if err != nil || v == 0 || v > uint64(max) {
		p.fail("out-of-range number")
	}
	return uint32(v)
}

func (p *namespaceParser) addr(text string, ipv6 bool) netip.Addr {
	a, err := netip.ParseAddr(text)
	if err != nil || a.Is6() != ipv6 || a.Zone() != "" || a.Is4In6() {
		p.fail("unexpected address family")
	}
	return a
}

func (p *namespaceParser) startTable(family nftables.TableFamily, name string) {
	id := "inet " + name
	if family == nftables.TableFamilyARP {
		id = "arp " + name
	}
	p.expect("add table " + id)
	p.expect("flush table " + id)
	p.expect("table " + id + " {")
	p.table = &nftables.Table{Family: family, Name: name}
	p.spec.tables = append(p.spec.tables, p.table)
}

func (p *namespaceParser) startChain(name string) {
	p.expect("chain " + name + " {")
	p.chain = &nftables.Chain{Table: p.table, Name: name}
	p.spec.chains = append(p.spec.chains, p.chain)
}

func (p *namespaceParser) filterChain(name string, hook *nftables.ChainHook, priority *nftables.ChainPriority, policy nftables.ChainPolicy) {
	p.startChain(name)
	verdict := "drop"
	if policy == nftables.ChainPolicyAccept {
		verdict = "accept"
	}
	p.expect(fmt.Sprintf("type filter hook %s priority %d; policy %s;", name, *priority, verdict))
	p.chain.Type, p.chain.Hooknum, p.chain.Priority, p.chain.Policy = nftables.ChainTypeFilter, hook, priority, &policy
}

func (p *namespaceParser) emit(r nftExprs) {
	if p.err == nil {
		p.spec.rules = append(p.spec.rules, &nftables.Rule{Table: p.table, Chain: p.chain, Exprs: r})
	}
}

func (p *namespaceParser) rule(text string, r nftExprs) {
	p.expect(text)
	p.emit(r)
}

func (p *namespaceParser) addSet(set *nftables.Set, elements []nftables.SetElement) *nftables.Set {
	// IDs are transaction-local. Assign them explicitly: v0.3.0 otherwise
	// increments a process-global allocator across concurrent slot installs.
	set.ID = uint32(len(p.spec.sets) + 1)
	set.Table = p.table
	p.spec.sets = append(p.spec.sets, namespaceSet{set, elements, len(p.spec.rules)})
	return set
}

func (p *namespaceParser) anonymous(key nftables.SetDatatype, interval bool, elems []nftables.SetElement) *nftables.Set {
	set := &nftables.Set{Name: "__set%d", KeyType: key, Anonymous: true, Constant: true, Interval: interval, AutoMerge: interval}
	// libnftables counts the implicit upper boundary past port 65535 in
	// NFTA_SET_DESC_SIZE, even though it emits no key for that boundary.
	if interval && !elems[len(elems)-1].IntervalEnd {
		set.Size = uint32(len(elems) + 1)
	}
	return p.addSet(set, elems)
}

func (p *namespaceParser) values(key nftables.SetDatatype, values ...[]byte) *nftables.Set {
	elems := make([]nftables.SetElement, len(values))
	for i, v := range values {
		elems[i].Key = v
	}
	return p.anonymous(key, false, elems)
}

const publishedPortPattern = `([0-9]+(?:-[0-9]+)?|\{ [0-9, -]+ \})`

var (
	setLine         = regexp.MustCompile(`^set ([a-z0-9_]+) \{$`)
	sizeLine        = regexp.MustCompile(`^size ([0-9]+)$`)
	neighborLine    = regexp.MustCompile(`^ip6 saddr ([^ ]+) ip6 daddr \{ ([^ ]+), ([^ ]+) \} ip6 hoplimit 255 icmpv6 type nd-neighbor-solicit icmpv6 code 0 @th,64,128 0x([0-9a-f]{32}) accept$`)
	limitLine       = regexp.MustCompile(`^limit rate ([0-9]+)/second burst ([0-9]+) packets log prefix "cg1:([0-9]+):0" group ([0-9]+) snaplen 128 queue-threshold 1 return$`)
	guestSourceLine = regexp.MustCompile(`^meta nfproto ipv4 ip saddr != ([^ ]+) jump denied$`)
	allowLine       = regexp.MustCompile(`^ct direction original (ip6?) daddr ([^ ]+) meta l4proto (tcp|udp) (tcp|udp) dport \{ ([0-9, -]+) \} ct mark set (0x[0-9a-f]{8}) counter name allowed_flows log prefix "(cg1:[0-9]+:[0-9]+)" group ([0-9]+) snaplen 128 queue-threshold 1 accept$`)
	publishedLine   = regexp.MustCompile(`^iifname "uplink" oifname "tap0" ip daddr ([^ ]+) ct direction original ct state new tcp dport ` + publishedPortPattern + ` ct mark set (0x[0-9a-f]{8}) accept$`)
	arpLine         = regexp.MustCompile(`^arp operation \{ request, reply \} arp saddr ip ([^ ]+) arp daddr ip ([^ ]+) accept$`)
	dnatLine        = regexp.MustCompile(`^iifname "(tap0|uplink)" ip daddr ([^ ]+) (tcp|udp) dport ` + publishedPortPattern + ` dnat ip to ([^ ]+);$`)
)

func (p *namespaceParser) domainSets() {
	for strings.HasPrefix(p.peek(), "set ") {
		m := p.match(setLine)
		if m == nil {
			return
		}
		name := m[1]
		family := domainSetFamily(name)
		if family == "" || p.domains[name] != nil || len(p.domains) >= egress.MaxExpansion {
			p.fail("invalid domain set")
			return
		}
		key := nftables.TypeIPAddr
		if family == "ipv6" {
			key = nftables.TypeIP6Addr
		}
		p.expect("type " + key.Name)
		p.expect("flags timeout")
		m = p.match(sizeLine)
		if m == nil {
			return
		}
		size := p.positive(m[1], egress.MaxDomainSetElements)
		p.expect("}")
		p.domains[name] = p.addSet(&nftables.Set{Name: name, KeyType: key, KeyByteOrder: binaryutil.BigEndian, HasTimeout: true, Size: size}, nil)
	}
}

func (p *namespaceParser) neighbor(name string) netip.Addr {
	p.startChain(name)
	m := p.match(neighborLine)
	if m == nil {
		return netip.Addr{}
	}
	source, gateway, multicast := p.addr(m[1], true), p.addr(m[2], true), p.addr(m[3], true)
	if p.err != nil {
		return netip.Addr{}
	}
	if m[4] != fmt.Sprintf("%x", gateway.As16()) || !multicast.IsMulticast() {
		p.fail("invalid neighbor solicitation target")
	}
	base := func() nftExprs {
		return nftExprs{}.nfproto(unix.NFPROTO_IPV6).network(8, 16).eq(source.AsSlice()).network(24, 16)
	}
	nd := func(r nftExprs, kind byte, target netip.Addr) nftExprs {
		return r.network(7, 1).eq([]byte{255}).l4proto(unix.IPPROTO_ICMPV6).
			transport(0, 2).eq([]byte{kind, 0}).transport(8, 16).eq(target.AsSlice()).accept()
	}
	dests := p.values(nftables.TypeIP6Addr, gateway.AsSlice(), multicast.AsSlice())
	p.emit(nd(base().lookup(dests, false), 135, gateway))
	p.rule(fmt.Sprintf("ip6 saddr %s ip6 daddr %s ip6 hoplimit 255 icmpv6 type nd-neighbor-advert icmpv6 code 0 @th,64,128 0x%x accept", source, gateway, source.As16()),
		nd(base().eq(gateway.AsSlice()), 136, source))
	p.expect("}")
	return source
}

func (p *namespaceParser) denied() {
	p.startChain("denied_log")
	m := p.match(limitLine)
	if m == nil {
		return
	}
	rate, burst := p.positive(m[1], 10000), p.positive(m[2], 10000)
	p.generation, p.group = p.positive(m[3], 65535), uint16(p.positive(m[4], 65535))
	r := nftExprs{&expr.Limit{Type: expr.LimitTypePkts, Unit: expr.LimitTimeSecond, Rate: uint64(rate), Burst: burst}}
	p.emit(r.log("cg1:"+m[3]+":0", p.group).verdict(expr.VerdictReturn))
	p.rule("counter name audit_suppressed", nftExprs{}.counter("audit_suppressed"))
	p.expect("}")
	p.startChain("denied")
	p.rule("counter name denied_packets jump denied_log", nftExprs{}.counter("denied_packets").jump("denied_log"))
	p.rule("drop", nftExprs{}.verdict(expr.VerdictDrop))
	p.expect("}")
}

func (p *namespaceParser) invalidState() nftExprs {
	set := p.values(nftables.TypeCTState, native32(expr.CtStateBitINVALID), native32(expr.CtStateBitUNTRACKED))
	return nftExprs{}.ct(expr.CtKeySTATE).lookup(set, false)
}

const maskedPublished = "ct mark & 0x0000ffff == 0x0000ffff"

func (p *namespaceParser) publishedMatch() string {
	if p.preserve {
		return maskedPublished
	}
	return fmt.Sprintf("ct mark 0x%08x", p.generation<<16|0xffff)
}

func (p *namespaceParser) generationMatch() string {
	return fmt.Sprintf("ct mark & 0xffff0000 == 0x%08x", p.generation<<16)
}

func (p *namespaceParser) originalMatch() string {
	return "ct direction original " + p.generationMatch() + " ct mark & 0x0000ffff != 0xffff accept"
}

func (p *namespaceParser) guest() {
	p.startChain("guest")
	p.rule("ct state { invalid, untracked } jump denied", p.invalidState().jump("denied"))
	m := p.match(guestSourceLine)
	if m == nil {
		return
	}
	p.guest4 = p.addr(m[1], false)
	p.emit(nftExprs{}.nfproto(unix.NFPROTO_IPV4).network(12, 4).cmp(expr.CmpOpNeq, p.guest4.AsSlice()).jump("denied"))
	v6 := nftExprs{}.nfproto(unix.NFPROTO_IPV6)
	if p.guest6.IsValid() {
		p.rule("meta nfproto ipv6 ip6 saddr != "+p.guest6.String()+" jump denied", v6.network(8, 16).cmp(expr.CmpOpNeq, p.guest6.AsSlice()).jump("denied"))
	} else {
		p.rule("meta nfproto ipv6 jump denied", v6.jump("denied"))
	}
	p.rule("meta nfproto ipv4 ip hdrlength != 5 jump denied", nftExprs{}.nfproto(unix.NFPROTO_IPV4).network(0, 1).mask([]byte{15}).cmp(expr.CmpOpNeq, []byte{5}).jump("denied"))
	rt := &expr.Exthdr{DestRegister: 1, Type: 43, Len: 1, Flags: unix.NFT_EXTHDR_F_PRESENT, Op: expr.ExthdrOpIpv6}
	p.rule("exthdr rt exists jump denied", append(nftExprs{}.nfproto(unix.NFPROTO_IPV6), rt).eq([]byte{1}).jump("denied"))
	protocols := p.values(nftables.TypeInetProto, []byte{unix.IPPROTO_TCP}, []byte{unix.IPPROTO_UDP})
	p.rule("meta l4proto != { tcp, udp } jump denied", nftExprs{}.meta(expr.MetaKeyL4PROTO).lookup(protocols, true).jump("denied"))
	p.rule("th sport 0 jump denied", nftExprs{}.transport(0, 2).eq(be16(0)).jump("denied"))
	p.rule("th dport 0 jump denied", nftExprs{}.transport(2, 2).eq(be16(0)).jump("denied"))
	mark := p.generation << 16
	p.preserve = p.peek() == "ct direction reply "+maskedPublished+" accept"
	p.rule("ct direction reply "+p.publishedMatch()+" accept", nftExprs{}.reply().published(mark, p.preserve).accept())
	p.rule(p.originalMatch(), nftExprs{}.originalGeneration(mark).accept())
	for number := uint32(1); strings.HasPrefix(p.peek(), "ct direction original "); number++ {
		p.allow(number)
	}
	p.rule("jump denied", nftExprs{}.jump("denied"))
	p.expect("}")
}

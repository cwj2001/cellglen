// Package egressdns implements bounded DNS wire validation, pinned numeric
// upstream transport, and install-before-positive-reply forwarding for N1
// domain egress allowlists. It performs no privileged nftables or namespace
// mutations itself; callers supply a LeaseInstaller callback that confirms the
// native lease deadline before any positive DNS reply is returned.
package egressdns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	MaxQueryBytes          = 1232
	MaxUDPResponseBytes    = 512
	MaxTCPResponseBytes    = 4096
	MaxAnswerRecords       = 64
	MaxCNAMEChain          = 8
	MaxAddresses           = 16
	DefaultMaxTTL          = 300 * time.Second
	MaxAllowedTTL          = time.Duration(egress.MaxDomainTTL) * time.Second
	DefaultUpstreamTimeout = 2 * time.Second
)

var (
	ErrMalformedQuery       = errors.New("dns_malformed_query")
	ErrUnsupportedQType     = errors.New("dns_unsupported_qtype")
	ErrDomainNotPermitted   = errors.New("dns_domain_not_permitted")
	ErrMalformedResponse    = errors.New("dns_malformed_response")
	ErrQueryIDMismatch      = errors.New("dns_query_id_mismatch")
	ErrQuestionMismatch     = errors.New("dns_question_mismatch")
	ErrCNAMECycle           = errors.New("dns_cname_cycle")
	ErrCNAMEChainLimit      = errors.New("dns_cname_chain_limit")
	ErrZeroTTL              = errors.New("dns_zero_ttl")
	ErrTooManyAnswers       = errors.New("dns_too_many_answers")
	ErrTooManyAddresses     = errors.New("dns_too_many_addresses")
	ErrUnrelatedAnswer      = errors.New("dns_unrelated_answer")
	ErrProtectedDestination = errors.New("dns_protected_destination")
	ErrInstallFailed        = errors.New("dns_lease_install_failed")
	ErrLeaseExpired         = errors.New("dns_lease_expired")
	ErrUpstreamFailed       = errors.New("dns_upstream_failed")
	ErrResponseTooLarge     = errors.New("dns_response_too_large")
)

// Query is a validated single-question DNS query from a guest.
type Query struct {
	ID               uint16
	RawName          dnsmessage.Name
	CanonicalName    string
	Type             dnsmessage.Type
	RecursionDesired bool
	MaxReplyBytes    int
	hasQuestion      bool
}

// ParsedAnswer is the strictly attributed address result extracted from an
// upstream DNS response.
type ParsedAnswer struct {
	RCode     dnsmessage.RCode
	Addresses []netip.Addr
	MinTTL    time.Duration
	CNAMEHops int
}

// ParseQuery validates a raw guest DNS query packet. It requires exactly one
// IN-class question, zero answers and authorities, at most one OPT additional
// record, and no trailing bytes. When the query is structurally valid but asks
// for a record type other than A or AAAA, it returns the partial Query along
// with ErrUnsupportedQType so the caller can emit a clean REFUSED reply.
func ParseQuery(wire []byte, tcp bool) (Query, error) {
	if len(wire) < 12 || len(wire) > MaxQueryBytes {
		return Query{}, ErrMalformedQuery
	}
	var p dnsmessage.Parser
	h, err := p.Start(wire)
	if err != nil {
		return Query{}, fmt.Errorf("%w: %v", ErrMalformedQuery, err)
	}
	maxReply := MaxUDPResponseBytes
	if tcp {
		maxReply = MaxTCPResponseBytes
	}
	q := Query{
		ID:               h.ID,
		RecursionDesired: h.RecursionDesired,
		MaxReplyBytes:    maxReply,
	}
	if h.Response || h.OpCode != 0 || h.Truncated || h.RCode != dnsmessage.RCodeSuccess {
		return q, ErrMalformedQuery
	}
	question, err := p.Question()
	if err != nil {
		return q, fmt.Errorf("%w: missing question", ErrMalformedQuery)
	}
	if _, err := p.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return q, fmt.Errorf("%w: exactly one question required", ErrMalformedQuery)
	}
	if question.Class != dnsmessage.ClassINET {
		return q, fmt.Errorf("%w: only IN class supported", ErrMalformedQuery)
	}
	q.RawName = question.Name
	q.Type = question.Type
	q.hasQuestion = true

	if _, err := p.AnswerHeader(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return q, fmt.Errorf("%w: query cannot contain answers", ErrMalformedQuery)
	}
	if _, err := p.AuthorityHeader(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return q, fmt.Errorf("%w: query cannot contain authorities", ErrMalformedQuery)
	}
	optCount := 0
	for {
		ah, err := p.AdditionalHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return q, fmt.Errorf("%w: invalid additional header", ErrMalformedQuery)
		}
		if ah.Type != dnsmessage.TypeOPT || ah.Name.String() != "." {
			return q, fmt.Errorf("%w: unexpected additional record", ErrMalformedQuery)
		}
		optCount++
		if optCount > 1 {
			return q, fmt.Errorf("%w: duplicate OPT record", ErrMalformedQuery)
		}
		if _, err := p.OPTResource(); err != nil {
			return q, fmt.Errorf("%w: malformed OPT record", ErrMalformedQuery)
		}
	}
	if err := verifyExactPacketLength(wire); err != nil {
		return q, fmt.Errorf("%w: %v", ErrMalformedQuery, err)
	}
	if question.Type != dnsmessage.TypeA && question.Type != dnsmessage.TypeAAAA {
		return q, ErrUnsupportedQType
	}
	canonical, err := egress.CanonicalDomainName(question.Name.String())
	if err != nil {
		return q, fmt.Errorf("%w: %v", ErrMalformedQuery, err)
	}
	q.CanonicalName = canonical
	return q, nil
}

// BuildUpstreamQuery builds a fresh minimal canonical DNS query packet for the
// pinned numeric upstream resolver using an independently generated query ID.
func BuildUpstreamQuery(id uint16, canonicalName string, qtype dnsmessage.Type) ([]byte, error) {
	if qtype != dnsmessage.TypeA && qtype != dnsmessage.TypeAAAA {
		return nil, ErrUnsupportedQType
	}
	canonical, err := egress.CanonicalDomainName(canonicalName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedQuery, err)
	}
	name, err := dnsmessage.NewName(canonical + ".")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedQuery, err)
	}
	b := dnsmessage.NewBuilder(make([]byte, 0, 128), dnsmessage.Header{
		ID:               id,
		RecursionDesired: true,
	})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{
		Name:  name,
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		return nil, err
	}
	return b.Finish()
}

type cnameEntry struct {
	target string
	ttl    uint32
}

type addrEntry struct {
	addr netip.Addr
	ttl  uint32
}

// ParseUpstreamResponse strictly validates an upstream DNS reply against the
// expected query ID, canonical question name, and query type. It walks a
// bounded cycle-free CNAME chain starting at expectedCanonicalName, rejects
// zero-TTL or unsolicited answer records, deduplicates terminal addresses, and
// returns the minimum positive TTL across the chain and answer addresses.
func ParseUpstreamResponse(wire []byte, expectedID uint16, expectedCanonicalName string, expectedType dnsmessage.Type) (ParsedAnswer, error) {
	if len(wire) < 12 {
		return ParsedAnswer{}, ErrMalformedResponse
	}
	if len(wire) > MaxTCPResponseBytes {
		return ParsedAnswer{}, ErrResponseTooLarge
	}
	if expectedType != dnsmessage.TypeA && expectedType != dnsmessage.TypeAAAA {
		return ParsedAnswer{}, ErrUnsupportedQType
	}
	expectedName, err := egress.CanonicalDomainName(expectedCanonicalName)
	if err != nil {
		return ParsedAnswer{}, fmt.Errorf("%w: %v", ErrMalformedQuery, err)
	}
	var p dnsmessage.Parser
	h, err := p.Start(wire)
	if err != nil {
		return ParsedAnswer{}, fmt.Errorf("%w: %v", ErrMalformedResponse, err)
	}
	if h.ID != expectedID {
		return ParsedAnswer{}, ErrQueryIDMismatch
	}
	if !h.Response || h.OpCode != 0 || h.Truncated {
		return ParsedAnswer{}, ErrMalformedResponse
	}
	q, err := p.Question()
	if err != nil {
		return ParsedAnswer{}, fmt.Errorf("%w: missing question", ErrMalformedResponse)
	}
	if _, err := p.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return ParsedAnswer{}, fmt.Errorf("%w: multiple questions", ErrMalformedResponse)
	}
	qName, err := egress.CanonicalDomainName(q.Name.String())
	if err != nil || q.Class != dnsmessage.ClassINET || q.Type != expectedType || qName != expectedName {
		return ParsedAnswer{}, ErrQuestionMismatch
	}
	if h.RCode == dnsmessage.RCodeNameError {
		if err := p.SkipAllAnswers(); err != nil {
			return ParsedAnswer{}, fmt.Errorf("%w: %v", ErrMalformedResponse, err)
		}
		if err := p.SkipAllAuthorities(); err != nil {
			return ParsedAnswer{}, fmt.Errorf("%w: %v", ErrMalformedResponse, err)
		}
		if err := p.SkipAllAdditionals(); err != nil {
			return ParsedAnswer{}, fmt.Errorf("%w: %v", ErrMalformedResponse, err)
		}
		return ParsedAnswer{RCode: dnsmessage.RCodeNameError}, nil
	}
	if h.RCode != dnsmessage.RCodeSuccess {
		return ParsedAnswer{}, fmt.Errorf("%w: rcode=%s", ErrUpstreamFailed, h.RCode)
	}

	cnames := make(map[string]cnameEntry)
	addrsByOwner := make(map[string][]addrEntry)
	answerCount := 0
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return ParsedAnswer{}, fmt.Errorf("%w: %v", ErrMalformedResponse, err)
		}
		answerCount++
		if answerCount > MaxAnswerRecords {
			return ParsedAnswer{}, ErrTooManyAnswers
		}
		if ah.Class != dnsmessage.ClassINET {
			return ParsedAnswer{}, fmt.Errorf("%w: non-IN answer class", ErrMalformedResponse)
		}
		owner, err := egress.CanonicalDomainName(ah.Name.String())
		if err != nil {
			return ParsedAnswer{}, fmt.Errorf("%w: invalid answer owner", ErrMalformedResponse)
		}
		switch ah.Type {
		case dnsmessage.TypeCNAME:
			cn, err := p.CNAMEResource()
			if err != nil {
				return ParsedAnswer{}, fmt.Errorf("%w: invalid CNAME", ErrMalformedResponse)
			}
			target, err := egress.CanonicalDomainName(cn.CNAME.String())
			if err != nil {
				return ParsedAnswer{}, fmt.Errorf("%w: invalid CNAME target", ErrMalformedResponse)
			}
			if prev, exists := cnames[owner]; exists {
				if prev.target != target {
					return ParsedAnswer{}, fmt.Errorf("%w: conflicting CNAME targets", ErrMalformedResponse)
				}
				if ah.TTL < prev.ttl {
					prev.ttl = ah.TTL
					cnames[owner] = prev
				}
			} else {
				cnames[owner] = cnameEntry{target: target, ttl: ah.TTL}
			}
		case expectedType:
			var addr netip.Addr
			if expectedType == dnsmessage.TypeA {
				a, err := p.AResource()
				if err != nil {
					return ParsedAnswer{}, fmt.Errorf("%w: invalid A record", ErrMalformedResponse)
				}
				addr = netip.AddrFrom4(a.A)
			} else {
				aaaa, err := p.AAAAResource()
				if err != nil {
					return ParsedAnswer{}, fmt.Errorf("%w: invalid AAAA record", ErrMalformedResponse)
				}
				addr = netip.AddrFrom16(aaaa.AAAA)
				if addr.Is4In6() {
					return ParsedAnswer{}, fmt.Errorf("%w: IPv4-mapped AAAA rejected", ErrMalformedResponse)
				}
			}
			addrsByOwner[owner] = append(addrsByOwner[owner], addrEntry{addr: addr, ttl: ah.TTL})
		default:
			return ParsedAnswer{}, fmt.Errorf("%w: unexpected answer type %s", ErrUnrelatedAnswer, ah.Type)
		}
	}
	if err := p.SkipAllAuthorities(); err != nil {
		return ParsedAnswer{}, fmt.Errorf("%w: %v", ErrMalformedResponse, err)
	}
	if err := p.SkipAllAdditionals(); err != nil {
		return ParsedAnswer{}, fmt.Errorf("%w: %v", ErrMalformedResponse, err)
	}

	for owner := range cnames {
		if len(addrsByOwner[owner]) > 0 {
			return ParsedAnswer{}, fmt.Errorf("%w: CNAME coexists with address record", ErrMalformedResponse)
		}
	}

	current := expectedName
	visited := map[string]struct{}{current: {}}
	hops := 0
	hasTTL := false
	var minTTL uint32
	updateMinTTL := func(ttl uint32) error {
		if ttl == 0 {
			return ErrZeroTTL
		}
		if !hasTTL || ttl < minTTL {
			minTTL = ttl
			hasTTL = true
		}
		return nil
	}
	for {
		cn, ok := cnames[current]
		if !ok {
			break
		}
		hops++
		if hops > MaxCNAMEChain {
			return ParsedAnswer{}, ErrCNAMEChainLimit
		}
		if err := updateMinTTL(cn.ttl); err != nil {
			return ParsedAnswer{}, err
		}
		if _, seen := visited[cn.target]; seen {
			return ParsedAnswer{}, ErrCNAMECycle
		}
		visited[cn.target] = struct{}{}
		current = cn.target
	}

	// Reject any unsolicited CNAME or address record outside the walked chain.
	for owner := range cnames {
		if _, ok := visited[owner]; !ok {
			return ParsedAnswer{}, ErrUnrelatedAnswer
		}
	}
	for owner := range addrsByOwner {
		if owner != current {
			return ParsedAnswer{}, ErrUnrelatedAnswer
		}
	}

	rawAddrs := addrsByOwner[current]
	if len(rawAddrs) == 0 {
		return ParsedAnswer{RCode: dnsmessage.RCodeSuccess, CNAMEHops: hops}, nil
	}
	seenAddr := make(map[netip.Addr]struct{}, len(rawAddrs))
	unique := make([]netip.Addr, 0, len(rawAddrs))
	for _, entry := range rawAddrs {
		if err := updateMinTTL(entry.ttl); err != nil {
			return ParsedAnswer{}, err
		}
		if _, dup := seenAddr[entry.addr]; dup {
			continue
		}
		seenAddr[entry.addr] = struct{}{}
		unique = append(unique, entry.addr)
		if len(unique) > MaxAddresses {
			return ParsedAnswer{}, ErrTooManyAddresses
		}
	}
	return ParsedAnswer{
		RCode:     dnsmessage.RCodeSuccess,
		Addresses: unique,
		MinTTL:    time.Duration(minTTL) * time.Second,
		CNAMEHops: hops,
	}, nil
}

// BuildEmptyReply builds a minimal DNS response with zero answers (such as
// NODATA, NXDOMAIN, REFUSED, SERVFAIL, FORMERR, or a UDP TC=1 truncation
// notice).
func BuildEmptyReply(q Query, rcode dnsmessage.RCode, truncated bool) ([]byte, error) {
	b := dnsmessage.NewBuilder(make([]byte, 0, 128), dnsmessage.Header{
		ID:                 q.ID,
		Response:           true,
		OpCode:             0,
		Truncated:          truncated,
		RecursionDesired:   q.RecursionDesired,
		RecursionAvailable: true,
		RCode:              rcode,
	})
	if q.hasQuestion {
		if err := b.StartQuestions(); err != nil {
			return nil, err
		}
		if err := b.Question(dnsmessage.Question{
			Name:  q.RawName,
			Type:  q.Type,
			Class: dnsmessage.ClassINET,
		}); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

// replyTemplate holds a pre-packed, pre-validated flattened address reply wire
// buffer together with the exact 4-byte TTL field offsets for every answer RR.
// Building and validating the template before calling LeaseInstaller ensures
// that serializing the reply cannot fail after a native lease is installed, and
// lets the forwarder stamp the exact aged remaining TTL in place.
type replyTemplate struct {
	wire       []byte
	ttlOffsets []int
}

const placeholderTTL uint32 = 0x55aa55aa

func buildReplyTemplate(q Query, addrs []netip.Addr, maxBytes int) (replyTemplate, bool, error) {
	if !q.hasQuestion || len(addrs) == 0 {
		return replyTemplate{}, false, ErrMalformedQuery
	}
	b := dnsmessage.NewBuilder(make([]byte, 0, 128+len(addrs)*32), dnsmessage.Header{
		ID:                 q.ID,
		Response:           true,
		OpCode:             0,
		RecursionDesired:   q.RecursionDesired,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return replyTemplate{}, false, err
	}
	if err := b.Question(dnsmessage.Question{
		Name:  q.RawName,
		Type:  q.Type,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		return replyTemplate{}, false, err
	}
	if err := b.StartAnswers(); err != nil {
		return replyTemplate{}, false, err
	}
	expectedRDLen := uint16(4)
	if q.Type == dnsmessage.TypeAAAA {
		expectedRDLen = 16
	}
	for _, addr := range addrs {
		hdr := dnsmessage.ResourceHeader{
			Name:  q.RawName,
			Type:  q.Type,
			Class: dnsmessage.ClassINET,
			TTL:   placeholderTTL,
		}
		if q.Type == dnsmessage.TypeA {
			if !addr.Is4() {
				return replyTemplate{}, false, ErrMalformedResponse
			}
			if err := b.AResource(hdr, dnsmessage.AResource{A: addr.As4()}); err != nil {
				return replyTemplate{}, false, err
			}
		} else {
			if !addr.Is6() || addr.Is4In6() {
				return replyTemplate{}, false, ErrMalformedResponse
			}
			if err := b.AAAAResource(hdr, dnsmessage.AAAAResource{AAAA: addr.As16()}); err != nil {
				return replyTemplate{}, false, err
			}
		}
	}
	wire, err := b.Finish()
	if err != nil {
		return replyTemplate{}, false, err
	}
	if len(wire) > maxBytes {
		return replyTemplate{}, true, nil
	}
	offsets, err := locateAnswerTTLOffsets(wire, q.Type, expectedRDLen, len(addrs))
	if err != nil {
		return replyTemplate{}, false, err
	}
	// Independently verify round-trip wire validity before any native install.
	var check dnsmessage.Parser
	if _, err := check.Start(wire); err != nil {
		return replyTemplate{}, false, err
	}
	if err := check.SkipAllQuestions(); err != nil {
		return replyTemplate{}, false, err
	}
	if err := check.SkipAllAnswers(); err != nil {
		return replyTemplate{}, false, err
	}
	return replyTemplate{wire: wire, ttlOffsets: offsets}, false, nil
}

func (t *replyTemplate) stampTTL(seconds uint32) []byte {
	for _, off := range t.ttlOffsets {
		binary.BigEndian.PutUint32(t.wire[off:off+4], seconds)
	}
	return t.wire
}

func skipWireName(wire []byte, off int) (int, error) {
	if off < 12 || off >= len(wire) {
		return 0, fmt.Errorf("name offset out of bounds")
	}
	jumped := false
	endOff := 0
	totalLen := 0
	hops := 0
	cur := off
	for {
		if cur >= len(wire) {
			return 0, fmt.Errorf("truncated domain name")
		}
		b := wire[cur]
		switch b & 0xc0 {
		case 0x00:
			if b == 0 {
				if !jumped {
					return cur + 1, nil
				}
				return endOff, nil
			}
			labelLen := int(b)
			totalLen += 1 + labelLen
			if totalLen > 255 || cur+1+labelLen >= len(wire) {
				return 0, fmt.Errorf("invalid domain label")
			}
			cur += 1 + labelLen
		case 0xc0:
			if cur+1 >= len(wire) {
				return 0, fmt.Errorf("truncated compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(wire[cur:cur+2]) & 0x3fff)
			if ptr < 12 || ptr >= cur {
				return 0, fmt.Errorf("invalid compression pointer")
			}
			if !jumped {
				endOff = cur + 2
				jumped = true
			}
			hops++
			if hops > 128 {
				return 0, fmt.Errorf("compression pointer loop")
			}
			cur = ptr
		default:
			return 0, fmt.Errorf("reserved label bits")
		}
	}
}

func verifyExactPacketLength(wire []byte) error {
	if len(wire) < 12 {
		return fmt.Errorf("short header")
	}
	qd := int(binary.BigEndian.Uint16(wire[4:6]))
	an := int(binary.BigEndian.Uint16(wire[6:8]))
	ns := int(binary.BigEndian.Uint16(wire[8:10]))
	ar := int(binary.BigEndian.Uint16(wire[10:12]))
	off := 12
	for range qd {
		var err error
		off, err = skipWireName(wire, off)
		if err != nil {
			return err
		}
		if off+4 > len(wire) {
			return fmt.Errorf("truncated question")
		}
		off += 4
	}
	for range an + ns + ar {
		var err error
		off, err = skipWireName(wire, off)
		if err != nil {
			return err
		}
		if off+10 > len(wire) {
			return fmt.Errorf("truncated resource header")
		}
		rdlen := int(binary.BigEndian.Uint16(wire[off+8 : off+10]))
		off += 10
		if off+rdlen > len(wire) {
			return fmt.Errorf("truncated resource data")
		}
		off += rdlen
	}
	if off != len(wire) {
		return fmt.Errorf("trailing wire bytes")
	}
	return nil
}

func locateAnswerTTLOffsets(wire []byte, wantType dnsmessage.Type, wantRDLen uint16, wantCount int) ([]int, error) {
	if len(wire) < 12 {
		return nil, fmt.Errorf("short reply")
	}
	qd := int(binary.BigEndian.Uint16(wire[4:6]))
	an := int(binary.BigEndian.Uint16(wire[6:8]))
	ns := int(binary.BigEndian.Uint16(wire[8:10]))
	ar := int(binary.BigEndian.Uint16(wire[10:12]))
	if qd != 1 || an != wantCount || ns != 0 || ar != 0 {
		return nil, fmt.Errorf("unexpected reply section counts")
	}
	off, err := skipWireName(wire, 12)
	if err != nil {
		return nil, err
	}
	if off+4 > len(wire) {
		return nil, fmt.Errorf("truncated reply question")
	}
	off += 4
	offsets := make([]int, 0, an)
	for range an {
		off, err = skipWireName(wire, off)
		if err != nil {
			return nil, err
		}
		if off+10 > len(wire) {
			return nil, fmt.Errorf("truncated reply answer")
		}
		rrType := dnsmessage.Type(binary.BigEndian.Uint16(wire[off : off+2]))
		rrClass := dnsmessage.Class(binary.BigEndian.Uint16(wire[off+2 : off+4]))
		ttlOff := off + 4
		ttlVal := binary.BigEndian.Uint32(wire[ttlOff : ttlOff+4])
		rdlen := binary.BigEndian.Uint16(wire[off+8 : off+10])
		if rrType != wantType || rrClass != dnsmessage.ClassINET || ttlVal != placeholderTTL || rdlen != wantRDLen {
			return nil, fmt.Errorf("reply answer field verification failed")
		}
		offsets = append(offsets, ttlOff)
		off += 10 + int(rdlen)
		if off > len(wire) {
			return nil, fmt.Errorf("truncated reply answer rdata")
		}
	}
	if off != len(wire) {
		return nil, fmt.Errorf("unexpected trailing bytes in reply template")
	}
	return offsets, nil
}

package egressdns

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"golang.org/x/net/dns/dnsmessage"
)

func testDomainPolicy(t *testing.T, ipv6 bool) *egress.DomainDestinationPolicy {
	t.Helper()
	c := egress.Ceiling{
		Version:    egress.SchemaVersion,
		Mode:       egress.Allowlist,
		DNSServers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
		IPv6:       egress.IPv6{Enabled: ipv6},
		Protected:  []netip.Prefix{netip.MustParsePrefix("198.51.100.99/32")},
		ProtectedAllow: []egress.Rule{
			{CIDR: netip.MustParsePrefix("10.42.7.8/32"), Protocol: egress.TCP, Ports: []egress.PortRange{{8443, 8443}}},
		},
		Domains: []egress.DomainRule{
			{Domain: "*.example.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}, {8443, 8443}}},
		},
	}
	req := egress.Request{
		Internet:     new(true),
		DenyDomains:  []string{"blocked.example.com"},
		DenyOut:      []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		AllowOut:     []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")},
		AllowDomains: []string{"api.example.com"},
	}
	captured, err := egress.Resolve(c, req)
	if err != nil {
		t.Fatal(err)
	}
	dp, err := egress.NewDomainDestinationPolicy(c, captured, nil)
	if err != nil {
		t.Fatal(err)
	}
	return dp
}

func makeQuery(t *testing.T, id uint16, name string, qtype dnsmessage.Type, withOPT bool) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(name),
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		t.Fatal(err)
	}
	if withOPT {
		if err := b.StartAdditionals(); err != nil {
			t.Fatal(err)
		}
		var optHdr dnsmessage.ResourceHeader
		if err := optHdr.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
			t.Fatal(err)
		}
		if err := b.OPTResource(optHdr, dnsmessage.OPTResource{}); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type rrSpec struct {
	name  string
	rtype dnsmessage.Type
	ttl   uint32
	cname string
	ip    string
}

func makeResponse(t *testing.T, id uint16, qname string, qtype dnsmessage.Type, rcode dnsmessage.RCode, truncated bool, answers ...rrSpec) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 id,
		Response:           true,
		Truncated:          truncated,
		RecursionDesired:   true,
		RecursionAvailable: true,
		RCode:              rcode,
	})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(qname),
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		t.Fatal(err)
	}
	if len(answers) > 0 {
		if err := b.StartAnswers(); err != nil {
			t.Fatal(err)
		}
		for _, rr := range answers {
			hdr := dnsmessage.ResourceHeader{
				Name:  dnsmessage.MustNewName(rr.name),
				Type:  rr.rtype,
				Class: dnsmessage.ClassINET,
				TTL:   rr.ttl,
			}
			switch rr.rtype {
			case dnsmessage.TypeCNAME:
				if err := b.CNAMEResource(hdr, dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(rr.cname)}); err != nil {
					t.Fatal(err)
				}
			case dnsmessage.TypeA:
				addr := netip.MustParseAddr(rr.ip)
				if err := b.AResource(hdr, dnsmessage.AResource{A: addr.As4()}); err != nil {
					t.Fatal(err)
				}
			case dnsmessage.TypeAAAA:
				addr := netip.MustParseAddr(rr.ip)
				if err := b.AAAAResource(hdr, dnsmessage.AAAAResource{AAAA: addr.As16()}); err != nil {
					t.Fatal(err)
				}
			case dnsmessage.TypeTXT:
				if err := b.TXTResource(hdr, dnsmessage.TXTResource{TXT: []string{"unexpected"}}); err != nil {
					t.Fatal(err)
				}
			default:
				t.Fatalf("unsupported test RR type %v", rr.rtype)
			}
		}
	}
	raw, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func parseReplyAnswers(t *testing.T, wire []byte) (dnsmessage.Header, dnsmessage.Question, []dnsmessage.Resource) {
	t.Helper()
	var msg dnsmessage.Message
	if err := msg.Unpack(wire); err != nil {
		t.Fatalf("failed to unpack reply: %v", err)
	}
	if len(msg.Questions) != 1 {
		t.Fatalf("expected 1 question, got %d", len(msg.Questions))
	}
	return msg.Header, msg.Questions[0], msg.Answers
}

func TestSelectedNameGateAndMalformedQueries(t *testing.T) {
	dp := testDomainPolicy(t, false)
	var upCalls, installCalls atomic.Int32
	fwd, err := NewForwarder(Config{
		Policy: dp,
		Transport: TransportFunc(func(ctx context.Context, q []byte) ([]byte, error) {
			upCalls.Add(1)
			return nil, errors.New("upstream must not be contacted")
		}),
		Installer: LeaseInstallerFunc(func(ctx context.Context, req InstallRequest) (InstallReceipt, error) {
			installCalls.Add(1)
			return InstallReceipt{ConfirmedExpiresAt: req.ExpiresAt}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Unpermitted domain, apex of wildcard, and denied subdomain are all refused locally.
	for _, name := range []string{"other.example.net.", "example.com.", "blocked.example.com."} {
		res, err := fwd.HandleQuery(context.Background(), makeQuery(t, 0x1111, name, dnsmessage.TypeA, false), false)
		if !errors.Is(err, ErrDomainNotPermitted) || res.RCode != dnsmessage.RCodeRefused {
			t.Fatalf("%s: got rcode=%v err=%v", name, res.RCode, err)
		}
		h, _, answers := parseReplyAnswers(t, res.Reply)
		if h.ID != 0x1111 || h.RCode != dnsmessage.RCodeRefused || len(answers) != 0 {
			t.Fatalf("unexpected refusal reply for %s: %+v", name, h)
		}
	}

	// Disallowed domain with AAAA must STILL return REFUSED, not NODATA.
	res, err := fwd.HandleQuery(context.Background(), makeQuery(t, 0x1112, "other.example.net.", dnsmessage.TypeAAAA, false), false)
	if !errors.Is(err, ErrDomainNotPermitted) || res.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("disallowed AAAA must refuse: rcode=%v err=%v", res.RCode, err)
	}

	// Allowed domain with AAAA when IPv6 is disabled returns clean empty NODATA without upstream/install.
	res, err = fwd.HandleQuery(context.Background(), makeQuery(t, 0x1113, "api.example.com.", dnsmessage.TypeAAAA, true), false)
	if err != nil || res.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("disabled-IPv6 AAAA failed: rcode=%v err=%v", res.RCode, err)
	}
	h, _, answers := parseReplyAnswers(t, res.Reply)
	if h.ID != 0x1113 || h.RCode != dnsmessage.RCodeSuccess || len(answers) != 0 {
		t.Fatalf("expected empty NODATA for AAAA, got %+v answers=%d", h, len(answers))
	}

	// Unsupported qtypes refused locally.
	for _, qt := range []dnsmessage.Type{dnsmessage.TypeTXT, dnsmessage.TypeMX, dnsmessage.TypeALL} {
		res, err := fwd.HandleQuery(context.Background(), makeQuery(t, 0x2222, "api.example.com.", qt, false), false)
		if !errors.Is(err, ErrUnsupportedQType) || res.RCode != dnsmessage.RCodeRefused {
			t.Fatalf("qtype %v: rcode=%v err=%v", qt, res.RCode, err)
		}
	}

	// Malformed queries: short packet, trailing bytes, response packet, single-label name.
	trailing := append(makeQuery(t, 0x3333, "api.example.com.", dnsmessage.TypeA, false), 0xde, 0xad)
	respAsQuery := makeResponse(t, 0x3334, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false)
	singleLabel := makeQuery(t, 0x3335, "localhost.", dnsmessage.TypeA, false)
	for _, bad := range [][]byte{{1, 2, 3}, trailing, respAsQuery, singleLabel} {
		if _, err := fwd.HandleQuery(context.Background(), bad, false); !errors.Is(err, ErrMalformedQuery) {
			t.Fatalf("malformed query accepted or wrong error: %v", err)
		}
	}

	if upCalls.Load() != 0 || installCalls.Load() != 0 {
		t.Fatalf("local rejections contacted upstream (%d) or installer (%d)", upCalls.Load(), installCalls.Load())
	}
}

func TestSpoofedIDQuestionCNAMEAndTTLRefusals(t *testing.T) {
	dp := testDomainPolicy(t, false)
	const upstreamID uint16 = 0x9876
	const guestID uint16 = 0x1234
	guestQ := makeQuery(t, guestID, "API.Example.COM.", dnsmessage.TypeA, true)

	cases := []struct {
		name    string
		resp    []byte
		wantErr error
	}{
		{
			name:    "spoofed_query_id",
			resp:    makeResponse(t, upstreamID+1, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false, rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeA, ttl: 60, ip: "198.51.100.10"}),
			wantErr: ErrQueryIDMismatch,
		},
		{
			name:    "spoofed_question_name",
			resp:    makeResponse(t, upstreamID, "evil.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false, rrSpec{name: "evil.example.com.", rtype: dnsmessage.TypeA, ttl: 60, ip: "198.51.100.10"}),
			wantErr: ErrQuestionMismatch,
		},
		{
			name:    "spoofed_question_type",
			resp:    makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, false),
			wantErr: ErrQuestionMismatch,
		},
		{
			name:    "truncated_response",
			resp:    makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, true),
			wantErr: ErrMalformedResponse,
		},
		{
			name: "cname_self_cycle",
			resp: makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false,
				rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeCNAME, ttl: 60, cname: "api.example.com."},
			),
			wantErr: ErrCNAMECycle,
		},
		{
			name: "cname_two_hop_cycle",
			resp: makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false,
				rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeCNAME, ttl: 60, cname: "b.cdn.example."},
				rrSpec{name: "b.cdn.example.", rtype: dnsmessage.TypeCNAME, ttl: 60, cname: "api.example.com."},
			),
			wantErr: ErrCNAMECycle,
		},
		{
			name: "cname_chain_limit",
			resp: makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false,
				rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeCNAME, ttl: 60, cname: "h1.cdn.example."},
				rrSpec{name: "h1.cdn.example.", rtype: dnsmessage.TypeCNAME, ttl: 60, cname: "h2.cdn.example."},
				rrSpec{name: "h2.cdn.example.", rtype: dnsmessage.TypeCNAME, ttl: 60, cname: "h3.cdn.example."},
				rrSpec{name: "h3.cdn.example.", rtype: dnsmessage.TypeCNAME, ttl: 60, cname: "h4.cdn.example."},
				rrSpec{name: "h4.cdn.example.", rtype: dnsmessage.TypeCNAME, ttl: 60, cname: "h5.cdn.example."},
				rrSpec{name: "h5.cdn.example.", rtype: dnsmessage.TypeCNAME, ttl: 60, cname: "h6.cdn.example."},
				rrSpec{name: "h6.cdn.example.", rtype: dnsmessage.TypeCNAME, ttl: 60, cname: "h7.cdn.example."},
				rrSpec{name: "h7.cdn.example.", rtype: dnsmessage.TypeCNAME, ttl: 60, cname: "h8.cdn.example."},
				rrSpec{name: "h8.cdn.example.", rtype: dnsmessage.TypeCNAME, ttl: 60, cname: "h9.cdn.example."},
				rrSpec{name: "h9.cdn.example.", rtype: dnsmessage.TypeA, ttl: 60, ip: "198.51.100.10"},
			),
			wantErr: ErrCNAMEChainLimit,
		},
		{
			name: "zero_ttl_address",
			resp: makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false,
				rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeA, ttl: 0, ip: "198.51.100.10"},
			),
			wantErr: ErrZeroTTL,
		},
		{
			name: "zero_ttl_cname",
			resp: makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false,
				rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeCNAME, ttl: 0, cname: "target.cdn.example."},
				rrSpec{name: "target.cdn.example.", rtype: dnsmessage.TypeA, ttl: 60, ip: "198.51.100.10"},
			),
			wantErr: ErrZeroTTL,
		},
		{
			name: "unrelated_smuggled_answer",
			resp: makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false,
				rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeA, ttl: 60, ip: "198.51.100.10"},
				rrSpec{name: "evil.example.net.", rtype: dnsmessage.TypeA, ttl: 60, ip: "198.51.100.20"},
			),
			wantErr: ErrUnrelatedAnswer,
		},
		{
			name: "unexpected_txt_answer",
			resp: makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false,
				rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeTXT, ttl: 60},
			),
			wantErr: ErrUnrelatedAnswer,
		},
		{
			name: "cname_and_a_same_owner",
			resp: makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false,
				rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeCNAME, ttl: 60, cname: "target.cdn.example."},
				rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeA, ttl: 60, ip: "198.51.100.10"},
			),
			wantErr: ErrMalformedResponse,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var installs atomic.Int32
			fwd, err := NewForwarder(Config{
				Policy: dp,
				NextID: func() (uint16, error) { return upstreamID, nil },
				Transport: TransportFunc(func(ctx context.Context, q []byte) ([]byte, error) {
					if binary.BigEndian.Uint16(q[:2]) != upstreamID {
						t.Fatalf("unexpected upstream query ID")
					}
					return tc.resp, nil
				}),
				Installer: LeaseInstallerFunc(func(ctx context.Context, req InstallRequest) (InstallReceipt, error) {
					installs.Add(1)
					return InstallReceipt{ConfirmedExpiresAt: req.ExpiresAt}, nil
				}),
			})
			if err != nil {
				t.Fatal(err)
			}
			res, err := fwd.HandleQuery(context.Background(), guestQ, false)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err=%v, want %v", err, tc.wantErr)
			}
			if res.RCode != dnsmessage.RCodeServerFailure || installs.Load() != 0 {
				t.Fatalf("rcode=%v installs=%d, want SERVFAIL and 0 installs", res.RCode, installs.Load())
			}
		})
	}
}

func TestProtectedDestinationNumericOverridesAndInstallFailure(t *testing.T) {
	dp := testDomainPolicy(t, false)
	const upstreamID uint16 = 0x4242
	guestQ := makeQuery(t, 0x7777, "api.example.com.", dnsmessage.TypeA, false)

	// Protected, metadata, control, numeric denyOut, and mixed public+metadata answers ALL refuse before Install.
	for _, ips := range [][]string{
		{"169.254.169.254"},
		{"10.0.0.1"},
		{"127.0.0.1"},
		{"198.51.100.99"},
		{"203.0.113.8"},                      // inherited numeric denyOut
		{"198.51.100.10", "169.254.169.254"}, // tainted mixed response fails closed
	} {
		var installs atomic.Int32
		var rrs []rrSpec
		for _, ip := range ips {
			rrs = append(rrs, rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeA, ttl: 30, ip: ip})
		}
		fwd, err := NewForwarder(Config{
			Policy: dp,
			NextID: func() (uint16, error) { return upstreamID, nil },
			Transport: TransportFunc(func(ctx context.Context, q []byte) ([]byte, error) {
				return makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false, rrs...), nil
			}),
			Installer: LeaseInstallerFunc(func(ctx context.Context, req InstallRequest) (InstallReceipt, error) {
				installs.Add(1)
				return InstallReceipt{ConfirmedExpiresAt: req.ExpiresAt}, nil
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := fwd.HandleQuery(context.Background(), guestQ, false)
		if !errors.Is(err, ErrProtectedDestination) || !errors.Is(err, egress.ErrNotPermitted) {
			t.Fatalf("ips=%v err=%v, want ErrProtectedDestination/ErrNotPermitted", ips, err)
		}
		if res.RCode != dnsmessage.RCodeRefused || installs.Load() != 0 {
			t.Fatalf("ips=%v rcode=%v installs=%d", ips, res.RCode, installs.Load())
		}
	}

	// Explicit numeric allowOut (203.0.113.7) overrides denyOut (203.0.113.0/24),
	// and explicit ProtectedAllow (10.42.7.8:8443) allows ONLY port 8443.
	var capturedReq InstallRequest
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	fwd, err := NewForwarder(Config{
		Policy: dp,
		Clock:  func() time.Time { return now },
		NextID: func() (uint16, error) { return upstreamID, nil },
		Transport: TransportFunc(func(ctx context.Context, q []byte) ([]byte, error) {
			return makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false,
				rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeA, ttl: 30, ip: "203.0.113.7"},
				rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeA, ttl: 20, ip: "10.42.7.8"},
			), nil
		}),
		Installer: LeaseInstallerFunc(func(ctx context.Context, req InstallRequest) (InstallReceipt, error) {
			capturedReq = req
			return InstallReceipt{ConfirmedExpiresAt: req.ExpiresAt}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := fwd.HandleQuery(context.Background(), guestQ, false)
	if err != nil || res.RCode != dnsmessage.RCodeSuccess || res.ReplyTTLSeconds != 20 {
		t.Fatalf("override+protectedAllow query failed: res=%+v err=%v", res, err)
	}
	if len(capturedReq.Leases) != 2 {
		t.Fatalf("expected 2 leases, got %d", len(capturedReq.Leases))
	}
	// Lease for protectedAllow 10.42.7.8 must only carry port 8443, never 443.
	if !slices.Equal(capturedReq.Leases[1].Rules[0].Ports, []egress.PortRange{{8443, 8443}}) {
		t.Fatalf("protectedAllow lease broadened ports: %+v", capturedReq.Leases[1].Rules)
	}

	// Install failure MUST refuse positive reply.
	fwdFail, err := NewForwarder(Config{
		Policy: dp,
		Clock:  func() time.Time { return now },
		NextID: func() (uint16, error) { return upstreamID, nil },
		Transport: TransportFunc(func(ctx context.Context, q []byte) ([]byte, error) {
			return makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false,
				rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeA, ttl: 30, ip: "198.51.100.10"},
			), nil
		}),
		Installer: LeaseInstallerFunc(func(ctx context.Context, req InstallRequest) (InstallReceipt, error) {
			return InstallReceipt{}, errors.New("nft transaction failed")
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err = fwdFail.HandleQuery(context.Background(), guestQ, false)
	if !errors.Is(err, ErrInstallFailed) || res.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("install failure returned positive reply: res=%+v err=%v", res, err)
	}
	_, _, answers := parseReplyAnswers(t, res.Reply)
	if len(answers) != 0 {
		t.Fatalf("install failure emitted %d answers", len(answers))
	}
}

func TestFlattenedCNAMEMinimumTTLAndDeliveryTTLAging(t *testing.T) {
	dp := testDomainPolicy(t, false)
	const upstreamID uint16 = 0x5151
	guestQ := makeQuery(t, 0x2026, "API.Example.COM.", dnsmessage.TypeA, false)

	// 1. Regression for 1s TTL / 1.1s acknowledged install:
	//    MUST NOT deliver a positive reply, MUST NOT rollback, MUST NOT replay (install count == 1).
	t.Run("expired_during_install_1s_ttl_1_1s_install", func(t *testing.T) {
		var mu sync.Mutex
		cur := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return cur
		}
		var installs atomic.Int32
		fwd, err := NewForwarder(Config{
			Policy: dp,
			Clock:  clock,
			NextID: func() (uint16, error) { return upstreamID, nil },
			Transport: TransportFunc(func(ctx context.Context, q []byte) ([]byte, error) {
				return makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false,
					rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeA, ttl: 1, ip: "198.51.100.10"},
				), nil
			}),
			Installer: LeaseInstallerFunc(func(ctx context.Context, req InstallRequest) (InstallReceipt, error) {
				installs.Add(1)
				mu.Lock()
				cur = cur.Add(1100 * time.Millisecond)
				mu.Unlock()
				return InstallReceipt{ConfirmedExpiresAt: req.ExpiresAt}, nil
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := fwd.HandleQuery(context.Background(), guestQ, false)
		if !errors.Is(err, ErrLeaseExpired) {
			t.Fatalf("got err=%v, want ErrLeaseExpired", err)
		}
		if res.RCode != dnsmessage.RCodeServerFailure || len(res.InstalledAddresses) != 0 {
			t.Fatalf("expired install leaked positive result: %+v", res)
		}
		_, _, answers := parseReplyAnswers(t, res.Reply)
		if len(answers) != 0 {
			t.Fatalf("expired install emitted %d wire answers", len(answers))
		}
		if installs.Load() != 1 {
			t.Fatalf("install count=%d, want exactly 1 (no replay)", installs.Load())
		}
	})

	// 2. Live subsecond remaining lease (1s TTL / 250ms install -> 750ms left -> wire TTL=0).
	t.Run("subsecond_remaining_lease_floors_to_zero_without_overstating", func(t *testing.T) {
		var mu sync.Mutex
		cur := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
		fwd, err := NewForwarder(Config{
			Policy: dp,
			Clock: func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return cur
			},
			NextID: func() (uint16, error) { return upstreamID, nil },
			Transport: TransportFunc(func(ctx context.Context, q []byte) ([]byte, error) {
				return makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false,
					rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeA, ttl: 1, ip: "198.51.100.10"},
				), nil
			}),
			Installer: LeaseInstallerFunc(func(ctx context.Context, req InstallRequest) (InstallReceipt, error) {
				mu.Lock()
				cur = cur.Add(250 * time.Millisecond)
				mu.Unlock()
				return InstallReceipt{ConfirmedExpiresAt: req.ExpiresAt}, nil
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := fwd.HandleQuery(context.Background(), guestQ, false)
		if err != nil || res.RCode != dnsmessage.RCodeSuccess || res.ReplyTTLSeconds != 0 {
			t.Fatalf("got res=%+v err=%v", res, err)
		}
		_, _, answers := parseReplyAnswers(t, res.Reply)
		if len(answers) != 1 || answers[0].Header.TTL != 0 {
			t.Fatalf("unexpected subsecond wire answers: %+v", answers)
		}
	})

	// 3. CNAME chain flattening, duplicate dedup with lower TTL, confirmed native lifetime cap, and TTL aging.
	t.Run("cname_flattened_min_ttl_and_confirmed_native_cap", func(t *testing.T) {
		var mu sync.Mutex
		cur := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
		fwd, err := NewForwarder(Config{
			Policy: dp,
			MaxTTL: 60 * time.Second,
			Clock: func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return cur
			},
			NextID: func() (uint16, error) { return upstreamID, nil },
			Transport: TransportFunc(func(ctx context.Context, q []byte) ([]byte, error) {
				return makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false,
					rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeCNAME, ttl: 40, cname: "edge.cdn.example."},
					rrSpec{name: "edge.cdn.example.", rtype: dnsmessage.TypeA, ttl: 50, ip: "198.51.100.10"},
					rrSpec{name: "edge.cdn.example.", rtype: dnsmessage.TypeA, ttl: 15, ip: "198.51.100.10"},
					rrSpec{name: "edge.cdn.example.", rtype: dnsmessage.TypeA, ttl: 30, ip: "198.51.100.11"},
				), nil
			}),
			Installer: LeaseInstallerFunc(func(ctx context.Context, req InstallRequest) (InstallReceipt, error) {
				if req.RequestedTTL != 15*time.Second {
					t.Fatalf("requestedTTL=%s, want 15s", req.RequestedTTL)
				}
				mu.Lock()
				confirmed := cur.Add(10 * time.Second) // kernel confirms shorter 10s lease
				cur = cur.Add(2400 * time.Millisecond) // install took 2.4s -> 7.6s remaining -> floor 7s
				mu.Unlock()
				return InstallReceipt{ConfirmedExpiresAt: confirmed}, nil
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := fwd.HandleQuery(context.Background(), guestQ, false)
		if err != nil || res.RCode != dnsmessage.RCodeSuccess || res.ReplyTTLSeconds != 7 {
			t.Fatalf("res=%+v err=%v, want TTL=7", res, err)
		}
		h, q, answers := parseReplyAnswers(t, res.Reply)
		if h.ID != 0x2026 || q.Name.String() != "API.Example.COM." {
			t.Fatalf("guest ID or question casing altered: h=%+v q=%+v", h, q)
		}
		if len(answers) != 2 {
			t.Fatalf("expected 2 flattened deduplicated A answers, got %d", len(answers))
		}
		for i, a := range answers {
			if a.Header.Name.String() != "API.Example.COM." || a.Header.Type != dnsmessage.TypeA || a.Header.TTL != 7 {
				t.Fatalf("answer[%d] not flattened/aged: %+v", i, a.Header)
			}
		}
	})

	// 4. ExecutionCutoff caps lease lifetime and refuses already-expired executions without Install.
	t.Run("execution_cutoff_bounds_lease", func(t *testing.T) {
		now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
		cutoff := now.Add(5 * time.Second)
		var installs atomic.Int32
		fwd, err := NewForwarder(Config{
			Policy:          dp,
			Clock:           func() time.Time { return now },
			ExecutionCutoff: func() time.Time { return cutoff },
			NextID:          func() (uint16, error) { return upstreamID, nil },
			Transport: TransportFunc(func(ctx context.Context, q []byte) ([]byte, error) {
				return makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false,
					rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeA, ttl: 120, ip: "198.51.100.10"},
				), nil
			}),
			Installer: LeaseInstallerFunc(func(ctx context.Context, req InstallRequest) (InstallReceipt, error) {
				installs.Add(1)
				return InstallReceipt{ConfirmedExpiresAt: req.ExpiresAt}, nil
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := fwd.HandleQuery(context.Background(), guestQ, false)
		if err != nil || res.ReplyTTLSeconds != 5 || !res.ExpiresAt.Equal(cutoff) {
			t.Fatalf("execution cutoff did not clamp lease: res=%+v err=%v", res, err)
		}
		cutoff = now.Add(-time.Second)
		if _, err := fwd.HandleQuery(context.Background(), guestQ, false); !errors.Is(err, ErrLeaseExpired) {
			t.Fatalf("expired execution cutoff did not fail: %v", err)
		}
		if installs.Load() != 1 {
			t.Fatalf("expired execution cutoff still called Install: count=%d", installs.Load())
		}
	})
}

func TestIPv6ForwardingAndNXDOMAIN(t *testing.T) {
	dp := testDomainPolicy(t, true)
	const upstreamID uint16 = 0x6161
	var installs atomic.Int32
	fwd, err := NewForwarder(Config{
		Policy: dp,
		Clock:  func() time.Time { return time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC) },
		NextID: func() (uint16, error) { return upstreamID, nil },
		Transport: TransportFunc(func(ctx context.Context, q []byte) ([]byte, error) {
			var p dnsmessage.Parser
			_, _ = p.Start(q)
			question, _ := p.Question()
			if question.Name.String() == "missing.example.com." {
				return makeResponse(t, upstreamID, "missing.example.com.", dnsmessage.TypeAAAA, dnsmessage.RCodeNameError, false), nil
			}
			return makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, false,
				rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeAAAA, ttl: 45, ip: "2001:db8:43::1"},
			), nil
		}),
		Installer: LeaseInstallerFunc(func(ctx context.Context, req InstallRequest) (InstallReceipt, error) {
			installs.Add(1)
			return InstallReceipt{ConfirmedExpiresAt: req.ExpiresAt}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := fwd.HandleQuery(context.Background(), makeQuery(t, 0x0001, "missing.example.com.", dnsmessage.TypeAAAA, false), false)
	if err != nil || res.RCode != dnsmessage.RCodeNameError || installs.Load() != 0 {
		t.Fatalf("NXDOMAIN mismatch: res=%+v err=%v installs=%d", res, err, installs.Load())
	}
	res, err = fwd.HandleQuery(context.Background(), makeQuery(t, 0x0002, "api.example.com.", dnsmessage.TypeAAAA, false), false)
	if err != nil || res.RCode != dnsmessage.RCodeSuccess || installs.Load() != 1 || res.ReplyTTLSeconds != 45 {
		t.Fatalf("IPv6 AAAA failed: res=%+v err=%v installs=%d", res, err, installs.Load())
	}
	_, _, answers := parseReplyAnswers(t, res.Reply)
	if len(answers) != 1 || answers[0].Header.Type != dnsmessage.TypeAAAA {
		t.Fatalf("unexpected AAAA answers: %+v", answers)
	}

	// IPv4-mapped AAAA record (::ffff:198.51.100.5) must be rejected before Install.
	fwdMapped, err := NewForwarder(Config{
		Policy: dp,
		NextID: func() (uint16, error) { return upstreamID, nil },
		Transport: TransportFunc(func(ctx context.Context, q []byte) ([]byte, error) {
			return makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, false,
				rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeAAAA, ttl: 30, ip: "::ffff:198.51.100.5"},
			), nil
		}),
		Installer: LeaseInstallerFunc(func(ctx context.Context, req InstallRequest) (InstallReceipt, error) {
			t.Fatal("installer must not be called for IPv4-mapped AAAA")
			return InstallReceipt{}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fwdMapped.HandleQuery(context.Background(), makeQuery(t, 0x0003, "api.example.com.", dnsmessage.TypeAAAA, false), false); !errors.Is(err, ErrMalformedResponse) {
		t.Fatalf("IPv4-mapped AAAA err=%v, want ErrMalformedResponse", err)
	}
}

func TestBoundsUDPTruncationAndConfirmedExpiryGuards(t *testing.T) {
	dp := testDomainPolicy(t, true)
	const upstreamID uint16 = 0x7171
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	// 1. Exceeding MaxAddresses (>16 unique A records) refuses before Install.
	var tooManyAddrs []rrSpec
	for i := range MaxAddresses + 1 {
		tooManyAddrs = append(tooManyAddrs, rrSpec{
			name:  "api.example.com.",
			rtype: dnsmessage.TypeA,
			ttl:   60,
			ip:    netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}).String(),
		})
	}
	fwdMany, err := NewForwarder(Config{
		Policy: dp,
		Clock:  func() time.Time { return now },
		NextID: func() (uint16, error) { return upstreamID, nil },
		Transport: TransportFunc(func(ctx context.Context, q []byte) ([]byte, error) {
			return makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false, tooManyAddrs...), nil
		}),
		Installer: LeaseInstallerFunc(func(ctx context.Context, req InstallRequest) (InstallReceipt, error) {
			t.Fatal("installer must not run when MaxAddresses is exceeded")
			return InstallReceipt{}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fwdMany.HandleQuery(context.Background(), makeQuery(t, 0x8001, "api.example.com.", dnsmessage.TypeA, false), true); !errors.Is(err, ErrTooManyAddresses) {
		t.Fatalf("expected ErrTooManyAddresses, got %v", err)
	}

	// 2. Exceeding MaxAnswerRecords (>64 duplicate RRs) refuses before Install.
	var tooManyRRs []rrSpec
	for range MaxAnswerRecords + 1 {
		tooManyRRs = append(tooManyRRs, rrSpec{
			name:  "api.example.com.",
			rtype: dnsmessage.TypeA,
			ttl:   60,
			ip:    "198.51.100.1",
		})
	}
	fwdRRs, err := NewForwarder(Config{
		Policy: dp,
		Clock:  func() time.Time { return now },
		NextID: func() (uint16, error) { return upstreamID, nil },
		Transport: TransportFunc(func(ctx context.Context, q []byte) ([]byte, error) {
			return makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false, tooManyRRs...), nil
		}),
		Installer: LeaseInstallerFunc(func(ctx context.Context, req InstallRequest) (InstallReceipt, error) {
			t.Fatal("installer must not run when MaxAnswerRecords is exceeded")
			return InstallReceipt{}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fwdRRs.HandleQuery(context.Background(), makeQuery(t, 0x8002, "api.example.com.", dnsmessage.TypeA, false), true); !errors.Is(err, ErrTooManyAnswers) {
		t.Fatalf("expected ErrTooManyAnswers, got %v", err)
	}

	// 3. Flattened 16-address IPv6 reply for a long domain exceeds 512-byte UDP budget:
	//    UDP emits TC=1 without calling Install; TCP retry installs once and delivers all 16.
	longName := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.example.com."
	var sixteenV6 []rrSpec
	for i := range MaxAddresses {
		sixteenV6 = append(sixteenV6, rrSpec{
			name:  longName,
			rtype: dnsmessage.TypeAAAA,
			ttl:   30,
			ip:    netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0x43, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(i + 1)}).String(),
		})
	}
	var installs atomic.Int32
	fwdV6, err := NewForwarder(Config{
		Policy: dp,
		Clock:  func() time.Time { return now },
		NextID: func() (uint16, error) { return upstreamID, nil },
		Transport: TransportFunc(func(ctx context.Context, q []byte) ([]byte, error) {
			return makeResponse(t, upstreamID, longName, dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, false, sixteenV6...), nil
		}),
		Installer: LeaseInstallerFunc(func(ctx context.Context, req InstallRequest) (InstallReceipt, error) {
			installs.Add(1)
			// Return a confirmed expiry LONGER than upstream TTL to confirm clamping to upstream TTL.
			return InstallReceipt{ConfirmedExpiresAt: now.Add(600 * time.Second)}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	longQ := makeQuery(t, 0x8003, longName, dnsmessage.TypeAAAA, false)
	udpRes, err := fwdV6.HandleQuery(context.Background(), longQ, false)
	if err != nil || installs.Load() != 0 {
		t.Fatalf("UDP truncation failed or called Install: err=%v installs=%d", err, installs.Load())
	}
	h, _, answers := parseReplyAnswers(t, udpRes.Reply)
	if !h.Truncated || len(answers) != 0 {
		t.Fatalf("expected TC=1 empty UDP reply, got truncated=%v answers=%d", h.Truncated, len(answers))
	}
	tcpRes, err := fwdV6.HandleQuery(context.Background(), longQ, true)
	if err != nil || installs.Load() != 1 || tcpRes.ReplyTTLSeconds != 30 {
		t.Fatalf("TCP retry failed or over-reported TTL: res=%+v err=%v installs=%d", tcpRes, err, installs.Load())
	}
	h, _, answers = parseReplyAnswers(t, tcpRes.Reply)
	if h.Truncated || len(answers) != MaxAddresses {
		t.Fatalf("unexpected TCP answers: truncated=%v len=%d", h.Truncated, len(answers))
	}

	// 4. Zero ConfirmedExpiresAt from installer must fail closed without positive reply.
	fwdZeroConf, err := NewForwarder(Config{
		Policy: dp,
		Clock:  func() time.Time { return now },
		NextID: func() (uint16, error) { return upstreamID, nil },
		Transport: TransportFunc(func(ctx context.Context, q []byte) ([]byte, error) {
			return makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false,
				rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeA, ttl: 30, ip: "198.51.100.10"},
			), nil
		}),
		Installer: LeaseInstallerFunc(func(ctx context.Context, req InstallRequest) (InstallReceipt, error) {
			return InstallReceipt{}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := fwdZeroConf.HandleQuery(context.Background(), makeQuery(t, 0x8004, "api.example.com.", dnsmessage.TypeA, false), false)
	if !errors.Is(err, ErrInstallFailed) || res.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("zero ConfirmedExpiresAt must fail closed: res=%+v err=%v", res, err)
	}
}

func TestSyntheticHostsResolutionAndZeroUpstream(t *testing.T) {
	gateway := netip.MustParseAddr("172.30.0.1")

	t.Run("synthetic_only_mode", func(t *testing.T) {
		fwd, err := NewForwarder(Config{
			SyntheticHosts: map[string]netip.Addr{
				"API.OpenAI.COM.": gateway,
			},
		})
		if err != nil {
			t.Fatalf("NewForwarder synthetic-only: %v", err)
		}

		// A query returns synthetic 172.30.0.1 with TTL 30s.
		res, err := fwd.HandleQuery(context.Background(), makeQuery(t, 0x4101, "api.openai.com.", dnsmessage.TypeA, true), false)
		if err != nil || res.RCode != dnsmessage.RCodeSuccess || res.ReplyTTLSeconds != uint32(DefaultSyntheticTTL/time.Second) || len(res.InstalledAddresses) != 0 {
			t.Fatalf("synthetic A failed: res=%+v err=%v", res, err)
		}
		h, q, answers := parseReplyAnswers(t, res.Reply)
		if h.ID != 0x4101 || h.RCode != dnsmessage.RCodeSuccess || q.Name.String() != "api.openai.com." || len(answers) != 1 {
			t.Fatalf("unexpected synthetic A reply: hdr=%+v q=%+v answers=%d", h, q, len(answers))
		}
		aRec, ok := answers[0].Body.(*dnsmessage.AResource)
		if !ok || netip.AddrFrom4(aRec.A) != gateway || answers[0].Header.TTL != uint32(DefaultSyntheticTTL/time.Second) {
			t.Fatalf("unexpected synthetic A record: %+v", answers[0])
		}

		// AAAA query returns NOERROR with 0 answers (NODATA) to force IPv4 to 172.30.0.1.
		res, err = fwd.HandleQuery(context.Background(), makeQuery(t, 0x4102, "API.OPENAI.COM.", dnsmessage.TypeAAAA, false), false)
		if err != nil || res.RCode != dnsmessage.RCodeSuccess || len(res.InstalledAddresses) != 0 {
			t.Fatalf("synthetic AAAA failed: res=%+v err=%v", res, err)
		}
		h, _, answers = parseReplyAnswers(t, res.Reply)
		if h.ID != 0x4102 || h.RCode != dnsmessage.RCodeSuccess || len(answers) != 0 {
			t.Fatalf("expected empty NODATA for synthetic AAAA, got hdr=%+v answers=%d", h, len(answers))
		}

		// Unsupported qtype on synthetic host returns REFUSED.
		res, err = fwd.HandleQuery(context.Background(), makeQuery(t, 0x4103, "api.openai.com.", dnsmessage.TypeTXT, false), false)
		if !errors.Is(err, ErrUnsupportedQType) || res.RCode != dnsmessage.RCodeRefused {
			t.Fatalf("synthetic TXT should refuse: res=%+v err=%v", res, err)
		}

		// Non-granted domains in synthetic-only mode return REFUSED immediately.
		for _, other := range []string{"evil.example.com.", "api.anthropic.com.", "openai.com."} {
			res, err = fwd.HandleQuery(context.Background(), makeQuery(t, 0x4104, other, dnsmessage.TypeA, false), false)
			if !errors.Is(err, ErrDomainNotPermitted) || res.RCode != dnsmessage.RCodeRefused {
				t.Fatalf("synthetic-only non-granted %s: res=%+v err=%v", other, res, err)
			}
		}
	})

	t.Run("mixed_synthetic_and_allowed_domains", func(t *testing.T) {
		dp := testDomainPolicy(t, false)
		now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
		const upstreamID uint16 = 0x55aa
		var upCalls, installCalls atomic.Int32

		fwd, err := NewForwarder(Config{
			Policy: dp,
			Clock:  func() time.Time { return now },
			NextID: func() (uint16, error) { return upstreamID, nil },
			SyntheticHosts: map[string]netip.Addr{
				"api.openai.com": gateway,
			},
			Transport: TransportFunc(func(ctx context.Context, q []byte) ([]byte, error) {
				upCalls.Add(1)
				return makeResponse(t, upstreamID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false,
					rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeA, ttl: 60, ip: "198.51.100.42"},
				), nil
			}),
			Installer: LeaseInstallerFunc(func(ctx context.Context, req InstallRequest) (InstallReceipt, error) {
				installCalls.Add(1)
				return InstallReceipt{ConfirmedExpiresAt: req.ExpiresAt}, nil
			}),
		})
		if err != nil {
			t.Fatalf("NewForwarder mixed: %v", err)
		}

		// Synthetic host resolves locally with ZERO upstream or installer calls.
		synRes, err := fwd.HandleQuery(context.Background(), makeQuery(t, 0x4201, "api.openai.com.", dnsmessage.TypeA, false), false)
		if err != nil || synRes.RCode != dnsmessage.RCodeSuccess || upCalls.Load() != 0 || installCalls.Load() != 0 {
			t.Fatalf("synthetic hit should not touch upstream/installer: res=%+v err=%v up=%d inst=%d", synRes, err, upCalls.Load(), installCalls.Load())
		}

		// Non-credentialed allowed domain resolves via upstream + nft lease installer as usual.
		extRes, err := fwd.HandleQuery(context.Background(), makeQuery(t, 0x4202, "api.example.com.", dnsmessage.TypeA, false), false)
		if err != nil || extRes.RCode != dnsmessage.RCodeSuccess || upCalls.Load() != 1 || installCalls.Load() != 1 {
			t.Fatalf("regular allowed domain should use upstream+installer: res=%+v err=%v up=%d inst=%d", extRes, err, upCalls.Load(), installCalls.Load())
		}
		_, _, answers := parseReplyAnswers(t, extRes.Reply)
		if len(answers) != 1 || netip.AddrFrom4(answers[0].Body.(*dnsmessage.AResource).A) != netip.MustParseAddr("198.51.100.42") {
			t.Fatalf("unexpected external A reply: %+v", answers)
		}
	})

	t.Run("invalid_synthetic_configs", func(t *testing.T) {
		if _, err := NewForwarder(Config{}); err == nil {
			t.Fatal("accepted empty forwarder config without Policy or SyntheticHosts")
		}
		if _, err := NewForwarder(Config{SyntheticHosts: map[string]netip.Addr{"api.openai.com": netip.MustParseAddr("2001:db8::1")}}); err == nil {
			t.Fatal("accepted IPv6 synthetic host address")
		}
		if _, err := NewForwarder(Config{SyntheticHosts: map[string]netip.Addr{"bad host": gateway}}); err == nil {
			t.Fatal("accepted invalid synthetic hostname")
		}
	})
}

func FuzzParseQueryAndResponse(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})
	q, _ := BuildUpstreamQuery(0x1234, "api.example.com", dnsmessage.TypeA)
	f.Add(q)
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseQuery(data, false)
		_, _ = ParseQuery(data, true)
		_, _ = ParseUpstreamResponse(data, 0x1234, "api.example.com", dnsmessage.TypeA)
		_, _ = ParseUpstreamResponse(data, 0x1234, "api.example.com", dnsmessage.TypeAAAA)
	})
}

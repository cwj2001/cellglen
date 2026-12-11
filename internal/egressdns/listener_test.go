package egressdns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"golang.org/x/net/dns/dnsmessage"
)

func buildTestListenerQuery(t *testing.T, id uint16, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	wire, err := BuildUpstreamQuery(id, name, qtype)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func sendUDPFrom(t *testing.T, localIP string, target netip.AddrPort, payload []byte, timeout time.Duration) ([]byte, error) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(localIP), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.WriteToUDPAddrPort(payload, target); err != nil {
		return nil, err
	}
	buf := make([]byte, MaxTCPResponseBytes)
	n, _, err := conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func sendTCPFrom(t *testing.T, localIP string, target netip.AddrPort, payload []byte, timeout time.Duration) ([]byte, error) {
	t.Helper()
	d := net.Dialer{
		LocalAddr: &net.TCPAddr{IP: net.ParseIP(localIP), Port: 0},
		Timeout:   timeout,
	}
	conn, err := d.Dial("tcp4", target.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}
	framed := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(payload)))
	copy(framed[2:], payload)
	if _, err := conn.Write(framed); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func TestSlotListenerUDPAndTCPRoundTrip(t *testing.T) {
	c := egress.Ceiling{
		Version:    egress.SchemaVersion,
		Mode:       egress.Allowlist,
		DNSServers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
		Domains: []egress.DomainRule{
			{Domain: "api.example.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}},
		},
	}
	yes := true
	captured, err := egress.Resolve(c, egress.Request{Internet: &yes})
	if err != nil {
		t.Fatal(err)
	}
	dp, err := egress.NewDomainDestinationPolicy(c, captured, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	fwd, err := NewForwarder(Config{
		Policy: dp,
		Clock:  func() time.Time { return now },
		Transport: TransportFunc(func(_ context.Context, query []byte) ([]byte, error) {
			var p dnsmessage.Parser
			h, err := p.Start(query)
			if err != nil {
				return nil, err
			}
			q, err := p.Question()
			if err != nil {
				return nil, err
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
				ID:                 h.ID,
				Response:           true,
				RecursionDesired:   true,
				RecursionAvailable: true,
			})
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			_ = b.AResource(dnsmessage.ResourceHeader{
				Name:  q.Name,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
				TTL:   60,
			}, dnsmessage.AResource{A: [4]byte{198, 51, 100, 42}})
			return b.Finish()
		}),
		Installer: LeaseInstallerFunc(func(_ context.Context, req InstallRequest) (InstallReceipt, error) {
			return InstallReceipt{ConfirmedExpiresAt: req.ExpiresAt}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	ln, err := ListenSlot(SlotListenerConfig{
		ListenAddr: netip.MustParseAddrPort("127.0.0.1:0"),
		PinnedPeer: netip.MustParseAddr("127.0.0.1"),
		Handler: func(ctx context.Context, wire []byte, tcp bool) ([]byte, error) {
			res, err := fwd.HandleQuery(ctx, wire, tcp)
			return res.Reply, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// 1. UDP allowed name -> NOERROR + 198.51.100.42
	q := buildTestListenerQuery(t, 0x1234, "api.example.com", dnsmessage.TypeA)
	resp, err := sendUDPFrom(t, "127.0.0.1", ln.UDPAddr(), q, 2*time.Second)
	if err != nil {
		t.Fatalf("UDP query failed: %v", err)
	}
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil || h.ID != 0x1234 || h.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("unexpected UDP reply header: %+v err=%v", h, err)
	}
	_ = p.SkipAllQuestions()
	ah, err := p.AnswerHeader()
	if err != nil || ah.Type != dnsmessage.TypeA {
		t.Fatalf("missing UDP answer: %+v err=%v", ah, err)
	}
	a, err := p.AResource()
	if err != nil || a.A != [4]byte{198, 51, 100, 42} {
		t.Fatalf("unexpected UDP A answer: %+v err=%v", a, err)
	}

	// 2. TCP allowed name -> NOERROR + 198.51.100.42
	qTCP := buildTestListenerQuery(t, 0x5678, "api.example.com", dnsmessage.TypeA)
	respTCP, err := sendTCPFrom(t, "127.0.0.1", ln.TCPAddr(), qTCP, 2*time.Second)
	if err != nil {
		t.Fatalf("TCP query failed: %v", err)
	}
	var p2 dnsmessage.Parser
	h2, err := p2.Start(respTCP)
	if err != nil || h2.ID != 0x5678 || h2.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("unexpected TCP reply header: %+v err=%v", h2, err)
	}

	// 3. Disallowed name -> REFUSED
	qDeny := buildTestListenerQuery(t, 0x9999, "evil.example.org", dnsmessage.TypeA)
	respDeny, err := sendUDPFrom(t, "127.0.0.1", ln.UDPAddr(), qDeny, 2*time.Second)
	if err != nil {
		t.Fatalf("denied UDP query failed: %v", err)
	}
	var p3 dnsmessage.Parser
	h3, err := p3.Start(respDeny)
	if err != nil || h3.ID != 0x9999 || h3.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("expected REFUSED for unselected name, got %+v err=%v", h3, err)
	}
}

func TestSlotListenerRejectsAlternatePeerOnUDPAndTCP(t *testing.T) {
	var handlerCalls atomic.Uint64
	ln, err := ListenSlot(SlotListenerConfig{
		ListenAddr: netip.MustParseAddrPort("127.0.0.1:0"),
		PinnedPeer: netip.MustParseAddr("127.0.0.2"), // distinct loopback peer
		Handler: func(ctx context.Context, wire []byte, tcp bool) ([]byte, error) {
			handlerCalls.Add(1)
			reply, _ := BuildErrorReplyFromWire(wire, tcp, dnsmessage.RCodeSuccess)
			return reply, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	q := buildTestListenerQuery(t, 0x2222, "api.example.com", dnsmessage.TypeA)

	// Alternate peer (127.0.0.1 != 127.0.0.2) over UDP MUST be silently dropped.
	if _, err := sendUDPFrom(t, "127.0.0.1", ln.UDPAddr(), q, 150*time.Millisecond); err == nil {
		t.Fatal("alternate UDP peer received a response")
	}
	// Alternate peer over TCP MUST be immediately closed without calling handler.
	if _, err := sendTCPFrom(t, "127.0.0.1", ln.TCPAddr(), q, 500*time.Millisecond); err == nil {
		t.Fatal("alternate TCP peer received a response")
	}
	if handlerCalls.Load() != 0 {
		t.Fatalf("handler invoked %d times for alternate peer", handlerCalls.Load())
	}
	stats := ln.Stats()
	if stats.RejectedPeers < 2 {
		t.Fatalf("expected >=2 rejected peers, got %+v", stats)
	}

	// Exact pinned peer (127.0.0.2) succeeds on both UDP and TCP.
	if resp, err := sendUDPFrom(t, "127.0.0.2", ln.UDPAddr(), q, 2*time.Second); err != nil || len(resp) < 12 {
		t.Fatalf("pinned UDP peer failed: resp=%d err=%v", len(resp), err)
	}
	if resp, err := sendTCPFrom(t, "127.0.0.2", ln.TCPAddr(), q, 2*time.Second); err != nil || len(resp) < 12 {
		t.Fatalf("pinned TCP peer failed: resp=%d err=%v", len(resp), err)
	}
	if handlerCalls.Load() != 2 {
		t.Fatalf("expected 2 pinned handler calls, got %d", handlerCalls.Load())
	}
}

func TestSlotListenerEnforcesBoundedInFlightConcurrencyAndCleanClose(t *testing.T) {
	started := make(chan struct{}, 8)
	release := make(chan struct{})
	var concurrent atomic.Int64
	var maxObserved atomic.Int64

	ln, err := ListenSlot(SlotListenerConfig{
		ListenAddr:   netip.MustParseAddrPort("127.0.0.1:0"),
		PinnedPeer:   netip.MustParseAddr("127.0.0.1"),
		MaxInFlight:  4,
		QueryTimeout: 2 * time.Second,
		Handler: func(ctx context.Context, wire []byte, tcp bool) ([]byte, error) {
			cur := concurrent.Add(1)
			for {
				prev := maxObserved.Load()
				if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer concurrent.Add(-1)
			started <- struct{}{}
			select {
			case <-release:
				reply, _ := BuildErrorReplyFromWire(wire, tcp, dnsmessage.RCodeSuccess)
				return reply, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Fill all 4 in-flight slots with UDP queries.
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(1)
		go func(id uint16) {
			defer wg.Done()
			q := buildTestListenerQuery(t, id, "api.example.com", dnsmessage.TypeA)
			_, _ = sendUDPFrom(t, "127.0.0.1", ln.UDPAddr(), q, 500*time.Millisecond)
		}(uint16(100 + i))
	}
	for range 4 {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for 4 in-flight queries")
		}
	}

	// 5th UDP query MUST be refused immediately with SERVFAIL without blocking or exceeding 4.
	q5 := buildTestListenerQuery(t, 0x0505, "api.example.com", dnsmessage.TypeA)
	resp5, err := sendUDPFrom(t, "127.0.0.1", ln.UDPAddr(), q5, 500*time.Millisecond)
	if err != nil {
		t.Fatalf("5th UDP query should get immediate SERVFAIL, got err=%v", err)
	}
	var p dnsmessage.Parser
	h, err := p.Start(resp5)
	if err != nil || h.ID != 0x0505 || h.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("expected SERVFAIL on overload, got %+v err=%v", h, err)
	}

	// 6th TCP connection MUST be rejected immediately while all 4 slots are busy.
	q6 := buildTestListenerQuery(t, 0x0606, "api.example.com", dnsmessage.TypeA)
	if _, err := sendTCPFrom(t, "127.0.0.1", ln.TCPAddr(), q6, 500*time.Millisecond); err == nil {
		t.Fatal("overloaded TCP connection was not rejected")
	}

	if maxObserved.Load() > 4 {
		t.Fatalf("concurrency exceeded bound: max=%d", maxObserved.Load())
	}
	if ln.Stats().DroppedOverload < 2 {
		t.Fatalf("expected >=2 overload drops, got %+v", ln.Stats())
	}

	// Closing while handlers are blocked cancels them cleanly without hanging.
	closeDone := make(chan error, 1)
	go func() { closeDone <- ln.Close() }()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("Close hung while handlers were in flight")
	}
	close(release)
	wg.Wait()
}

func TestSlotListenerBindDeviceOnLoopbackAndValidation(t *testing.T) {
	// Binding to loopback device "lo" works unprivileged on Linux >= 5.7.
	ln, err := ListenSlot(SlotListenerConfig{
		ListenAddr: netip.MustParseAddrPort("127.0.0.1:0"),
		BindDevice: "lo",
		PinnedPeer: netip.MustParseAddr("127.0.0.1"),
		Handler: func(ctx context.Context, wire []byte, tcp bool) ([]byte, error) {
			reply, _ := BuildErrorReplyFromWire(wire, tcp, dnsmessage.RCodeSuccess)
			return reply, nil
		},
	})
	if err != nil {
		t.Fatalf("unprivileged SO_BINDTODEVICE on lo failed: %v", err)
	}
	q := buildTestListenerQuery(t, 0x7777, "api.example.com", dnsmessage.TypeA)
	resp, err := sendUDPFrom(t, "127.0.0.1", ln.UDPAddr(), q, 2*time.Second)
	if err != nil || len(resp) < 12 {
		t.Fatalf("SO_BINDTODEVICE lo query failed: err=%v", err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}

	// Invalid configs fail closed.
	baseHandler := func(ctx context.Context, wire []byte, tcp bool) ([]byte, error) { return nil, errors.New("unused") }
	for _, tc := range []SlotListenerConfig{
		{ListenAddr: netip.MustParseAddrPort("0.0.0.0:0"), PinnedPeer: netip.MustParseAddr("127.0.0.1"), Handler: baseHandler},
		{ListenAddr: netip.MustParseAddrPort("[::1]:0"), PinnedPeer: netip.MustParseAddr("127.0.0.1"), Handler: baseHandler},
		{ListenAddr: netip.MustParseAddrPort("127.0.0.1:0"), PinnedPeer: netip.MustParseAddr("0.0.0.0"), Handler: baseHandler},
		{ListenAddr: netip.MustParseAddrPort("127.0.0.1:0"), PinnedPeer: netip.MustParseAddr("127.0.0.1"), Handler: nil},
		{ListenAddr: netip.MustParseAddrPort("127.0.0.1:0"), PinnedPeer: netip.MustParseAddr("127.0.0.1"), BindDevice: "bad/dev", Handler: baseHandler},
		{ListenAddr: netip.MustParseAddrPort("127.0.0.1:0"), PinnedPeer: netip.MustParseAddr("127.0.0.1"), BindDevice: "nonexistent999", Handler: baseHandler},
		{ListenAddr: netip.MustParseAddrPort("127.0.0.1:0"), PinnedPeer: netip.MustParseAddr("127.0.0.1"), MaxInFlight: MaxAllowedInFlight + 1, Handler: baseHandler},
		{ListenAddr: netip.MustParseAddrPort("127.0.0.1:0"), PinnedPeer: netip.MustParseAddr("127.0.0.1"), QueryTimeout: MaxQueryTimeout + time.Second, Handler: baseHandler},
	} {
		if l, err := ListenSlot(tc); err == nil {
			l.Close()
			t.Fatalf("accepted invalid listener config: %+v", tc)
		}
	}
}

func TestSlotListenerRetriesTransientEADDRINUSE(t *testing.T) {
	blocker, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("blocker listen: %v", err)
	}
	addr := blocker.Addr().(*net.TCPAddr).AddrPort()
	go func() {
		time.Sleep(25 * time.Millisecond)
		_ = blocker.Close()
	}()

	ln, err := ListenSlot(SlotListenerConfig{
		ListenAddr: addr,
		PinnedPeer: netip.MustParseAddr("127.0.0.1"),
		Handler: func(ctx context.Context, wire []byte, tcp bool) ([]byte, error) {
			reply, _ := BuildErrorReplyFromWire(wire, tcp, dnsmessage.RCodeSuccess)
			return reply, nil
		},
	})
	if err != nil {
		t.Fatalf("ListenSlot did not recover from transient EADDRINUSE: %v", err)
	}
	defer ln.Close()
	if ln.TCPAddr() != addr || ln.UDPAddr() != addr {
		t.Fatalf("expected bound addr %s, got tcp=%s udp=%s", addr, ln.TCPAddr(), ln.UDPAddr())
	}
}

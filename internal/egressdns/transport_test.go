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

	"golang.org/x/net/dns/dnsmessage"
)

func TestNumericTransportValidation(t *testing.T) {
	if _, err := NewNumericTransport(nil, time.Second); err == nil {
		t.Fatal("accepted empty resolvers")
	}
	if _, err := NewNumericTransport([]netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0")}, time.Second); err == nil {
		t.Fatal("accepted zero port")
	}
	if _, err := NewNumericTransport([]netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:53")}, time.Second); err == nil {
		t.Fatal("accepted unspecified resolver")
	}
	if _, err := NewNumericTransport([]netip.AddrPort{netip.MustParseAddrPort("224.0.0.1:53")}, time.Second); err == nil {
		t.Fatal("accepted multicast resolver")
	}
	if _, err := NewNumericTransport([]netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:53")}, -time.Second); err == nil {
		t.Fatal("accepted negative timeout")
	}
}

func TestNumericTransportUDPSamePeerAndTCPFallback(t *testing.T) {
	// Start a real loopback UDP listener + a real loopback TCP listener bound to the
	// exact same 127.0.0.1:port so UDP TC=1 falls back to TCP on the same pinned peer.
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	port := udpConn.LocalAddr().(*net.UDPAddr).Port

	tcpLn, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	// Separate UDP socket representing an off-path attacker sending from a wrong port.
	spoofer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer spoofer.Close()

	var forceTruncate atomic.Bool
	var tcpHits atomic.Int32
	done := make(chan struct{})
	var wg sync.WaitGroup

	// UDP server goroutine.
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for {
			_ = udpConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			n, clientAddr, err := udpConn.ReadFromUDPAddrPort(buf)
			if err != nil {
				select {
				case <-done:
					return
				default:
					continue
				}
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			if forceTruncate.Load() {
				tcResp := makeResponse(t, h.ID, q.Name.String(), q.Type, dnsmessage.RCodeSuccess, true)
				_, _ = udpConn.WriteToUDPAddrPort(tcResp, clientAddr)
				continue
			}
			// Inject a spoofed packet from the alternate port FIRST, pointing to a bad IP.
			spoof := makeResponse(t, h.ID, q.Name.String(), q.Type, dnsmessage.RCodeSuccess, false,
				rrSpec{name: q.Name.String(), rtype: dnsmessage.TypeA, ttl: 60, ip: "169.254.169.254"},
			)
			_, _ = spoofer.WriteToUDPAddrPort(spoof, clientAddr)
			// Then send the genuine reply from the exact pinned resolver peer.
			realResp := makeResponse(t, h.ID, q.Name.String(), q.Type, dnsmessage.RCodeSuccess, false,
				rrSpec{name: q.Name.String(), rtype: dnsmessage.TypeA, ttl: 30, ip: "198.51.100.42"},
			)
			_, _ = udpConn.WriteToUDPAddrPort(realResp, clientAddr)
		}
	}()

	// TCP server goroutine.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			_ = tcpLn.SetDeadline(time.Now().Add(50 * time.Millisecond))
			conn, err := tcpLn.AcceptTCP()
			if err != nil {
				select {
				case <-done:
					return
				default:
					continue
				}
			}
			tcpHits.Add(1)
			var lenBuf [2]byte
			if _, err := io.ReadFull(conn, lenBuf[:]); err == nil {
				qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
				qBuf := make([]byte, qLen)
				if _, err := io.ReadFull(conn, qBuf); err == nil {
					var p dnsmessage.Parser
					h, _ := p.Start(qBuf)
					q, _ := p.Question()
					resp := makeResponse(t, h.ID, q.Name.String(), q.Type, dnsmessage.RCodeSuccess, false,
						rrSpec{name: q.Name.String(), rtype: dnsmessage.TypeA, ttl: 45, ip: "198.51.100.43"},
					)
					out := make([]byte, 2+len(resp))
					binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
					copy(out[2:], resp)
					_, _ = conn.Write(out)
				}
			}
			_ = conn.Close()
		}
	}()
	defer func() {
		close(done)
		wg.Wait()
	}()

	tr, err := NewNumericTransport([]netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))}, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	dp := testDomainPolicy(t, false)
	fwd, err := NewForwarder(Config{
		Policy:    dp,
		Transport: tr,
		Installer: LeaseInstallerFunc(func(ctx context.Context, req InstallRequest) (InstallReceipt, error) {
			return InstallReceipt{ConfirmedExpiresAt: req.ExpiresAt}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. UDP same-peer check: spoofed alternate-port reply (169.254.169.254) is discarded;
	//    genuine pinned-peer reply (198.51.100.42) succeeds.
	res, err := fwd.HandleQuery(context.Background(), makeQuery(t, 0x1001, "api.example.com.", dnsmessage.TypeA, false), false)
	if err != nil || res.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("UDP query failed: res=%+v err=%v", res, err)
	}
	if len(res.InstalledAddresses) != 1 || res.InstalledAddresses[0].String() != "198.51.100.42" {
		t.Fatalf("wrong UDP address: %v", res.InstalledAddresses)
	}

	// 2. UDP TC=1 triggers automatic TCP fallback to exact same pinned IP:port.
	forceTruncate.Store(true)
	res, err = fwd.HandleQuery(context.Background(), makeQuery(t, 0x1002, "api.example.com.", dnsmessage.TypeA, false), false)
	if err != nil || res.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("TCP fallback query failed: res=%+v err=%v", res, err)
	}
	if tcpHits.Load() < 1 || len(res.InstalledAddresses) != 1 || res.InstalledAddresses[0].String() != "198.51.100.43" {
		t.Fatalf("TCP fallback mismatch: hits=%d addrs=%v", tcpHits.Load(), res.InstalledAddresses)
	}

	// 3. Concurrent race stress across both UDP and TCP fallback paths.
	var stressWG sync.WaitGroup
	for i := range 12 {
		stressWG.Add(1)
		go func(idx int) {
			defer stressWG.Done()
			q := makeQuery(t, uint16(0x2000+idx), "api.example.com.", dnsmessage.TypeA, false)
			r, err := fwd.HandleQuery(context.Background(), q, false)
			if err != nil || r.RCode != dnsmessage.RCodeSuccess {
				t.Errorf("concurrent query %d failed: %v", idx, err)
			}
		}(i)
	}
	stressWG.Wait()
}

func TestNumericTransportCancellationAndOversizedTCPRefusal(t *testing.T) {
	// Silent UDP socket that never replies so we verify prompt context cancellation.
	silentUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer silentUDP.Close()
	silentPort := silentUDP.LocalAddr().(*net.UDPAddr).Port

	tr, err := NewNumericTransport([]netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(silentPort))}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	q, err := BuildUpstreamQuery(0x3333, "api.example.com", dnsmessage.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	start := time.Now()
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()
	if _, err := tr.Exchange(ctx, q); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancellation took too long: %s", elapsed)
	}

	// Oversized TCP length prefix (> MaxTCPResponseBytes) must fail with ErrResponseTooLarge.
	udpTC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpTC.Close()
	port := udpTC.LocalAddr().(*net.UDPAddr).Port
	tcpOversize, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer tcpOversize.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 1024)
		_ = udpTC.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, addr, err := udpTC.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		h, _ := p.Start(buf[:n])
		q, _ := p.Question()
		resp := makeResponse(t, h.ID, q.Name.String(), q.Type, dnsmessage.RCodeSuccess, true)
		_, _ = udpTC.WriteToUDPAddrPort(resp, addr)
	}()
	go func() {
		defer wg.Done()
		_ = tcpOversize.SetDeadline(time.Now().Add(2 * time.Second))
		conn, err := tcpOversize.AcceptTCP()
		if err != nil {
			return
		}
		defer conn.Close()
		var lenBuf [2]byte
		_, _ = io.ReadFull(conn, lenBuf[:])
		qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		_, _ = io.CopyN(io.Discard, conn, int64(qLen))
		// Advertise oversized response length without sending huge payload.
		var badLen [2]byte
		binary.BigEndian.PutUint16(badLen[:], uint16(MaxTCPResponseBytes+1))
		_, _ = conn.Write(badLen[:])
	}()
	defer wg.Wait()

	trBig, err := NewNumericTransport([]netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))}, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trBig.Exchange(context.Background(), q); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge, got %v", err)
	}
}

func TestNumericTransportTCPCancellationAndFailover(t *testing.T) {
	// 1. TCP fallback cancellation: UDP sends TC=1, TCP accepts and hangs silently;
	//    cancelling ctx must unblock exchangeTCP promptly.
	udpTC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpTC.Close()
	tcPort := udpTC.LocalAddr().(*net.UDPAddr).Port
	tcpHang, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: tcPort})
	if err != nil {
		t.Fatal(err)
	}
	defer tcpHang.Close()

	tcpRelease := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 1024)
		_ = udpTC.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, addr, err := udpTC.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		h, _ := p.Start(buf[:n])
		q, _ := p.Question()
		_, _ = udpTC.WriteToUDPAddrPort(makeResponse(t, h.ID, q.Name.String(), q.Type, dnsmessage.RCodeSuccess, true), addr)
	}()
	go func() {
		defer wg.Done()
		_ = tcpHang.SetDeadline(time.Now().Add(2 * time.Second))
		conn, err := tcpHang.AcceptTCP()
		if err != nil {
			return
		}
		defer conn.Close()
		<-tcpRelease
	}()
	defer func() {
		close(tcpRelease)
		wg.Wait()
	}()

	trHang, err := NewNumericTransport([]netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(tcPort))}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	q, err := BuildUpstreamQuery(0x4444, "api.example.com", dnsmessage.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	if _, err := trHang.Exchange(ctx, q); !errors.Is(err, context.Canceled) {
		t.Fatalf("TCP cancel got %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("TCP cancellation took too long: %s", elapsed)
	}

	// 2. Failover from silent pinned resolver 1 to live pinned resolver 2.
	deadUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer deadUDP.Close()
	liveUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer liveUDP.Close()

	var liveWG sync.WaitGroup
	liveWG.Add(1)
	go func() {
		defer liveWG.Done()
		buf := make([]byte, 1024)
		_ = liveUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, addr, err := liveUDP.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		h, _ := p.Start(buf[:n])
		q, _ := p.Question()
		resp := makeResponse(t, h.ID, q.Name.String(), q.Type, dnsmessage.RCodeSuccess, false,
			rrSpec{name: q.Name.String(), rtype: dnsmessage.TypeA, ttl: 25, ip: "198.51.100.55"},
		)
		_, _ = liveUDP.WriteToUDPAddrPort(resp, addr)
	}()
	defer liveWG.Wait()

	trFailover, err := NewNumericTransport([]netip.AddrPort{
		netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(deadUDP.LocalAddr().(*net.UDPAddr).Port)),
		netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(liveUDP.LocalAddr().(*net.UDPAddr).Port)),
	}, 80*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := trFailover.Exchange(context.Background(), q)
	if err != nil {
		t.Fatalf("failover to second pinned resolver failed: %v", err)
	}
	ans, err := ParseUpstreamResponse(resp, 0x4444, "api.example.com", dnsmessage.TypeA)
	if err != nil || len(ans.Addresses) != 1 || ans.Addresses[0].String() != "198.51.100.55" {
		t.Fatalf("unexpected failover answer: %+v err=%v", ans, err)
	}
}

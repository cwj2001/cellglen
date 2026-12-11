package egressdns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

const (
	// DefaultMaxInFlight bounds concurrent in-flight DNS queries per slot across
	// both UDP and TCP so one guest cannot exhaust host FDs or helper workers,
	// while allowing concurrent dual-stack (A + AAAA) HTTP clients per slot.
	DefaultMaxInFlight = 32
	MaxAllowedInFlight = 64

	DefaultQueryTimeout = 5 * time.Second
	MaxQueryTimeout     = 15 * time.Second

	maxTCPQueriesPerConn = 8
	maxIfNameLen         = 15 // IFNAMSIZ - 1
)

// QueryHandler processes one raw DNS wire query from a verified slot peer and
// returns the wire DNS reply bytes to send back. If reply is non-empty, it is
// sent verbatim (subject to transport size bounds); if reply is empty and err
// is non-nil (and ctx is not cancelled), the listener emits a minimal SERVFAIL.
type QueryHandler func(ctx context.Context, wire []byte, tcp bool) ([]byte, error)

// SlotListenerConfig configures one unprivileged per-slot IPv4 UDP+TCP DNS
// listener bound to a slot's host veth address and pinned to the slot's peer IP.
type SlotListenerConfig struct {
	ListenAddr   netip.AddrPort
	BindDevice   string
	PinnedPeer   netip.Addr
	Handler      QueryHandler
	MaxInFlight  int
	QueryTimeout time.Duration
}

// SlotListenerStats reports lock-free listener counters for diagnostics/tests.
type SlotListenerStats struct {
	Handled         uint64
	RejectedPeers   uint64
	DroppedOverload uint64
	MalformedDrops  uint64
}

// SlotListener serves bounded per-slot IPv4 UDP and TCP DNS queries from one
// pinned peer IP, optionally bound to a specific Linux network device via
// SO_BINDTODEVICE without requiring elevated privileges.
type SlotListener struct {
	udpConn      *net.UDPConn
	tcpLn        *net.TCPListener
	udpAddr      netip.AddrPort
	tcpAddr      netip.AddrPort
	pinnedPeer   netip.Addr
	handler      QueryHandler
	sem          chan struct{}
	queryTimeout time.Duration

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
	closeErr  error

	connMu   sync.Mutex
	closed   bool
	tcpConns map[net.Conn]struct{}

	handled         atomic.Uint64
	rejectedPeers   atomic.Uint64
	droppedOverload atomic.Uint64
	malformedDrops  atomic.Uint64
}

// BuildErrorReplyFromWire produces a minimal header-matched error DNS reply
// (such as REFUSED, SERVFAIL, or FORMERR) for a raw guest DNS query packet.
// Returns (nil, false) when wire is shorter than a 12-byte DNS header.
func BuildErrorReplyFromWire(wire []byte, tcp bool, rcode dnsmessage.RCode) ([]byte, bool) {
	if len(wire) < 12 {
		return nil, false
	}
	q, _ := ParseQuery(wire, tcp)
	if q.ID == 0 {
		q.ID = binary.BigEndian.Uint16(wire[:2])
	}
	reply, err := BuildEmptyReply(q, rcode, false)
	if err != nil {
		return nil, false
	}
	return reply, true
}

func validateBindDevice(dev string) error {
	if dev == "" {
		return nil
	}
	if len(dev) > maxIfNameLen {
		return fmt.Errorf("bind device name too long")
	}
	for i := range len(dev) {
		c := dev[i]
		if c <= ' ' || c >= 0x7f || c == '/' {
			return fmt.Errorf("invalid bind device character")
		}
	}
	return nil
}

func validateIPv4Addr(addr netip.Addr) error {
	if !addr.IsValid() || !addr.Is4() || addr.Zone() != "" || addr.Is4In6() || addr.IsUnspecified() || addr.IsMulticast() {
		return fmt.Errorf("valid unicast or loopback IPv4 address required")
	}
	return nil
}

// ListenSlot binds one IPv4 UDP socket and one IPv4 TCP listener for a single
// sandbox slot and starts serving pinned-peer DNS requests immediately.
func ListenSlot(cfg SlotListenerConfig) (*SlotListener, error) {
	if !cfg.ListenAddr.IsValid() {
		return nil, errors.New("valid listen address required")
	}
	if err := validateIPv4Addr(cfg.ListenAddr.Addr()); err != nil {
		return nil, fmt.Errorf("listen address: %w", err)
	}
	if err := validateIPv4Addr(cfg.PinnedPeer); err != nil {
		return nil, fmt.Errorf("pinned peer: %w", err)
	}
	if err := validateBindDevice(cfg.BindDevice); err != nil {
		return nil, err
	}
	if cfg.Handler == nil {
		return nil, errors.New("DNS query handler required")
	}
	maxInFlight := cfg.MaxInFlight
	if maxInFlight == 0 {
		maxInFlight = DefaultMaxInFlight
	}
	if maxInFlight < 1 || maxInFlight > MaxAllowedInFlight {
		return nil, fmt.Errorf("max in-flight must be within [1, %d]", MaxAllowedInFlight)
	}
	queryTimeout := cfg.QueryTimeout
	if queryTimeout == 0 {
		queryTimeout = DefaultQueryTimeout
	}
	if queryTimeout < time.Millisecond || queryTimeout > MaxQueryTimeout {
		return nil, fmt.Errorf("query timeout must be within [1ms, %s]", MaxQueryTimeout)
	}

	lc := net.ListenConfig{}
	if cfg.BindDevice != "" {
		dev := cfg.BindDevice
		lc.Control = func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, dev)
			}); err != nil {
				return err
			}
			return sockErr
		}
	}

	pc, err := listenPacketWithTransientRetry(&lc, cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen slot UDP DNS: %w", err)
	}
	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, errors.New("unexpected packet listener type")
	}

	ln, err := listenTCPWithTransientRetry(&lc, cfg.ListenAddr)
	if err != nil {
		udpConn.Close()
		return nil, fmt.Errorf("listen slot TCP DNS: %w", err)
	}
	tcpLn, ok := ln.(*net.TCPListener)
	if !ok {
		ln.Close()
		udpConn.Close()
		return nil, errors.New("unexpected stream listener type")
	}

	udpLocal, ok := udpConn.LocalAddr().(*net.UDPAddr)
	if !ok {
		tcpLn.Close()
		udpConn.Close()
		return nil, errors.New("unexpected UDP local address")
	}
	tcpLocal, ok := tcpLn.Addr().(*net.TCPAddr)
	if !ok {
		tcpLn.Close()
		udpConn.Close()
		return nil, errors.New("unexpected TCP local address")
	}

	ctx, cancel := context.WithCancel(context.Background())
	l := &SlotListener{
		udpConn:      udpConn,
		tcpLn:        tcpLn,
		udpAddr:      udpLocal.AddrPort(),
		tcpAddr:      tcpLocal.AddrPort(),
		pinnedPeer:   cfg.PinnedPeer,
		handler:      cfg.Handler,
		sem:          make(chan struct{}, maxInFlight),
		queryTimeout: queryTimeout,
		ctx:          ctx,
		cancel:       cancel,
		tcpConns:     make(map[net.Conn]struct{}),
	}

	l.wg.Add(2)
	go l.serveUDP()
	go l.serveTCP()
	return l, nil
}

// UDPAddr returns the bound IPv4 UDP listener endpoint.
func (l *SlotListener) UDPAddr() netip.AddrPort { return l.udpAddr }

func listenPacketWithTransientRetry(lc *net.ListenConfig, addr netip.AddrPort) (net.PacketConn, error) {
	if addr.Port() == 0 {
		return lc.ListenPacket(context.Background(), "udp4", addr.String())
	}
	var pc net.PacketConn
	var err error
	for attempt := 0; ; attempt++ {
		pc, err = lc.ListenPacket(context.Background(), "udp4", addr.String())
		if err == nil || !errors.Is(err, syscall.EADDRINUSE) || attempt >= 5 {
			return pc, err
		}
		time.Sleep(time.Duration(5<<attempt) * time.Millisecond)
	}
}

func listenTCPWithTransientRetry(lc *net.ListenConfig, addr netip.AddrPort) (net.Listener, error) {
	if addr.Port() == 0 {
		return lc.Listen(context.Background(), "tcp4", addr.String())
	}
	var ln net.Listener
	var err error
	for attempt := 0; ; attempt++ {
		ln, err = lc.Listen(context.Background(), "tcp4", addr.String())
		if err == nil || !errors.Is(err, syscall.EADDRINUSE) || attempt >= 5 {
			return ln, err
		}
		time.Sleep(time.Duration(5<<attempt) * time.Millisecond)
	}
}

// TCPAddr returns the bound IPv4 TCP listener endpoint.
func (l *SlotListener) TCPAddr() netip.AddrPort { return l.tcpAddr }

// Stats returns a snapshot of listener counters.
func (l *SlotListener) Stats() SlotListenerStats {
	return SlotListenerStats{
		Handled:         l.handled.Load(),
		RejectedPeers:   l.rejectedPeers.Load(),
		DroppedOverload: l.droppedOverload.Load(),
		MalformedDrops:  l.malformedDrops.Load(),
	}
}

// Close stops accepting queries, cancels in-flight handlers, closes active TCP
// connections, and waits until all listener goroutines have exited.
func (l *SlotListener) Close() error {
	l.closeOnce.Do(func() {
		l.cancel()
		l.connMu.Lock()
		l.closed = true
		active := make([]net.Conn, 0, len(l.tcpConns))
		for c := range l.tcpConns {
			active = append(active, c)
		}
		l.connMu.Unlock()

		errUDP := l.udpConn.Close()
		errTCP := l.tcpLn.Close()
		for _, c := range active {
			_ = c.Close()
		}
		l.wg.Wait()
		l.closeErr = errors.Join(errUDP, errTCP)
	})
	return l.closeErr
}

func (l *SlotListener) trackConn(c net.Conn) bool {
	l.connMu.Lock()
	defer l.connMu.Unlock()
	if l.closed {
		return false
	}
	l.tcpConns[c] = struct{}{}
	return true
}

func (l *SlotListener) untrackConn(c net.Conn) {
	l.connMu.Lock()
	delete(l.tcpConns, c)
	l.connMu.Unlock()
}

func (l *SlotListener) serveUDP() {
	defer l.wg.Done()
	buf := make([]byte, MaxQueryBytes+1)
	for {
		n, peer, err := l.udpConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if l.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		// Enforce exact pinned guest peer IP before consuming any slot or parser budget.
		if !peer.IsValid() || peer.Addr().Unmap() != l.pinnedPeer {
			l.rejectedPeers.Add(1)
			continue
		}
		if n < 12 || n > MaxQueryBytes {
			l.malformedDrops.Add(1)
			continue
		}
		wire := slices.Clone(buf[:n])
		select {
		case l.sem <- struct{}{}:
		default:
			l.droppedOverload.Add(1)
			if reply, ok := BuildErrorReplyFromWire(wire, false, dnsmessage.RCodeServerFailure); ok && len(reply) <= MaxUDPResponseBytes {
				_, _ = l.udpConn.WriteToUDPAddrPort(reply, peer)
			}
			continue
		}
		l.wg.Add(1)
		go func(payload []byte, remote netip.AddrPort) {
			defer l.wg.Done()
			defer func() { <-l.sem }()
			l.handleUDPPacket(payload, remote)
		}(wire, peer)
	}
}

func (l *SlotListener) handleUDPPacket(wire []byte, remote netip.AddrPort) {
	l.handled.Add(1)
	qctx, cancel := context.WithTimeout(l.ctx, l.queryTimeout)
	reply, err := l.handler(qctx, wire, false)
	cancel()
	if l.ctx.Err() != nil {
		return
	}
	if len(reply) == 0 && err != nil {
		reply, _ = BuildErrorReplyFromWire(wire, false, dnsmessage.RCodeServerFailure)
	}
	if len(reply) == 0 || len(reply) > MaxUDPResponseBytes {
		return
	}
	_, _ = l.udpConn.WriteToUDPAddrPort(reply, remote)
}

func (l *SlotListener) serveTCP() {
	defer l.wg.Done()
	for {
		conn, err := l.tcpLn.AcceptTCP()
		if err != nil {
			if l.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		remote, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok || !remote.AddrPort().IsValid() || remote.AddrPort().Addr().Unmap() != l.pinnedPeer {
			l.rejectedPeers.Add(1)
			_ = conn.Close()
			continue
		}
		select {
		case l.sem <- struct{}{}:
		default:
			l.droppedOverload.Add(1)
			_ = conn.Close()
			continue
		}
		if !l.trackConn(conn) {
			<-l.sem
			_ = conn.Close()
			return
		}
		l.wg.Add(1)
		go func(c *net.TCPConn) {
			defer l.wg.Done()
			defer func() { <-l.sem }()
			defer l.untrackConn(c)
			defer c.Close()
			l.handleTCPConn(c)
		}(conn)
	}
}

func (l *SlotListener) handleTCPConn(conn *net.TCPConn) {
	deadline := time.Now().Add(l.queryTimeout)
	if err := conn.SetDeadline(deadline); err != nil {
		return
	}
	var lenBuf [2]byte
	for range maxTCPQueriesPerConn {
		if l.ctx.Err() != nil {
			return
		}
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen < 12 || msgLen > MaxQueryBytes {
			l.malformedDrops.Add(1)
			return
		}
		wire := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, wire); err != nil {
			return
		}
		l.handled.Add(1)
		qctx, cancel := context.WithDeadline(l.ctx, deadline)
		reply, err := l.handler(qctx, wire, true)
		cancel()
		if l.ctx.Err() != nil {
			return
		}
		if len(reply) == 0 && err != nil {
			reply, _ = BuildErrorReplyFromWire(wire, true, dnsmessage.RCodeServerFailure)
		}
		if len(reply) == 0 || len(reply) > MaxTCPResponseBytes {
			return
		}
		framed := make([]byte, 2+len(reply))
		binary.BigEndian.PutUint16(framed[:2], uint16(len(reply)))
		copy(framed[2:], reply)
		if _, err := conn.Write(framed); err != nil {
			return
		}
	}
}

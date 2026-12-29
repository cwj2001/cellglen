package egressbroker

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	DefaultReadHeaderTimeout = 5 * time.Second
	MaxReadHeaderTimeout     = 30 * time.Second
	DefaultIdleTimeout       = 30 * time.Second
	MaxIdleTimeout           = 120 * time.Second
	maxIfNameLen             = 15 // IFNAMSIZ - 1
)

// SlotBrokerListenerConfig configures one unprivileged per-slot IPv4 TCP TLS
// transparent broker bound to the slot's host veth IP/interface and pinned to
// the slot's peer IPv4 address.
type SlotBrokerListenerConfig struct {
	ListenAddr        netip.AddrPort
	BindDevice        string
	PinnedPeer        netip.Addr
	TLSConfig         *tls.Config
	Handler           http.Handler
	MaxInFlight       int
	ReadHeaderTimeout time.Duration
	IdleTimeout       time.Duration
}

// SlotBrokerListener mirrors internal/egressdns.SlotListener for transparent
// selective-SNI TLS brokering: it binds one IPv4 TCP listener via
// SO_BINDTODEVICE, rejects any peer != PinnedPeer before TLS parsing, wraps
// accepted connections with tls.NewListener using the slot's selective-SNI
// TLSConfig, enforces bounded connections, concurrency, and timeouts, and
// forcibly closes all active connections on Close().
type SlotBrokerListener struct {
	tcpLn      *net.TCPListener
	addr       netip.AddrPort
	pinnedPeer netip.Addr
	server     *http.Server
	sem        chan struct{}
	connSem    chan struct{}

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	requestWG sync.WaitGroup
	closeOnce sync.Once
	closeErr  error

	connMu      sync.Mutex
	closed      bool
	epochCtx    context.Context
	epochCancel context.CancelFunc
	conns       map[net.Conn]struct{}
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

// ListenSlot binds one IPv4 TCP TLS transparent broker listener for a single
// sandbox slot and starts serving pinned-peer TLS/HTTP requests immediately.
func ListenSlot(cfg SlotBrokerListenerConfig) (*SlotBrokerListener, error) {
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
	if cfg.TLSConfig == nil {
		return nil, errors.New("broker TLS config required")
	}
	if cfg.Handler == nil {
		return nil, errors.New("broker HTTP handler required")
	}
	maxInFlight := cfg.MaxInFlight
	if maxInFlight == 0 {
		maxInFlight = DefaultMaxInFlightPerSlot
	}
	if maxInFlight < 1 || maxInFlight > MaxAllowedInFlightPerSlot {
		return nil, fmt.Errorf("max in-flight must be within [1, %d]", MaxAllowedInFlightPerSlot)
	}
	readHeaderTimeout := cfg.ReadHeaderTimeout
	if readHeaderTimeout == 0 {
		readHeaderTimeout = DefaultReadHeaderTimeout
	}
	if readHeaderTimeout < time.Millisecond || readHeaderTimeout > MaxReadHeaderTimeout {
		return nil, fmt.Errorf("read header timeout must be within [1ms, %s]", MaxReadHeaderTimeout)
	}
	idleTimeout := cfg.IdleTimeout
	if idleTimeout == 0 {
		idleTimeout = DefaultIdleTimeout
	}
	if idleTimeout < time.Millisecond || idleTimeout > MaxIdleTimeout {
		return nil, fmt.Errorf("idle timeout must be within [1ms, %s]", MaxIdleTimeout)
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

	ln, err := listenTCPWithTransientRetry(&lc, cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen slot credential broker: %w", err)
	}
	tcpLn, ok := ln.(*net.TCPListener)
	if !ok {
		_ = ln.Close()
		return nil, errors.New("unexpected stream listener type")
	}
	tcpLocal, ok := tcpLn.Addr().(*net.TCPAddr)
	if !ok {
		_ = tcpLn.Close()
		return nil, errors.New("unexpected TCP local address")
	}

	maxConns := max(maxInFlight*4, 64)
	ctx, cancel := context.WithCancel(context.Background())
	epochCtx, epochCancel := context.WithCancel(ctx)
	l := &SlotBrokerListener{
		tcpLn:       tcpLn,
		addr:        tcpLocal.AddrPort(),
		pinnedPeer:  cfg.PinnedPeer,
		sem:         make(chan struct{}, maxInFlight),
		connSem:     make(chan struct{}, maxConns),
		ctx:         ctx,
		cancel:      cancel,
		epochCtx:    epochCtx,
		epochCancel: epochCancel,
		conns:       make(map[net.Conn]struct{}),
	}

	boundedHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.beginRequest() {
			writeBrokerError(w, http.StatusServiceUnavailable, "egress broker closing")
			return
		}
		defer l.requestWG.Done()

		select {
		case l.sem <- struct{}{}:
			defer func() { <-l.sem }()
		default:
			writeBrokerError(w, http.StatusServiceUnavailable, "egress broker slot concurrency limit exceeded")
			return
		}
		cfg.Handler.ServeHTTP(w, r)
	})

	tlsCfg := cfg.TLSConfig.Clone()
	if authorize := tlsCfg.GetConfigForClient; authorize != nil {
		tlsCfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if !l.beginRequest() {
				return nil, ErrRouteDenied
			}
			defer l.requestWG.Done()
			return authorize(hello)
		}
	}
	if tlsCfg.MinVersion < tls.VersionTLS12 {
		tlsCfg.MinVersion = tls.VersionTLS12
	}
	enableHTTP2 := slices.Contains(tlsCfg.NextProtos, "h2")
	tlsCfg.NextProtos = []string{"http/1.1"}
	if enableHTTP2 {
		tlsCfg.NextProtos = []string{"h2", "http/1.1"}
	}

	l.server = &http.Server{
		Handler:           boundedHandler,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    64 << 10,
		BaseContext:       func(net.Listener) context.Context { return l.ctx },
		ConnContext: func(_ context.Context, _ net.Conn) context.Context {
			l.connMu.Lock()
			cctx := l.epochCtx
			l.connMu.Unlock()
			return cctx
		},
		ErrorLog: log.New(io.Discard, "", 0),
		ConnState: func(c net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				if !l.trackConn(c) {
					_ = c.Close()
				}
			case http.StateHijacked, http.StateClosed:
				l.untrackConn(c)
			}
		},
	}

	if enableHTTP2 {
		// boundedHandler independently authorizes and charges each stream.
		l.server.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: 128}
	} else {
		l.server.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	}
	tlsLn := tls.NewListener(&pinnedPeerListener{parent: l}, tlsCfg)
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		_ = l.server.Serve(tlsLn)
	}()
	return l, nil
}

// Addr returns the bound IPv4 TCP listener address.
func (l *SlotBrokerListener) Addr() netip.AddrPort { return l.addr }

// DropConnections forcibly closes all currently tracked client TLS/TCP
// connections and cancels their connection contexts without closing or
// unbinding the listening socket. Used during live network policy updates so
// revoked keep-alive sockets cannot survive while avoiding a close+rebind
// EADDRINUSE race when sibling goroutines fork subprocesses concurrently.
func (l *SlotBrokerListener) DropConnections() {
	l.connMu.Lock()
	if l.closed {
		l.connMu.Unlock()
		return
	}
	oldCancel := l.epochCancel
	l.epochCtx, l.epochCancel = context.WithCancel(l.ctx)
	active := make([]net.Conn, 0, len(l.conns))
	for c := range l.conns {
		active = append(active, c)
	}
	l.connMu.Unlock()

	// Close client sockets BEFORE cancelling epoch contexts so handlers waking
	// on ctx.Done() can never flush a response onto a revoked TLS connection.
	for _, c := range active {
		_ = c.Close()
	}
	if oldCancel != nil {
		oldCancel()
	}
}

// Close stops accepting new connections, cancels in-flight request contexts,
// forcibly closes all tracked TLS/TCP connections, and waits for server exit.
func (l *SlotBrokerListener) Close() error {
	l.closeOnce.Do(func() {
		l.cancel()
		l.connMu.Lock()
		l.closed = true
		oldEpochCancel := l.epochCancel
		active := make([]net.Conn, 0, len(l.conns))
		for c := range l.conns {
			active = append(active, c)
		}
		l.connMu.Unlock()
		if oldEpochCancel != nil {
			oldEpochCancel()
		}

		errSrv := l.server.Close()
		for _, c := range active {
			_ = c.Close()
		}
		l.wg.Wait()
		l.requestWG.Wait()
		l.closeErr = errSrv
	})
	return l.closeErr
}

// TLS authorization can emit audit events before HTTP admits a request.
func (l *SlotBrokerListener) beginRequest() bool {
	l.connMu.Lock()
	defer l.connMu.Unlock()
	if l.closed {
		return false
	}
	l.requestWG.Add(1)
	return true
}

// listenTCPWithTransientRetry binds addr and briefly retries transient
// EADDRINUSE errors on fixed ports (e.g. when a concurrently forked child
// process has not yet reached execve() to close an inherited O_CLOEXEC fd, or
// an async slot retirement goroutine is finishing Close()).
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

func (l *SlotBrokerListener) trackConn(c net.Conn) bool {
	l.connMu.Lock()
	defer l.connMu.Unlock()
	if l.closed {
		return false
	}
	l.conns[c] = struct{}{}
	return true
}

func (l *SlotBrokerListener) untrackConn(c net.Conn) {
	l.connMu.Lock()
	delete(l.conns, c)
	l.connMu.Unlock()
}

type boundedConn struct {
	net.Conn
	sem       chan struct{}
	closeOnce sync.Once
}

func (c *boundedConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() { <-c.sem })
	return err
}

type pinnedPeerListener struct {
	parent *SlotBrokerListener
}

func (p *pinnedPeerListener) Accept() (net.Conn, error) {
	for {
		conn, err := p.parent.tcpLn.AcceptTCP()
		if err != nil {
			return nil, err
		}
		remote, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok || !remote.AddrPort().IsValid() || remote.AddrPort().Addr().Unmap() != p.parent.pinnedPeer {
			_ = conn.Close()
			continue
		}
		select {
		case p.parent.connSem <- struct{}{}:
			return &boundedConn{Conn: conn, sem: p.parent.connSem}, nil
		default:
			_ = conn.Close()
		}
	}
}

func (p *pinnedPeerListener) Close() error   { return p.parent.tcpLn.Close() }
func (p *pinnedPeerListener) Addr() net.Addr { return p.parent.tcpLn.Addr() }

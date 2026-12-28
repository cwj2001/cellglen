package datagateway

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"golang.org/x/sys/unix"
)

// ServeTCPTLSListener owns listener. The owner, not this TLS terminator,
// authenticates the MAC and grants access to the live execution.
func (g *Gateway) ServeTCPTLSListener(ctx context.Context, listener net.Listener) error {
	return g.data.ServeDynamicTCPTLSListener(ctx, listener, func() string { return g.policy.Load().tcpDomain }, g.tcpCert)
}

// ServeTCPTLSListener shares the HTTP upgrade budget and owner routing with
// the colocated controller as well as the standalone data gateway.
func (h Handler) ServeTCPTLSListener(ctx context.Context, listener net.Listener, domain string, cert *core.CertReloader) error {
	domain, err := guestproxy.NormalizeSandboxDomain(domain)
	if err != nil || domain == "" {
		listener.Close()
		return errors.New("invalid TCP TLS listener configuration")
	}
	return h.ServeDynamicTCPTLSListener(ctx, listener, func() string { return domain }, cert)
}

// ServeDynamicTCPTLSListener reads the current domain at ClientHello time.
// An unpublished domain rejects the handshake without stopping the listener.
func (h Handler) ServeDynamicTCPTLSListener(ctx context.Context, listener net.Listener, domain func() string, cert *core.CertReloader) error {
	return h.ServeDynamicTCPTLSListenerWithFatalHook(ctx, listener, domain, cert, nil)
}

// ServeDynamicTCPTLSListenerWithFatalHook reports a terminal Accept failure
// before tearing down accepted clients. onFatal runs on the serving goroutine.
func (h Handler) ServeDynamicTCPTLSListenerWithFatalHook(ctx context.Context, listener net.Listener, domain func() string, cert *core.CertReloader, onFatal func(error)) error {
	defer listener.Close()
	if domain == nil || cert == nil || h.invalid || h.tunnels == nil {
		return errors.New("invalid TCP TLS listener configuration")
	}
	config := &tls.Config{
		MinVersion: tls.VersionTLS12, GetCertificate: cert.GetCertificate,
		SessionTicketsDisabled: true,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
	}
	ctx, cancel := context.WithCancel(ctx)
	if h.tunnelCtx != nil {
		stop := context.AfterFunc(h.tunnelCtx, cancel)
		defer stop()
	}
	var clients sync.WaitGroup
	defer clients.Wait()
	defer cancel()
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	// Handshakes have their own bound; an unauthenticated slow client must
	// not hold one of the shared application tunnel permits.
	handshakes := make(chan struct{}, 128)
	const initialDelay = 5 * time.Millisecond
	delay := initialDelay
	var retry *time.Timer
	defer func() {
		if retry != nil {
			retry.Stop()
		}
	}()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if transientTCPAccept(err) {
				if retry == nil {
					retry = time.NewTimer(delay)
				} else {
					retry.Reset(delay)
				}
				select {
				case <-ctx.Done():
					return nil
				case <-retry.C:
				}
				delay = min(2*delay, time.Second)
				continue
			}
			termErr := errors.New("gateway TCP TLS listener stopped")
			if onFatal != nil {
				onFatal(termErr)
			}
			return termErr
		}
		delay = initialDelay
		select {
		case handshakes <- struct{}{}:
			clients.Go(func() {
				defer conn.Close()
				client, auth, node, err := h.handshakeTCP(ctx, conn, domain, config)
				<-handshakes
				if err != nil {
					if h.metrics != nil {
						h.metrics.tlsRejected.Add(1)
					}
					return
				}
				if h.metrics != nil {
					h.metrics.tlsOK.Add(1)
				}
				h.serveSignedTCP(ctx, client, auth, node)
			})
		default:
			if h.metrics != nil {
				h.metrics.tlsRejected.Add(1)
			}
			conn.Close()
		}
	}
}

func transientTCPAccept(err error) bool {
	var timeout interface{ Timeout() bool }
	var temporary interface{ Temporary() bool }
	return errors.As(err, &timeout) && timeout.Timeout() ||
		errors.As(err, &temporary) && temporary.Temporary() ||
		errors.Is(err, unix.EMFILE) || errors.Is(err, unix.ENFILE) ||
		errors.Is(err, unix.ECONNABORTED) || errors.Is(err, unix.ECONNRESET) ||
		errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) ||
		errors.Is(err, unix.ENOBUFS) || errors.Is(err, unix.ENOMEM)
}

func (h Handler) handshakeTCP(ctx context.Context, conn net.Conn, domain func() string, config *tls.Config) (*tls.Conn, guestproxy.TCPSNIAuth, DataTarget, error) {
	var auth guestproxy.TCPSNIAuth
	var node DataTarget
	initial := config.Clone()
	initial.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		var err error
		auth, err = guestproxy.ParseTCPSNIHost(hello.ServerName, domain(), time.Now())
		if err != nil {
			return nil, err
		}
		node, err = h.resolve(auth.SandboxID)
		if err != nil {
			return nil, err
		}
		// PostgreSQL 17 direct negotiation requires the postgresql ALPN.
		// Raw TLS clients that do not offer it need no ALPN negotiation.
		if slices.Contains(hello.SupportedProtos, "postgresql") {
			pg := config.Clone()
			pg.NextProtos = []string{"postgresql"}
			return pg, nil
		}
		return config, nil
	}
	client := tls.Server(conn, initial)
	handshake, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err := client.HandshakeContext(handshake)
	return client, auth, node, err
}

func (h Handler) serveSignedTCP(parent context.Context, client *tls.Conn, auth guestproxy.TCPSNIAuth, node DataTarget) {
	release, ok := h.tunnels.Acquire()
	if !ok {
		return
	}
	defer release() // PumpTCPTunnel joins both copies before returning.
	ctx, cancel := context.WithCancel(guestproxy.WithTCPSNIAuth(parent, auth))
	defer cancel()
	if pinned, ok := node.(interface{ TCPRouteContext() context.Context }); ok {
		if route := pinned.TCPRouteContext(); route != nil {
			stop := context.AfterFunc(route, cancel)
			defer stop()
		}
	}
	established := false
	if h.metrics != nil {
		defer func() {
			if established {
				h.metrics.tlsTunnels.Add(-1)
			} else if parent.Err() == nil {
				h.metrics.forward[forwardTLSSNI].Add(1)
			}
		}()
	}
	// Bound setup, not the lifetime of the upgraded stream. The node's live
	// lease, revocation signals and the idle timer govern the latter.
	timer := time.AfterFunc(10*time.Second, cancel)
	defer timer.Stop()
	target, transport, err := node.DataTarget(ctx, auth.SandboxID, "", int(auth.Port))
	if err != nil {
		return
	}
	var peer net.Conn
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { peer = info.Conn }})
	target.Path += "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", guestproxy.TCPTunnelUpgradeProtocol)
	req.Header.Set(guestproxy.HeaderTCPTunnelVersion, guestproxy.TCPTunnelProtocolVersion)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return
	}
	timer.Stop()
	relay, ok := resp.Body.(io.ReadWriteCloser)
	if !ok || resp.StatusCode != http.StatusSwitchingProtocols || !strings.EqualFold(resp.Header.Get("Upgrade"), guestproxy.TCPTunnelUpgradeProtocol) ||
		resp.Header.Get(guestproxy.HeaderTCPTunnelVersion) != guestproxy.TCPTunnelProtocolVersion {
		resp.Body.Close()
		return
	}
	if peer == nil && resp.Request != nil {
		// The colocated upgrade carries the owner's lease on the accepted
		// request. A closed guest socket alone cannot interrupt a write to
		// a stalled TLS client. Wake the pump's two-socket watcher directly.
		stop := context.AfterFunc(resp.Request.Context(), cancel)
		defer stop()
	}
	if h.metrics != nil {
		h.metrics.tlsTunnels.Add(1)
		established = true
	}
	guestproxy.PumpTCPTunnel(ctx, client, relay, peer, 5*time.Minute)
}

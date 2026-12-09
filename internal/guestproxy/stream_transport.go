package guestproxy

import (
	"context"
	"crypto/tls"
	"net"
	"net/http/httptrace"
	"sync"
)

// StreamDialContext observes physical termination of connections owned by an
// HTTP transport. Install it as DialContext before the transport's first use,
// below its native TLS handshake; do not wrap the *tls.Conn exposed by tracing.
// A nil dial uses a zero net.Dialer, just like a fresh http.Transport.
// This is a transport-lifetime signal, not an authorization decision or a
// guarantee for arbitrary RoundTrippers or custom DialTLSContext hooks.
func StreamDialContext(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	if dial == nil {
		var dialer net.Dialer
		dial = dialer.DialContext
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return conn, err
		}
		return &streamTransportConn{Conn: conn, terminal: make(chan struct{})}, nil
	}
}

// Closing a channel provides atomic subscribe-or-already-terminal observation
// without retaining requests on the connection. No callback or underlying Close
// runs while publishing this state, even when Close itself blocks.
type streamTransportConn struct {
	net.Conn
	terminal chan struct{}
	once     sync.Once
}

func (c *streamTransportConn) markTerminal() {
	c.once.Do(func() { close(c.terminal) })
}

// Do not observe raw Read errors here, even n=0 EOF. Native TLS can read ahead
// into an alert after decrypting valid response bytes, then return those bytes
// with an error. Only net/http can first consume/trace that successful Read.
// Its subsequent physical Close publishes termination without racing the bytes;
// reads, writes, errors, addresses, and deadlines remain delegated unchanged.

func (c *streamTransportConn) Close() error {
	c.markTerminal()
	return c.Conn.Close()
}

type streamConnectionAttempt struct {
	conn         *streamTransportConn
	responseByte bool
	notified     bool
}

type streamConnectionBinding struct {
	mu       sync.Mutex
	attempt  *streamConnectionAttempt
	terminal func()
	changed  chan struct{}
	finished chan struct{}
	started  bool
	closed   bool
}

// bindStreamConnection stops only the caller's on-demand input, through a
// nonblocking terminal callback. It never operates on a borrowed trace Conn,
// cancels a context, or changes socket deadlines. FirstResponseByte suppresses
// early stopping: it is not evidence of complete or final response headers.
// Once any response byte arrives, response EOF/Close must settle input instead.
// Call cleanup on helper completion, including failed requests and unwind.
func bindStreamConnection(ctx context.Context, terminal func()) (context.Context, func()) {
	binding := &streamConnectionBinding{
		terminal: terminal,
		changed:  make(chan struct{}, 1),
		finished: make(chan struct{}),
	}
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn:              binding.gotConn,
		GotFirstResponseByte: binding.gotFirstResponseByte,
	})
	return ctx, binding.finish
}

func streamOwnedConnection(conn net.Conn) *streamTransportConn {
	for {
		switch c := conn.(type) {
		case *streamTransportConn:
			return c
		case *tls.Conn:
			// Only native TLS unwrapping, with no reads, writes, or closes.
			conn = c.NetConn()
		default:
			return nil
		}
	}
}

func (b *streamConnectionBinding) gotConn(info httptrace.GotConnInfo) {
	conn := streamOwnedConnection(info.Conn)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.attempt = nil
	if conn != nil {
		// A distinct attempt is required even if GotConn repeats the same
		// pointer: old notifications must not act on a later attempt.
		b.attempt = &streamConnectionAttempt{conn: conn}
		if !b.started {
			b.started = true
			go b.watch()
		}
	}
	select {
	case b.changed <- struct{}{}:
	default:
	}
}

func (b *streamConnectionBinding) gotFirstResponseByte() {
	b.mu.Lock()
	if b.attempt != nil {
		b.attempt.responseByte = true
	}
	b.mu.Unlock()
}

func (b *streamConnectionBinding) watch() {
	for {
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			return
		}
		attempt := b.attempt
		var terminal <-chan struct{}
		if attempt != nil && !attempt.responseByte && !attempt.notified {
			terminal = attempt.conn.terminal
		}
		b.mu.Unlock()

		select {
		case <-terminal:
			b.mu.Lock()
			if !b.closed && b.attempt == attempt && !attempt.responseByte && !attempt.notified {
				attempt.notified = true
				// The callback is the helper's nonblocking input stop, not
				// native I/O or a worker join. Holding mu scopes it exactly
				// against a new GotConn attempt and against cleanup.
				b.terminal()
			}
			b.mu.Unlock()
		case <-b.changed:
		case <-b.finished:
			return
		}
	}
}

func (b *streamConnectionBinding) finish() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.closed {
		b.closed = true
		b.attempt = nil
		close(b.finished)
	}
}

package guestproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

const (
	TCPTunnelUpgradeProtocol = "cellglen-tcp"
	TCPTunnelProtocolVersion = "1"
	HeaderTCPTunnelVersion   = "X-CellGlen-TCP-Version"
)

// NormalizeTCPPorts takes an independent, sorted copy of the TCP opt-in.
func NormalizeTCPPorts(ports []uint16) ([]uint16, error) {
	if len(ports) == 0 {
		return nil, nil
	}
	ports = slices.Clone(ports)
	slices.Sort(ports)
	for i, port := range ports {
		if port == 0 || port == core.EnvdPort || i > 0 && port == ports[i-1] {
			return nil, errors.New("tcpPorts must contain distinct application ports in 1..65535, excluding envd")
		}
	}
	return ports, nil
}

// TCPTunnelPolicy binds a selection to the current sandbox. ServeTCPTunnel
// requires AccessToken or Instance and enforces both when supplied. HTTP port
// grants never grant TCP access.
type TCPTunnelPolicy struct {
	TCPPorts      []uint16
	SandboxID     string
	AccessToken   string
	SandboxDomain string
	Instance      *core.Instance
}

func (p TCPTunnelPolicy) AllowsPort(port uint16) bool {
	return port != 0 && port != core.EnvdPort && slices.Contains(p.TCPPorts, port)
}

type TCPTunnelRequest struct {
	ID      string
	Token   string
	TCPPort uint16
	Method  string
}

var tcpTunnelVersionKey = http.CanonicalHeaderKey(HeaderTCPTunnelVersion)

// IsTCPTunnelUpgrade identifies the protocol for dispatch, not authorization.
func IsTCPTunnelUpgrade(r *http.Request) bool {
	if r == nil || !connectionUpgrade(r.Header) {
		return false
	}
	upgrade, _ := strictHeader(r.Header, "Upgrade")
	return strings.EqualFold(upgrade, TCPTunnelUpgradeProtocol)
}

// TCPPortExposed checks the ID-scoped sandbox grant, never an HTTP declaration.
func TCPPortExposed(i *core.Instance, port uint16) bool {
	var binding tcpBinding
	return binding.authorize(i, int(port)) == nil
}

// ValidateTCPTunnelRequest checks credentials before disclosing allowed ports.
// A signed selection, unlike an ordinary token selector, needs a live key.
func ValidateTCPTunnelRequest(r *http.Request, policy TCPTunnelPolicy) (TCPTunnelRequest, *Error) {
	req, problem := selectTCPTunnel(r, policy)
	if problem != nil {
		return TCPTunnelRequest{}, problem
	}
	if _, signed := TCPSNIAuthFromContext(r.Context()); signed {
		if policy.Instance == nil && (policy.AccessToken == "" || policy.SandboxID == "") {
			return TCPTunnelRequest{}, invalidCredentials()
		}
		if policy.Instance != nil && !TCPPortExposed(policy.Instance, req.TCPPort) {
			return TCPTunnelRequest{}, &Error{Status: http.StatusForbidden, Message: "sandbox TCP port is not exposed"}
		}
	}
	if !policy.AllowsPort(req.TCPPort) {
		return TCPTunnelRequest{}, &Error{Status: http.StatusForbidden, Message: "sandbox TCP port is not exposed"}
	}
	return req, nil
}

func selectTCPTunnel(r *http.Request, policy TCPTunnelPolicy) (TCPTunnelRequest, *Error) {
	if r == nil {
		return TCPTunnelRequest{}, &Error{Status: http.StatusForbidden, Message: "missing sandbox TCP upgrade request"}
	}
	if _, present := strictHeader(r.Header, HeaderTrafficAccessToken); present || TrafficTokenFromContext(r.Context()) != "" {
		return TCPTunnelRequest{}, invalidCredentials()
	}
	if r.ProtoMajor != 1 || r.ProtoMinor != 1 {
		return TCPTunnelRequest{}, &Error{Status: http.StatusUpgradeRequired, Message: "sandbox TCP tunnels require HTTP/1.1"}
	}
	version, _ := strictHeader(r.Header, tcpTunnelVersionKey)
	if r.Method != http.MethodGet && r.Method != http.MethodPost || !IsTCPTunnelUpgrade(r) ||
		version != TCPTunnelProtocolVersion || r.ContentLength > 0 || len(r.TransferEncoding) != 0 ||
		r.ContentLength < 0 && r.Body != nil && r.Body != http.NoBody {
		return TCPTunnelRequest{}, &Error{Status: http.StatusForbidden, Message: "invalid sandbox TCP upgrade"}
	}

	id, hasID := strictHeader(r.Header, "E2b-Sandbox-Id")
	portText, hasPort := strictHeader(r.Header, "E2b-Sandbox-Port")
	port := parseStrictPort(portText)
	if hostPort, hostID, ok := ParseSandboxHost(r.Host, policy.SandboxDomain); ok {
		if hasID && id != hostID {
			return TCPTunnelRequest{}, invalidCredentials()
		}
		id = hostID
		if !hasPort {
			port = hostPort
		} else if port != hostPort {
			port = 0
		}
	}
	token, hasToken := strictHeader(r.Header, "X-Access-Token")
	if !isValidIdentifier(id) || policy.SandboxID != "" && policy.SandboxID != id || policy.Instance != nil && policy.Instance.ID != id {
		return TCPTunnelRequest{}, invalidCredentials()
	}
	if auth, signed := TCPSNIAuthFromContext(r.Context()); signed {
		now := time.Now()
		if hasToken || auth.SandboxID != id || int(auth.Port) != port || !auth.validTarget() || now.Unix() >= auth.ExpUnix ||
			policy.AccessToken != "" && VerifyTCPSNI(policy.AccessToken, auth, now) != nil ||
			policy.Instance != nil && VerifyTCPSNI(policy.Instance.AccessToken, auth, now) != nil {
			return TCPTunnelRequest{}, invalidCredentials()
		}
	} else if strings.TrimSpace(token) == "" || policy.AccessToken != "" && !MatchToken(policy.AccessToken, token) ||
		policy.Instance != nil && !MatchToken(policy.Instance.AccessToken, token) {
		return TCPTunnelRequest{}, invalidCredentials()
	}
	if port == 0 || port == core.EnvdPort {
		return TCPTunnelRequest{}, &Error{Status: http.StatusForbidden, Message: "sandbox TCP port is not exposed"}
	}
	return TCPTunnelRequest{ID: id, Token: token, TCPPort: uint16(port), Method: r.Method}, nil
}

// StripTCPTunnelHeaders removes platform metadata and hop credentials. The
// guest receives only the raw stream, never a replay of the HTTP request.
func StripTCPTunnelHeaders(h http.Header) {
	StripPrivateHeaders(h, []string{"X-Access-Token"})
	for key := range h {
		if strings.EqualFold(key, "Authorization") || strings.EqualFold(key, "Proxy-Authorization") {
			delete(h, key)
		}
	}
}

// TCPTunnelLimiter counts in-flight dials as well as established tunnels.
type TCPTunnelLimiter struct {
	limit  int64
	active atomic.Int64
}

func NewTCPTunnelLimiter(maxConcurrent int) *TCPTunnelLimiter {
	return &TCPTunnelLimiter{limit: int64(maxConcurrent)}
}

func (l *TCPTunnelLimiter) Active() int64 { return l.active.Load() }
func (l *TCPTunnelLimiter) Limit() int64  { return l.limit }

func (l *TCPTunnelLimiter) Acquire() (release func(), ok bool) {
	for {
		active := l.active.Load()
		if active >= l.limit {
			return nil, false
		}
		if l.active.CompareAndSwap(active, active+1) {
			return sync.OnceFunc(func() { l.active.Add(-1) }), true
		}
	}
}

type TCPTunnelCloseReason string

const (
	TCPTunnelCloseNormal      TCPTunnelCloseReason = "normal"
	TCPTunnelCloseRevoked     TCPTunnelCloseReason = "revoked"
	TCPTunnelCloseIdleTimeout TCPTunnelCloseReason = "idle_timeout"
	TCPTunnelCloseMaxBytes    TCPTunnelCloseReason = "max_bytes"
	TCPTunnelCloseClientError TCPTunnelCloseReason = "client_error"
	TCPTunnelCloseGuestError  TCPTunnelCloseReason = "guest_error"
	TCPTunnelCloseDialError   TCPTunnelCloseReason = "dial_error"
	TCPTunnelCloseRejected    TCPTunnelCloseReason = "rejected"
)

type TCPTunnelStats struct {
	BytesClientToGuest int64
	BytesGuestToClient int64
	Duration           time.Duration
	CloseReason        TCPTunnelCloseReason
}

type TCPTunnelOptions struct {
	Policy                TCPTunnelPolicy
	PeerIP                string
	DialContext           func(ctx context.Context, network, address string) (net.Conn, error)
	DialTimeout           time.Duration // Defaults to five seconds.
	HandshakeWriteTimeout time.Duration // Defaults to five seconds.
	IdleTimeout           time.Duration // Zero disables the inactivity limit.
	HalfCloseTimeout      time.Duration // Defaults to five seconds from the first FIN.
	MaxBytes              int64         // Aggregate payload in both directions; zero is unlimited.
	Limiter               *TCPTunnelLimiter
	AcquirePermit         func() (release func(), ok bool) // Takes precedence over Limiter.
	OnClose               func(TCPTunnelStats)             // Once per attempt, after cleanup, including refusals.
}

// ErrUpgradeSetupTimeout is distinct from revocation of the running stream.
var ErrUpgradeSetupTimeout = errors.New("sandbox upgrade setup timed out")

// ServeTCPTunnel consumes the request's private headers and owns the response,
// including all pre-upgrade errors. ctx must cover the execution's whole lease.
// A selection without an expected token is not authority to dial a guest.
func ServeTCPTunnel(ctx context.Context, w http.ResponseWriter, r *http.Request, opts TCPTunnelOptions) (stats TCPTunnelStats, err error) {
	setup, _ := ctx.Value(tcpTunnelSetupKey{}).(tcpTunnelSetup)
	start := time.Now()
	defer func() {
		stats.Duration = time.Since(start)
		if opts.OnClose != nil {
			opts.OnClose(stats)
		}
	}()
	timedOut := func() bool { return setup.timedOut != nil && setup.timedOut() }
	refuse := func(reason TCPTunnelCloseReason, problem *Error) (TCPTunnelStats, error) {
		var cause error = problem
		if timedOut() {
			problem = &Error{Status: http.StatusGatewayTimeout, Message: ErrUpgradeSetupTimeout.Error()}
			reason, cause = TCPTunnelCloseDialError, ErrUpgradeSetupTimeout
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r != nil && r.ProtoMajor == 1 {
			// Pipelined tunnel bytes are not another HTTP request.
			w.Header().Set("Connection", "close")
		}
		body, _ := json.Marshal(struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}{problem.Status, problem.Message})
		body = append(body, '\n')
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(problem.Status)
		_, _ = w.Write(body)
		return TCPTunnelStats{CloseReason: reason}, cause
	}
	req, problem := ValidateTCPTunnelRequest(r, opts.Policy)
	if problem != nil {
		return refuse(TCPTunnelCloseRejected, problem)
	}
	if opts.Policy.Instance == nil && opts.Policy.AccessToken == "" {
		return refuse(TCPTunnelCloseRejected, invalidCredentials())
	}
	peer, err := netip.ParseAddr(opts.PeerIP)
	if err != nil || peer.Zone() != "" {
		return refuse(TCPTunnelCloseDialError, &Error{Status: http.StatusBadGateway, Message: "invalid sandbox peer address"})
	}
	StripTCPTunnelHeaders(r.Header)
	caller := r.Context()
	revoked := func() bool { return ctx.Err() != nil || caller.Err() != nil }
	unavailable := func() (TCPTunnelStats, error) {
		return refuse(TCPTunnelCloseRevoked, &Error{Status: http.StatusServiceUnavailable, Message: "sandbox tunnel revoked"})
	}
	if timedOut() || revoked() {
		return unavailable()
	}
	acquire := opts.AcquirePermit
	if acquire == nil && opts.Limiter != nil {
		acquire = opts.Limiter.Acquire
	}
	if acquire != nil {
		release, ok := acquire()
		if !ok || release == nil {
			return refuse(TCPTunnelCloseRejected, &Error{Status: http.StatusServiceUnavailable, Message: "sandbox tunnel capacity exhausted"})
		}
		defer sync.OnceFunc(release)()
		if timedOut() || revoked() {
			return unavailable()
		}
	}

	address := net.JoinHostPort(peer.String(), strconv.Itoa(int(req.TCPPort)))
	guest, err := opts.dial(ctx, caller, address, setup.timeout)
	if timedOut() || revoked() {
		if guest != nil {
			interruptConn(guest, revoked())
		}
		return unavailable()
	}
	if err != nil {
		return refuse(TCPTunnelCloseDialError, &Error{Status: http.StatusBadGateway, Message: "sandbox tunnel dial failed"})
	}
	client, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		if errors.Is(err, errUpgradeHijackRevoked) {
			// The writer already took and closed the downstream socket.
			interruptConn(guest, true)
			return TCPTunnelStats{CloseReason: TCPTunnelCloseRevoked}, ErrLocalTCPTunnelHandled
		}
		interruptConn(guest, false)
		return refuse(TCPTunnelCloseClientError, &Error{Status: http.StatusBadGateway, Message: "sandbox tunnel hijack failed"})
	}
	// From here on, even failures belong to the sockets, never to w.
	if setup.onEstablished != nil && !setup.onEstablished() {
		interruptConn(client, false)
		interruptConn(guest, false)
		return TCPTunnelStats{CloseReason: TCPTunnelCloseClientError}, ErrUpgradeSetupTimeout
	}
	if revoked() {
		interruptConn(client, true)
		interruptConn(guest, true)
		return TCPTunnelStats{CloseReason: TCPTunnelCloseRevoked}, ErrLocalTCPTunnelHandled
	}
	return opts.forward(ctx, caller, client, guest, rw)
}

func (opts *TCPTunnelOptions) dial(ctx, caller context.Context, address string, setupTimeout context.Context) (net.Conn, error) {
	timeout := opts.DialTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dial := opts.DialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if setupTimeout != nil {
		stopSetup := context.AfterFunc(setupTimeout, cancel)
		defer stopSetup()
	}
	joined := make(chan struct{})
	stop := context.AfterFunc(caller, func() {
		cancel()
		close(joined)
	})
	defer func() {
		if !stop() {
			<-joined
		}
	}()
	return dial(dialCtx, "tcp", address)
}

func interruptConn(conn net.Conn, reset bool) {
	// A TLS Close can install its own write deadline to send close_notify.
	// Interrupt the underlying socket instead; clean FINs use CloseWrite first.
	if tc, ok := conn.(*tls.Conn); ok {
		conn = tc.NetConn()
	}
	if tcp, ok := conn.(*net.TCPConn); ok && reset {
		// A FIN behind a full send queue is not immediate lease revocation.
		_ = tcp.SetLinger(0)
	}
	_ = conn.SetDeadline(time.Now())
	_ = conn.Close()
}

func writeTCPTunnelHandshake(client net.Conn, w *bufio.Writer, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if err := client.SetDeadline(time.Time{}); err != nil {
		return err
	}
	if err := client.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	const response = "HTTP/1.1 101 Switching Protocols\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: " + TCPTunnelUpgradeProtocol + "\r\n" +
		HeaderTCPTunnelVersion + ": " + TCPTunnelProtocolVersion + "\r\n\r\n"
	if _, err := w.WriteString(response); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return client.SetWriteDeadline(time.Time{})
}

type tcpTunnel struct {
	toGuest, toClient atomic.Int64
	limited           bool
	remaining         atomic.Int64
	idle              time.Duration
	lastActivity      atomic.Int64
}

// An empty reason means a successful half-close, not a terminal result.
type tcpTunnelResult struct {
	reason TCPTunnelCloseReason
	err    error
}

// PumpTCPTunnel takes ownership of the TLS client and an already upgraded
// owner stream. No HTTP handshake bytes are sent to the TLS-first client.
func PumpTCPTunnel(ctx context.Context, client *tls.Conn, relay io.ReadWriteCloser, peer net.Conn, idle time.Duration) {
	opts := TCPTunnelOptions{IdleTimeout: idle}
	opts.pump(ctx, ctx, client, relay, nil, peer)
}

func (opts *TCPTunnelOptions) forward(ctx, caller context.Context, client, guest net.Conn, rw *bufio.ReadWriter) (TCPTunnelStats, error) {
	return opts.pump(ctx, caller, client, guest, rw, nil)
}

func (opts *TCPTunnelOptions) pump(ctx, caller context.Context, client net.Conn, guest io.ReadWriteCloser, rw *bufio.ReadWriter, peer net.Conn) (TCPTunnelStats, error) {
	t := tcpTunnel{limited: opts.MaxBytes > 0, idle: opts.IdleTimeout}
	t.remaining.Store(opts.MaxBytes)
	var ready chan struct{}
	if t.idle > 0 {
		ready = make(chan struct{})
	}
	// Each pump reports once. Neither can get stuck reporting after the
	// watcher has already interrupted both sockets and returned.
	done := make(chan tcpTunnelResult, 2)
	var result tcpTunnelResult
	var wg sync.WaitGroup
	wg.Go(func() {
		// Only the watcher chooses the cause and closes the sockets. Errors
		// induced by interruption cannot replace the original close reason.
		result = t.watch(ctx, caller, ready, done, opts.HalfCloseTimeout)
		reset := result.reason == TCPTunnelCloseRevoked
		interruptConn(client, reset)
		if conn, ok := guest.(net.Conn); ok {
			interruptConn(conn, reset)
		} else {
			_ = guest.Close()
		}
	})
	var handshakeErr error
	if rw != nil {
		handshakeErr = writeTCPTunnelHandshake(client, rw.Writer, opts.HandshakeWriteTimeout)
	}
	if handshakeErr != nil {
		done <- tcpTunnelResult{TCPTunnelCloseClientError, handshakeErr}
	} else {
		var input io.Reader = client
		if rw != nil && rw.Reader.Buffered() != 0 {
			n := rw.Reader.Buffered()
			// Never read through net/http beyond its prefetched bytes. A TCP
			// half-close must not turn into request-context cancellation.
			input = io.MultiReader(io.LimitReader(rw.Reader, int64(n)), client)
		}
		if ready != nil {
			t.activity()
			close(ready)
		}
		wg.Go(func() {
			done <- t.copy(guest, input, &t.toGuest, TCPTunnelCloseClientError, TCPTunnelCloseGuestError)
		})
		wg.Go(func() {
			output := client
			if peer != nil {
				// Observe relay reset even when the client stops reading.
				output = watchUpgrade(client, peer, ctx.Done(), true)
				if closer, ok := client.(halfCloseStream); ok {
					output = &halfCloseConn{Conn: output, halfCloser: closer}
				}
			}
			done <- t.copy(output, guest, &t.toClient, TCPTunnelCloseGuestError, TCPTunnelCloseClientError)
		})
	}
	wg.Wait()
	return TCPTunnelStats{
		BytesClientToGuest: t.toGuest.Load(), BytesGuestToClient: t.toClient.Load(), CloseReason: result.reason,
	}, result.err
}

func (t *tcpTunnel) activity() {
	if t.idle > 0 {
		t.lastActivity.Store(time.Now().UnixNano())
	}
}

func (t *tcpTunnel) watch(ctx, caller context.Context, ready <-chan struct{}, done <-chan tcpTunnelResult, halfTimeout time.Duration) tcpTunnelResult {
	var idleTimer *time.Timer
	var idle, half <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return tcpTunnelResult{TCPTunnelCloseRevoked, ctx.Err()}
		case <-caller.Done():
			return tcpTunnelResult{TCPTunnelCloseRevoked, caller.Err()}
		case <-ready:
			ready = nil
			idleTimer = time.NewTimer(t.idle)
			defer idleTimer.Stop()
			idle = idleTimer.C
		case <-idle:
			remaining := t.idle - time.Since(time.Unix(0, t.lastActivity.Load()))
			if remaining <= 0 {
				return tcpTunnelResult{TCPTunnelCloseIdleTimeout, context.DeadlineExceeded}
			}
			idleTimer.Reset(remaining)
		case <-half:
			return tcpTunnelResult{TCPTunnelCloseIdleTimeout, context.DeadlineExceeded}
		case end := <-done:
			if end.reason != "" {
				return end
			}
			if half != nil {
				return tcpTunnelResult{TCPTunnelCloseNormal, nil}
			}
			if halfTimeout <= 0 {
				halfTimeout = 5 * time.Second
			}
			timer := time.NewTimer(halfTimeout)
			defer timer.Stop()
			half = timer.C
		}
	}
}

var tcpTunnelBuffers = sync.Pool{New: func() any {
	buf := make([]byte, 32<<10)
	return &buf
}}

func (t *tcpTunnel) copy(dst io.Writer, src io.Reader, count *atomic.Int64, readError, writeError TCPTunnelCloseReason) tcpTunnelResult {
	buf := tcpTunnelBuffers.Get().(*[]byte)
	defer tcpTunnelBuffers.Put(buf)
	for {
		n, err := src.Read(*buf)
		if n > 0 {
			t.activity()
			// Reserve before writing, across both pumps. Never hold a lock
			// across a potentially backpressured write. Short writes terminate.
			atLimit := false
			if t.limited {
				left := t.remaining.Add(-int64(n))
				if left <= 0 {
					atLimit = true
					n = max(0, n+int(left))
				}
			}
			if n > 0 {
				written, writeErr := dst.Write((*buf)[:n])
				count.Add(int64(written))
				if writeErr != nil {
					return tcpTunnelResult{writeError, writeErr}
				}
				if written != n {
					return tcpTunnelResult{writeError, io.ErrShortWrite}
				}
				t.activity()
			}
			if atLimit {
				return tcpTunnelResult{TCPTunnelCloseMaxBytes, nil}
			}
		}
		if err == io.EOF {
			c, ok := dst.(halfCloseStream)
			if !ok {
				return tcpTunnelResult{TCPTunnelCloseNormal, nil}
			}
			if err := c.CloseWrite(); err != nil {
				return tcpTunnelResult{writeError, err}
			}
			return tcpTunnelResult{}
		}
		if err != nil {
			return tcpTunnelResult{readError, err}
		}
	}
}

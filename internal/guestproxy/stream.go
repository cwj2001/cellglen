package guestproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"time"
)

type streamIOKey struct{}

// streamIO owns the original server controls, not the proxy's rewritten body.
// mu joins interruption with finish: no native control survives handler return.
type streamIO struct {
	mu             sync.Mutex
	controller     *http.ResponseController
	original       *http.Request
	body           io.ReadCloser
	input          *streamInput
	cancel         context.CancelFunc
	finished       bool
	interrupted    bool
	preparedClose  bool
	hijacked       bool
	hijackedConn   net.Conn
	upgradePeer    net.Conn
	tcp            *tcpBinding
	completions    []func()
	stopCaller     func() bool
	stopConnection func()
	callerDone     chan struct{}
	callerStopOnce sync.Once
	inputOnce      sync.Once
	finishOnce     sync.Once
}

var errStreamInputStopped = errors.New("sandbox input reader stopped")

// streamInput lends one on-demand read at a time to a transport. The worker
// never reads ahead, and owns its scratch: stopping a borrowed Read must not
// leave an outstanding original Read writing into the transport's reused slice.
// Only handler settlement interrupts/closes the original input and joins it.
type streamInput struct {
	body      io.ReadCloser
	eof       atomic.Bool
	remaining atomic.Int64
	readMu    sync.Mutex
	mu        sync.Mutex
	stopped   bool
	requests  chan int
	results   chan streamReadResult
	stopRead  chan struct{}
	done      chan struct{}
}

type streamReadResult struct {
	data []byte
	err  error
}

func (b *streamInput) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	b.readMu.Lock()
	defer b.readMu.Unlock()
	b.mu.Lock()
	if b.stopped {
		b.mu.Unlock()
		return 0, errStreamInputStopped
	}
	if b.requests == nil {
		b.requests = make(chan int)
		b.results = make(chan streamReadResult)
		b.stopRead = make(chan struct{})
		b.done = make(chan struct{})
		go b.run(min(len(p), 32<<10))
	}
	requests, results, stop := b.requests, b.results, b.stopRead
	b.mu.Unlock()
	select {
	case requests <- len(p):
	case <-stop:
		return 0, errStreamInputStopped
	}
	select {
	case result := <-results:
		select {
		case <-stop:
			return 0, errStreamInputStopped
		default:
		}
		return copy(p, result.data), result.err
	case <-stop:
		return 0, errStreamInputStopped
	}
}

func (b *streamInput) run(size int) {
	defer close(b.done)
	buffer := make([]byte, size)
	for {
		var requested int
		select {
		case requested = <-b.requests:
		case <-b.stopRead:
			return
		}
		select {
		case <-b.stopRead:
			return
		default:
		}
		if size := min(requested, 32<<10); size > len(buffer) {
			// A new demand arrives only after the prior result was copied.
			buffer = make([]byte, size)
		}
		n, err := b.body.Read(buffer[:min(requested, len(buffer))])
		b.remaining.Add(-int64(n))
		if err == io.EOF {
			b.eof.Store(true)
		}
		select {
		case b.results <- streamReadResult{data: buffer[:n], err: err}:
		case <-b.stopRead:
			return
		}
		// The next demand cannot arrive until Read has copied these bytes.
	}
}

func (b *streamInput) Close() error {
	b.stop()
	return nil
}

func (b *streamInput) stop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stopped {
		return
	}
	b.stopped = true
	if b.stopRead != nil {
		close(b.stopRead)
	}
}

func (b *streamInput) join() {
	b.mu.Lock()
	done := b.done
	b.mu.Unlock()
	if done != nil {
		<-done
	}
}

func (b *streamInput) complete() bool {
	return b.eof.Load() || b.remaining.Load() == 0
}

// streamResponse stops the borrowed upload before the inner transport's Close
// joins its writer. Original input settlement stays in finish, after the proxy
// has stopped its asynchronous output flusher.
type streamResponse struct {
	io.ReadCloser
	stream *streamIO
	eof    bool
}

func (b *streamResponse) Read(p []byte) (int, error) {
	if b.eof {
		b.stopUpload()
		return 0, io.EOF
	}
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.eof = true
		if n != 0 {
			// Let the proxy copy these bytes before stopping its upload.
			err = nil
		} else {
			b.stopUpload()
		}
	}
	return n, err
}

func (b *streamResponse) Close() error {
	b.stopUpload()
	return b.ReadCloser.Close()
}

func (b *streamResponse) stopUpload() {
	if b.stream.input != nil {
		b.stream.input.stop()
	}
}

// BindStreamIO binds handler-scoped original HTTP input/output controls before a
// proxy rewrites the request. Call finish on the handler goroutine after response
// copying, including on unwind. ResponseWriter wrappers must expose native
// controls, directly or through Unwrap. Unsupported controls cannot promise to
// interrupt an opaque embedding server's blocked I/O.
// Before terminal response output, call PrepareStreamResponse on the handler
// goroutine. This supplies HTTP/1's pre-commit non-reuse decision when input is
// incomplete; no exported native control can supply it after commitment.
// ReverseProxy callers also use PrepareStreamRequest in Rewrite. Bounded native
// transport failure before any response bytes additionally requires the owned
// StreamDialContext terminal-notification capability; an arbitrary RoundTripper
// supplies no such guarantee merely by carrying this context.
func BindStreamIO(w http.ResponseWriter, r *http.Request) (*http.Request, func()) {
	controller := http.NewResponseController(w)
	// Native HTTP/1 changes unsynchronized response state here. It must happen
	// on the handler goroutine, before any output or interruption callback.
	if r.ProtoMajor == 1 && r.Body != nil && r.Body != http.NoBody {
		if err := controller.EnableFullDuplex(); err != nil {
			panic(http.ErrAbortHandler)
		}
	}
	ctx, cancel := context.WithCancel(r.Context())
	s := &streamIO{
		controller: controller, original: r, body: r.Body, cancel: cancel,
		callerDone: make(chan struct{}),
	}
	if IsTCPTunnelUpgrade(r) {
		s.tcp = &tcpBinding{writer: w}
	}
	if r.Body != nil && r.Body != http.NoBody {
		s.input = &streamInput{body: r.Body}
		s.input.remaining.Store(r.ContentLength)
	}
	ctx = context.WithValue(ctx, streamIOKey{}, s)
	if s.input == nil && r.Header.Get("Upgrade") != "" {
		// The transport hands off its socket on 101. Keep the final attempt
		// for hangup observation only; the proxy still owns all relay I/O.
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			s.mu.Lock()
			s.upgradePeer = info.Conn
			s.mu.Unlock()
		}})
	} else {
		ctx, s.stopConnection = bindStreamConnection(ctx, func() { stopStreamInput(ctx) })
	}
	bound := r.WithContext(ctx)
	if s.input != nil {
		bound.Body = s.input
	}
	s.stopCaller = context.AfterFunc(r.Context(), func() {
		defer close(s.callerDone)
		s.interrupt()
	})
	return bound, s.finish
}

// BindUpgradeWriter keeps a hijacked downstream socket within the original
// stream's revocation scope and preserves the upgrade's stream semantics.
func BindUpgradeWriter(ctx context.Context, w http.ResponseWriter) http.ResponseWriter {
	s, ok := ctx.Value(streamIOKey{}).(*streamIO)
	if !ok {
		return w
	}
	return &upgradeResponseWriter{ResponseWriter: w, stream: s, done: ctx.Done()}
}

type upgradeResponseWriter struct {
	http.ResponseWriter
	stream *streamIO
	done   <-chan struct{}
}

type halfCloseStream interface {
	io.ReadWriteCloser
	CloseWrite() error
}

type halfCloseConn struct {
	net.Conn
	halfCloser halfCloseStream
}

func (c *halfCloseConn) CloseWrite() error { return c.halfCloser.CloseWrite() }

func (u *upgradeResponseWriter) Unwrap() http.ResponseWriter { return u.ResponseWriter }

// Unlike a native hijack error, this means HTTP response ownership is already lost.
var errUpgradeHijackRevoked = errors.New("sandbox stream revoked")

func (u *upgradeResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(u.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	s := u.stream
	s.mu.Lock()
	if s.interrupted || s.finished {
		s.mu.Unlock()
		interruptConn(conn, true)
		return nil, nil, errUpgradeHijackRevoked
	}
	s.hijacked, s.hijackedConn = true, conn
	peer := s.upgradePeer
	s.mu.Unlock()
	tcp := s.tcp != nil
	if tcp && s.tcp.target != nil {
		// ServeTCPTunnel handles buffered input, FINs and interruption itself.
		return conn, rw, nil
	}

	watched := watchUpgrade(conn, peer, u.done, tcp)
	if rw == nil {
		rw = &bufio.ReadWriter{}
	}
	// ReverseProxy writes and flushes the 101 through rw, before either
	// tunnel copier starts. Reuse the hijacker's buffer, not its raw writer.
	if rw.Writer == nil {
		rw.Writer = bufio.NewWriter(watched)
	} else {
		if rw.Writer.Buffered() != 0 {
			// Reset would discard pending output. Supervise the old writer's
			// flush as well, since it still targets the unwrapped connection.
			if c, ok := watched.(*upgradeConn); ok {
				c.check.Reset(upgradeCheckInterval)
				defer c.check.Stop()
			}
			if err := rw.Flush(); err != nil {
				_ = watched.Close()
				return nil, nil, err
			}
		}
		rw.Writer.Reset(watched)
	}
	if rw.Reader == nil {
		rw.Reader = bufio.NewReader(watched)
	} else if rw.Reader.Buffered() != 0 {
		// ReverseProxy reads the tunnel from conn, not rw.Reader.
		watched = &bufferedUpgradeConn{Conn: watched, reader: rw.Reader}
	}
	if tcp {
		if _, preserved := watched.(halfCloseStream); !preserved {
			if halfCloser, ok := conn.(halfCloseStream); ok {
				watched = &halfCloseConn{Conn: watched, halfCloser: halfCloser}
			}
		}
	}
	return watched, rw, nil
}

type bufferedUpgradeConn struct {
	net.Conn
	mu     sync.Mutex
	reader *bufio.Reader
}

func (c *bufferedUpgradeConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reader.Buffered() != 0 {
		return c.reader.Read(p)
	}
	return c.Conn.Read(p)
}

// PrepareStreamRequest observes transport Close outside ReverseProxy's
// close-suppressing body wrapper. Call it on ProxyRequest.Out in Rewrite.
// Close stops only the borrowed Read; native input/context settlement still
// belongs to response completion or finish, never ordinary transport Close.
func PrepareStreamRequest(r *http.Request) {
	s, ok := r.Context().Value(streamIOKey{}).(*streamIO)
	if !ok || s.input == nil || r.Body == nil {
		return
	}
	if body, wrapped := r.Body.(*streamUpload); wrapped && body.input == s.input {
		return
	}
	r.Body = &streamUpload{ReadCloser: r.Body, input: s.input}
}

type streamUpload struct {
	io.ReadCloser
	input *streamInput
}

func (b *streamUpload) Close() error {
	b.input.stop()
	return b.ReadCloser.Close()
}

// stopStreamInput is an ordinary transport-terminal notification, not execution
// revocation. It cannot cancel original context or touch native server controls.
func stopStreamInput(ctx context.Context) {
	if s, ok := ctx.Value(streamIOKey{}).(*streamIO); ok && s.input != nil {
		s.input.stop()
	}
}

// PrepareStreamResponse prepares a final response on the handler goroutine,
// before WriteHeader, Write, or Flush. response may be nil for a locally generated
// error. A completed fixed-length upload (or chunked EOF) retains keepalive.
// An incomplete HTTP/1 upload needs Connection: close before commitment so normal
// finish can settle input without losing the response's native final framing.
// Its body EOF/Close only stops the borrowed upload, allowing the inner transport
// to join its writer without waiting for original client input. Native input and
// output controls remain untouched until finish, after the proxy has stopped its
// own flusher. finish must run before handler return to retire input and callbacks.
func PrepareStreamResponse(ctx context.Context, w http.ResponseWriter, response *http.Response) {
	s, ok := ctx.Value(streamIOKey{}).(*streamIO)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finished {
		return
	}
	if response != nil && response.StatusCode == http.StatusSwitchingProtocols {
		if s.tcp == nil {
			// WebSocket EOF must close the whole tunnel. For TCP, let
			// ReverseProxy send a FIN and wait for the opposite copy.
			if body, ok := response.Body.(halfCloseStream); ok {
				response.Body = struct{ io.ReadWriteCloser }{body}
			}
		}
		if s.input != nil {
			s.input.stop()
		}
		return
	}
	if response != nil && response.Body != nil {
		if body, wrapped := response.Body.(*streamResponse); !wrapped || body.stream != s {
			response.Body = &streamResponse{ReadCloser: response.Body, stream: s}
		}
	}
	if s.original.ProtoMajor != 1 || s.input == nil || s.input.complete() {
		return
	}
	w.Header().Set("Connection", "close")
	if response != nil {
		if response.Header == nil {
			response.Header = make(http.Header)
		}
		response.Header.Set("Connection", "close")
		response.Close = true
	}
	s.preparedClose = true
}

// RevokeStreamIO interrupts a bound stream only for execution authorization
// invalidation. Ordinary response/body close and successful cleanup must not call
// it. Call outside authorization locks: native control methods can synchronize
// with server I/O. No replacement response or application frame is written.
func RevokeStreamIO(ctx context.Context) {
	if s, ok := ctx.Value(streamIOKey{}).(*streamIO); ok {
		s.interrupt()
	}
}

// AfterStreamIO retains completion until bound handler I/O has finished, not just
// until a transport response body closes. Call outside authorization locks:
// completion runs inline if this scope has already finished. It returns false
// only when ctx has no binding, in which case complete is not called.
func AfterStreamIO(ctx context.Context, complete func()) bool {
	s, ok := ctx.Value(streamIOKey{}).(*streamIO)
	if !ok {
		return false
	}
	s.mu.Lock()
	if !s.finished {
		s.completions = append(s.completions, complete)
		s.mu.Unlock()
		return true
	}
	s.mu.Unlock()
	complete()
	return true
}

// ServeBoundTCPTunnel is the terminal local TCP handoff after the node has
// registered a live lease. It does nothing for non-tunnel requests.
func ServeBoundTCPTunnel(ctx context.Context) error {
	s, ok := ctx.Value(streamIOKey{}).(*streamIO)
	if !ok || s.tcp == nil || s.tcp.target == nil {
		return nil
	}
	if err := s.tcp.serve(ctx, s.original); errors.Is(err, ErrUpgradeSetupTimeout) {
		return errLocalTCPTunnelSetupTimeout
	}
	return ErrLocalTCPTunnelHandled
}

// ErrLocalTCPTunnelHandled means the local handoff owns the response and
// the outer proxy must not write another one.
var ErrLocalTCPTunnelHandled = errors.New("local sandbox TCP tunnel already handled the response")

var errLocalTCPTunnelSetupTimeout = errors.Join(ErrLocalTCPTunnelHandled, ErrUpgradeSetupTimeout)

func (s *streamIO) interrupt() {
	s.mu.Lock()
	if s.finished || s.interrupted {
		s.mu.Unlock()
		return
	}
	s.interrupted = true
	s.cancel()
	if s.input != nil {
		s.input.stop()
	}
	// Interrupt the original read before anyone closes a native HTTP/1 body:
	// its Read and Close share a mutex, and Close can itself drain input.
	now := time.Now()
	if conn := s.hijackedConn; conn != nil {
		s.hijackedConn = nil
		s.mu.Unlock()
		// A relay FIN can sit behind an entire blocked TCP send queue.
		// On revocation discard queued data so the gateway sees the reset.
		if tc, ok := conn.(*tls.Conn); ok {
			if tcp, ok := tc.NetConn().(*net.TCPConn); ok {
				_ = tcp.SetLinger(0)
			}
		}
		_ = conn.SetDeadline(now)
		_ = conn.Close()
		return
	}
	_ = s.controller.SetReadDeadline(now)
	// A missing write control is not a successful interruption guarantee.
	// finish will abort on the handler goroutine in either case.
	_ = s.controller.SetWriteDeadline(now)
	s.mu.Unlock()
}

func (s *streamIO) finish() {
	s.finishOnce.Do(func() {
		defer func() {
			s.joinCaller()
			if s.stopConnection != nil {
				s.stopConnection()
			}
			// Join direct revocation too. Calls after this point are inert.
			s.mu.Lock()
			s.finished = true
			interrupted := s.interrupted
			completions := s.completions
			s.completions = nil
			s.mu.Unlock()
			// Defer each callback so all run even while ErrAbortHandler (or
			// another callback panic) unwinds. Registration order is retained.
			for i := len(completions) - 1; i >= 0; i-- {
				defer completions[i]()
			}
			s.cancel()
			if interrupted {
				panic(http.ErrAbortHandler)
			}
		}()
		s.settleInput()
	})
}

// settleInput runs only from handler finish, after proxy response copying and
// its asynchronous flusher have stopped; never from a body Read/Close or callback.
func (s *streamIO) settleInput() {
	s.inputOnce.Do(func() {
		if s.input != nil {
			s.input.stop()
			// Even panic/error paths must retire the actual original Read,
			// not merely the borrowed Read that the transport has stopped.
			defer s.retireInput()
		}
		if s.original.Context().Err() != nil {
			s.interrupt()
		}
		s.mu.Lock()
		interrupted, hijacked := s.interrupted, s.hijacked
		s.mu.Unlock()
		if interrupted || hijacked {
			return
		}
		// Keep interruption live during this possibly blocked downstream
		// flush, including for responses to requests with no input body.
		if err := s.controller.Flush(); err != nil {
			s.interrupt()
			panic(http.ErrAbortHandler)
		}
		if s.input == nil {
			return
		}
		// Our own normal read deadline can cancel the original H1 context.
		// Stop its callback first: normal settlement is not write revocation.
		s.joinCaller()
		if s.original.Context().Err() != nil {
			s.interrupt()
		}
		s.mu.Lock()
		interrupted = s.interrupted
		incomplete := s.original.ProtoMajor == 1 && !s.input.complete()
		preparedClose := s.preparedClose
		var readErr error
		if !interrupted && incomplete {
			readErr = s.controller.SetReadDeadline(time.Now())
		}
		s.mu.Unlock()
		if interrupted {
			return
		}
		if readErr != nil || incomplete && !preparedClose {
			// Missing controls/pre-commit preparation cannot be repaired by
			// clearing a deadline and reusing input with unknown framing.
			panic(http.ErrAbortHandler)
		}
	})
}

func (s *streamIO) retireInput() {
	if s.original.ProtoMajor == 1 {
		// The deadline (normal settlement or interruption) wakes an actual
		// Read before Close can contend for the native body mutex.
		s.input.join()
		_ = s.body.Close()
	} else {
		// Native H2 Close is concurrent-safe and breaks only this input
		// stream's pipe, without the H1 drain or sibling interference.
		_ = s.body.Close()
		s.input.join()
	}
}

func (s *streamIO) joinCaller() {
	s.callerStopOnce.Do(func() {
		if s.stopCaller() {
			close(s.callerDone)
		}
	})
	<-s.callerDone
}

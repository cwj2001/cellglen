// Package observability provides trace propagation and a bounded cluster event log.
package observability

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	HeaderTraceparent            = "traceparent"
	TraceVersionZero  uint8      = 0x00
	TraceFlagSampled  TraceFlags = 0x01

	ErrInvalidTraceparent  traceError = "invalid W3C traceparent header"
	ErrInvalidTraceContext traceError = "invalid W3C trace context"
)

type traceError string

func (e traceError) Error() string { return string(e) }

type TraceID [16]byte

func (id TraceID) IsValid() bool  { return id != TraceID{} }
func (id TraceID) String() string { return hex.EncodeToString(id[:]) }

type SpanID [8]byte

func (id SpanID) IsValid() bool  { return id != SpanID{} }
func (id SpanID) String() string { return hex.EncodeToString(id[:]) }

type TraceFlags uint8

func (f TraceFlags) IsSampled() bool { return f&TraceFlagSampled != 0 }

func (f TraceFlags) WithSampled(sampled bool) TraceFlags {
	if sampled {
		return f | TraceFlagSampled
	}
	return f &^ TraceFlagSampled
}

func (f TraceFlags) String() string { return hex.EncodeToString([]byte{byte(f)}) }

// TraceContext describes the current span. ParentID is local ancestry, not a wire field.
type TraceContext struct {
	Version  uint8
	TraceID  TraceID
	SpanID   SpanID
	ParentID SpanID
	Flags    TraceFlags
}

func (tc TraceContext) IsValid() bool {
	return tc.Version != 0xff && tc.TraceID.IsValid() && tc.SpanID.IsValid()
}

func (tc TraceContext) IsSampled() bool { return tc.Flags.IsSampled() }

// String renders the Level 1 representation of a valid span.
func (tc TraceContext) String() string {
	if !tc.IsValid() {
		return ""
	}
	return tc.formatV00()
}

// Unlike encoding/hex, traceparent accepts only lowercase ASCII hex digits.
func traceHexDigit(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	default:
		return 0xff
	}
}

func traceHexByte(s string) (byte, bool) {
	hi, lo := traceHexDigit(s[0]), traceHexDigit(s[1])
	return hi<<4 | lo, hi < 16 && lo < 16
}

func decodeTraceID(dst []byte, src string) bool {
	for i := range dst {
		b, ok := traceHexByte(src[2*i:])
		if !ok {
			return false
		}
		dst[i] = b
	}
	return true
}

// ParseTraceparent parses the wire value without trimming HTTP whitespace.
// Future versions contribute only their Level 1 fields and propagate as v00.
func ParseTraceparent(raw string) (TraceContext, error) {
	if len(raw) < 55 || len(raw) > 512 || raw[2] != '-' || raw[35] != '-' || raw[52] != '-' {
		return TraceContext{}, ErrInvalidTraceparent
	}
	version, ok := traceHexByte(raw[:2])
	if !ok || version == 0xff || (len(raw) > 55 && (version == TraceVersionZero || raw[55] != '-')) {
		return TraceContext{}, ErrInvalidTraceparent
	}

	tc := TraceContext{Version: TraceVersionZero}
	flags, ok := traceHexByte(raw[53:55])
	if !ok || !decodeTraceID(tc.TraceID[:], raw[3:35]) || !decodeTraceID(tc.SpanID[:], raw[36:52]) || !tc.IsValid() {
		return TraceContext{}, ErrInvalidTraceparent
	}
	tc.Flags = TraceFlags(flags)
	return tc, nil
}

// FormatTraceparent accepts only contexts ready for Level 1 propagation.
func FormatTraceparent(tc TraceContext) (string, error) {
	if tc.Version != TraceVersionZero || !tc.IsValid() {
		return "", ErrInvalidTraceContext
	}
	return tc.formatV00(), nil
}

func (tc TraceContext) formatV00() string {
	var buf [55]byte
	buf[0], buf[1] = '0', '0'
	buf[2], buf[35], buf[52] = '-', '-', '-'
	hex.Encode(buf[3:35], tc.TraceID[:])
	hex.Encode(buf[36:52], tc.SpanID[:])
	hex.Encode(buf[53:], []byte{byte(tc.Flags)})
	return string(buf[:])
}

func newSpanID(parent SpanID) SpanID {
	var id SpanID
	for !id.IsValid() || id == parent {
		rand.Read(id[:])
	}
	return id
}

// NewTraceContext starts a new trace with a random root span.
func NewTraceContext(sampled bool) (TraceContext, error) {
	var tc TraceContext
	for !tc.TraceID.IsValid() {
		rand.Read(tc.TraceID[:])
	}
	tc.SpanID = newSpanID(SpanID{})
	tc.Flags = tc.Flags.WithSampled(sampled)
	return tc, nil
}

// WithUnsampledTrace starts an independent, explicitly unsampled trace for
// background RPCs. An absent header could be sampled as a new root by the peer.
func WithUnsampledTrace(ctx context.Context) context.Context {
	tc, _ := NewTraceContext(false)
	return WithTraceContext(ctx, tc)
}

// ChildSpan preserves all flags, including bits unknown to Level 1.
func ChildSpan(parent TraceContext) (TraceContext, error) {
	if !parent.IsValid() {
		return TraceContext{}, ErrInvalidTraceContext
	}
	return TraceContext{
		Version:  TraceVersionZero,
		TraceID:  parent.TraceID,
		SpanID:   newSpanID(parent.SpanID),
		ParentID: parent.SpanID,
		Flags:    parent.Flags,
	}, nil
}

type traceContextKey struct{}

func WithTraceContext(ctx context.Context, tc TraceContext) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if !tc.IsValid() {
		return ctx
	}
	return context.WithValue(ctx, traceContextKey{}, tc)
}

func TraceContextFromContext(ctx context.Context) (TraceContext, bool) {
	if ctx == nil {
		return TraceContext{}, false
	}
	tc, ok := ctx.Value(traceContextKey{}).(TraceContext)
	return tc, ok && tc.IsValid()
}

func startTraceSpan(parent TraceContext, hasParent, sampledDefault bool) (TraceContext, error) {
	if hasParent {
		return ChildSpan(parent)
	}
	return NewTraceContext(sampledDefault)
}

// StartChildSpan starts a root only when ctx carries no valid parent.
func StartChildSpan(ctx context.Context, sampledDefault bool) (context.Context, TraceContext, error) {
	parent, ok := TraceContextFromContext(ctx)
	span, err := startTraceSpan(parent, ok, sampledDefault)
	if err != nil {
		return ctx, TraceContext{}, err
	}
	return WithTraceContext(ctx, span), span, nil
}

func InjectTraceparent(h http.Header, tc TraceContext) error {
	if h == nil {
		return ErrInvalidTraceContext
	}
	raw, err := FormatTraceparent(tc)
	if err != nil {
		return err
	}
	h.Set(HeaderTraceparent, raw)
	return nil
}

// InjectTraceContext reports whether it set a header, leaving h alone if ctx has no span.
func InjectTraceContext(ctx context.Context, h http.Header) (bool, error) {
	if h == nil {
		return false, ErrInvalidTraceContext
	}
	tc, ok := TraceContextFromContext(ctx)
	if !ok {
		return false, nil
	}
	err := InjectTraceparent(h, tc)
	return err == nil, err
}

// ExtractTraceparent distinguishes an absent header from an invalid or repeated one.
func ExtractTraceparent(h http.Header) (TraceContext, bool, error) {
	vals := h.Values(HeaderTraceparent)
	switch len(vals) {
	case 0:
		return TraceContext{}, false, nil
	case 1:
		tc, err := ParseTraceparent(strings.Trim(vals[0], " \t"))
		return tc, err == nil, err
	default:
		return TraceContext{}, false, ErrInvalidTraceparent
	}
}

// TraceparentMiddleware starts a server span. Only a valid inbound header
// establishes ancestry; missing or malformed headers start fresh traces.
func TraceparentMiddleware(next http.Handler, sampledDefault bool) http.Handler {
	return traceparentMiddleware(next, sampledDefault, true)
}

func traceparentMiddleware(next http.Handler, sampledDefault, respond bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inbound, ok, _ := ExtractTraceparent(r.Header)
		sample := sampledDefault
		if !ok && sample {
			switch r.URL.Path {
			case "/livez", "/readyz", "/healthz", "/metrics", "/v1/diagnostics/red/metrics", "/v1/diagnostics/failover/metrics":
				sample = false
			}
		}
		span, err := startTraceSpan(inbound, ok, sample)
		if err != nil || respond && InjectTraceparent(w.Header(), span) != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		next.ServeHTTP(w, r.WithContext(WithTraceContext(r.Context(), span)))
	})
}

const (
	DefaultClusterEventLogCapacity = 4096
	maxClusterEventMessageBytes    = 4096

	EventNodeRegistered          = "node.registered"
	EventNodeCordoned            = "node.cordoned"
	EventNodeUncordoned          = "node.uncordoned"
	EventNodeDrainStarted        = "node.drain.started"
	EventNodeDrainCompleted      = "node.drain.completed"
	EventNodeFenced              = "node.fenced"
	EventSandboxRemoteHibernated = "sandbox.remote_hibernated"
	EventSandboxTerminated       = "sandbox.terminated"
	EventSandboxFailover         = "sandbox.failover"
	EventCertReloaded            = "tls.cert_reloaded"
)

type ClusterOpEvent struct {
	ID        uint64    `json:"id"`
	Time      time.Time `json:"time"`
	Kind      string    `json:"kind"`
	NodeID    string    `json:"nodeId,omitempty"`
	SandboxID string    `json:"sandboxId,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Message   string    `json:"message,omitempty"`
}

type ClusterEventPage struct {
	Events      []ClusterOpEvent `json:"events"`
	NextSinceID uint64           `json:"nextSinceId"`
	HasMore     bool             `json:"hasMore"`
	Truncated   bool             `json:"truncated,omitempty"`
}

// ClusterEventStore retains events in ascending ID order. A failed append
// returns an event with no assigned ID.
type ClusterEventStore interface {
	Append(ClusterOpEvent) ClusterOpEvent
	List(limit int, sinceID uint64, nodeID string) []ClusterOpEvent
	Len() int
	ListPage(limit int, sinceID uint64, nodeID string) ClusterEventPage
}

// ClusterEventLog retains the newest events in ID order. Its zero value is usable.
type ClusterEventLog struct {
	// Now overrides time.Now. Configure before use; it runs under the log lock.
	Now func() time.Time

	mu       sync.RWMutex
	buf      []ClusterOpEvent
	newestID uint64
}

func NewClusterEventLog(capacity int) *ClusterEventLog {
	if capacity <= 0 {
		return &ClusterEventLog{}
	}
	return &ClusterEventLog{buf: make([]ClusterOpEvent, capacity)}
}

func (l *ClusterEventLog) index(id uint64) int {
	return int((id - 1) % uint64(len(l.buf)))
}

// TrimClusterEventMessage bounds a message without cutting through a UTF-8 rune.
func TrimClusterEventMessage(message string) string {
	if len(message) <= maxClusterEventMessageBytes {
		return message
	}
	end := maxClusterEventMessageBytes
	for end > 0 && !utf8.RuneStart(message[end]) {
		end--
	}
	// Do not retain the original, potentially much larger backing string.
	return strings.Clone(message[:end])
}

// Append assigns an ID and, unless supplied, a UTC timestamp.
func (l *ClusterEventLog) Append(ev ClusterOpEvent) ClusterOpEvent {
	ev.Message = TrimClusterEventMessage(ev.Message)

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buf == nil {
		l.buf = make([]ClusterOpEvent, DefaultClusterEventLogCapacity)
	}
	if ev.Time.IsZero() {
		now := l.Now
		if now == nil {
			now = time.Now
		}
		ev.Time = now().UTC()
	}
	l.newestID++
	ev.ID = l.newestID
	l.buf[l.index(ev.ID)] = ev
	return ev
}

// List returns the oldest matching retained events strictly after sinceID.
// An empty nodeID matches every node; a nonpositive limit uses the ring capacity.
func (l *ClusterEventLog) List(limit int, sinceID uint64, nodeID string) []ClusterOpEvent {
	return l.list(limit, sinceID, nodeID, false).Events
}

// ListPage also reports lost history and looks ahead for another matching event.
func (l *ClusterEventLog) ListPage(limit int, sinceID uint64, nodeID string) ClusterEventPage {
	return l.list(limit, sinceID, nodeID, true)
}

func (l *ClusterEventLog) list(limit int, sinceID uint64, nodeID string, lookAhead bool) ClusterEventPage {
	l.mu.RLock()
	defer l.mu.RUnlock()
	page := ClusterEventPage{NextSinceID: sinceID}
	if sinceID >= l.newestID {
		return page
	}

	// Dropped IDs are exactly [1, dropped]; the first retained ID is dropped+1.
	dropped := l.droppedLocked()
	page.Truncated = sinceID < dropped
	startID := max(dropped, sinceID) + 1
	available := int(l.newestID - startID + 1)
	if limit <= 0 {
		limit = len(l.buf)
	}
	for i := range available {
		ev := &l.buf[l.index(startID+uint64(i))]
		if nodeID != "" && ev.NodeID != nodeID {
			continue
		}
		if len(page.Events) == limit {
			page.HasMore = true
			break
		}
		if page.Events == nil {
			page.Events = make([]ClusterOpEvent, 0, min(limit, available-i))
		}
		page.Events = append(page.Events, *ev)
		page.NextSinceID = ev.ID
		if !lookAhead && len(page.Events) == limit {
			break
		}
	}
	return page
}

func (l *ClusterEventLog) droppedLocked() uint64 {
	return l.newestID - min(l.newestID, uint64(len(l.buf)))
}

func (l *ClusterEventLog) Len() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return int(min(l.newestID, uint64(len(l.buf))))
}

func (l *ClusterEventLog) Capacity() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.buf == nil {
		return DefaultClusterEventLogCapacity
	}
	return len(l.buf)
}

func (l *ClusterEventLog) Dropped() uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.droppedLocked()
}

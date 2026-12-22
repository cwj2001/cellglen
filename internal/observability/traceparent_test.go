package observability

import (
	"context"
	"encoding/hex"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

const (
	traceparentTestTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	traceparentTestSpanID  = "00f067aa0ba902b7"
	traceparentTestPrefix  = "00-" + traceparentTestTraceID + "-" + traceparentTestSpanID + "-"
	traceparentTestSampled = traceparentTestPrefix + "01"
)

func TestTraceparentParseValidAndFutureVersions(t *testing.T) {
	for _, tt := range []struct {
		hex     string
		flags   TraceFlags
		sampled bool
	}{
		{"01", 0x01, true},
		{"00", 0x00, false},
		{"02", 0x02, false},
		{"fe", 0xfe, false},
		{"ff", 0xff, true},
	} {
		raw := traceparentTestPrefix + tt.hex
		tc, err := ParseTraceparent(raw)
		if err != nil || !tc.IsValid() || tc.Version != 0 || tc.ParentID != (SpanID{}) {
			t.Fatalf("parse %q: %#v, %v", raw, tc, err)
		}
		if tc.TraceID.String() != traceparentTestTraceID || tc.SpanID.String() != traceparentTestSpanID || tc.String() != raw {
			t.Fatalf("unexpected IDs or wire value for %q: %#v", raw, tc)
		}
		if tc.Flags != tt.flags || tc.Flags.String() != tt.hex || tc.IsSampled() != tt.sampled {
			t.Fatalf("flags for %q: %s, sampled=%t", raw, tc.Flags, tc.IsSampled())
		}
	}

	want, err := ParseTraceparent(traceparentTestSampled)
	if err != nil {
		t.Fatal(err)
	}
	checkFuture := func(raw string) {
		t.Helper()
		got, err := ParseTraceparent(raw)
		if err != nil || got != want || got.String() != traceparentTestSampled {
			t.Fatalf("normalizing %q: %#v, %v; want %#v", raw, got, err, want)
		}
	}
	for version := byte(1); version < 0xff; version++ {
		raw := hex.EncodeToString([]byte{version}) + traceparentTestSampled[2:]
		checkFuture(raw)
		checkFuture(raw + "-extra")
	}
	future := "01" + traceparentTestSampled[2:] + "-"
	checkFuture(future)
	checkFuture(future + strings.Repeat("x", 512-len(future)))

	for _, raw := range []string{traceparentTestSampled, future + "extra", traceparentTestPrefix + "0A"} {
		if n := testing.AllocsPerRun(1000, func() { _, _ = ParseTraceparent(raw) }); n != 0 {
			t.Errorf("ParseTraceparent(%q) allocated %v times per call", raw, n)
		}
	}
}

func TestTraceparentParseRejections(t *testing.T) {
	const raw = traceparentTestSampled
	future := "01" + raw[2:]
	replace := func(i int, s string) string { return raw[:i] + s + raw[i+1:] }
	for _, tt := range []struct{ name, raw string }{
		{"empty", ""},
		{"short", raw[:54]},
		{"over 512 bytes", future + "-" + strings.Repeat("x", 457)},
		{"version delimiter", replace(2, ":")},
		{"trace delimiter", replace(35, ".")},
		{"span delimiter", replace(52, "_")},
		{"reserved version", "ff" + raw[2:]},
		{"reserved version with extension", "ff" + raw[2:] + "-extra"},
		{"v00 trailing delimiter", raw + "-"},
		{"v00 trailing fields", raw + "-extra"},
		{"future missing delimiter", future + "extra"},
		{"zero trace ID", raw[:3] + strings.Repeat("0", 32) + raw[35:]},
		{"zero span ID", raw[:36] + strings.Repeat("0", 16) + raw[52:]},
		{"uppercase version", "0A" + raw[2:]},
		{"uppercase trace ID", replace(4, "B")},
		{"uppercase span ID", replace(38, "F")},
		{"uppercase flags", replace(54, "A")},
		{"non-hex version", replace(0, "g")},
		{"non-hex trace ID", replace(34, "z")},
		{"non-hex span ID", replace(51, "\xff")},
		{"non-hex flags", replace(53, "\x00")},
		{"future bad flags", future[:53] + "0G-extra"},
		{"positive sign", replace(0, "+")},
		{"negative sign", replace(53, "-")},
		{"internal whitespace", replace(3, "\t")},
		{"leading space", " " + raw},
		{"trailing space", raw + " "},
		{"short trace long span", raw[:34] + raw[35:52] + "0-01"},
		{"long trace short span", raw[:35] + "0-" + raw[37:]},
		{"long flags", raw + "0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := ParseTraceparent(tt.raw); err != ErrInvalidTraceparent || got != (TraceContext{}) {
				t.Fatalf("parse %q: %#v, %v; want zero context and ErrInvalidTraceparent", tt.raw, got, err)
			}
		})
	}
}

func checkTraceparentChild(t *testing.T, parent, child TraceContext) {
	t.Helper()
	if !child.IsValid() || child.Version != 0 || child.TraceID != parent.TraceID || child.Flags != parent.Flags ||
		child.SpanID == parent.SpanID || child.ParentID != parent.SpanID {
		t.Fatalf("incorrect child %#v of %#v", child, parent)
	}
}

func TestTraceparentFormatAndChildSpan(t *testing.T) {
	for _, sampled := range []bool{false, true} {
		root, err := NewTraceContext(sampled)
		if err != nil || !root.IsValid() || root.Version != 0 || root.ParentID != (SpanID{}) || root.IsSampled() != sampled {
			t.Fatalf("new root (sampled=%t): %#v, %v", sampled, root, err)
		}
		raw, err := FormatTraceparent(root)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := ParseTraceparent(raw); err != nil || got != root {
			t.Fatalf("round trip %q: %#v, %v; want %#v", raw, got, err, root)
		}
	}

	parent, err := ParseTraceparent(traceparentTestPrefix + "a5")
	if err != nil {
		t.Fatal(err)
	}
	if flags := parent.Flags.WithSampled(false); flags != 0xa4 || flags.WithSampled(true) != 0xa5 {
		t.Fatalf("changing the sampled bit lost other flags: %s", flags)
	}
	noTrace, noSpan, forbidden, future := parent, parent, parent, parent
	noTrace.TraceID = TraceID{}
	noSpan.SpanID = SpanID{}
	forbidden.Version = 0xff
	future.Version = 0x01
	for _, tc := range []TraceContext{noTrace, noSpan, forbidden, future} {
		if raw, err := FormatTraceparent(tc); raw != "" || err != ErrInvalidTraceContext {
			t.Errorf("format %#v: %q, %v", tc, raw, err)
		}
	}
	for _, tc := range []TraceContext{noTrace, noSpan, forbidden} {
		if tc.IsValid() || tc.String() != "" {
			t.Errorf("invalid context %#v rendered as %q", tc, tc.String())
		}
		if child, err := ChildSpan(tc); child != (TraceContext{}) || err != ErrInvalidTraceContext {
			t.Errorf("child of invalid parent %#v: %#v, %v", tc, child, err)
		}
	}
	for _, p := range []TraceContext{parent, future} {
		child, err := ChildSpan(p)
		if err != nil {
			t.Fatal(err)
		}
		checkTraceparentChild(t, p, child)
		raw, err := FormatTraceparent(child)
		if err != nil || raw != "00-"+traceparentTestTraceID+"-"+child.SpanID.String()+"-a5" {
			t.Fatalf("format child: %q, %v", raw, err)
		}
		child.ParentID = SpanID{} // Local ancestry must not cross the wire.
		if got, err := ParseTraceparent(raw); err != nil || got != child {
			t.Fatalf("parse child: %#v, %v; want %#v", got, err, child)
		}
	}
}

func TestTraceparentContextAndHTTPPropagation(t *testing.T) {
	parent, err := ParseTraceparent(traceparentTestPrefix + "a4")
	if err != nil {
		t.Fatal(err)
	}
	empty := WithTraceContext(nil, TraceContext{})
	if empty == nil {
		t.Fatal("nil context was not replaced")
	}
	for _, ctx := range []context.Context{nil, empty} {
		if got, ok := TraceContextFromContext(ctx); ok || got != (TraceContext{}) {
			t.Fatalf("unexpected context value: %#v, %t", got, ok)
		}
	}
	ctx := WithTraceContext(nil, parent)
	if WithTraceContext(ctx, TraceContext{}) != ctx {
		t.Fatal("invalid context shadowed the parent")
	}
	rootCtx, root, err := StartChildSpan(nil, true)
	if err != nil || !root.IsValid() || !root.IsSampled() || root.ParentID != (SpanID{}) {
		t.Fatalf("root from nil context: %#v, %v", root, err)
	}
	childCtx, child, err := StartChildSpan(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	checkTraceparentChild(t, parent, child)
	for _, tt := range []struct {
		ctx  context.Context
		want TraceContext
	}{{ctx, parent}, {rootCtx, root}, {childCtx, child}} {
		if got, ok := TraceContextFromContext(tt.ctx); !ok || got != tt.want {
			t.Fatalf("stored span: %#v, %t; want %#v", got, ok, tt.want)
		}
	}

	h := make(http.Header)
	for _, headers := range []http.Header{nil, h} {
		if got, ok, err := ExtractTraceparent(headers); got != (TraceContext{}) || ok || err != nil {
			t.Fatalf("missing header: %#v, %t, %v", got, ok, err)
		}
	}
	if err := InjectTraceparent(nil, parent); err != ErrInvalidTraceContext {
		t.Errorf("inject into nil header: %v", err)
	}
	if err := InjectTraceparent(h, TraceContext{}); err != ErrInvalidTraceContext {
		t.Errorf("inject invalid context: %v", err)
	}
	for _, source := range []context.Context{nil, ctx} {
		if ok, err := InjectTraceContext(source, nil); ok || err == nil {
			t.Errorf("inject context into nil header: %t, %v", ok, err)
		}
	}
	h.Add("traceparent", "old")
	h.Add("traceparent", "older")
	if err := InjectTraceparent(h, parent); err != nil || !slices.Equal(h.Values("traceparent"), []string{parent.String()}) {
		t.Fatalf("replace headers: %v, %v", h, err)
	}
	if ok, err := InjectTraceContext(empty, h); ok || err != nil || h.Get("traceparent") != parent.String() {
		t.Fatalf("absent span modified header: %v, %t, %v", h, ok, err)
	}
	if ok, err := InjectTraceContext(childCtx, h); !ok || err != nil || h.Get("traceparent") != child.String() {
		t.Fatalf("inject child: %v, %t, %v", h, ok, err)
	}
	h.Set("traceparent", " \t"+parent.String()+"\t ")
	if got, ok, err := ExtractTraceparent(h); got != parent || !ok || err != nil {
		t.Fatalf("extract with OWS: %#v, %t, %v", got, ok, err)
	}
	for _, values := range [][]string{{parent.String(), parent.String()}, {"garbage"}, {" \t"}, {parent.String() + "\r\n"}} {
		h := make(http.Header)
		for _, value := range values {
			h.Add("traceparent", value)
		}
		if got, ok, err := ExtractTraceparent(h); got != (TraceContext{}) || ok || err != ErrInvalidTraceparent {
			t.Errorf("extract %q: %#v, %t, %v", values, got, ok, err)
		}
	}

	for _, tt := range []struct {
		name           string
		values         []string
		sampledDefault bool
		wantChild      bool
	}{
		{"inbound", []string{parent.String()}, true, true},
		{"future", []string{"01" + parent.String()[2:] + "-extra"}, true, true},
		{"missing", nil, true, false},
		{"malformed", []string{"bad"}, false, false},
		{"duplicate", []string{parent.String(), parent.String()}, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// An existing request context must not supply ancestry for a missing or bad header.
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
			for _, value := range tt.values {
				req.Header.Add("traceparent", value)
			}
			var seen TraceContext
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				span, ok := TraceContextFromContext(r.Context())
				if !ok || !span.IsValid() {
					t.Fatalf("no valid server span: %#v", span)
				}
				seen = span
				w.WriteHeader(http.StatusNoContent)
			})
			rec := httptest.NewRecorder()
			TraceparentMiddleware(next, tt.sampledDefault).ServeHTTP(rec, req)
			res := rec.Result()
			defer res.Body.Close()
			if res.StatusCode != http.StatusNoContent || res.Header.Get("traceparent") != seen.String() {
				t.Fatalf("response %d %v, downstream span %#v", res.StatusCode, res.Header, seen)
			}
			if tt.wantChild {
				checkTraceparentChild(t, parent, seen)
			} else if seen.ParentID != (SpanID{}) || seen.TraceID == parent.TraceID || seen.IsSampled() != tt.sampledDefault {
				t.Fatalf("expected a fresh root (sampled=%t), got %#v", tt.sampledDefault, seen)
			}
		})
	}
}

func TestProbeAndScrapeTraceSampling(t *testing.T) {
	handler := TraceparentMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), true)
	for _, path := range []string{"/livez", "/readyz?verbose", "/healthz", "/metrics", "/v1/diagnostics/red/metrics", "/v1/diagnostics/failover/metrics"} {
		for _, parent := range []string{"", "invalid", traceparentTestSampled} {
			r := httptest.NewRequest(http.MethodGet, path, nil)
			if parent != "" {
				r.Header.Set(HeaderTraceparent, parent)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			got, ok, err := ExtractTraceparent(w.Header())
			if err != nil || !ok || got.IsSampled() != (parent == traceparentTestSampled) {
				t.Fatalf("%s with parent %q: unexpected sampling decision %v, err=%v", path, parent, got, err)
			}
		}
	}
}

func TestClusterEventLogRingBufferAndPagination(t *testing.T) {
	var zero ClusterEventLog
	for _, log := range []*ClusterEventLog{&zero, NewClusterEventLog(0), NewClusterEventLog(-1)} {
		if log.Capacity() != 4096 || log.Len() != 0 || log.Dropped() != 0 || log.List(1, 0, "") != nil {
			t.Fatal("incorrect empty log capacity or retention")
		}
		ev := log.Append(ClusterOpEvent{ID: 99, Kind: EventNodeRegistered})
		if ev.ID != 1 || ev.Time.IsZero() || ev.Time.Location() != time.UTC || log.Len() != 1 || log.Capacity() != 4096 {
			t.Fatalf("unexpected first event or log size: %#v, %d/%d", ev, log.Len(), log.Capacity())
		}
	}

	one := NewClusterEventLog(1)
	for _, tt := range []struct{ input, want string }{
		{strings.Repeat("a", 4097), strings.Repeat("a", 4096)},
		{strings.Repeat("b", 4095) + "界", strings.Repeat("b", 4095)},
		{strings.Repeat("c", 4094) + "界", strings.Repeat("c", 4094)},
		{strings.Repeat("d", 4093) + "界!", strings.Repeat("d", 4093) + "界"},
		{strings.Repeat("é", 2048), strings.Repeat("é", 2048)},
	} {
		ev := one.Append(ClusterOpEvent{Kind: "custom", Message: tt.input})
		if ev.Message != tt.want || !utf8.ValidString(ev.Message) || !slices.Equal(one.List(0, 0, ""), []ClusterOpEvent{ev}) {
			t.Errorf("wrong message boundary for %d bytes: got %d bytes, want %d", len(tt.input), len(ev.Message), len(tt.want))
		}
	}

	log := NewClusterEventLog(5)
	now := time.Date(2025, 1, 2, 3, 4, 5, 6, time.FixedZone("local", 3600))
	log.Now = func() time.Time { return now }
	var want []ClusterOpEvent
	checkPagination := func(retained []ClusterOpEvent) {
		t.Helper()
		var cursor uint64
		for len(retained) > 0 {
			batch := log.List(2, cursor, "")
			n := min(2, len(retained))
			if !slices.Equal(batch, retained[:n]) {
				t.Fatalf("after %d: got %v, want %v", cursor, batch, retained[:n])
			}
			cursor = batch[n-1].ID
			retained = retained[n:]
		}
		if rest := log.List(2, cursor, ""); rest != nil {
			t.Fatalf("unexpected events after last ID %d: %v", cursor, rest)
		}
	}
	for i, node := range []string{"node-a", "node-b", "node-a", "node-a", "node-b", "node-a", "node-b", "node-a"} {
		ev := ClusterOpEvent{Kind: EventNodeDrainStarted, NodeID: node, Reason: "maintenance"}
		if i == 5 {
			ev.Time = now.Add(-time.Hour) // A caller-supplied time, including its zone, is preserved.
		}
		got := log.Append(ev)
		ev.ID = uint64(i + 1)
		if ev.Time.IsZero() {
			ev.Time = now.UTC()
		}
		if got != ev {
			t.Fatalf("append: %#v, want %#v", got, ev)
		}
		want = append(want, ev)
		if i == 4 {
			if log.Dropped() != 0 || log.ListPage(1, 0, "").Truncated {
				t.Fatal("history truncated before first eviction")
			}
			checkPagination(want)
		}
	}
	if log.Capacity() != 5 || log.Len() != 5 || log.Dropped() != 3 {
		t.Fatalf("after wrap: len=%d capacity=%d dropped=%d", log.Len(), log.Capacity(), log.Dropped())
	}
	checkPagination(want[3:])
	for _, limit := range []int{-1, 0, 1 << 30} {
		got := log.List(limit, 1, "")
		if !slices.Equal(got, want[3:]) || cap(got) > 5 {
			t.Fatalf("limit %d, evicted cursor: %v (capacity %d)", limit, got, cap(got))
		}
		got[0].NodeID = "mutated" // A returned page must not alias the ring.
	}
	if got := log.List(1<<30, 7, ""); !slices.Equal(got, want[7:]) || cap(got) > 1 {
		t.Fatalf("huge limit near end: %v (capacity %d)", got, cap(got))
	}
	if got := log.List(2, 0, "node-b"); !slices.Equal(got, []ClusterOpEvent{want[4], want[6]}) {
		t.Fatalf("node-b events: %v", got)
	}
	if got := log.List(1, math.MaxUint64, ""); got != nil {
		t.Fatalf("overflowed cursor: %v", got)
	}
	for _, tt := range []struct {
		limit     int
		since     uint64
		node      string
		ids       []uint64
		next      uint64
		more      bool
		truncated bool
	}{
		{2, 0, "", []uint64{4, 5}, 5, true, true},
		{2, 2, "", []uint64{4, 5}, 5, true, true},
		{2, 3, "", []uint64{4, 5}, 5, true, false},
		{0, 5, "", []uint64{6, 7, 8}, 8, false, false},
		{1, 1, "node-b", []uint64{5}, 5, true, true},
		{1, 5, "node-b", []uint64{7}, 7, false, false},
		{1, 1, "missing", nil, 1, false, true},
		{1, 7, "node-b", nil, 7, false, false},
		{1, 8, "", nil, 8, false, false},
		{1, math.MaxUint64, "", nil, math.MaxUint64, false, false},
	} {
		page := log.ListPage(tt.limit, tt.since, tt.node)
		if !slices.EqualFunc(page.Events, tt.ids, func(ev ClusterOpEvent, id uint64) bool { return ev.ID == id }) ||
			page.NextSinceID != tt.next || page.HasMore != tt.more || page.Truncated != tt.truncated {
			t.Errorf("ListPage(%d, %d, %q): %+v; want %+v", tt.limit, tt.since, tt.node, page, tt)
		}
	}
}

func TestClusterEventLogConcurrentRace(t *testing.T) {
	const workers, writes, capacity = 8, 250, 67
	log := NewClusterEventLog(capacity)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			<-start
			var cursor uint64
			for range writes {
				ev := log.Append(ClusterOpEvent{Kind: EventSandboxFailover})
				batch := log.List(7, cursor, "")
				if ev.ID <= cursor || len(batch) == 0 || len(batch) > 7 {
					t.Errorf("append %d, cursor %d, batch size %d", ev.ID, cursor, len(batch))
					return
				}
				for i, got := range batch {
					// Eviction can move the first ID forward, but never split a page.
					if got.ID <= cursor || (i > 0 && got.ID != cursor+1) {
						t.Errorf("out-of-order ID %d after %d at page index %d", got.ID, cursor, i)
						return
					}
					cursor = got.ID
				}
			}
		})
	}
	close(start)
	wg.Wait()

	const dropped = workers*writes - capacity
	retained := log.List(0, 0, "")
	if log.Len() != capacity || log.Dropped() != dropped || len(retained) != capacity {
		t.Fatalf("len=%d dropped=%d retained=%d, want %d/%d/%d", log.Len(), log.Dropped(), len(retained), capacity, dropped, capacity)
	}
	for i, ev := range retained {
		if want := uint64(dropped + i + 1); ev.ID != want {
			t.Fatalf("retained event %d: ID %d, want %d", i, ev.ID, want)
		}
	}
}

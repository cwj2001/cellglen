// Package phasetrace records opt-in, per-operation phase timings.
package phasetrace

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"math"
	"slices"
	"sync"
	"time"
)

const (
	CategoryCreate    = "create"
	CategoryRestore   = "restore"
	CategoryHibernate = "hibernate"
	CategoryUFFD      = "uffd"

	defaultSpans     = 256
	spanLimit        = 4096
	maxBreakdownKeys = 64
	maxCounterKeys   = 16
)

// Recorder retains a bounded prefix of completed spans. A nil recorder disables tracing.
type Recorder struct {
	name       string
	epoch      time.Time
	maxSpans   int
	observe    func(category, name string, start, end time.Time)
	streamOnly bool

	mu          sync.Mutex
	spans       []SpanRecord
	dropped     uint64
	totals      map[phase]int64
	counters    map[phase]int64
	otherMicros int64
	hasOther    bool
}

// Keep the strings separate on the recording path. Only Breakdown joins them.
type phase struct{ cat, name string }

// SpanRecord times are in microseconds relative to the recorder's epoch.
type SpanRecord struct {
	Category, Name         string
	StartMicros, DurMicros int64
	ArgKey                 string
	ArgValue               int64
}

// NewRecorder defaults to 256 spans for a nonpositive limit and retains at most 4096.
func NewRecorder(name string, maxSpans int) *Recorder {
	if maxSpans <= 0 {
		maxSpans = defaultSpans
	}
	return &Recorder{name: name, epoch: time.Now(), maxSpans: min(maxSpans, spanLimit)}
}

// NewObservedRecorder also delivers the bounded prefix to a concurrent-safe,
// nonblocking observer. Keep absolute timestamps here, before conversion to
// relative microseconds. Late worker completions need no request context.
// When retain is false, no span slice or breakdown map is allocated.
func NewObservedRecorder(name string, maxSpans int, retain bool, observe func(category, name string, start, end time.Time)) *Recorder {
	r := NewRecorder(name, maxSpans)
	r.observe = observe
	r.streamOnly = !retain
	return r
}

type recorderKey struct{}

func WithRecorder(ctx context.Context, r *Recorder) context.Context {
	if r == nil {
		return ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, recorderKey{}, r)
}

func FromContext(ctx context.Context) *Recorder {
	if ctx == nil {
		return nil
	}
	r, _ := ctx.Value(recorderKey{}).(*Recorder)
	return r
}

// Span is a value so a disabled trace needs neither a clock read nor a closure.
type Span struct {
	r         *Recorder
	cat, name string
	start     time.Duration
}

func StartFromContext(ctx context.Context, cat, name string) Span {
	return FromContext(ctx).Start(cat, name)
}

func (r *Recorder) Start(cat, name string) Span {
	if r == nil {
		return Span{}
	}
	return Span{r: r, cat: cat, name: name, start: time.Since(r.epoch)}
}

func (s Span) End() { s.EndArg("", 0) }

// EndArg records one integer argument. An empty key omits the argument.
func (s Span) EndArg(key string, value int64) {
	if s.r == nil {
		return
	}
	s.r.record(s.cat, s.name, s.start, time.Since(s.r.epoch)-s.start, key, value)
}

// Record accepts an externally measured span, including starts before the epoch.
func (r *Recorder) Record(cat, name string, start time.Time, dur time.Duration) {
	if r != nil {
		r.record(cat, name, start.Sub(r.epoch), dur, "", 0)
	}
}

func (r *Recorder) record(cat, name string, start, dur time.Duration, key string, value int64) {
	r.mu.Lock()
	if r.streamOnly {
		if r.maxSpans == 0 {
			r.dropped++
			r.mu.Unlock()
			return
		}
		r.maxSpans--
		r.mu.Unlock()
		at := r.epoch.Add(start)
		r.observe(cat, name, at, at.Add(max(dur, 0)))
		return
	}
	us := max(dur.Microseconds(), 0)
	deliver := r.observe != nil && len(r.spans) < r.maxSpans
	if r.spans == nil {
		r.spans = make([]SpanRecord, 0, r.maxSpans)
		if r.totals == nil {
			r.totals = make(map[phase]int64, min(r.maxSpans, maxBreakdownKeys-1))
		}
	}
	if len(r.spans) < r.maxSpans {
		r.spans = append(r.spans, SpanRecord{
			Category: cat, Name: name, StartMicros: start.Microseconds(), DurMicros: us,
			ArgKey: key, ArgValue: value,
		})
	} else if r.dropped < math.MaxUint64 {
		r.dropped++
	}

	r.addDuration(phase{cat, name}, us)
	r.mu.Unlock()
	if deliver {
		at := r.epoch.Add(start)
		r.observe(cat, name, at, at.Add(max(dur, 0)))
	}
}

func (r *Recorder) addDuration(p phase, us int64) {
	total, known := r.totals[p]
	if !known && len(r.totals) >= maxBreakdownKeys-1 {
		r.hasOther = true
		r.otherMicros = addMicros(r.otherMicros, us)
	} else {
		r.totals[p] = addMicros(total, us)
	}
}

func addMicros(sum, us int64) int64 { return sum + min(us, math.MaxInt64-sum) }

// RetainsBreakdown reports whether local counters and peer timings are wanted.
// Streaming spans to an observer does not opt in to diagnostic headers.
func (r *Recorder) RetainsBreakdown() bool { return r != nil && !r.streamOnly }

// AddCounter records a nonnegative quantity, never a duration. Counters
// have a separate bound so a busy pager cannot crowd out lifecycle phases.
func (r *Recorder) AddCounter(category, name string, value int64) {
	if !r.RetainsBreakdown() || value < 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	p := phase{category, name}
	total, known := r.counters[p]
	if !known && len(r.counters) >= maxCounterKeys {
		return
	}
	if r.counters == nil {
		r.counters = make(map[phase]int64)
	}
	r.counters[p] = addMicros(total, value)
}

// AddTiming merges a peer's elapsed time without inventing a local timestamp.
func (r *Recorder) AddTiming(category, name string, micros int64) {
	if !r.RetainsBreakdown() || micros < 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.totals == nil {
		r.totals = make(map[phase]int64)
	}
	r.addDuration(phase{category, name}, micros)
}

// Appends never change the published prefix. Readers can copy or encode it
// outside the lock with the drop count from the same instant.
func (r *Recorder) snapshot() ([]SpanRecord, uint64) {
	if r == nil {
		return nil, 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.spans, r.dropped
}

func (r *Recorder) Dropped() uint64 {
	_, dropped := r.snapshot()
	return dropped
}

// Spans returns a copy in recording order, not timestamp order.
func (r *Recorder) Spans() []SpanRecord {
	spans, _ := r.snapshot()
	return slices.Clone(spans)
}

// Breakdown sums microseconds for all completed spans, even dropped ones.
// The first 63 category/name pairs keep their own totals; the rest share
// "other". Totals saturate rather than wrap. Keys prefixed with "count/"
// are raw counters, not microseconds.
func (r *Recorder) Breakdown() map[string]int64 {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]int64, len(r.totals)+len(r.counters)+1)
	for p, value := range r.counters {
		out["count/"+p.cat+"/"+p.name] = value
	}
	for p, us := range r.totals {
		key := p.cat + "/" + p.name
		out[key] = addMicros(out[key], us)
	}
	if r.hasOther {
		out["other"] = r.otherMicros
	}
	return out
}

type chromeEvent struct {
	Name        string           `json:"name"`
	Category    string           `json:"cat"`
	Phase       string           `json:"ph"`
	StartMicros int64            `json:"ts"`
	DurMicros   int64            `json:"dur"`
	PID         int              `json:"pid"`
	TID         int              `json:"tid"`
	Args        map[string]int64 `json:"args,omitempty"`
}

type chromeMetadata struct {
	Recorder string `json:"recorder"`
	Dropped  uint64 `json:"dropped"`
}

type chromeTrace struct {
	Events          []chromeEvent   `json:"traceEvents"`
	DisplayTimeUnit string          `json:"displayTimeUnit,omitempty"`
	OtherData       *chromeMetadata `json:"otherData,omitempty"`
}

// ChromeTraceJSON orders complete events by start time, preserving ties.
func (r *Recorder) ChromeTraceJSON() ([]byte, error) {
	spans, dropped := r.snapshot()
	trace := chromeTrace{Events: make([]chromeEvent, len(spans))}
	if r != nil {
		trace.DisplayTimeUnit = "ms"
		trace.OtherData = &chromeMetadata{Recorder: r.name, Dropped: dropped}
	}
	for i, s := range spans {
		e := &trace.Events[i]
		*e = chromeEvent{
			Name: s.Name, Category: s.Category, Phase: "X",
			StartMicros: s.StartMicros, DurMicros: s.DurMicros, PID: 1, TID: 1,
		}
		if s.ArgKey != "" {
			e.Args = map[string]int64{s.ArgKey: s.ArgValue}
		}
	}
	slices.SortStableFunc(trace.Events, func(a, b chromeEvent) int {
		return cmp.Compare(a.StartMicros, b.StartMicros)
	})
	return json.Marshal(trace)
}

func (r *Recorder) WriteChromeTrace(w io.Writer) error {
	data, err := r.ChromeTraceJSON()
	if err != nil {
		return err
	}
	n, err := w.Write(data)
	if err == nil && n < len(data) {
		return io.ErrShortWrite
	}
	return err
}

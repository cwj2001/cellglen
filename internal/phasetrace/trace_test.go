package phasetrace

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"math"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestNilRecorder(t *testing.T) {
	var r *Recorder
	if FromContext(nil) != nil || WithRecorder(nil, r) != nil || StartFromContext(nil, "", "") != (Span{}) {
		t.Fatal("nil context enabled tracing")
	}
	s := r.Start(CategoryCreate, "start")
	if s != (Span{}) {
		t.Fatalf("disabled span = %+v", s)
	}
	s.End()
	s.EndArg("bytes", 1)
	r.Record(CategoryRestore, "read", time.Now(), time.Second)
	if len(r.Spans()) != 0 || len(r.Breakdown()) != 0 || r.Dropped() != 0 {
		t.Fatal("nil recorder retained state")
	}
	data, err := r.ChromeTraceJSON()
	if err != nil || string(data) != `{"traceEvents":[]}` {
		t.Fatalf("nil trace = %s, %v", data, err)
	}
	var buf bytes.Buffer
	if err := r.WriteChromeTrace(&buf); err != nil || !bytes.Equal(buf.Bytes(), data) {
		t.Fatalf("nil write = %s, %v", &buf, err)
	}
}

func TestRecorderContext(t *testing.T) {
	parent := t.Context()
	r := NewRecorder("create", 1)
	ctx := WithRecorder(parent, r)
	if FromContext(parent) != nil || FromContext(ctx) != r || WithRecorder(ctx, nil) != ctx {
		t.Fatal("recorder did not stay scoped to its context")
	}
	if FromContext(WithRecorder(nil, r)) != r {
		t.Fatal("lost recorder with nil parent")
	}
}

func TestDisabledAllocs(t *testing.T) {
	ctx := t.Context()
	if n := testing.AllocsPerRun(1000, func() { FromContext(ctx) }); n != 0 {
		t.Fatalf("FromContext: %g allocs/op", n)
	}
	if n := testing.AllocsPerRun(1000, func() {
		StartFromContext(ctx, CategoryRestore, "load").End()
	}); n != 0 {
		t.Fatalf("StartFromContext/End: %g allocs/op", n)
	}
	var r *Recorder
	if n := testing.AllocsPerRun(1000, func() {
		r.Start(CategoryCreate, "boot").End()
		r.Start(CategoryUFFD, "fault").EndArg("pages", 1)
	}); n != 0 {
		t.Fatalf("nil Start/End/EndArg: %g allocs/op", n)
	}
}

func TestRecordAndBreakdown(t *testing.T) {
	r := NewRecorder("restore", 2)
	r.Record(CategoryRestore, "read", r.epoch.Add(17999*time.Nanosecond), 29999*time.Nanosecond)
	r.Record(CategoryCreate, "boot", r.epoch.Add(-2*time.Microsecond), math.MinInt64)
	r.Record(CategoryRestore, "read", r.epoch, 5*time.Microsecond)
	r.Record(CategoryUFFD, "fault", r.epoch, 8*time.Microsecond)
	want := []SpanRecord{
		{Category: "restore", Name: "read", StartMicros: 17, DurMicros: 29},
		{Category: "create", Name: "boot", StartMicros: -2, DurMicros: 0},
	}
	spans := r.Spans()
	if !slices.Equal(spans, want) || r.Dropped() != 2 {
		t.Fatalf("spans = %+v, dropped = %d", spans, r.Dropped())
	}
	totals := r.Breakdown()
	wantTotals := map[string]int64{"restore/read": 34, "create/boot": 0, "uffd/fault": 8}
	if !maps.Equal(totals, wantTotals) {
		t.Fatalf("breakdown = %v", totals)
	}
	spans[0].Name = "changed"
	delete(totals, "restore/read")
	if !slices.Equal(r.Spans(), want) || !maps.Equal(r.Breakdown(), wantTotals) {
		t.Fatal("editing snapshots changed the recorder")
	}
}

func TestObservedPhasesPreserveAbsoluteTimingAndBoundDelivery(t *testing.T) {
	for _, retain := range []bool{false, true} {
		start := time.Unix(1_700_000_000, 29)
		var calls int
		r := NewObservedRecorder("boot", 1, retain, func(category, name string, from, to time.Time) {
			calls++
			if category != CategoryCreate || name != "prepare" || !from.Equal(start) || !to.Equal(start.Add(1234*time.Nanosecond)) {
				t.Errorf("wrong observed phase: %s/%s %v..%v", category, name, from, to)
			}
		})
		r.AddTiming("node/create", "boot", 7)
		r.AddCounter(CategoryUFFD, "faults", 2)
		r.Record(CategoryCreate, "prepare", start, 1234*time.Nanosecond)
		r.Record(CategoryCreate, "load", start, 3*time.Microsecond)
		if calls != 1 || r.Dropped() != 1 {
			t.Fatalf("retain=%v: delivered %d, dropped %d", retain, calls, r.Dropped())
		}
		if retain {
			got := r.Breakdown()
			if len(r.Spans()) != 1 || got["create/load"] != 3 || got["node/create/boot"] != 7 || got["count/uffd/faults"] != 2 {
				t.Error("export changed the legacy breakdown")
			}
		} else if len(r.Spans()) != 0 || len(r.Breakdown()) != 0 {
			t.Error("stream-only recorder retained phase history")
		}
	}
}

func TestSpanLimits(t *testing.T) {
	for _, tc := range []struct{ limit, want int }{{0, 256}, {-1, 256}, {math.MaxInt, 4096}} {
		r := NewRecorder("limit", tc.limit)
		for range tc.want + 1 {
			r.Record(CategoryCreate, "boot", r.epoch, time.Microsecond)
		}
		if n := len(r.Spans()); n != tc.want || r.Dropped() != 1 {
			t.Errorf("limit %d: retained %d, dropped %d", tc.limit, n, r.Dropped())
		}
	}
}

func TestBreakdownLimit(t *testing.T) {
	r := NewRecorder("faults", 1)
	want := make(map[string]int64)
	for i := range 63 {
		name := strconv.Itoa(i)
		r.Record(CategoryUFFD, name, r.epoch, time.Microsecond)
		want["uffd/"+name] = 1
	}
	r.Record(CategoryCreate, "boot", r.epoch, 2*time.Microsecond)
	r.Record(CategoryHibernate, "save", r.epoch, 7*time.Microsecond)
	r.Record(CategoryUFFD, "0", r.epoch, 11*time.Microsecond)
	want["other"] = 9
	want["uffd/0"] = 12
	if got := r.Breakdown(); !maps.Equal(got, want) {
		t.Fatalf("breakdown at cap = %v", got)
	}
}

func TestCountersAndPeerTimings(t *testing.T) {
	var disabled *Recorder
	disabled.AddCounter("uffd", "faults", 1)
	disabled.AddTiming("node", "create", 1)
	r := NewRecorder("launch", 1)
	r.AddTiming("node", "create", 12)
	r.Record("node", "create", r.epoch, time.Microsecond)
	r.AddCounter("uffd", "faults", 0)
	r.AddCounter("uffd", "pages_copied", math.MaxInt64)
	r.AddCounter("uffd", "pages_copied", 2)
	r.AddCounter("uffd", "faults", -1)
	want := map[string]int64{"count/uffd/faults": 0, "count/uffd/pages_copied": math.MaxInt64, "node/create": 13}
	if got := r.Breakdown(); !maps.Equal(got, want) || len(r.Spans()) != 1 {
		t.Fatalf("mixed counts, imported durations or fabricated spans: %v", got)
	}
	for i := range 100 {
		r.AddCounter("uffd", strconv.Itoa(i), 1)
	}
	if got := r.Breakdown(); len(got) != maxCounterKeys+1 || got["node/create"] != 13 {
		t.Fatalf("unbounded or crowded out timings: %v", got)
	}
}

func TestBreakdownSaturates(t *testing.T) {
	r := NewRecorder("long", 1)
	for range 1001 {
		r.Record(CategoryHibernate, "save", r.epoch, math.MaxInt64)
	}
	if got := r.Breakdown()["hibernate/save"]; got != math.MaxInt64 {
		t.Fatalf("saturated total = %d", got)
	}
}

func TestChromeTrace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := NewRecorder("resume", 3)
		ctx := WithRecorder(t.Context(), r)
		r.Record(CategoryHibernate, "save", time.Now().Add(2*time.Millisecond), 7*time.Microsecond)
		time.Sleep(10750 * time.Nanosecond)
		s := StartFromContext(ctx, CategoryUFFD, "fault")
		time.Sleep(29500 * time.Nanosecond)
		s.EndArg("offset", 1<<54+1)
		r.Record(CategoryRestore, "map", r.epoch.Add(10*time.Microsecond), time.Microsecond)
		dropped := r.Start(CategoryRestore, "resume")
		time.Sleep(9 * time.Microsecond)
		dropped.End()

		var buf bytes.Buffer
		if err := r.WriteChromeTrace(&buf); err != nil {
			t.Fatal(err)
		}
		type event struct {
			Name, Cat, Ph     string
			TS, Dur, PID, TID int64
			Args              map[string]int64
		}
		var trace struct {
			TraceEvents     []event
			DisplayTimeUnit string
			OtherData       struct {
				Recorder string
				Dropped  uint64
			}
		}
		if err := json.Unmarshal(buf.Bytes(), &trace); err != nil {
			t.Fatal(err)
		}
		want := []event{
			{"fault", "uffd", "X", 10, 29, 1, 1, map[string]int64{"offset": 1<<54 + 1}},
			{"map", "restore", "X", 10, 1, 1, 1, nil},
			{"save", "hibernate", "X", 2000, 7, 1, 1, nil},
		}
		if !reflect.DeepEqual(trace.TraceEvents, want) || trace.DisplayTimeUnit != "ms" ||
			trace.OtherData.Recorder != "resume" || trace.OtherData.Dropped != 1 {
			t.Fatalf("trace = %s", &buf)
		}
		spans := r.Spans()
		if spans[0].Name != "save" || spans[1].ArgKey != "offset" || spans[1].ArgValue != 1<<54+1 {
			t.Fatalf("recording order or argument changed: %+v", spans)
		}
		if got := r.Breakdown()["restore/resume"]; got != 9 {
			t.Fatalf("dropped End duration = %d", got)
		}
	})
}

func TestWriteChromeTraceError(t *testing.T) {
	reader, writer := io.Pipe()
	reader.Close()
	defer writer.Close()
	if err := NewRecorder("trace", 1).WriteChromeTrace(writer); err != io.ErrClosedPipe {
		t.Fatalf("write error = %v", err)
	}
}

func TestConcurrentRecording(t *testing.T) {
	const workers, rounds, limit = 32, 32, 128
	r := NewRecorder("concurrent", limit)
	ctx := WithRecorder(t.Context(), r)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for id := range workers {
		wg.Go(func() {
			<-start
			for range rounds {
				r.Record(CategoryRestore, "read", r.epoch, 2*time.Microsecond)
				StartFromContext(ctx, CategoryUFFD, "fault").EndArg("worker", int64(id))
			}
			if len(r.Spans()) > limit || r.Breakdown()["restore/read"] < 2*rounds {
				t.Error("snapshot lost completed spans or exceeded the limit")
			}
			if err := r.WriteChromeTrace(io.Discard); err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	wg.Wait()
	if got := len(r.Spans()); got != limit || r.Dropped() != 2*workers*rounds-limit {
		t.Fatalf("retained %d, dropped %d", got, r.Dropped())
	}
	if got := r.Breakdown()["restore/read"]; got != 2*workers*rounds {
		t.Fatalf("read total = %d", got)
	}
}

func BenchmarkDisabled(b *testing.B) {
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		StartFromContext(ctx, CategoryUFFD, "fault").End()
	}
}

func BenchmarkEnabled(b *testing.B) {
	r := NewRecorder("bench", 256)
	ctx := WithRecorder(b.Context(), r)
	b.ReportAllocs()
	for b.Loop() {
		StartFromContext(ctx, CategoryUFFD, "fault").End()
		if len(r.spans) == cap(r.spans) {
			r.spans = r.spans[:0] // Measure retained spans, not drops.
		}
	}
}

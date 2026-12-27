package observability

import (
	"bytes"
	"errors"
	"math"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func renderRED(t *testing.T, m *REDMetrics) string {
	t.Helper()
	var b bytes.Buffer
	if err := m.WritePrometheus(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func sampleValue(t *testing.T, text, series string) string {
	t.Helper()
	_, rest, ok := strings.Cut(text, "\n"+series+" ")
	if !ok {
		t.Fatalf("missing sample %s", series)
	}
	value, _, _ := strings.Cut(rest, "\n")
	return value
}

// The five unobserved operations differ only in their label in the golden scrape.
func emptyHistogram(op string) string {
	return strings.ReplaceAll(`sandbox_operation_duration_seconds_bucket{operation="OP",le="0.001"} 0
sandbox_operation_duration_seconds_bucket{operation="OP",le="0.0025"} 0
sandbox_operation_duration_seconds_bucket{operation="OP",le="0.005"} 0
sandbox_operation_duration_seconds_bucket{operation="OP",le="0.01"} 0
sandbox_operation_duration_seconds_bucket{operation="OP",le="0.025"} 0
sandbox_operation_duration_seconds_bucket{operation="OP",le="0.05"} 0
sandbox_operation_duration_seconds_bucket{operation="OP",le="0.1"} 0
sandbox_operation_duration_seconds_bucket{operation="OP",le="0.25"} 0
sandbox_operation_duration_seconds_bucket{operation="OP",le="0.5"} 0
sandbox_operation_duration_seconds_bucket{operation="OP",le="1"} 0
sandbox_operation_duration_seconds_bucket{operation="OP",le="2.5"} 0
sandbox_operation_duration_seconds_bucket{operation="OP",le="5"} 0
sandbox_operation_duration_seconds_bucket{operation="OP",le="10"} 0
sandbox_operation_duration_seconds_bucket{operation="OP",le="30"} 0
sandbox_operation_duration_seconds_bucket{operation="OP",le="60"} 0
sandbox_operation_duration_seconds_bucket{operation="OP",le="+Inf"} 0
sandbox_operation_duration_seconds_sum{operation="OP"} 0
sandbox_operation_duration_seconds_count{operation="OP"} 0
`, "OP", op)
}

func TestPrometheusREDGolden(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	m := REDMetrics{now: func() time.Time { return now }}
	m.ObserveOperation(OpCreate, -time.Second, true)
	m.ObserveOperation(OpCreate, 2500*time.Microsecond, true)
	m.ObserveOperation(OpCreate, 61*time.Second, false)
	m.IncRejection("Write Guard")
	m.IncRejection("409")
	m.IncUnexpectedExit("oom_killed")
	m.IncUnexpectedExit("not-a-label")
	m.SetSharedChunkCacheHitRatio(0.625)
	m.SetBalloonReclaimedBytes(4096)
	m.AddBalloonPressureBackoffs(2)
	m.AddTieredDemotions(3)
	m.SetPSIMemoryAvg10(12.5)
	m.SetCertNotAfter(now.Add(90*time.Second + 250*time.Millisecond))

	want := `# HELP sandbox_operation_duration_seconds Sandbox operation duration in seconds.
# TYPE sandbox_operation_duration_seconds histogram
sandbox_operation_duration_seconds_bucket{operation="create",le="0.001"} 1
sandbox_operation_duration_seconds_bucket{operation="create",le="0.0025"} 2
sandbox_operation_duration_seconds_bucket{operation="create",le="0.005"} 2
sandbox_operation_duration_seconds_bucket{operation="create",le="0.01"} 2
sandbox_operation_duration_seconds_bucket{operation="create",le="0.025"} 2
sandbox_operation_duration_seconds_bucket{operation="create",le="0.05"} 2
sandbox_operation_duration_seconds_bucket{operation="create",le="0.1"} 2
sandbox_operation_duration_seconds_bucket{operation="create",le="0.25"} 2
sandbox_operation_duration_seconds_bucket{operation="create",le="0.5"} 2
sandbox_operation_duration_seconds_bucket{operation="create",le="1"} 2
sandbox_operation_duration_seconds_bucket{operation="create",le="2.5"} 2
sandbox_operation_duration_seconds_bucket{operation="create",le="5"} 2
sandbox_operation_duration_seconds_bucket{operation="create",le="10"} 2
sandbox_operation_duration_seconds_bucket{operation="create",le="30"} 2
sandbox_operation_duration_seconds_bucket{operation="create",le="60"} 2
sandbox_operation_duration_seconds_bucket{operation="create",le="+Inf"} 3
sandbox_operation_duration_seconds_sum{operation="create"} 61.0025
sandbox_operation_duration_seconds_count{operation="create"} 3
` + emptyHistogram("restore") + emptyHistogram("hibernate") + emptyHistogram("delete") + emptyHistogram("exec") + emptyHistogram("gateway_proxy") + `# HELP sandbox_operation_errors_total Failed sandbox operations.
# TYPE sandbox_operation_errors_total counter
sandbox_operation_errors_total{operation="create"} 1
sandbox_operation_errors_total{operation="restore"} 0
sandbox_operation_errors_total{operation="hibernate"} 0
sandbox_operation_errors_total{operation="delete"} 0
sandbox_operation_errors_total{operation="exec"} 0
sandbox_operation_errors_total{operation="gateway_proxy"} 0
# HELP sandbox_admission_rejections_total Sandbox admission rejections.
# TYPE sandbox_admission_rejections_total counter
sandbox_admission_rejections_total{reason="capacity"} 0
sandbox_admission_rejections_total{reason="memory_watermark"} 0
sandbox_admission_rejections_total{reason="write_guard"} 1
sandbox_admission_rejections_total{reason="label_mismatch"} 0
sandbox_admission_rejections_total{reason="taint_mismatch"} 0
sandbox_admission_rejections_total{reason="conflict_409"} 1
sandbox_admission_rejections_total{reason="other"} 0
# HELP cellglen_sandbox_unexpected_exits_total Sandboxes removed after unexpected exits.
# TYPE cellglen_sandbox_unexpected_exits_total counter
cellglen_sandbox_unexpected_exits_total{reason="oom_killed"} 1
cellglen_sandbox_unexpected_exits_total{reason="signaled"} 0
cellglen_sandbox_unexpected_exits_total{reason="exited"} 0
cellglen_sandbox_unexpected_exits_total{reason="process_missing"} 0
# HELP sandbox_shared_chunk_cache_hit_ratio Fraction of shared chunk cache lookups that hit.
# TYPE sandbox_shared_chunk_cache_hit_ratio gauge
sandbox_shared_chunk_cache_hit_ratio 0.625
# HELP sandbox_balloon_reclaimed_bytes Bytes currently reclaimed by ballooning.
# TYPE sandbox_balloon_reclaimed_bytes gauge
sandbox_balloon_reclaimed_bytes 4096
# HELP sandbox_balloon_pressure_backoffs_total Balloon pressure backoffs.
# TYPE sandbox_balloon_pressure_backoffs_total counter
sandbox_balloon_pressure_backoffs_total 2
# HELP sandbox_tiered_demotions_total Tiered demotions.
# TYPE sandbox_tiered_demotions_total counter
sandbox_tiered_demotions_total 3
# HELP sandbox_psi_memory_some_avg10 Memory PSI some average over 10 seconds, in percent.
# TYPE sandbox_psi_memory_some_avg10 gauge
sandbox_psi_memory_some_avg10 12.5
# HELP sandbox_tls_cert_expiry_seconds Seconds until the TLS certificate expires.
# TYPE sandbox_tls_cert_expiry_seconds gauge
sandbox_tls_cert_expiry_seconds 90.25
`
	if got := renderRED(t, &m); got != want {
		actual, expected := strings.Split(got, "\n"), strings.Split(want, "\n")
		for i := range min(len(actual), len(expected)) {
			if actual[i] != expected[i] {
				t.Fatalf("line %d: got %q, want %q", i+1, actual[i], expected[i])
			}
		}
		t.Fatalf("scrape size: got %d bytes, want %d", len(got), len(want))
	}
}

func TestPrometheusREDZeroValue(t *testing.T) {
	var m REDMetrics
	text := renderRED(t, &m)
	if strings.Contains(text, "sandbox_tls_cert_expiry_seconds") {
		t.Fatal("unset certificate family was emitted")
	}
	for name, want := range map[string]int{
		"sandbox_operation_duration_seconds":      6 * 18,
		"sandbox_operation_errors_total":          6,
		"sandbox_admission_rejections_total":      7,
		"cellglen_sandbox_unexpected_exits_total": 4,
		"sandbox_shared_chunk_cache_hit_ratio":    1,
		"sandbox_balloon_reclaimed_bytes":         1,
		"sandbox_balloon_pressure_backoffs_total": 1,
		"sandbox_tiered_demotions_total":          1,
		"sandbox_psi_memory_some_avg10":           1,
	} {
		if !strings.Contains(text, "# HELP "+name+" ") || !strings.Contains(text, "# TYPE "+name+" ") {
			t.Errorf("missing metadata for %s", name)
		}
		if got := strings.Count(text, "\n"+name); got != want {
			t.Errorf("%s has %d samples, want %d", name, got, want)
		}
	}
	for line := range strings.Lines(text) {
		if !strings.HasPrefix(line, "# ") && !strings.HasSuffix(line, " 0\n") {
			t.Errorf("expected zero sample, got %q", line)
		}
	}
}

func TestPrometheusREDNormalizeRejectionReason(t *testing.T) {
	for i, tc := range []struct {
		raw  string
		want RejectionReason
	}{
		{" \tCaPaCiTy\r\n", RejectCapacity},
		{"MEMORY-WATERMARK", RejectMemoryWatermark},
		{"memory_watermark", RejectMemoryWatermark},
		{"write guard", RejectWriteGuard},
		{"label_mismatch", RejectLabelMismatch},
		{"taint-Mismatch", RejectTaintMismatch},
		{"conflict_409", RejectConflict409},
		{" Conflict 409 ", RejectConflict409},
		{"CONFLICT", RejectConflict409},
		{"409", RejectConflict409},
		{"other", RejectOther},
		{"", RejectOther},
		{" \t ", RejectOther},
		{"unknown", RejectOther},
		{"write  guard", RejectOther},
		{"409 conflict", RejectOther},
		{"capacity\u00a0", RejectOther},
		{"memory_watermarK", RejectOther},
		{strings.Repeat("x", 4096), RejectOther},
		{"Bearer sk-live-SECRET", RejectOther},
	} {
		if NormalizeRejectionReason(tc.raw) != tc.want {
			t.Errorf("case %d: expected %q", i, tc.want)
		}
	}
}

func TestPrometheusREDRejectionPrivacy(t *testing.T) {
	var m, other REDMetrics
	m.IncRejection("Bearer sk-live-SECRET")
	other.IncRejection("other")
	got := renderRED(t, &m)
	if got != renderRED(t, &other) || strings.Contains(got, "SECRET") {
		t.Fatal("raw reason affected the scrape beyond its fixed label")
	}
	if sampleValue(t, got, `sandbox_admission_rejections_total{reason="other"}`) != "1" {
		t.Fatal("unrecognized rejection not counted as other")
	}
}

func TestPrometheusREDGaugeClamping(t *testing.T) {
	var m REDMetrics
	for i, tc := range []struct {
		ratio, psi         float64
		wantRatio, wantPSI string
	}{
		{0.75, 32.5, "0.75", "32.5"},
		{math.NaN(), math.NaN(), "0.75", "32.5"},
		{-1, -10, "0", "0"},
		{2, 101, "1", "100"},
		{math.Inf(-1), math.Inf(1), "0", "100"},
	} {
		m.SetSharedChunkCacheHitRatio(tc.ratio)
		m.SetPSIMemoryAvg10(tc.psi)
		text := renderRED(t, &m)
		if got := sampleValue(t, text, "sandbox_shared_chunk_cache_hit_ratio"); got != tc.wantRatio {
			t.Errorf("case %d: hit ratio %s, want %s", i, got, tc.wantRatio)
		}
		if got := sampleValue(t, text, "sandbox_psi_memory_some_avg10"); got != tc.wantPSI {
			t.Errorf("case %d: PSI %s, want %s", i, got, tc.wantPSI)
		}
	}
}

func TestPrometheusREDCertExpiry(t *testing.T) {
	const name = "sandbox_tls_cert_expiry_seconds"
	expiry := time.Unix(0, 0)
	now := expiry.Add(-250 * time.Millisecond)
	m := REDMetrics{now: func() time.Time { return now }}
	m.SetCertNotAfter(expiry)
	if got := sampleValue(t, renderRED(t, &m), name); got != "0.25" {
		t.Errorf("remaining seconds %s, want 0.25", got)
	}
	now = now.Add(time.Second)
	if got := sampleValue(t, renderRED(t, &m), name); got != "-0.75" {
		t.Errorf("remaining seconds %s, want -0.75", got)
	}
	m.SetCertNotAfter(time.Time{})
	if strings.Contains(renderRED(t, &m), name) {
		t.Fatal("cleared certificate family was emitted")
	}
}

// TestPrometheusREDCertExpiryYear9999 covers the RFC 5280 date for certificates with no well-defined expiry.
func TestPrometheusREDCertExpiryYear9999(t *testing.T) {
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	m := REDMetrics{now: func() time.Time { return now }}
	m.SetCertNotAfter(time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC))

	const want = "2.51635075199e+11"
	if got := sampleValue(t, renderRED(t, &m), "sandbox_tls_cert_expiry_seconds"); got != want {
		t.Errorf("remaining seconds %s, want %s", got, want)
	}
}

func TestPrometheusREDUnknownOperation(t *testing.T) {
	var m REDMetrics
	before := renderRED(t, &m)
	m.ObserveOperation("CREATE", time.Second, false)
	m.ObserveOperation("unknown", time.Minute, true)
	if renderRED(t, &m) != before {
		t.Fatal("unknown operation changed the scrape")
	}
}

func TestPrometheusREDDeterministic(t *testing.T) {
	var m REDMetrics
	m.ObserveOperation(OpExec, time.Nanosecond, true)
	m.IncRejection("capacity")
	first := renderRED(t, &m)
	if renderRED(t, &m) != first {
		t.Fatal("successive scrapes differ")
	}
	if got := sampleValue(t, first, `sandbox_operation_duration_seconds_sum{operation="exec"}`); got != "1e-09" {
		t.Errorf("sum %s, want 1e-09", got)
	}
}

func TestPrometheusREDConcurrentScrapes(t *testing.T) {
	const workers, rounds = 16, 512
	ops := [...]Operation{OpCreate, OpRestore, OpHibernate, OpDelete, OpExec, OpGatewayProxy}
	durations := [...]time.Duration{time.Millisecond, 250 * time.Millisecond, time.Minute, 61 * time.Second}
	var m REDMetrics
	var wg sync.WaitGroup
	start := make(chan struct{})
	for worker := range workers {
		wg.Go(func() {
			<-start
			for i := range rounds {
				d := durations[(worker+i)%len(durations)]
				for _, op := range ops {
					m.ObserveOperation(op, d, i%2 == 0)
				}
				m.IncRejection("conflict")
				m.AddBalloonPressureBackoffs(1)
				m.AddTieredDemotions(2)
				m.SetBalloonReclaimedBytes(uint64(i))
				m.SetSharedChunkCacheHitRatio(float64(i % 2))
				m.SetPSIMemoryAvg10(float64(i % 100))
			}
		})
	}
	checkScrape := func() string {
		t.Helper()
		text := renderRED(t, &m)
		for _, op := range ops {
			count := sampleValue(t, text, `sandbox_operation_duration_seconds_count{operation="`+string(op)+`"}`)
			inf := sampleValue(t, text, `sandbox_operation_duration_seconds_bucket{operation="`+string(op)+`",le="+Inf"}`)
			if count != inf {
				t.Errorf("%s: count %s differs from +Inf bucket %s", op, count, inf)
			}
		}
		return text
	}
	close(start)
	for range 32 {
		checkScrape()
	}
	wg.Wait()
	final := checkScrape()
	checkTotal := func(series string, want int) {
		t.Helper()
		if got := sampleValue(t, final, series); got != strconv.Itoa(want) {
			t.Errorf("%s: got %s, want %d", series, got, want)
		}
	}
	for _, op := range ops {
		checkTotal(`sandbox_operation_duration_seconds_count{operation="`+string(op)+`"}`, workers*rounds)
		checkTotal(`sandbox_operation_errors_total{operation="`+string(op)+`"}`, workers*rounds/2)
	}
	checkTotal(`sandbox_admission_rejections_total{reason="conflict_409"}`, workers*rounds)
	checkTotal("sandbox_balloon_pressure_backoffs_total", workers*rounds)
	checkTotal("sandbox_tiered_demotions_total", 2*workers*rounds)
}

type failingWriter struct {
	calls int
	size  int
	err   error
}

func (w *failingWriter) Write(p []byte) (int, error) {
	w.calls++
	w.size = len(p)
	return 0, w.err
}

func TestPrometheusREDWriteError(t *testing.T) {
	var m REDMetrics
	wantSize := len(renderRED(t, &m))
	w := failingWriter{err: errors.New("write failed")}
	if err := m.WritePrometheus(&w); err != w.err {
		t.Fatal("writer error was not returned unchanged")
	}
	if w.calls != 1 || w.size != wantSize {
		t.Errorf("got %d writes, last size %d; want one write of %d bytes", w.calls, w.size, wantSize)
	}
}

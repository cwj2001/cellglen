package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestSandboxMetricsOffWithoutOptIn(t *testing.T) {
	a := new(Agent)
	for _, config := range []*observability.SandboxMetricsConfig{nil, {}, {JSONLPath: "/unused/private/samples.jsonl"}} {
		a.cfg.SandboxMetrics = config
		if err := a.startSandboxMetrics(); err != nil || a.sandboxMetrics != nil {
			t.Fatalf("disabled telemetry initialized a sampler or writer: %v, %v", a.sandboxMetrics, err)
		}
	}
	a.cfg.SandboxMetrics = &observability.SandboxMetricsConfig{Enabled: true}
	if err := a.startSandboxMetrics(); err == nil {
		t.Fatal("enabled telemetry without original runtimeCPU authority")
	}
}

func TestSandboxMetricsSweepUsesOnlyOwnedLiveBindings(t *testing.T) {
	source, closeDB := sandboxMetricsTestSource(t)
	defer closeDB()
	for _, row := range []struct{ id, phase, node, inc, payloadID string }{
		{"live-ready-id", "ready", source.node, source.incarnation, "live-ready-id"},
		{"live-paused-id", "paused", source.node, source.incarnation, "live-paused-id"},
		{"empty-id", "ready", source.node, source.incarnation, "empty-id"},
		{"read-failed-id", "ready", source.node, source.incarnation, "read-failed-id"},
		{"no-native-id", "hibernated", source.node, source.incarnation, "no-native-id"},
		{"starting-id", "starting", source.node, source.incarnation, "starting-id"},
		{"foreign-id", "ready", "foreign-node", source.incarnation, "foreign-id"},
		{"old-owner-id", "ready", source.node, "old-incarnation", "old-owner-id"},
		{"aliased-id", "ready", source.node, source.incarnation, "other-payload-id"},
	} {
		insertSandboxMetricsBinding(t, source.journal, row.id, row.phase, row.node, row.inc, row.payloadID)
	}
	var sampled []string
	source.sample = func(_ context.Context, sid, home string) (worker.SandboxCgroupMetrics, bool, error) {
		if home != source.home {
			t.Fatalf("wrong native home scope %q", home)
		}
		sampled = append(sampled, sid)
		switch sid {
		case "empty-id":
			return worker.SandboxCgroupMetrics{}, false, nil
		case "read-failed-id":
			return worker.SandboxCgroupMetrics{}, false, errors.New("private native error detail")
		default:
			return worker.SandboxCgroupMetrics{CPUAccountedUS: 1_500_000}, true, nil
		}
	}
	r := &sandboxMetricsRuntime{metrics: observability.NewSandboxMetrics(source.node, nil)}
	r.sweep(t.Context(), source)
	if !slices.Equal(sampled, []string{"empty-id", "live-paused-id", "live-ready-id", "read-failed-id"}) {
		t.Fatalf("incorrect original run candidates: %v", sampled)
	}
	text := renderNodeSandboxMetrics(t, r)
	for _, line := range []string{
		`cellglen_sandbox_active{template_id="template-a",node_id="node-a"} 2`,
		`cellglen_sandbox_cpu_seconds_total{template_id="template-a",node_id="node-a"} 3`,
		`cellglen_sandbox_metrics_dropped_total 1`,
	} {
		if !strings.Contains(text, "\n"+line+"\n") {
			t.Errorf("missing sample %s", line)
		}
	}
	for _, private := range []string{"live-paused-id", "live-ready-id", "read-failed-id", "private native error detail", "private-token", "private-variable", "private-metadata", source.home} {
		if strings.Contains(text, private) {
			t.Fatalf("scrape revealed private input %q", private)
		}
	}
	if _, err := source.journal.Exec("UPDATE bindings SET phase='removed'"); err != nil {
		t.Fatal(err)
	}
	r.sweep(t.Context(), source)
	if got := renderNodeSandboxMetrics(t, r); !strings.Contains(got, "\n"+`cellglen_sandbox_active{template_id="template-a",node_id="node-a"} 0`+"\n") {
		t.Fatalf("retired runs still counted active: %s", got)
	}
}

func TestSandboxMetricsShutdownJoinsSweepBeforeClosingSink(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires the Linux JSONL sink")
	}
	for _, parentCanceled := range []bool{false, true} {
		name := "cancel-on-close"
		if parentCanceled {
			name = "lifetime-already-canceled"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				source, closeDB := sandboxMetricsTestSource(t)
				defer closeDB()
				insertSandboxMetricsBinding(t, source.journal, "live-id", "ready", source.node, source.incarnation, "live-id")
				dir := t.TempDir()
				if err := os.Chmod(dir, 0700); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(dir, "samples.jsonl")
				sink, err := observability.OpenSandboxMetricsSink(&observability.SandboxMetricsConfig{Enabled: true, JSONLPath: path})
				if err != nil {
					t.Fatal(err)
				}
				defer sink.Close(t.Context())

				started, canceled, unblock := make(chan struct{}), make(chan struct{}), make(chan struct{})
				release := sync.OnceFunc(func() { close(unblock) })
				defer release()
				source.sample = func(ctx context.Context, _, _ string) (worker.SandboxCgroupMetrics, bool, error) {
					close(started)
					<-ctx.Done()
					close(canceled)
					<-unblock
					return worker.SandboxCgroupMetrics{}, true, nil
				}
				life, cancelLife := context.WithCancel(t.Context())
				defer cancelLife()
				ctx, cancel := context.WithCancel(life)
				defer cancel()
				r := &sandboxMetricsRuntime{metrics: observability.NewSandboxMetrics(source.node, sink), sink: sink, cancel: cancel, done: make(chan struct{})}
				go r.run(ctx, source, time.Hour)
				<-started
				if parentCanceled {
					cancelLife()
					<-canceled
				}
				closed := make(chan error, 1)
				go func() { closed <- r.Close(t.Context()) }()
				<-canceled
				synctest.Wait()
				select {
				case err := <-closed:
					t.Fatalf("shutdown returned while the host read was still active: %v", err)
				default:
				}
				if !sink.Emit(observability.SandboxMetricsSample{SandboxID: "queued-before-close", TemplateID: "template-a", NodeID: source.node}) {
					t.Fatal("shutdown stopped sink admission before the sweep exited")
				}
				release()
				if err := <-closed; err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var sample observability.SandboxMetricsSample
				if err := json.Unmarshal(data, &sample); err != nil || sample.SandboxID != "queued-before-close" {
					t.Fatalf("shutdown did not drain the queued record: %q, %v", data, err)
				}
			})
		})
	}
}

func TestSandboxMetricsShutdownBoundsWaitForAHostRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source, closeDB := sandboxMetricsTestSource(t)
		defer closeDB()
		insertSandboxMetricsBinding(t, source.journal, "live-id", "ready", source.node, source.incarnation, "live-id")
		started, unblock := make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(unblock) })
		defer release()
		source.sample = func(context.Context, string, string) (worker.SandboxCgroupMetrics, bool, error) {
			close(started)
			<-unblock
			return worker.SandboxCgroupMetrics{}, true, nil
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		r := &sandboxMetricsRuntime{metrics: observability.NewSandboxMetrics(source.node, nil), cancel: cancel, done: make(chan struct{})}
		go r.run(ctx, source, time.Hour)
		<-started
		deadline, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		if err := r.Close(deadline); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("shutdown with a stuck host read returned %v, want deadline exceeded", err)
		}
		release()
		if err := r.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
}

func sandboxMetricsTestSource(t *testing.T) (sandboxMetricsSource, func()) {
	t.Helper()
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("CREATE TABLE bindings(id TEXT PRIMARY KEY, kind TEXT NOT NULL, phase TEXT NOT NULL, payload BLOB NOT NULL)"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	return sandboxMetricsSource{journal: db, node: "node-a", incarnation: "current", home: "/private/home"}, func() { db.Close() }
}

func insertSandboxMetricsBinding(t *testing.T, db *sql.DB, sid, phase, node, incarnation, payloadID string) {
	t.Helper()
	payload, err := json.Marshal(instanceDTO{ID: payloadID, TemplateID: "template-a", AccessToken: "private-token", Metadata: map[string]string{"name": "private-metadata"}, EnvVars: map[string]string{"SECRET": "private-variable"}, Owner: core.ExecutionOwner{NodeID: node, Incarnation: incarnation, Generation: 1}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO bindings(id,kind,phase,payload) VALUES(?,'instance',?,?)", sid, phase, payload); err != nil {
		t.Fatal(err)
	}
}

func renderNodeSandboxMetrics(t *testing.T, r *sandboxMetricsRuntime) string {
	t.Helper()
	var b bytes.Buffer
	if err := r.WritePrometheus(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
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

func TestSandboxMetricsShutdownDoesNotWaitForAHostRead(t *testing.T) {
	source, closeDB := sandboxMetricsTestSource(t)
	defer closeDB()
	insertSandboxMetricsBinding(t, source.journal, "live-id", "ready", source.node, source.incarnation, "live-id")
	started := make(chan struct{})
	unblock := make(chan struct{})
	defer close(unblock)
	source.sample = func(_ context.Context, _, _ string) (worker.SandboxCgroupMetrics, bool, error) {
		close(started)
		<-unblock
		return worker.SandboxCgroupMetrics{}, true, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := &sandboxMetricsRuntime{metrics: observability.NewSandboxMetrics(source.node, nil), cancel: cancel}
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.run(ctx, source, time.Hour)
	}()
	deadline, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	select {
	case <-started:
	case <-deadline.Done():
		t.Fatal("initial sampler never read the live binding")
	}
	if err := r.Close(deadline); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-deadline.Done():
		t.Fatal("shutdown waited on the host read")
	}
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

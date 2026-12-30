package observability_test

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/egressaudit"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/prometheus/common/expfmt"
	"gopkg.in/yaml.v3"
)

// Validate against the names actually emitted, including generated names and
// histogram suffixes. Source inspection would also match dead code and tests.
func scrapeNames(t *testing.T) map[string]bool {
	t.Helper()
	traces, err := observability.NewOTLPExporter(observability.OTLPConfig{Enabled: true, Endpoint: "http://127.0.0.1:4318"})
	if err != nil {
		t.Fatal(err)
	}
	// An empty exporter must never contact a collector.
	if err := traces.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	var red observability.REDMetrics
	outbox, err := observability.NewDurableOutboxBackend(filepath.Join(t.TempDir(), "outbox"), observability.NewHTTPBatchBackend("http://127.0.0.1:4318", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	events := observability.NewAsyncEventSink(outbox, observability.AsyncSinkOptions{QueueSize: 1, BatchSize: 1})
	if err := events.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	red.SetEventSink(events)
	red.SetCertNotAfter(time.Now().Add(time.Hour))
	metrics := observability.NewSandboxMetrics("node", nil)
	metrics.Observe(observability.SandboxMetricsSample{TemplateID: "base", CPUUsageDeltaUS: 1000000})
	metrics.FinishSweep(true)
	var text bytes.Buffer
	for _, source := range []interface{ WritePrometheus(io.Writer) error }{
		&red, traces, metrics, &datagateway.GatewayMetrics{}, firecracker.HelperStats{}, &server.FailoverMetrics{},
	} {
		if err := source.WritePrometheus(&text); err != nil {
			t.Fatal(err)
		}
	}
	text.WriteString(egressaudit.RenderMetrics(egressaudit.Counters{}))
	if err := nodeagent.WriteSQLiteMetrics(&text, t.TempDir(), t.TempDir(), false); err != nil {
		t.Fatal(err)
	}
	var parser expfmt.TextParser
	if _, err := parser.TextToMetricFamilies(bytes.NewReader(text.Bytes())); err != nil {
		t.Fatalf("invalid Prometheus exposition: %v", err)
	}
	names := make(map[string]bool)
	for line := range strings.SplitSeq(text.String(), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(line, "sandbox_id=") {
			t.Errorf("per-sandbox label in %s", line)
		}
		names[line[:strings.IndexAny(line, "{ ")]] = true
	}
	return names
}

func TestObservabilityDeployment(t *testing.T) {
	root := filepath.Join("..", "..", "deploy", "observability")
	names := scrapeNames(t)
	metric := regexp.MustCompile(`\b(?:cellglen|sandbox)_[a-zA-Z0-9_]+\b`)
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range metric.FindAllString(string(data), -1) {
			if !names[name] {
				t.Errorf("%s references unexported metric %s", path, name)
			}
		}
		return data
	}
	files, err := filepath.Glob(filepath.Join(root, "grafana", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"cellglen-cluster-overview.json": true, "cellglen-node-runtime.json": true, "cellglen-security-egress.json": true}
	uids := make(map[string]bool)
	for _, path := range files {
		delete(want, filepath.Base(path))
		var dashboard struct {
			Title, UID string
			Panels     []struct {
				Title   string
				Targets []struct{ Expr string }
			}
		}
		if err := json.Unmarshal(read(path), &dashboard); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if dashboard.UID == "" || uids[dashboard.UID] || dashboard.Title == "" || len(dashboard.Panels) == 0 {
			t.Errorf("%s is not an importable dashboard", path)
		}
		uids[dashboard.UID] = true
		for _, panel := range dashboard.Panels {
			if len(panel.Targets) == 0 {
				t.Errorf("%s: missing queries for %s", path, panel.Title)
			}
			for _, target := range panel.Targets {
				if !metric.MatchString(target.Expr) {
					t.Errorf("%s: no CellGlen samples in %s", path, panel.Title)
				}
			}
		}
	}
	if len(want) != 0 {
		t.Errorf("missing dashboards: %v", want)
	}
	var rules struct {
		Groups []struct {
			Name  string
			Rules []struct {
				Alert, Expr, For    string
				Labels, Annotations map[string]string
			}
		}
	}
	d := yaml.NewDecoder(bytes.NewReader(read(filepath.Join(root, "prometheus-alerts.yml"))))
	d.KnownFields(true)
	if err := d.Decode(&rules); err != nil {
		t.Fatal(err)
	}
	if d.Decode(new(any)) != io.EOF || len(rules.Groups) == 0 {
		t.Fatal("expected one nonempty rule file")
	}
	for _, group := range rules.Groups {
		if group.Name == "" || len(group.Rules) == 0 {
			t.Fatal("missing rule group name or rules")
		}
		for _, rule := range group.Rules {
			if rule.Alert == "" || !metric.MatchString(rule.Expr) || rule.Labels["severity"] == "" || rule.Annotations["summary"] == "" {
				t.Errorf("incomplete alert in %s: %s", group.Name, rule.Alert)
			}
			if rule.For != "" {
				if _, err := time.ParseDuration(rule.For); err != nil {
					t.Errorf("%s: %v", rule.Alert, err)
				}
			}
		}
	}
}

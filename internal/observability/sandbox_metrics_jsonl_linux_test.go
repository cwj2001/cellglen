//go:build linux

package observability

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sandboxMetricsTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestSandboxMetricsJSONLRetentionAndPrivateOutput(t *testing.T) {
	dir := sandboxMetricsTestDir(t)
	path := filepath.Join(dir, "samples.jsonl")
	sink, err := OpenSandboxMetricsSink(&SandboxMetricsConfig{Enabled: true, JSONLPath: path, MaxBytes: 320, MaxBackups: 2})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	defer sink.Close(ctx)
	m := NewSandboxMetrics("node-id", sink)
	for i := range 7 {
		m.Observe(SandboxMetricsSample{
			Time: time.Unix(1, 0).UTC(), SandboxID: fmt.Sprintf("private-sid-%d-%s", i, strings.Repeat("x", 60)),
			TemplateID: "template", CPUUsageUS: 100, CPUUsageDeltaUS: 100, IO: &SandboxMetricsIO{ReadBytes: 4},
		})
	}
	if err := sink.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if d := sink.DroppedCount(); d != 0 {
		t.Fatalf("lost %d fitting samples", d)
	}
	for i, name := range []string{path, path + ".1", path + ".2"} {
		st, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0600 || st.Size() > 320 {
			t.Fatalf("retained file mode or cap: %v %d", st.Mode(), st.Size())
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		scan := bufio.NewScanner(strings.NewReader(string(data)))
		if !scan.Scan() {
			t.Fatal("expected one sample per retained file")
		}
		var sample SandboxMetricsSample
		if err := json.Unmarshal(scan.Bytes(), &sample); err != nil {
			t.Fatalf("rotation split or corrupted a line: %v", err)
		}
		if !strings.HasPrefix(sample.SandboxID, fmt.Sprintf("private-sid-%d-", 6-i)) || sample.TemplateID != "template" || sample.NodeID != "node-id" || sample.IO == nil || sample.IO.ReadBytes != 4 || sample.CPUIntervalUsageUS != nil {
			t.Fatalf("unexpected retained sample %+v", sample)
		}
		if scan.Scan() || scan.Err() != nil {
			t.Fatal("expected exactly one intact JSONL line per retained file")
		}
	}
	if _, err := os.Stat(path + ".3"); !os.IsNotExist(err) {
		t.Fatalf("rotation exceeded retention: %v", err)
	}
}

func TestSandboxMetricsJSONLReloadSharesRotationCustody(t *testing.T) {
	path := filepath.Join(sandboxMetricsTestDir(t), "samples.jsonl")
	c := &SandboxMetricsConfig{Enabled: true, JSONLPath: path, MaxBytes: 256, MaxBackups: 2}
	first, err := OpenSandboxMetricsSink(c)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	defer first.Close(ctx)

	rejected := *c
	rejected.MaxBytes = 32
	discard, _, abort, err := first.PrepareJSONLReload(&rejected)
	if err != nil {
		t.Fatal(err)
	}
	abort()
	if err := discard.Close(ctx); err != nil {
		t.Fatal(err)
	}
	first.Emit(SandboxMetricsSample{SandboxID: "accepted-before-reload", TemplateID: "template"})

	replacement := *c
	replacement.MaxBytes = 512
	next, commit, _, err := first.PrepareJSONLReload(&replacement)
	if err != nil {
		t.Fatal(err)
	}
	commit()
	defer next.Close(ctx)
	if err := first.Close(ctx); err != nil || first.DroppedCount() != 0 {
		t.Fatalf("old queue lost an accepted sample: %v, drops=%d", err, first.DroppedCount())
	}
	largeID := strings.Repeat("x", 240)
	next.Emit(SandboxMetricsSample{SandboxID: largeID, TemplateID: "template"})
	if err := next.Close(ctx); err != nil || next.DroppedCount() != 0 {
		t.Fatalf("replacement did not take new retention settings: %v, drops=%d", err, next.DroppedCount())
	}
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), largeID) {
		t.Fatalf("replacement did not write the pinned destination: %q, %v", data, err)
	}
	reopened, err := OpenSandboxMetricsSink(&replacement)
	if err != nil {
		t.Fatalf("closing both queues did not release directory custody: %v", err)
	}
	if err := reopened.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestSandboxMetricsJSONLOversizedLineIsDroppedWithoutWriting(t *testing.T) {
	path := filepath.Join(sandboxMetricsTestDir(t), "samples.jsonl")
	sink, err := OpenSandboxMetricsSink(&SandboxMetricsConfig{Enabled: true, JSONLPath: path, MaxBytes: 32})
	if err != nil {
		t.Fatal(err)
	}
	m := NewSandboxMetrics("node", sink)
	m.Observe(SandboxMetricsSample{SandboxID: "private-id", TemplateID: "template"})
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := sink.Close(ctx); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Size() != 0 {
		t.Fatalf("oversized line bypassed an empty-file cap: %v, %v", st, err)
	}
	if got := sampleValue(t, renderSandboxMetrics(t, m), "cellglen_sandbox_metrics_dropped_total"); got != "1" {
		t.Fatalf("oversized line not reflected in drops: %s", got)
	}
}

func TestSandboxMetricsJSONLDoesNotLoseFittingRecordsAroundOneOversizedRecord(t *testing.T) {
	path := filepath.Join(sandboxMetricsTestDir(t), "samples.jsonl")
	sink, err := OpenSandboxMetricsSink(&SandboxMetricsConfig{Enabled: true, JSONLPath: path, MaxBytes: 200})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	defer sink.Close(ctx)
	for _, id := range []string{"first-record", strings.Repeat("s", 240), "last-record"} {
		if !sink.Emit(SandboxMetricsSample{SandboxID: id, TemplateID: "template", NodeID: "node"}) {
			t.Fatal("queue rejected sample before line size validation")
		}
	}
	if err := sink.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if got := sink.DroppedCount(); got != 1 {
		t.Fatalf("oversized line dropped %d records, want exactly one", got)
	}
	for filename, id := range map[string]string{path: "last-record", path + ".1": "first-record"} {
		data, err := os.ReadFile(filename)
		if err != nil {
			t.Fatal(err)
		}
		var sample SandboxMetricsSample
		if err := json.Unmarshal(data, &sample); err != nil || sample.SandboxID != id {
			t.Fatalf("lost fitting record %q: %+v %v", id, sample, err)
		}
	}
}

func TestSandboxMetricsJSONLRejectsUnsafeEntries(t *testing.T) {
	for _, kind := range []string{"parent alias", "ancestor alias", "active symlink", "backup symlink", "hard link", "oversized active", "oversized backup", "extra backup", "public directory", "shared directory"} {
		t.Run(kind, func(t *testing.T) {
			dir := sandboxMetricsTestDir(t)
			private := filepath.Join(dir, "private")
			if err := os.Mkdir(private, 0700); err != nil {
				t.Fatal(err)
			}
			victim := filepath.Join(dir, "victim")
			const untouched = "do not write here"
			if err := os.WriteFile(victim, []byte(untouched), 0600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(private, "samples.jsonl")
			var err error
			switch kind {
			case "parent alias":
				alias := filepath.Join(dir, "alias")
				err = os.Symlink(private, alias)
				path = filepath.Join(alias, "samples.jsonl")
			case "ancestor alias":
				alias := filepath.Join(dir, "alias")
				err = os.Symlink(dir, alias)
				path = filepath.Join(alias, "private", "samples.jsonl")
			case "active symlink":
				err = os.Symlink(victim, path)
			case "backup symlink":
				err = os.Symlink(victim, path+".1")
			case "hard link":
				err = os.Link(victim, path)
			case "oversized active":
				err = os.WriteFile(path, make([]byte, 257), 0600)
			case "oversized backup":
				err = os.WriteFile(path+".2", make([]byte, 257), 0600)
			case "extra backup":
				err = os.WriteFile(path+".3", nil, 0600)
			case "public directory":
				err = os.Chmod(private, 0755)
			case "shared directory":
				err = os.WriteFile(filepath.Join(private, "other.jsonl"), nil, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			sink, err := OpenSandboxMetricsSink(&SandboxMetricsConfig{Enabled: true, JSONLPath: path, MaxBytes: 256, MaxBackups: 2})
			if err == nil {
				sink.Close(t.Context())
				t.Fatal("opened insecure or over-budget output")
			}
			data, err := os.ReadFile(victim)
			if err != nil || string(data) != untouched {
				t.Fatalf("unrelated file modified: %q, %v", data, err)
			}
		})
	}
}

func TestSandboxMetricsJSONLChecksAncestorPermissions(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode os.FileMode
		want bool
	}{
		{"group writable", 0770, false},
		{"world writable", 0777, false},
		{"sticky shared", 0777 | os.ModeSticky, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ancestor := sandboxMetricsTestDir(t)
			private := filepath.Join(ancestor, "private")
			if err := os.Mkdir(private, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(ancestor, tc.mode); err != nil {
				t.Fatal(err)
			}
			b, err := openSandboxMetricsJSONL(filepath.Join(private, "samples.jsonl"), 256, 1)
			if err != nil {
				if tc.want {
					t.Fatalf("safe sticky ancestor rejected: %v", err)
				}
				return
			}
			defer b.close()
			if !tc.want {
				t.Fatal("opened output below a writable non-sticky ancestor")
			}
		})
	}
}

func TestSandboxMetricsJSONLRecoversAfterFailedRotationReopen(t *testing.T) {
	path := filepath.Join(sandboxMetricsTestDir(t), "samples.jsonl")
	b, err := openSandboxMetricsJSONL(path, 256, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	sample := []SandboxMetricsSample{{SandboxID: "before-rotation", TemplateID: "template", NodeID: "node"}}
	if err := b.write(t.Context(), sample); err != nil {
		t.Fatal(err)
	}
	// Model a completed rename whose exclusive reopen fails because the active
	// name has been occupied. Do not race a real rotate against a filesystem change.
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := b.file.Close(); err != nil {
		t.Fatal(err)
	}
	b.file = nil
	if err := os.Symlink(path+".1", path); err != nil {
		t.Fatal(err)
	}
	if err := b.open(true); err == nil {
		t.Fatal("reopened an untrusted name after rotation")
	}
	sample[0].SandboxID = "after-rotation"
	if err := b.write(t.Context(), sample); err == nil {
		t.Fatal("retry wrote through an untrusted active name")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := b.write(t.Context(), sample); err != nil {
		t.Fatalf("write did not recover after the obstruction was removed: %v", err)
	}
	for name, id := range map[string]string{path: "after-rotation", path + ".1": "before-rotation"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var got SandboxMetricsSample
		if err := json.Unmarshal(data, &got); err != nil || got.SandboxID != id {
			t.Fatalf("expected one intact record %q, got %q: %v", id, data, err)
		}
	}
	if err := b.close(); err != nil {
		t.Fatal(err)
	}
	if err := b.write(t.Context(), sample); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("write after close returned %v, want os.ErrClosed", err)
	}
}

func TestSandboxMetricsJSONLRejectsSymlinkIntroducedBeforeRotation(t *testing.T) {
	dir := sandboxMetricsTestDir(t)
	path := filepath.Join(dir, "samples.jsonl")
	b, err := openSandboxMetricsJSONL(path, 180, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	sample := []SandboxMetricsSample{{Time: time.Unix(1, 0).UTC(), SandboxID: strings.Repeat("s", 32), TemplateID: "template", NodeID: "node"}}
	if err := b.write(t.Context(), sample); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(dir, "secret")
	if err := os.WriteFile(victim, []byte("unrelated"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := b.write(t.Context(), sample); err == nil {
		t.Fatal("rotated through an untrusted backup name")
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
		t.Fatalf("unsafe rotation changed active JSONL: %q %v", after, err)
	}
	if target, err := os.Readlink(path + ".1"); err != nil || target != victim {
		t.Fatalf("unsafe rotation replaced the backup alias: %q %v", target, err)
	}
}

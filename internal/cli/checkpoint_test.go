package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/nodeagent/checkpointtest"
)

func runCheckpointCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, diag bytes.Buffer
	exit := Run(t.Context(), args, nil, &out, &diag)
	return exit, out.String(), diag.String()
}

func checkpointGCTestReport(t *testing.T, args ...string) checkpointstore.GCReport {
	t.Helper()
	exit, out, diag := runCheckpointCLI(t, args...)
	var result struct {
		SchemaVersion int                      `json:"schemaVersion"`
		Command       string                   `json:"command"`
		Status        string                   `json:"status"`
		Data          checkpointstore.GCReport `json:"data"`
	}
	if exit != 0 || json.Unmarshal([]byte(out), &result) != nil || result.SchemaVersion != 1 || result.Command != "checkpoint gc" || result.Status != "succeeded" {
		t.Fatalf("GC: exit=%d output=%q diagnostics=%q", exit, out, diag)
	}
	return result.Data
}

func writeCheckpointCLIConfig(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "checkpoint.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckpointGCDryRunAndSweep(t *testing.T) {
	s3 := checkpointtest.New(t)
	store, err := checkpointstore.Open(s3.Config)
	if err != nil {
		t.Fatal(err)
	}
	checkpointtest.Publish(t, store, "live", []byte("still in use"), nil)
	expired := checkpointtest.Publish(t, store, "expired", []byte("old snapshot"), nil)
	desc, err := store.Inspect(t.Context(), expired)
	if err != nil {
		t.Fatal(err)
	}
	tombstone, err := json.Marshal(checkpointstore.Tombstone{
		Version: 1, ID: expired.ID, ManifestSHA256: expired.ManifestSHA256,
		DeletedAt: time.Date(2006, 1, 2, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	prefix := s3.Config.Prefix + "/v1/"
	archiveKey := prefix + "archives/" + desc.ArchiveSHA256
	manifestKey := prefix + "manifests/" + expired.ID
	tombstoneKey := prefix + "tombstones/" + expired.ID + ".json"
	specKey := prefix + "specs/" + strings.Repeat("a", 64)
	orphanSpec := []byte("unused")
	s3.Mu.Lock()
	s3.Objects[tombstoneKey] = tombstone
	s3.Objects[specKey] = orphanSpec
	s3.Objects["other-prefix/v1/archives/"+strings.Repeat("b", 64)] = []byte("outside this checkpoint store")
	before := maps.Clone(s3.Objects)
	s3.Mu.Unlock()
	cfg := writeCheckpointCLIConfig(t, map[string]any{"controllerIdentity": "controller", "checkpointStore": s3.Config})
	wantBytes := desc.ArchiveBytes + int64(len(orphanSpec))

	dry := checkpointGCTestReport(t, "checkpoint", "gc", "--config", cfg, "--dry-run", "--grace", "1s", "-o", "json")
	if !dry.DryRun || dry.GracePeriod != time.Second || dry.LiveManifests != 1 || dry.ExpiredManifests != 1 ||
		dry.ReclaimableArchives != 1 || dry.ReclaimableSpecs != 1 || dry.ReclaimableBytes != wantBytes ||
		dry.DeletedManifests != 0 || dry.DeletedTombstones != 0 || dry.DeletedArchives != 0 || dry.DeletedSpecs != 0 || dry.ReclaimedBytes != 0 {
		t.Fatalf("unexpected dry-run report: %+v; want %d reclaimable bytes", dry, wantBytes)
	}
	exit, out, diag := runCheckpointCLI(t, "checkpoint", "gc", "--config", cfg, "--dry-run", "--grace", "24h", "-o", "table")
	flat := strings.Join(strings.Fields(out), " ")
	if exit != 0 || !strings.Contains(flat, "Dry run true Grace period 24h0m0s") || !strings.Contains(flat, fmt.Sprintf("Reclaimable bytes %d Reclaimed bytes 0", wantBytes)) {
		t.Fatalf("table GC: exit=%d output=%q diagnostics=%q", exit, out, diag)
	}
	s3.Mu.Lock()
	unchanged := maps.EqualFunc(before, s3.Objects, bytes.Equal)
	s3.Mu.Unlock()
	if !unchanged {
		t.Fatal("dry run modified checkpoint objects")
	}

	live := checkpointGCTestReport(t, "checkpoint", "gc", "--config", cfg, "--grace", "2h", "--output", "json")
	if live.DryRun || live.GracePeriod != 2*time.Hour || live.DeletedManifests != 1 || live.DeletedTombstones != 1 || live.DeletedArchives != 1 || live.DeletedSpecs != 1 || live.ReclaimedBytes != wantBytes {
		t.Fatalf("unexpected sweep report: %+v; want %d reclaimed bytes", live, wantBytes)
	}
	for _, key := range []string{archiveKey, manifestKey, tombstoneKey, specKey} {
		if _, ok := before[key]; !ok {
			t.Fatalf("fixture never contained %s", key)
		}
		delete(before, key)
	}
	s3.Mu.Lock()
	defer s3.Mu.Unlock()
	leaseKey := prefix + "gc/lease.json"
	var lease struct{ ExpiresAt time.Time }
	if data, ok := s3.Objects[leaseKey]; !ok || json.Unmarshal(data, &lease) != nil || lease.ExpiresAt.IsZero() || lease.ExpiresAt.After(time.Now()) {
		t.Fatal("GC did not leave an expired lease")
	}
	delete(s3.Objects, leaseKey)
	shards := []string{desc.ArchiveSHA256[62:]}
	if shards[0] != "aa" {
		shards = append(shards, "aa")
	}
	for _, shard := range shards {
		shardKey := prefix + "gc/range-" + shard + ".json"
		var shardLease struct{ ExpiresAt time.Time }
		data, ok := s3.Objects[shardKey]
		if !ok || json.Unmarshal(data, &shardLease) != nil || shardLease.ExpiresAt.IsZero() || shardLease.ExpiresAt.After(time.Now()) {
			t.Fatalf("GC did not leave an expired shard lease for %s", shardKey)
		}
		delete(s3.Objects, shardKey)
	}
	retained := maps.EqualFunc(before, s3.Objects, bytes.Equal)
	if !retained {
		t.Fatal("GC did not remove exactly the expired checkpoint and reclaimable data")
	}
}

func TestCheckpointGCStandaloneConfigAndFlags(t *testing.T) {
	s3 := checkpointtest.New(t)
	t.Setenv("CELLGLEN_CONFIG", "/must-not-load-cli-profile.json")
	s3.Mu.Lock()
	s3.Objects[s3.Config.Prefix+"/v1/archives/"+strings.Repeat("a", 64)] = []byte("orphan")
	s3.Mu.Unlock()

	cfg := s3.Config
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"explicit flags", []string{
			"--endpoint", cfg.Endpoint, "--bucket", cfg.Bucket, "--region", cfg.Region,
			"--credentials-file", cfg.CredentialsFile, "--ca-file", cfg.CAFile, "--prefix", cfg.Prefix,
		}},
		{"direct config and override", []string{"--config", writeCheckpointCLIConfig(t, map[string]any{
			"endpoint": cfg.Endpoint, "bucket": cfg.Bucket, "region": cfg.Region, "credentialsFile": cfg.CredentialsFile,
			"caFile": cfg.CAFile, "prefix": "wrong-prefix",
		}), "--prefix", cfg.Prefix}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := checkpointGCTestReport(t, append([]string{"checkpoint", "gc", "--dry-run", "--output=json", "-o", "json"}, tc.args...)...)
			if !report.DryRun || report.GracePeriod != 24*time.Hour || report.ReclaimableArchives != 1 || report.ReclaimableBytes != 6 {
				t.Fatalf("unexpected report: %+v", report)
			}
		})
	}
}

func TestCheckpointUnpinThroughController(t *testing.T) {
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			SandboxID, NodeID string
			Force             bool
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/checkpoints/pinned/unpin" ||
			r.Header.Get("X-API-KEY") != "ops-management-secret" || json.NewDecoder(r.Body).Decode(&req) != nil ||
			req.SandboxID != "box" || req.NodeID != "node-a" || req.Force {
			t.Errorf("unexpected unpin request: %s %s %+v", r.Method, r.URL, req)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		io.WriteString(w, `{"checkpointID":"pinned","sandboxID":"box","nodeID":"node-a","unpinned":true}`)
	})
	exit, env, diag := h.runJSON("checkpoint", "unpin", "pinned", "--sandbox", "box", "--node", "node-a")
	if exit != 0 || env["command"] != "checkpoint unpin" || env["httpStatus"] != float64(http.StatusOK) ||
		env["data"].(map[string]any)["unpinned"] != true {
		t.Fatalf("unpin: exit=%d env=%v diagnostics=%s", exit, env, diag)
	}
}

func TestCheckpointUnpinDirectS3RequiresForceAndMatchingNode(t *testing.T) {
	s3 := checkpointtest.New(t)
	store, err := checkpointstore.Open(s3.Config)
	if err != nil {
		t.Fatal(err)
	}
	r := checkpointtest.Publish(t, store, "pinned", []byte("checkpoint"), nil)
	put := func() {
		t.Helper()
		pin := checkpointstore.Pin{
			Version: 1, CheckpointID: r.ID, ManifestSHA256: r.ManifestSHA256,
			SandboxID: "box", NodeID: "node-a", PinnedAt: time.Now().UTC(),
		}
		if err := store.PutPin(t.Context(), pin); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want bool) {
		t.Helper()
		if exists, err := store.HasPin(t.Context(), r.ID, "box"); err != nil || exists != want {
			t.Fatalf("pin exists = %t, want %t (%v)", exists, want, err)
		}
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"checkpointStore config", []string{"--config", writeCheckpointCLIConfig(t, map[string]any{"checkpointStore": s3.Config})}},
		{"explicit S3 flags", []string{
			"--direct-s3", "--endpoint", s3.Config.Endpoint, "--bucket", s3.Config.Bucket, "--region", s3.Config.Region,
			"--credentials-file", s3.Config.CredentialsFile, "--ca-file", s3.Config.CAFile, "--prefix", s3.Config.Prefix,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			put()
			run := func(extra ...string) (int, string, string) {
				t.Helper()
				return runCheckpointCLI(t, append(append([]string{"checkpoint", "unpin", r.ID, "--sandbox", "box", "-o", "json"}, tc.args...), extra...)...)
			}
			if exit, _, diag := run(); exit != 2 || !strings.Contains(diag, "requires --force") {
				t.Fatalf("direct unpin without force: exit=%d diagnostics=%s", exit, diag)
			}
			check(true)
			if exit, _, diag := run("--force", "--node", "wrong"); exit != 5 || !strings.Contains(diag, "pin_owner_mismatch") {
				t.Fatalf("direct unpin of another node: exit=%d diagnostics=%s", exit, diag)
			}
			check(true)
			exit, out, diag := run("--force", "--node", "node-a")
			var result struct {
				Command string
				Data    struct {
					CheckpointID, SandboxID, NodeID string
					Unpinned                        bool
				}
			}
			if exit != 0 || json.Unmarshal([]byte(out), &result) != nil || result.Command != "checkpoint unpin" ||
				!result.Data.Unpinned || result.Data.CheckpointID != r.ID || result.Data.SandboxID != "box" || result.Data.NodeID != "node-a" {
				t.Fatalf("direct unpin: exit=%d out=%s diagnostics=%s", exit, out, diag)
			}
			check(false)
		})
	}
}

func TestCheckpointGCLeaseConflict(t *testing.T) {
	s3 := checkpointtest.New(t)
	lease := fmt.Appendf(nil, `{"holder":"other-runner","expiresAt":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	key := s3.Config.Prefix + "/v1/gc/lease.json"
	s3.Mu.Lock()
	s3.Objects[key] = lease
	s3.Mu.Unlock()
	cfg := writeCheckpointCLIConfig(t, s3.Config)
	exit, out, diag := runCheckpointCLI(t, "checkpoint", "gc", "--config", cfg, "-o", "json")
	var result envelope
	if exit != 4 || json.Unmarshal([]byte(out), &result) != nil || result.Status != "failed" || result.Error == nil || result.Error.Code != "gc_lease_held" || !strings.Contains(diag, "lease") {
		t.Fatalf("lease conflict: exit=%d output=%q diagnostics=%q", exit, out, diag)
	}
	s3.Mu.Lock()
	preserved := bytes.Equal(s3.Objects[key], lease)
	s3.Mu.Unlock()
	if !preserved {
		t.Fatal("GC clobbered another runner's lease")
	}
}

func TestCheckpointCLIValidatesArgumentsBeforeConfig(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	invalid := filepath.Join(t.TempDir(), "invalid.json")
	if err := os.WriteFile(invalid, []byte(`{"checkpointStore":`), 0600); err != nil {
		t.Fatal(err)
	}
	oversize := filepath.Join(t.TempDir(), "oversize.json")
	if err := os.WriteFile(oversize, bytes.Repeat([]byte(" "), 1<<20+1), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		hint string
	}{
		{"missing configuration", []string{"gc"}, "supply --config FILE"},
		{"invalid grace", []string{"gc", "--config", missing, "--grace", "long"}, "grace"},
		{"zero grace", []string{"gc", "--config", missing, "--grace", "0s"}, "positive duration"},
		{"unsafe sweep grace", []string{"gc", "--config", missing, "--grace", "7199999999999ns"}, "--grace must be at least 2h"},
		{"invalid output alias", []string{"gc", "--config", missing, "--output", "yaml"}, "--output must be table or json"},
		{"empty output alias", []string{"gc", "--config", missing, "--output="}, "--output must be table or json"},
		{"conflicting output", []string{"gc", "--config", missing, "--output", "json", "-o", "table"}, "conflicts with -o"},
		{"invalid output mode", []string{"gc", "--config", missing, "-o", "raw"}, "only table or json"},
		{"invalid archive size", []string{"gc", "--config", missing, "--max-archive-bytes", "0"}, "--max-archive-bytes must be positive"},
		{"invalid S3 override", []string{"gc", "--config", missing, "--endpoint", "https://example.invalid/not-host-only"}, "invalid S3 flags"},
		{"missing checkpoint store", []string{"gc", "--config", writeCheckpointCLIConfig(t, map[string]string{"controllerIdentity": "controller"})}, "checkpointStore object"},
		{"invalid JSON", []string{"gc", "--config", invalid}, "checkpointStore object"},
		{"oversize config", []string{"gc", "--config", oversize}, "size limit"},
		{"low limit", []string{"list", "--config", missing, "--limit", "0"}, "between 1 and 200"},
		{"high limit", []string{"list", "--config", missing, "--limit", "201"}, "between 1 and 200"},
		{"empty cursor", []string{"list", "--config", missing, "--cursor="}, "--cursor must be a checkpoint ID"},
		{"empty alias", []string{"list", "--config", missing, "--next-token="}, "--next-token must be a checkpoint ID"},
		{"invalid cursor", []string{"list", "--config", missing, "--cursor", "_bad.id"}, "--cursor must be a checkpoint ID"},
		{"long cursor", []string{"list", "--config", missing, "--cursor", strings.Repeat("a", 129)}, "--cursor must be a checkpoint ID"},
		{"conflicting cursors", []string{"list", "--config", missing, "--cursor", "a", "--next-token", "b"}, "conflicts with --cursor"},
		{"invalid delete ID", []string{"delete", "bad.id", "--config", missing}, "CHECKPOINT_ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exit, out, diag := runCheckpointCLI(t, append([]string{"checkpoint"}, tc.args...)...)
			if exit != 2 || !strings.Contains(diag, tc.hint) {
				t.Fatalf("exit=%d output=%q diagnostics=%q; want exit 2 and hint %q", exit, out, diag, tc.hint)
			}
		})
	}
}

func TestCheckpointCLIListAndDelete(t *testing.T) {
	var unsupported atomic.Bool
	var listRequests atomic.Int32
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "ops-management-secret" {
			t.Error("missing management API key")
		}
		if unsupported.Load() {
			w.WriteHeader(http.StatusNotImplemented)
			io.WriteString(w, `{"code":501,"message":"shared checkpoints are not configured"}`)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/checkpoints":
			n := listRequests.Add(1)
			if n == 1 && r.URL.RawQuery != "cursor=ckpt_1-a&limit=1" || n == 2 && r.URL.RawQuery != "" {
				t.Errorf("unexpected list query on request %d: %q", n, r.URL.RawQuery)
			}
			io.WriteString(w, `{"items":[{"id":"ckpt_2","version":2,"archiveBytes":10,"totalBytes":90,"createdAt":"2026-01-02T00:00:00Z","parentCheckpointID":"ckpt_1-a","pinnedCount":1,"pinned":true}],"nextCursor":"ckpt_2"}`)
		case r.Method == http.MethodDelete:
			body, err := io.ReadAll(r.Body)
			if err != nil || len(body) != 0 {
				t.Errorf("DELETE sent a body: %s (%v)", body, err)
			}
			switch r.URL.Path {
			case "/v1/checkpoints/ckpt_1-a":
				io.WriteString(w, `{"id":"ckpt_1-a","state":"tombstoned","deletedAt":"2026-01-02T00:00:00Z","manifestSHA256":"`+strings.Repeat("a", 64)+`"}`)
			case "/v1/checkpoints/ckpt_2":
				w.WriteHeader(http.StatusConflict)
				io.WriteString(w, `{"code":409,"message":"checkpoint is pinned by active remote-hibernated sandbox"}`)
			case "/v1/checkpoints/mismatch":
				io.WriteString(w, `{"id":"wrong","state":"tombstoned"}`)
			default:
				w.WriteHeader(http.StatusNotFound)
				io.WriteString(w, `{"code":404,"message":"checkpoint not found"}`)
			}
		default:
			t.Errorf("unexpected route %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	})

	exit, list, _ := h.runJSON("checkpoint", "list", "--limit", "1", "--next-token", "ckpt_1-a")
	data, ok := list["data"].(map[string]any)
	if exit != 0 || list["command"] != "checkpoint list" || !ok || data["nextCursor"] != "ckpt_2" {
		t.Fatalf("list: exit=%d response=%v", exit, list)
	}
	items, ok := data["items"].([]any)
	if !ok || len(items) != 1 {
		t.Fatalf("list items: %v", data["items"])
	}
	item, ok := items[0].(map[string]any)
	if !ok || item["pinned"] != true || item["parentCheckpointID"] != "ckpt_1-a" {
		t.Fatalf("list item: %v", items[0])
	}
	exit, out, diag := runCheckpointCLI(t, "checkpoint", "list", "--config", h.config)
	if exit != 0 || !strings.Contains(out, "PINNED COUNT") || !strings.Contains(out, "ckpt_2") || !strings.Contains(out, "Next cursor: ckpt_2") {
		t.Fatalf("table list: exit=%d output=%q diagnostics=%q", exit, out, diag)
	}

	exit, deleted, _ := h.runJSON("checkpoint", "delete", "ckpt_1-a")
	data, ok = deleted["data"].(map[string]any)
	if exit != 0 || deleted["status"] != "succeeded" || !ok || data["id"] != "ckpt_1-a" || data["state"] != "tombstoned" || deleted["receipt"] == nil {
		t.Fatalf("delete: exit=%d response=%v", exit, deleted)
	}
	exit, _, diag = runCheckpointCLI(t, "checkpoint", "delete", "ckpt_2", "--config", h.config)
	if exit != 5 || !strings.Contains(diag, "pinned by an active remote-hibernated sandbox") {
		t.Fatalf("pinned delete: exit=%d diagnostics=%q", exit, diag)
	}
	exit, gone, _ := h.runJSON("checkpoint", "delete", "missing")
	if exit != 4 || gone["httpStatus"] != float64(404) {
		t.Fatalf("missing delete: exit=%d response=%v", exit, gone)
	}
	exit, mismatch, _ := h.runJSON("checkpoint", "delete", "mismatch")
	if exit != 6 || mismatch["status"] != "unknown" {
		t.Fatalf("mismatched delete: exit=%d response=%v", exit, mismatch)
	}
	unsupported.Store(true)
	for _, args := range [][]string{{"checkpoint", "list"}, {"checkpoint", "delete", "ckpt_1-a"}} {
		exit, result, _ := h.runJSON(args...)
		failure, ok := result["error"].(map[string]any)
		if exit != 7 || !ok || failure["code"] != "checkpoint_unsupported" {
			t.Fatalf("unsupported %v: exit=%d response=%v", args, exit, result)
		}
	}
}

func TestCheckpointCLIRestoreReplayManifestVersion(t *testing.T) {
	var requests atomic.Int32
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/checkpoints/ckpt-v2/restore" {
			t.Errorf("unexpected restore request: %s %s", r.Method, r.URL)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read restore body: %v", err)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write(body)
	})
	for _, version := range []int{0, 1, 2, -1, 3} {
		path := filepath.Join(h.dir, fmt.Sprintf("restore-%d.json", version))
		body := fmt.Sprintf(`{"version":1,"manifestVersion":%d,"state":"unknown","checkpointID":"ckpt-v2","manifestSHA256":%q,"nodeID":"node","operationID":"exact-replay","sandboxID":"sbx-replay"}`, version, strings.Repeat("a", 64))
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		exit, result, _ := h.runJSON("checkpoint", "restore", "ckpt-v2", "--request-file", path)
		if version < 0 || version > 2 {
			if exit != 2 {
				t.Fatalf("invalid manifestVersion %d: exit=%d response=%v", version, exit, result)
			}
			continue
		}
		data, ok := result["data"].(map[string]any)
		if exit != 0 || result["status"] != "accepted" || !ok || data["manifestVersion"] != float64(version) || data["operationID"] != "exact-replay" {
			t.Fatalf("replay manifestVersion %d: exit=%d response=%v", version, exit, result)
		}
	}
	if got := requests.Load(); got != 3 {
		t.Fatalf("sent %d restore requests, want 3", got)
	}
}

func TestCheckpointCLIRestorePinnedContinuation(t *testing.T) {
	manifest := strings.Repeat("a", 64)
	pin := strings.Repeat("0123456789abcdef", 4)
	var requests atomic.Int32
	var sent atomic.Value
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/checkpoints/ckpt-pinned/restore" {
			t.Errorf("unexpected restore request: %s %s", r.Method, r.URL)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read restore body: %v", err)
		}
		requests.Add(1)
		sent.Store(body)
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, `{"version":1,"state":"unknown","checkpointID":"ckpt-pinned","manifestSHA256":%q,"templateID":"base","templateManifestSHA256":%q,"timeout":60,"nodeID":"node","operationID":"op-pinned","sandboxID":"sbx-pinned"}`, manifest, pin)
	})

	exit, result, _ := h.runJSON("checkpoint", "restore", "ckpt-pinned", "--manifest-sha256", manifest, "--template", "base")
	data, ok := result["data"].(map[string]any)
	if exit != 0 || result["status"] != "accepted" || !ok || data["templateManifestSHA256"] != pin {
		t.Fatalf("pinned continuation: exit=%d response=%v", exit, result)
	}
	path := filepath.Join(h.dir, "restore.json")
	if err := savePrivate(path, data); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	exit, result, _ = h.runJSON("checkpoint", "restore", "ckpt-pinned", "--request-file", path)
	if exit != 0 || !bytes.Equal(sent.Load().([]byte), original) {
		t.Fatalf("continuation not replayed verbatim: exit=%d response=%v body=%s", exit, result, sent.Load())
	}

	exit, result, _ = h.runJSON("checkpoint", "restore", "ckpt-pinned", "--request-file", path, "--storage-mode", "none")
	var merged map[string]any
	if exit != 0 || json.Unmarshal(sent.Load().([]byte), &merged) != nil || merged["storageMode"] != "none" || merged["manifestSHA256"] != manifest || merged["templateManifestSHA256"] != pin {
		t.Fatalf("merged continuation: exit=%d response=%v body=%s", exit, result, sent.Load())
	}

	for _, invalid := range []string{strings.Repeat("g", 64), strings.ToUpper(pin), pin[:63], pin + "0"} {
		body := bytes.Replace(original, []byte(pin), []byte(invalid), 1)
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
		exit, result, _ = h.runJSON("checkpoint", "restore", "ckpt-pinned", "--request-file", path)
		if exit != 2 {
			t.Fatalf("invalid templateManifestSHA256 %q: exit=%d response=%v", invalid, exit, result)
		}
	}
	if got := requests.Load(); got != 3 {
		t.Fatalf("sent %d restore requests, want 3", got)
	}
}

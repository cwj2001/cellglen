package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func stepCatalogHTTP(t *testing.T, h *harness, sid, path, body string, status int, dst any) {
	t.Helper()
	method := http.MethodPost
	if body == "" {
		method = http.MethodGet
	}
	request, err := http.NewRequestWithContext(t.Context(), method, h.server.URL+"/v1/sandboxes/"+sid+"/"+path, strings.NewReader(body))
	mustOK(t, err)
	request.Header.Set("Content-Type", "application/json")
	response, err := h.client.http.Do(request)
	mustOK(t, err)
	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)
	mustOK(t, err)
	if response.StatusCode != status {
		t.Fatalf("%s returned %d, want %d: %s", path, response.StatusCode, status, raw)
	}
	if dst != nil {
		mustOK(t, json.Unmarshal(raw, dst))
	}
}

type stepCatalogView struct {
	Generation uint64
	Steps      []stepResponse
}

func stepCatalogList(t *testing.T, h *harness, sid string) stepCatalogView {
	t.Helper()
	var result stepCatalogView
	stepCatalogHTTP(t, h, sid, "checkpoints/steps", "", http.StatusOK, &result)
	return result
}

func requireStepCatalogInstallation(t *testing.T, j *journal, installed bool) {
	t.Helper()
	var tables int
	mustOK(t, j.db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name IN ('step_catalogs','step_checkpoints')").Scan(&tables))
	var format string
	err := j.db.QueryRow("SELECT value FROM authority WHERE key=?", stepCatalogFormatKey).Scan(&format)
	if !installed {
		if tables != 0 || !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("unused step catalog left %d schema objects and marker %q (query error: %v)", tables, format, err)
		}
		return
	}
	mustOK(t, err)
	if tables != 2 || format != stepCatalogCurrentFormat {
		t.Fatalf("named step has %d schema objects and format %q", tables, format)
	}
}

func TestAgentStepCatalogInstallsOnlyOnFirstNamedCommit(t *testing.T) {
	h := protocolHarness(t)
	ctx := t.Context()
	requireStepCatalogInstallation(t, h.agent.journal, false)
	i, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	stepCatalogHTTP(t, h, i.ID, "checkpoints/steps", "", http.StatusNotFound, nil)
	h.stop()
	func() {
		j, err := openJournal(h.cfg, h.resources.Identity())
		mustOK(t, err)
		defer j.close()
		requireStepCatalogInstallation(t, j, false)
	}()
	h.start()
	stepCatalogHTTP(t, h, i.ID, "checkpoints/steps", "", http.StatusNotFound, nil)
	mustOK(t, h.client.Remove(ctx, i.ID))
	requireStepCatalogInstallation(t, h.agent.journal, false)

	i, err = h.client.Create(ctx, h.request())
	mustOK(t, err)
	first := rewindTestCapture(t, h.agent.rewind, rewindIdentity(i), "first")
	requireStepCatalogInstallation(t, h.agent.journal, true)
	list := stepCatalogList(t, h, i.ID)
	if list.Generation != 0 || len(list.Steps) != 1 || list.Steps[0].Sequence != 1 ||
		list.Steps[0].Name != first.Name || list.Steps[0].ArtifactRef != first.Artifact.Ref || !list.Steps[0].Active {
		t.Fatalf("first commit did not publish its named step: %+v", list)
	}
	mustOK(t, h.client.Remove(ctx, i.ID))
}

func TestAgentFailedFirstStepCommitRollsBackSchema(t *testing.T) {
	h := protocolHarness(t)
	ctx := t.Context()
	i, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	b := agentRewindBackend{h.agent}
	artifact, err := b.CaptureStep(ctx, rewindIdentity(i), "first")
	mustOK(t, err)
	requireStepCatalogInstallation(t, h.agent.journal, false)

	// Fail the last insert, after the schema and ownership update were staged.
	step := StepCheckpoint{Name: "first", SandboxID: i.ID, Sequence: 1, CreatedAt: h.agent.rewind.cfg.Clock(), Artifact: artifact}
	step.Artifact.SizeBytes = -1
	if err := b.commitStep(ctx, step, StepCheckpoint{}); err == nil {
		t.Fatal("invalid first step was committed")
	}
	requireStepCatalogInstallation(t, h.agent.journal, false)
	key := stepOwnershipKey(i.ID, artifact.Meta["snapshotID"])
	var owner string
	mustOK(t, h.agent.journal.db.QueryRow("SELECT value FROM authority WHERE key=?", key).Scan(&owner))
	if owner != "" {
		t.Fatal("failed first commit published completed native ownership")
	}

	mustOK(t, b.DeleteStep(ctx, i.ID, artifact))
	refs, err := h.engine.SnapshotRefs(ctx)
	mustOK(t, err)
	if err := h.agent.journal.db.QueryRow("SELECT value FROM authority WHERE key=?", key).Scan(&owner); !errors.Is(err, sql.ErrNoRows) || len(refs) != 0 {
		t.Fatalf("uncommitted artifact or owner survived cleanup: refs=%v owner query=%v", refs, err)
	}
	mustOK(t, h.client.Remove(ctx, i.ID))
	requireStepCatalogInstallation(t, h.agent.journal, false)
}

func TestAgentConcurrentFirstStepCommits(t *testing.T) {
	h := protocolHarness(t)
	ctx := t.Context()
	var instances [2]core.Instance
	for n := range instances {
		i, err := h.client.Create(ctx, h.request())
		mustOK(t, err)
		instances[n] = i
	}
	start, results := make(chan struct{}), make(chan error, len(instances))
	m := h.agent.rewind
	for _, i := range instances {
		go func() {
			<-start
			_, err := m.CaptureStep(ctx, CaptureStepRequest{Identity: rewindIdentity(i), Step: "first"})
			results <- err
		}()
	}
	close(start)
	mustOK(t, errors.Join(<-results, <-results))
	requireStepCatalogInstallation(t, h.agent.journal, true)
	h.stop()
	h.start()
	for _, i := range instances {
		list := stepCatalogList(t, h, i.ID)
		if len(list.Steps) != 1 || list.Steps[0].Sequence != 1 || !list.Steps[0].Active {
			t.Fatalf("first commit for %s did not survive restart: %+v", i.ID, list)
		}
		mustOK(t, h.client.Remove(ctx, i.ID))
	}
}

func TestStepCatalogRecoveryReleasesWriterWithoutAgentLock(t *testing.T) {
	h := protocolHarness(t)
	i, err := h.agent.Create(t.Context(), h.request())
	mustOK(t, err)
	step := rewindTestCapture(t, h.agent.rewind, rewindIdentity(i), "kept")
	snapshotID := step.Artifact.Meta["snapshotID"]
	owned := map[string]ownedStep{snapshotID: {i.ID, snapshotID, step.Artifact.Meta["engineRef"]}}
	a := &Agent{cfg: h.cfg, routeTag: h.agent.routeTag, rewind: h.agent.rewind}
	h.stop()

	// Use the startup journal without any background readers. Stall the
	// binding lookup while the catalog cursor owns the sole writer.
	j, err := openJournal(h.cfg, h.resources.Identity())
	mustOK(t, err)
	defer j.close()
	a.journal = j
	a.fenceCustody(i.ID)
	_, err = j.db.Exec("UPDATE bindings SET phase='cancelling' WHERE id=?", i.ID)
	mustOK(t, err)
	j.readDB.SetMaxOpenConns(1)
	reader, err := j.readDB.Conn(t.Context())
	mustOK(t, err)
	defer reader.Close()
	waits := j.readDB.Stats().WaitCount
	done := make(chan error, 1)
	go func() {
		catalogs, _, err := a.readStepCatalogs(t.Context(), owned)
		if err == nil && (catalogs[i.ID] == nil || catalogs[i.ID].active != step.Name) {
			err = errors.New("recovery discarded a fenced cancelling sandbox's named step")
		}
		done <- err
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for j.readDB.Stats().WaitCount == waits {
		select {
		case err := <-done:
			t.Fatalf("recovery returned before reading the binding: %v", err)
		case <-ctx.Done():
			t.Fatal("recovery did not reach the binding lookup")
		case <-time.After(time.Millisecond):
		}
	}

	// A reattached DNS handler takes mu and then queries the writer.
	a.mu.Lock()
	reader.Close()
	var phase string
	err = j.db.QueryRowContext(ctx, "SELECT phase FROM bindings WHERE id=?", i.ID).Scan(&phase)
	a.mu.Unlock()
	mustOK(t, <-done)
	if err != nil || phase != "cancelling" {
		t.Fatalf("writer blocked behind step recovery with Agent.mu held: phase=%q err=%v", phase, err)
	}
}

func TestAgentStepCatalogRestart(t *testing.T) {
	h := protocolHarness(t)
	ctx := t.Context()
	i, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	var captured [3]stepResponse
	for n, name := range []string{"third", "second", "first"} {
		stepCatalogHTTP(t, h, i.ID, "checkpoints/step", `{"step":"`+name+`"}`, http.StatusCreated, &captured[n])
	}
	stepCatalogHTTP(t, h, i.ID, "rewind", `{"step":"second"}`, http.StatusOK, nil)
	lease, err := h.client.SetTimeout(ctx, TimeoutRequest{ID: i.ID, OperationID: "extend-catalog", TimeoutSeconds: 7200})
	mustOK(t, err)
	h.stop()
	h.start()
	list := stepCatalogList(t, h, i.ID)
	if list.Generation != 1 || len(list.Steps) != len(captured) {
		t.Fatalf("restart lost step history: %+v", list)
	}
	for n, got := range list.Steps {
		want := captured[n]
		if got.Name != want.Name || got.SandboxID != i.ID || got.Sequence != uint64(n+1) || !got.CreatedAt.Equal(want.CreatedAt) ||
			got.Active != (n == 1) || got.ArtifactRef != want.ArtifactRef {
			t.Fatalf("reopened step %d: got %+v, captured %+v", n, got, want)
		}
	}
	var rewind struct {
		Step                           string
		IdentityPreserved              bool
		Generation, PreviousGeneration uint64
	}
	stepCatalogHTTP(t, h, i.ID, "rewind", `{"step":"third"}`, http.StatusOK, &rewind)
	live, err := h.client.Instance(ctx, i.ID)
	mustOK(t, err)
	if rewind.Step != "third" || rewind.Generation != 2 || rewind.PreviousGeneration != 1 || !rewind.IdentityPreserved ||
		!rewindIdentity(live).Equal(rewindIdentity(lease)) || !slices.Equal(live.Ports, i.Ports) {
		t.Fatalf("reopened rewind changed identity or generation: %+v", rewind)
	}
	var fork stepForkResponse
	stepCatalogHTTP(t, h, i.ID, "checkpoints/step/fork", `{"step":"first","count":1}`, http.StatusOK, &fork)
	if fork.Created != 1 || fork.Failed != 0 || len(fork.Branches) != 1 || fork.ArtifactRef != captured[2].ArtifactRef {
		t.Fatalf("reopened fork did not restore selected step: %+v", fork)
	}
	child, err := h.client.Instance(ctx, fork.Branches[0].SandboxID)
	mustOK(t, err)
	if child.ID == i.ID || child.AccessToken == i.AccessToken || child.AccessToken != fork.Branches[0].AccessToken {
		t.Fatal("fork did not allocate a distinct usable identity")
	}
	mustOK(t, h.client.Remove(ctx, child.ID))
	h.stop()
	h.start()
	list = stepCatalogList(t, h, i.ID)
	if list.Generation != 2 || len(list.Steps) != len(captured) || !list.Steps[0].Active {
		t.Fatalf("second restart lost rewind completion: %+v", list)
	}
	var next stepResponse
	stepCatalogHTTP(t, h, i.ID, "checkpoints/step", `{"step":"next"}`, http.StatusCreated, &next)
	if next.Sequence != 4 || !next.Active {
		t.Fatalf("restart reused a capture sequence: %+v", next)
	}
	mustOK(t, h.client.Remove(ctx, i.ID))
}

func TestAgentRewindPublicationFailureStaysPendingAcrossRestart(t *testing.T) {
	h := protocolHarness(t)
	ctx := t.Context()
	i, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	rewindTestCapture(t, h.agent.rewind, rewindIdentity(i), "target")
	rewindTestCapture(t, h.agent.rewind, rewindIdentity(i), "active")
	_, err = h.agent.journal.db.Exec(`CREATE TRIGGER fail_step_completion BEFORE UPDATE OF generation ON step_catalogs
		WHEN NEW.generation>OLD.generation BEGIN SELECT RAISE(ABORT,'private rewind publication fault'); END`)
	mustOK(t, err)
	stepCatalogHTTP(t, h, i.ID, "rewind", `{"step":"target"}`, http.StatusServiceUnavailable, nil)
	running, err := h.engine.IsRunning(ctx, i)
	mustOK(t, err)
	if !running {
		t.Fatal("test did not reach the native replacement")
	}
	_, err = h.agent.journal.db.Exec("DROP TRIGGER fail_step_completion")
	mustOK(t, err)
	h.stop()
	h.start()
	pending, err := h.client.Instance(ctx, i.ID)
	if err == nil || pending.State != "rewind-pending" {
		t.Fatalf("uncommitted rewind became ready: %q, %v", pending.State, err)
	}
	stepCatalogHTTP(t, h, i.ID, "rewind", `{"step":"target"}`, http.StatusOK, nil)
	list := stepCatalogList(t, h, i.ID)
	if list.Generation != 1 || len(list.Steps) != 2 || !list.Steps[0].Active {
		t.Fatalf("recovery published the generation twice or lost steps: %+v", list)
	}
	mustOK(t, h.client.Remove(ctx, i.ID))
}

func TestAgentRewindPendingVolumeIdentityAcrossRestart(t *testing.T) {
	ctx := t.Context()
	h, _ := autoPauseHarness(t, 12000, 12003)
	e := &nativeStepEngine{stateEngine: h.engine}
	s := startRemoteSuspensionHarness(t, h, e, true)
	t.Cleanup(h.stop)
	i, err := s.Create(ctx, h.request())
	mustOK(t, err)
	ro := rewindTestReadOnlyBinding(i, 3, "workspace-ro", "/workspace")
	setRewindTestBindings(h.agent, i.ID, ro)
	step := rewindTestCapture(t, h.agent.rewind, rewindIdentity(i), "target")
	req := RewindRequest{Identity: rewindIdentity(i), Step: step.Name}
	_, err = h.agent.journal.db.Exec(`CREATE TRIGGER fail_step_completion BEFORE UPDATE OF generation ON step_catalogs
		WHEN NEW.generation>OLD.generation BEGIN SELECT RAISE(ABORT,'private rewind publication fault'); END`)
	mustOK(t, err)
	if _, err := h.agent.rewind.Rewind(ctx, req); err == nil || e.restored != step.Artifact.Meta["snapshotID"] {
		t.Fatalf("test did not leave a native replacement pending: %v", err)
	}
	_, err = h.agent.journal.db.Exec("DROP TRIGGER fail_step_completion")
	mustOK(t, err)
	setRewindTestBindings(h.agent, i.ID)
	h.stop()

	s = startRemoteSuspensionHarness(t, h, e, true)
	e.restored = ""
	changed := *ro.staged
	changed.Generation++
	binding := ro
	binding.staged = &changed
	setRewindTestBindings(h.agent, i.ID, binding)
	if _, err := h.agent.rewind.Rewind(ctx, req); !errors.Is(err, ErrRewindVolumeMismatch) || e.restored != "" {
		t.Fatalf("pending rewind reached replacement with changed volume: restored=%q err=%v", e.restored, err)
	}
	_, phase, err := h.agent.journal.instance(i.ID)
	mustOK(t, err)
	if phase != "rewind-pending" {
		t.Fatalf("unverified replacement no longer pending: %q", phase)
	}

	setRewindTestBindings(h.agent, i.ID, ro)
	result, err := h.agent.rewind.Rewind(ctx, req)
	mustOK(t, err)
	if result.Generation != 1 || e.restored != step.Artifact.Meta["snapshotID"] {
		t.Fatalf("matching retry did not complete the original rewind: generation=%d restored=%q", result.Generation, e.restored)
	}
	setRewindTestBindings(h.agent, i.ID)
	mustOK(t, s.Remove(ctx, i.ID))
}

func TestAgentRewindLegacyVolumeCatalogAcrossRestart(t *testing.T) {
	ctx := t.Context()
	h, _ := autoPauseHarness(t, 12000, 12003)
	e := &nativeStepEngine{stateEngine: h.engine}
	s := startRemoteSuspensionHarness(t, h, e, true)
	t.Cleanup(h.stop)
	i, err := s.Create(ctx, h.request())
	mustOK(t, err)
	id := rewindIdentity(i)
	clean := rewindTestCapture(t, h.agent.rewind, id, "clean")
	ro := rewindTestReadOnlyBinding(i, 2, "workspace-ro", "/workspace")
	setRewindTestBindings(h.agent, i.ID, ro)
	attached := rewindTestCapture(t, h.agent.rewind, id, "attached")
	setRewindTestBindings(h.agent, i.ID)
	// Recreate the old schema and data as written by the preceding agent.
	_, err = h.agent.journal.db.Exec(`ALTER TABLE step_checkpoints RENAME TO previous_step_checkpoints;
		CREATE TABLE step_checkpoints(
			sandbox_id TEXT NOT NULL REFERENCES step_catalogs(sandbox_id) ON DELETE CASCADE,
			sequence INTEGER NOT NULL CHECK(sequence>0), name TEXT NOT NULL,
			snapshot_id TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL,
			size_bytes INTEGER NOT NULL CHECK(size_bytes>=0), egress BLOB NOT NULL,
			volumes_attached INTEGER NOT NULL CHECK(volumes_attached IN (0,1)),
			PRIMARY KEY(sandbox_id,sequence), UNIQUE(sandbox_id,name));
		INSERT INTO step_checkpoints SELECT sandbox_id,sequence,name,snapshot_id,created_at,size_bytes,egress,volumes_attached FROM previous_step_checkpoints;
		DROP TABLE previous_step_checkpoints;
		UPDATE authority SET value='1' WHERE key=?`, stepCatalogFormatKey)
	mustOK(t, err)
	h.stop()

	for restart := range 2 {
		s = startRemoteSuspensionHarness(t, h, e, true)
		a := h.agent
		e.restored = ""
		reject := func(step StepCheckpoint) {
			t.Helper()
			if _, err := a.rewind.Rewind(ctx, RewindRequest{Identity: id, Step: step.Name}); !errors.Is(err, ErrRewindVolumeMismatch) || e.restored != "" {
				t.Fatalf("legacy step %q restored without exact volume identity: restored=%q err=%v", step.Name, e.restored, err)
			}
		}
		setRewindTestBindings(a, i.ID, ro)
		reject(clean)
		reject(attached)
		setRewindTestBindings(a, i.ID)
		reject(attached)

		result, err := a.rewind.Rewind(ctx, RewindRequest{Identity: id, Step: clean.Name})
		mustOK(t, err)
		if result.Generation != uint64(restart+1) || e.restored != clean.Artifact.Meta["snapshotID"] {
			t.Fatalf("legacy volume-free step did not rewind: generation=%d restored=%q", result.Generation, e.restored)
		}
		if restart == 0 {
			h.stop()
		}
	}
	mustOK(t, s.Remove(ctx, i.ID))
}

func TestAgentFailedStepCatalogCommitKeepsOverwrittenStep(t *testing.T) {
	h := protocolHarness(t)
	ctx := t.Context()
	i, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	old := rewindTestCapture(t, h.agent.rewind, rewindIdentity(i), "one")
	_, err = h.agent.journal.db.Exec(`CREATE TRIGGER fail_step_catalog BEFORE INSERT ON step_checkpoints
		BEGIN SELECT RAISE(ABORT,'private step commit fault'); END`)
	mustOK(t, err)
	stepCatalogHTTP(t, h, i.ID, "checkpoints/step", `{"step":"one","overwrite":true}`, http.StatusServiceUnavailable, nil)
	_, err = h.agent.journal.db.Exec("DROP TRIGGER fail_step_catalog")
	mustOK(t, err)
	h.stop()
	h.start()
	list := stepCatalogList(t, h, i.ID)
	refs, err := h.engine.SnapshotRefs(ctx)
	mustOK(t, err)
	if len(list.Steps) != 1 || list.Steps[0].ArtifactRef != old.Artifact.Ref || !list.Steps[0].Active || !slices.Equal(refs, []string{old.Artifact.Meta["engineRef"]}) {
		t.Fatalf("failed overwrite altered committed history or native ownership: %+v %v", list, refs)
	}
	mustOK(t, h.client.Remove(ctx, i.ID))
}

type failingStepCleanupEngine struct {
	*stateEngine
	cleanupMu sync.Mutex
	blocked   bool
}

func (e *failingStepCleanupEngine) setBlocked(blocked bool) {
	e.cleanupMu.Lock()
	e.blocked = blocked
	e.cleanupMu.Unlock()
}

func (e *failingStepCleanupEngine) RemoveSnapshot(ctx context.Context, s core.Snapshot) error {
	e.cleanupMu.Lock()
	blocked := e.blocked
	e.cleanupMu.Unlock()
	if blocked {
		return errors.New("fixture native step cleanup failed")
	}
	return e.stateEngine.RemoveSnapshot(ctx, s)
}

func TestAgentRecoversUnlistedStepsWithoutInstallingCatalog(t *testing.T) {
	h := protocolHarness(t)
	ctx := t.Context()
	i, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	b, id := agentRewindBackend{h.agent}, rewindIdentity(i)
	_, err = b.CaptureStep(ctx, id, "interrupted")
	mustOK(t, err)
	old, err := b.CaptureStep(ctx, id, "unlisted")
	mustOK(t, err)
	// The old format kept completed native ownership without a step name.
	_, err = h.agent.journal.db.Exec("UPDATE authority SET value=? WHERE key=?",
		old.Meta["engineRef"], stepOwnershipKey(i.ID, old.Meta["snapshotID"]))
	mustOK(t, err)
	requireStepCatalogInstallation(t, h.agent.journal, false)
	h.stop()

	blocked := &failingStepCleanupEngine{stateEngine: h.engine, blocked: true}
	if a, err := New(h.cfg, blocked, h.resources); err == nil {
		a.Close()
		t.Fatal("startup served despite an interrupted capture with unproved cleanup")
	}
	refs, err := h.engine.SnapshotRefs(ctx)
	mustOK(t, err)
	if len(refs) != 2 {
		t.Fatalf("failed native cleanup lost custody of an unlisted artifact: %v", refs)
	}

	h.start()
	requireStepCatalogInstallation(t, h.agent.journal, false)
	stepCatalogHTTP(t, h, i.ID, "checkpoints/steps", "", http.StatusNotFound, nil)
	refs, err = h.engine.SnapshotRefs(ctx)
	mustOK(t, err)
	var owners int
	mustOK(t, h.agent.journal.db.QueryRow("SELECT COUNT(*) FROM authority WHERE key GLOB 'step:*'").Scan(&owners))
	if len(refs) != 0 || owners != 0 {
		t.Fatalf("startup left unlisted snapshots or ownership: refs=%v owners=%d", refs, owners)
	}
	mustOK(t, h.client.Remove(ctx, i.ID))
}

func TestAgentRetiredStepsStayHiddenAfterCleanupFailureAndRestart(t *testing.T) {
	h, _ := autoPauseHarness(t, 12000, 12003)
	e := &failingStepCleanupEngine{stateEngine: h.engine}
	s := startRemoteSuspensionHarness(t, h, e, true)
	ctx := t.Context()
	i, err := s.Create(ctx, h.request())
	mustOK(t, err)
	m, id := h.agent.rewind, rewindIdentity(i)
	m.cfg.MaxStepsPerSandbox = 2
	rewindTestCapture(t, m, id, "evicted")
	old := rewindTestCapture(t, m, id, "replaced")
	e.setBlocked(true)
	evict := rewindTestCapture(t, m, id, "kept")
	if !slices.Equal(evict.EvictedSteps, []string{"evicted"}) || evict.CleanupErrors != 1 {
		t.Fatalf("failed cleanup changed committed eviction: %+v", evict)
	}
	newer, err := m.CaptureStep(ctx, CaptureStepRequest{Identity: id, Step: "replaced", Overwrite: true})
	mustOK(t, err)
	if newer.CleanupErrors != 1 || newer.Artifact.Ref == old.Artifact.Ref {
		t.Fatal("overwrite didn't retire the earlier artifact")
	}
	h.stop()
	s = startRemoteSuspensionHarness(t, h, e, true)
	m = h.agent.rewind
	steps := rewindTestSteps(t, m, i.ID)
	if len(steps) != 2 || steps[0].Name != "kept" || steps[1].Artifact.Ref != newer.Artifact.Ref || !steps[1].Active {
		t.Fatalf("failed native cleanup re-exposed retired names: %+v", steps)
	}
	if _, err := m.Rewind(ctx, RewindRequest{Identity: id, Step: "evicted"}); !errors.Is(err, ErrStepNotFound) {
		t.Fatalf("evicted artifact could still be selected: %v", err)
	}
	if err := m.PurgeSandbox(ctx, i.ID); err == nil {
		t.Fatal("purge incorrectly reported native cleanup")
	}
	h.stop()
	e.setBlocked(false)
	s = startRemoteSuspensionHarness(t, h, e, true)
	if _, err := h.agent.rewind.ListSteps(i.ID); !errors.Is(err, ErrSandboxNotFound) {
		t.Fatalf("restart restored a purged catalog: %v", err)
	}
	refs, err := e.SnapshotRefs(ctx)
	mustOK(t, err)
	if len(refs) != 0 {
		t.Fatalf("restart orphaned retired artifacts: %v", refs)
	}
	mustOK(t, s.Remove(ctx, i.ID))
}

func TestAgentStepCatalogRefusesInvalidRestartAuthority(t *testing.T) {
	for _, test := range []struct{ name, change string }{
		{"incomplete-schema", "DROP TABLE step_checkpoints"},
		{"marked-schema-absent", "DROP TABLE step_checkpoints; DROP TABLE step_catalogs"},
		{"schema-without-marker", "DELETE FROM authority WHERE key='step-catalog-format'"},
		{"unknown-format", "UPDATE authority SET value='99' WHERE key='step-catalog-format'"},
		{"format-schema-mismatch", "UPDATE authority SET value='1' WHERE key='step-catalog-format'"},
		{"inconsistent-volume-identity", "UPDATE step_checkpoints SET volumes_attached=1"},
		{"pending-without-target", `DROP TABLE step_checkpoints; DROP TABLE step_catalogs;
			DELETE FROM authority WHERE key='step-catalog-format'; UPDATE bindings SET phase='rewind-pending' WHERE kind='instance'`},
		{"missing-snapshot-owner", "DELETE FROM authority WHERE key GLOB 'step:*'"},
		{"invalid-active-pointer", "UPDATE step_catalogs SET active_sequence=1; DELETE FROM step_checkpoints WHERE sequence=1"},
		{"invalid-egress", "UPDATE step_checkpoints SET egress='{}'"},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := protocolHarness(t)
			ctx := t.Context()
			i, err := h.client.Create(ctx, h.request())
			mustOK(t, err)
			id := rewindIdentity(i)
			rewindTestCapture(t, h.agent.rewind, id, "older")
			rewindTestCapture(t, h.agent.rewind, id, "newer")
			_, err = h.agent.journal.db.Exec(test.change)
			mustOK(t, err)
			h.stop()
			if a, err := New(h.cfg, h.engine, h.resources); err == nil {
				a.Close()
				t.Fatal("agent accepted invalid retained step authority")
			}
			refs, err := h.engine.SnapshotRefs(ctx)
			mustOK(t, err)
			if len(refs) != 2 {
				t.Fatalf("startup refusal modified native snapshots: %v", refs)
			}
		})
	}
}

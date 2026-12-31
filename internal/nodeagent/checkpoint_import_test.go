package nodeagent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent/checkpointtest"
	"github.com/cwj2001/cellglen/internal/worker"
)

func requireCheckpointTarget(t *testing.T, a *Agent, q command, want bool) {
	t.Helper()
	if allowed, err := a.checkpointTargetAllows(q); err != nil || allowed != want {
		t.Fatalf("checkpoint target allowed = %v, err = %v; want %v without error", allowed, err, want)
	}
}

func TestCheckpointTargetSkipsSQLOnlyForKnownEmptyJournal(t *testing.T) {
	j := newCacheJournal(t)
	checks := (&Agent{journal: j}).admissionChecksLocked()
	q := command{Operation: "create", Create: &CreateRequest{ID: "target"}}

	// Any SQL on the admission reader must fail, even an empty-table lookup.
	mustOK(t, j.reader().Close())
	requireCheckpointTarget(t, checks, q, true)
	if allowed, err := checks.checkpointTargetAllows(command{}); allowed || err == nil {
		t.Fatalf("empty journal skipped request validation: %v, %v", allowed, err)
	}

	checks.journal.importsMayExist = nil
	if allowed, err := checks.checkpointTargetAllows(q); allowed || err == nil {
		t.Fatalf("unknown import authority bypassed the failed SQL lookup: %v, %v", allowed, err)
	}
}

func checkpointTargetRecord() checkpointImport {
	return checkpointImport{
		ID: "artifact", TargetSID: "target",
		RestoreRequest: CreateRequest{ID: "target", OperationID: "checkpoint-restore"},
		Spec: checkpointstore.ForkSpec{
			SourceID: "source", Origin: core.ExecutionOwner{NodeID: "node", Incarnation: "inc", Generation: 1},
			AccessToken: strings.Repeat("b", 32), StorageMode: "none", TemplateID: "template",
			Runtime: checkpointstore.RuntimeIdentity{
				Architecture: "amd64", Format: "firecracker.checkpoint/2",
				EngineSHA256: strings.Repeat("1", 64), FirmwareSHA256: strings.Repeat("2", 64), EnvdSHA256: strings.Repeat("3", 64),
				CPUCount: 1, MemoryMB: 128, DiskSizeMB: 1024, RAMBytes: 128 << 20,
			},
		},
	}
}

func TestCheckpointTargetReadsCommittedImportsOnWAL(t *testing.T) {
	cfg := Config{StateDir: filepath.Join(t.TempDir(), "journal")}
	j, err := openJournal(cfg, "pool")
	mustOK(t, err)
	t.Cleanup(func() {
		if !j.cacheClosed {
			j.close()
		}
	})
	checks := (&Agent{journal: j}).admissionChecksLocked()

	record := checkpointTargetRecord()
	q := command{Operation: "create", Create: &record.RestoreRequest}
	tx, err := j.db.Begin()
	mustOK(t, err)
	defer tx.Rollback()
	_, err = tx.Exec("INSERT INTO checkpoint_imports VALUES(?,?,'digest','accepted',?)", record.ID, record.TargetSID, fixtureJSON(t, record))
	mustOK(t, err)
	if !j.importsMayExist.Load() {
		t.Fatal("import write did not latch before commit")
	}

	// The writer holds its only connection, and its new reservation is not yet
	// visible. The pre-existing admission view must consult the committed WAL.
	done := make(chan error, 1)
	go func() {
		allowed, err := checks.checkpointTargetAllows(q)
		if err == nil && !allowed {
			err = errors.New("uncommitted import reserved the target")
		}
		done <- err
	}()
	select {
	case err := <-done:
		mustOK(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("checkpoint target lookup waited for the writer")
	}
	mustOK(t, tx.Commit())
	requireCheckpointTarget(t, checks, q, false)

	mustOK(t, j.close())
	reopened, err := openJournal(cfg, "pool")
	mustOK(t, err)
	t.Cleanup(func() { reopened.close() })
	checks = (&Agent{journal: reopened}).admissionChecksLocked()
	requireCheckpointTarget(t, checks, q, false)
	requireCheckpointTarget(t, checks, record.restoreCommand(), true)
	wrongRestore := record.restoreCommand()
	wrongRestore.Create.TimeoutSeconds++
	requireCheckpointTarget(t, checks, wrongRestore, false)
}

func TestCheckpointImportsLatchSurvivesRollbackAndGC(t *testing.T) {
	j := newCacheJournal(t)
	a := &Agent{journal: j}
	checks := a.admissionChecksLocked()
	record := checkpointTargetRecord()
	q := command{Operation: "create", Create: &record.RestoreRequest}
	const insert = "INSERT INTO checkpoint_imports VALUES(?,?,'digest','cancelled',?)"
	payload := fixtureJSON(t, record)

	tx, err := j.db.Begin()
	mustOK(t, err)
	defer tx.Rollback()
	_, err = tx.Exec(insert, record.ID, record.TargetSID, payload)
	mustOK(t, err)
	mustOK(t, tx.Rollback())
	if !j.importsMayExist.Load() {
		t.Fatal("rollback cleared the import latch")
	}
	requireCheckpointTarget(t, checks, q, true)

	_, err = j.db.Exec(insert, record.ID, record.TargetSID, payload)
	mustOK(t, err)
	_, err = j.db.Exec("INSERT INTO bindings(id,kind,payload,phase) VALUES(?,'snapshot','{}','removed')", record.ID)
	mustOK(t, err)
	requireCheckpointTarget(t, checks, q, false)
	prune, err := j.db.Begin()
	mustOK(t, err)
	defer prune.Rollback()
	_, pruned, err := a.pruneOneTerminalTx(prune, terminalCandidate{id: record.ID, kind: "snapshot"})
	mustOK(t, err)
	if !pruned {
		t.Fatal("terminal import was not eligible for GC")
	}
	mustOK(t, prune.Commit())
	requireCheckpointTarget(t, checks, q, true)

	mustOK(t, j.reader().Close())
	if allowed, err := checks.checkpointTargetAllows(q); allowed || err == nil {
		t.Fatalf("GC re-enabled the import SQL bypass: %v, %v", allowed, err)
	}
}

func TestCheckpointCacheResetDisablesImportSQLBypass(t *testing.T) {
	for _, step := range []string{"reset", "reconnect"} {
		t.Run(step, func(t *testing.T) {
			j := newCacheJournal(t)
			checks := (&Agent{journal: j}).admissionChecksLocked()
			if step == "reset" {
				j.cacheMu.Lock()
				j.resetInstanceCache()
				j.cacheMu.Unlock()
			} else {
				j.db.SetMaxIdleConns(0)
				j.db.SetMaxIdleConns(1)
				mustOK(t, j.db.Ping())
			}
			mustOK(t, j.reader().Close())
			q := command{Operation: "create", Create: &CreateRequest{ID: "target"}}
			if allowed, err := checks.checkpointTargetAllows(q); allowed || err == nil {
				t.Fatalf("%s bypassed the failed SQL lookup: %v, %v", step, allowed, err)
			}
		})
	}
}

func TestCheckpointTemplatePinRefusal(t *testing.T) {
	generic := errors.New("internal pin error")
	typed := &Error{Code: "template_manifest_mismatch"}
	for _, tc := range []struct {
		name string
		err  error
		code string
	}{
		{"generic", generic, "template_unavailable"},
		{"wrapped-generic", fmt.Errorf("pin failed: %w", generic), "template_unavailable"},
		{"typed", typed, typed.Code},
		{"wrapped-typed", fmt.Errorf("pin failed: %w", typed), typed.Code},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := checkpointTemplatePinRefusal(tc.err)
			if out.Code != tc.code || !out.CleanupConfirmed || out.Pending || out.NativeStarted {
				t.Fatalf("pin error was not a sanitized pre-admission refusal: %+v", out)
			}
		})
	}
}

func TestCheckpointReplayOnlyRequiresAcceptedImport(t *testing.T) {
	ctx := t.Context()
	store := &nodeCheckpointS3{objects: make(map[string][]byte)}
	var requests atomic.Int32
	store.config = checkpointtest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		store.mu.Lock()
		defer store.mu.Unlock()
		checkpointtest.ServeObjects(w, r, store.objects)
	}))
	source, _ := checkpointHarness(t, store, "source")
	target, model := checkpointHarness(t, store, "receiver")
	_, _, receipt := capturePublished(t, source)
	// An absent dotted ID must get as far as catalog lookup on the remote node.
	_, err := target.client.PlanCheckpointRestore(ctx, receipt, CheckpointPlanTarget{TemplateID: "missing.v1", StaticOnly: true})
	requireTemplateCode(t, err, "checkpoint_incompatible")
	request := target.request()
	request.OperationID = "saved-operation"
	db := target.agent.journal.db
	// Lose the first attempt before the admission transaction can commit.
	_, err = db.Exec(`CREATE TRIGGER refuse_import BEFORE INSERT ON checkpoint_imports
		BEGIN SELECT RAISE(ABORT, 'admission unavailable'); END`)
	mustOK(t, err)
	_, err = target.client.RestoreCheckpoint(ctx, receipt, request)
	requirePending(t, err)
	_, err = db.Exec("DROP TRIGGER refuse_import")
	mustOK(t, err)

	replay := request
	replay.CheckpointAdmission = CheckpointReplayOnly
	before := requests.Load()
	_, err = target.client.RestoreCheckpoint(ctx, receipt, replay)
	requireTemplateCode(t, err, "not_accepted")
	if !NotAccepted(err) || requests.Load() != before {
		t.Fatal("replay without admission inspected or downloaded the checkpoint")
	}
	var imports, bindings int
	mustOK(t, db.QueryRow("SELECT (SELECT count(*) FROM checkpoint_imports), (SELECT count(*) FROM bindings)").Scan(&imports, &bindings))
	model.graphMu.Lock()
	attempts, restores := model.importAttempts, model.restores
	model.graphMu.Unlock()
	if imports != 0 || bindings != 0 || attempts != 0 || restores != 0 {
		t.Fatal("replay-only restore admitted an import or started native work")
	}
	artifactID, err := core.ExecutionIDForOperation(target.agent.routeTag, true, "checkpoint-import:"+request.OperationID)
	mustOK(t, err)
	target.agent.mu.Lock()
	target.agent.ambiguousAdmissions[artifactID] = true
	target.agent.mu.Unlock()
	_, err = target.client.RestoreCheckpoint(ctx, receipt, replay)
	requirePending(t, err)
	target.agent.mu.Lock()
	delete(target.agent.ambiguousAdmissions, artifactID)
	target.agent.mu.Unlock()
	if requests.Load() != before {
		t.Fatal("uncertain admission restarted the download")
	}

	// Once permitted, the same request may be accepted. Lose the native ACK
	// and finish the accepted import using only the replay permission.
	model.graphMu.Lock()
	model.lostImportACK = true
	model.graphMu.Unlock()
	request.CheckpointAdmission = CheckpointStaticOnly
	_, err = target.client.RestoreCheckpoint(ctx, receipt, request)
	requirePending(t, err)
	restartCheckpointHarness(t, target, model)
	before = requests.Load()
	ready, err := target.client.RestoreCheckpoint(ctx, receipt, replay)
	mustOK(t, err)
	again, err := target.client.RestoreCheckpoint(ctx, receipt, replay)
	mustOK(t, err)
	model.graphMu.Lock()
	attempts, restores = model.importAttempts, model.restores
	model.graphMu.Unlock()
	if ready.ID != request.ID || again.AccessToken != ready.AccessToken || requests.Load() != before || attempts != 1 || restores != 1 {
		t.Fatal("accepted replay lost its identity or repeated native work")
	}
	replay.TimeoutSeconds++
	if _, err := target.client.RestoreCheckpoint(ctx, receipt, replay); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed replay did not conflict: %v", err)
	}
	mustOK(t, target.client.Remove(ctx, ready.ID))
}

type fidelityCheckpointModel struct {
	*checkpointModel
	runtime checkpointstore.RuntimeIdentity
	boots   []checkpointstore.RestoreFidelity // guarded by graphMu
}

func (e *fidelityCheckpointModel) CheckpointCompatible(runtime checkpointstore.RuntimeIdentity) error {
	if runtime != e.runtime {
		return errors.New("checkpoint runtime differs from receiver")
	}
	return nil
}

func (e *fidelityCheckpointModel) CheckpointRestoreABI(template string) (checkpointstore.RuntimeABI, error) {
	r := e.runtime
	return checkpointstore.RuntimeABI{
		TemplateID: template, TemplateABI: r.EnvdSHA256, Architecture: r.Architecture, EngineSHA256: r.EngineSHA256,
		FirmwareSHA256: r.FirmwareSHA256, SupportedSnapshotFormats: []string{r.Format}, SupportedRootfsFormats: []string{r.Format},
		CPUCount: r.CPUCount, MemoryMB: r.MemoryMB, RAMBytes: r.RAMBytes, DiskSizeMB: r.DiskSizeMB,
	}, nil
}

func (e *fidelityCheckpointModel) InspectRootfsCheckpointArchive(ctx context.Context, _, _ string, reader checkpointstore.ArchiveReader, source checkpointstore.RuntimeIdentity) (worker.CheckpointGraph, error) {
	return e.checkpointModel.InspectCheckpointArchive(ctx, reader, source)
}

func (e *fidelityCheckpointModel) ImportRootfsCheckpoint(ctx context.Context, _, archive *os.File, artifactID string, graph worker.CheckpointGraph, fence worker.CheckpointImportFence, _ checkpointstore.RuntimeIdentity) error {
	return e.checkpointModel.ImportCheckpoint(ctx, archive, artifactID, graph, fence)
}

func (e *fidelityCheckpointModel) RestoreCheckpointCold(ctx context.Context, instance core.Instance, storage core.Storage, snap core.Snapshot, graph worker.CheckpointGraph, fidelity checkpointstore.RestoreFidelity) (core.LifecycleResult, error) {
	switch fidelity {
	case checkpointstore.FidelityRootfs:
		if err := e.ProveCheckpointGraph(ctx, snap.ID, graph); err != nil {
			return core.LifecycleResult{}, err
		}
	case checkpointstore.FidelityVolumesOnly:
		if len(graph.Members) != 0 {
			return core.LifecycleResult{}, errors.New("unexpected saved graph for fresh boot")
		}
		if err := e.ProveCheckpointGraphAbsent(ctx, snap.ID); err != nil {
			return core.LifecycleResult{}, err
		}
	default:
		return core.LifecycleResult{}, errors.New("unexpected cold boot fidelity")
	}
	e.graphMu.Lock()
	e.boots = append(e.boots, fidelity)
	e.graphMu.Unlock()
	return e.stateEngine.Provision(ctx, instance, storage)
}

func TestCheckpointRestoreFidelityRequiresExactDowngradePermission(t *testing.T) {
	ctx := t.Context()
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "fidelity-source")
	original, snapshot, receipt := capturePublished(t, source)
	descriptor, err := source.client.CheckpointInfo(ctx, receipt)
	mustOK(t, err)
	mustOK(t, source.client.Remove(ctx, original.ID))
	mustOK(t, source.client.RemoveSnapshot(ctx, snapshot.ID))
	source.stop()

	for _, tc := range []struct {
		name    string
		change  func(*checkpointstore.RuntimeIdentity)
		want    checkpointstore.RestoreFidelity
		wrong   checkpointstore.RestoreFidelity
		archive bool
	}{
		{"rootfs", func(r *checkpointstore.RuntimeIdentity) { r.EngineSHA256 = strings.Repeat("9", 64) }, checkpointstore.FidelityRootfs, checkpointstore.FidelityVolumesOnly, true},
		{"volumes-only", func(r *checkpointstore.RuntimeIdentity) { r.Architecture = "aarch64" }, checkpointstore.FidelityVolumesOnly, checkpointstore.FidelityRootfs, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, model := checkpointHarness(t, store, "fidelity-target")
			engine := &fidelityCheckpointModel{checkpointModel: model, runtime: descriptor.Runtime}
			tc.change(&engine.runtime)
			restartCheckpointHarness(t, target, engine)
			downloads := func() int {
				store.mu.Lock()
				defer store.mu.Unlock()
				return store.archiveGets
			}
			request := target.request()
			request.OperationID = "choose-fidelity"
			before := downloads()
			plan, err := target.client.PlanCheckpointRestore(ctx, receipt, CheckpointPlanTarget{TemplateID: request.TemplateID})
			mustOK(t, err)
			wantReason := checkpointstore.ReasonVMMEngineMismatch
			if tc.want == checkpointstore.FidelityVolumesOnly {
				wantReason = checkpointstore.ReasonCPUArchMismatch
			}
			var holds int
			mustOK(t, target.agent.journal.db.QueryRow("SELECT (SELECT count(*) FROM checkpoint_imports) + (SELECT count(*) FROM bindings)").Scan(&holds))
			if plan.Fidelity != tc.want || plan.PrimaryReason() != wantReason || downloads() != before || holds != 0 {
				t.Fatalf("wrong or effectful plan: %+v, holds=%d", plan, holds)
			}
			for _, tier := range []checkpointstore.RestoreFidelity{"", checkpointstore.FidelityMemory, tc.wrong} {
				request.RestoreFidelity = tier
				_, err := target.client.RestoreCheckpoint(ctx, receipt, request)
				requireTemplateCode(t, err, "checkpoint_incompatible")
				if !NotAccepted(err) || downloads() != before {
					t.Fatalf("unauthorized fidelity %q consumed an archive or was accepted: %v", tier, err)
				}
			}
			request.RestoreFidelity = tc.want
			restored, resolved, err := target.client.RestoreCheckpointWithPlan(ctx, receipt, request)
			mustOK(t, err)
			if resolved.Fidelity != plan.Fidelity || resolved.PrimaryReason() != wantReason {
				t.Fatalf("admitted tier differs from plan: %+v", resolved)
			}
			if restored.ID != request.ID || restored.AccessToken == original.AccessToken || restored.Owner == original.Owner ||
				restored.StorageBindingID != original.StorageBindingID || restored.Egress.Digest != original.Egress.Digest {
				t.Fatal("downgrade changed storage/egress bindings or retained source identity")
			}
			if (downloads() > before) != tc.archive {
				t.Fatalf("%s downloaded the wrong artifacts", tc.want)
			}
			artifactID, err := core.ExecutionIDForOperation(target.agent.routeTag, true, "checkpoint-import:"+request.OperationID)
			mustOK(t, err)

			restartCheckpointHarness(t, target, engine)
			replay := request
			replay.CheckpointAdmission = CheckpointReplayOnly
			before = downloads()
			again, replayPlan, err := target.client.RestoreCheckpointWithPlan(ctx, receipt, replay)
			mustOK(t, err)
			if again.AccessToken != restored.AccessToken || downloads() != before || replayPlan.Fidelity != plan.Fidelity || replayPlan.PrimaryReason() != wantReason {
				t.Fatal("exact replay changed target identity or reread the archive")
			}
			replay.RestoreFidelity = tc.wrong
			if _, err := target.client.RestoreCheckpoint(ctx, receipt, replay); !errors.Is(err, ErrConflict) {
				t.Fatalf("changed downgrade replay did not conflict: %v", err)
			}
			_, err = target.client.RestoreSandbox(ctx, artifactID, target.request())
			if !errors.Is(err, ErrConflict) {
				t.Fatalf("local restore reused a cold artifact without authorization: %v", err)
			}

			model.graphMu.Lock()
			boots := append([]checkpointstore.RestoreFidelity(nil), engine.boots...)
			memoryRestores, imports := model.restores, model.imports
			model.graphMu.Unlock()
			if len(boots) != 1 || boots[0] != tc.want || memoryRestores != 0 || (imports == 1) != tc.archive {
				t.Fatalf("wrong or duplicate effects: cold=%v memory=%d imported=%d", boots, memoryRestores, imports)
			}
			mustOK(t, target.client.Remove(ctx, restored.ID))
			mustOK(t, target.client.RemoveSnapshot(ctx, artifactID))
		})
	}
}

func TestCheckpointRestoreMinimumFidelity(t *testing.T) {
	ctx := t.Context()
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "floor-source")
	_, _, receipt := capturePublished(t, source)
	desc, err := source.client.CheckpointInfo(ctx, receipt)
	mustOK(t, err)
	target, model := checkpointHarness(t, store, "floor-target")
	engine := &fidelityCheckpointModel{checkpointModel: model, runtime: desc.Runtime}
	engine.runtime.Architecture = "aarch64"
	restartCheckpointHarness(t, target, engine)
	request := target.request()
	request.MinFidelity = checkpointstore.FidelityRootfs
	_, err = target.client.RestoreCheckpoint(ctx, receipt, request)
	requireTemplateCode(t, err, "checkpoint_incompatible")
	target.stop()
	engine.runtime = desc.Runtime
	engine.runtime.EngineSHA256 = strings.Repeat("9", 64)
	restartCheckpointHarness(t, target, engine)
	request.MinFidelity = checkpointstore.FidelityVolumesOnly
	restored, result, err := target.client.RestoreCheckpointWithPlan(ctx, receipt, request)
	mustOK(t, err)
	if restored.ID != request.ID || result.Fidelity != checkpointstore.FidelityRootfs || result.PrimaryReason() != checkpointstore.ReasonVMMEngineMismatch {
		t.Fatalf("floor did not prefer rootfs over fresh boot: %+v", result)
	}
	request.MinFidelity = ""
	if _, err := target.client.RestoreCheckpoint(ctx, receipt, request); !errors.Is(err, ErrConflict) {
		t.Fatalf("replayed without the accepted permission: %v", err)
	}
}

func TestCheckpointRestoreFidelityKeepsCompatibleMemory(t *testing.T) {
	ctx := t.Context()
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "memory-source")
	target, model := checkpointHarness(t, store, "memory-target")
	_, _, receipt := capturePublished(t, source)

	request := target.request()
	request.RestoreFidelity = checkpointstore.FidelityVolumesOnly
	plan, err := target.client.PlanCheckpointRestore(ctx, receipt, CheckpointPlanTarget{})
	mustOK(t, err)
	if plan.Fidelity != checkpointstore.FidelityMemory || len(plan.Reasons) != 0 {
		t.Fatalf("compatible receiver plan: %+v", plan)
	}
	restored, err := target.client.RestoreCheckpoint(ctx, receipt, request)
	mustOK(t, err)
	again, err := target.client.RestoreCheckpoint(ctx, receipt, request)
	mustOK(t, err)
	model.graphMu.Lock()
	restores := model.restores
	model.graphMu.Unlock()
	if again.AccessToken != restored.AccessToken || restores != 1 {
		t.Fatalf("compatible checkpoint did not restore memory exactly once: restored=%d", restores)
	}
}

package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// suspensionStateEngine is a deterministic state/fault adapter, not native
// proof. The separate native acceptance exercises the real worker and MinIO.
// It models resident responsibility, freeze provenance, original snapshot
// identity and new run incarnations rather than echoing lifecycle requests.
type suspensionStateEngine struct {
	*stateEngine
	paused             map[string]bool
	freeze             map[string]string
	pauseACK           map[string]bool
	completed          map[string]worker.SuspensionIntent
	restores           int
	resumes            int
	runningProofs      int
	pauseCalls         int
	losePause          bool
	loseCapture        bool
	loseRestore        bool
	failRestoreClean   bool
	failRestoreUnknown bool
	enteredPause       chan struct{}
	releasePause       chan struct{}
	runningProofFault  func(core.Instance) error
	residentProofFault func(core.Instance) error
}

type suspensionCleanFailure struct{}

func (suspensionCleanFailure) Error() string         { return "deterministic cleaned restore fault" }
func (suspensionCleanFailure) CleanupComplete() bool { return true }

func (e *suspensionStateEngine) BeginResidentResume(ctx context.Context, _ core.Instance, _ worker.SuspensionIntent) (context.Context, func(), error) {
	return ctx, func() {}, nil
}
func (e *suspensionStateEngine) PauseResident(ctx context.Context, i core.Instance, op worker.SuspensionIntent) error {
	if e.enteredPause != nil {
		close(e.enteredPause)
		<-e.releasePause
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pauseCalls++
	if _, ok := e.live[i.ID]; !ok || op.Origin != "ready" || op.FreezeKey == "" || op.OperationKey != op.FreezeKey {
		return errors.New("pause identity unavailable")
	}
	if e.paused[i.ID] && e.freeze[i.ID] != op.FreezeKey {
		return errors.New("foreign pause cannot be adopted")
	}
	e.freeze[i.ID], e.paused[i.ID] = op.FreezeKey, true
	delete(e.completed, i.ID)
	if e.losePause {
		e.losePause = false
		return disposition{}
	}
	e.pauseACK[i.ID] = true
	return nil
}
func (e *suspensionStateEngine) ProveResidentPaused(ctx context.Context, i core.Instance) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.live[i.ID]; !ok || !e.paused[i.ID] || e.freeze[i.ID] == "" || !e.pauseACK[i.ID] {
		return errors.New("platform pause proof unavailable")
	}
	return nil
}
func (e *suspensionStateEngine) ResumeResident(ctx context.Context, i core.Instance, storage core.Storage, op worker.SuspensionIntent) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.live[i.ID]; !ok || op.Origin != "paused" || e.freeze[i.ID] != op.FreezeKey || !storageSelectionMatches(i, storage, e.storage) {
		return errors.New("resume identity unavailable")
	}
	e.resumes++
	e.paused[i.ID], e.pauseACK[i.ID] = false, false
	delete(e.freeze, i.ID)
	e.completed[i.ID] = op
	return nil
}
func (e *suspensionStateEngine) CaptureSuspended(ctx context.Context, i core.Instance, id string, op worker.SuspensionIntent) (string, error) {
	if err := e.ProveResidentPaused(ctx, i); err != nil {
		return "", err
	}
	e.mu.Lock()
	valid := (op.Origin == "ready" || op.Origin == "paused") && e.freeze[i.ID] == op.FreezeKey
	e.mu.Unlock()
	if !valid {
		return "", errors.New("capture lost freeze provenance")
	}
	ref, err := e.Capture(ctx, i, id)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.loseCapture {
		e.loseCapture = false
		return "", disposition{}
	}
	return ref, err
}
func (e *suspensionStateEngine) RestoreSuspended(ctx context.Context, i core.Instance, storage core.Storage, s core.Snapshot, op worker.SuspensionIntent) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.restores++
	if e.failRestoreClean {
		e.failRestoreClean = false
		return suspensionCleanFailure{}
	}
	if e.failRestoreUnknown {
		return disposition{}
	}
	source, ok := e.artifacts[s.EngineRef]
	if !ok || op.Origin != "hibernated" || source.ID != i.ID || source.AccessToken != i.AccessToken || source.Owner != i.Owner || source.StorageMode != i.StorageMode || source.StorageBindingID != i.StorageBindingID || s.SourceID != i.ID || s.AccessToken != i.AccessToken || s.StorageBindingID != i.StorageBindingID || s.StorageMode != i.StorageMode || !storageSelectionMatches(i, storage, e.storage) || op.FreezeKey != e.freeze[i.ID] {
		return errors.New("restore changed suspension identity")
	}
	if _, exists := e.live[i.ID]; exists {
		return errors.New("duplicate restore")
	}
	e.live[i.ID] = i
	e.paused[i.ID], e.pauseACK[i.ID] = false, false
	delete(e.freeze, i.ID)
	e.completed[i.ID] = op
	if e.loseRestore {
		e.loseRestore = false
		return disposition{}
	}
	return nil
}
func (e *suspensionStateEngine) ProveInstance(ctx context.Context, i core.Instance, storage core.Storage) error {
	e.mu.Lock()
	paused := e.paused[i.ID]
	e.mu.Unlock()
	if paused {
		return errors.New("paused user code is not ready")
	}
	return e.stateEngine.ProveInstance(ctx, i, storage)
}
func (e *suspensionStateEngine) ProveResidentRunning(ctx context.Context, i core.Instance) error {
	e.mu.Lock()
	actual, ok := e.live[i.ID]
	paused, fault := e.paused[i.ID], e.residentProofFault
	e.mu.Unlock()
	if !ok || paused || actual.Owner != i.Owner || !slices.Equal(actual.Ports, i.Ports) || actual.AccessToken != i.AccessToken || actual.StorageMode != i.StorageMode || actual.StorageBindingID != i.StorageBindingID || actual.CPUCount != i.CPUCount || actual.MemoryMB != i.MemoryMB || actual.DiskSizeMB != i.DiskSizeMB {
		return errors.New("resident running identity unavailable")
	}
	if fault != nil {
		return fault(i)
	}
	return ctx.Err()
}
func (e *suspensionStateEngine) ProveSuspensionRunning(ctx context.Context, i core.Instance, storage core.Storage, op worker.SuspensionIntent) (core.LifecycleResult, error) {
	e.mu.Lock()
	e.runningProofs++
	completed, ok := e.completed[i.ID]
	fault, version := e.runningProofFault, e.restoreVersion
	e.mu.Unlock()
	if !ok || completed != op {
		return core.LifecycleResult{}, errors.New("thaw/native ACK completion unavailable")
	}
	if fault != nil {
		if err := fault(i); err != nil {
			return core.LifecycleResult{}, err
		}
	}
	var err error
	if op.Origin == "paused" {
		err = e.ProveResidentRunning(ctx, i)
	} else {
		err = e.ProveInstance(ctx, i, storage)
	}
	if err != nil {
		return core.LifecycleResult{}, err
	}
	return core.LifecycleResult{EnvdVersion: version}, nil
}
func (e *suspensionStateEngine) ProveInstanceAbsent(ctx context.Context, id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.live[id]; ok {
		return errors.New("resident remains")
	}
	return nil
}
func (e *suspensionStateEngine) ProveSnapshotAbsent(ctx context.Context, id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.artifacts["platform-"+id+":capture"]; ok {
		return errors.New("artifact remains")
	}
	return nil
}

func startSuspensionHarness(t *testing.T, h *harness, e *suspensionStateEngine, local bool) Service {
	t.Helper()
	var service Service
	var err error
	if local {
		service, err = NewLocal(h.cfg, e, h.resources)
		mustOK(t, err)
		h.agent = service.(*Agent)
		return service
	}
	h.agent, err = New(h.cfg, e, h.resources)
	mustOK(t, err)
	tc, err := tlsMaterial(h.cfg.TLS, h.cfg.ID)
	mustOK(t, err)
	h.server = httptest.NewUnstartedServer(h.agent.Handler())
	h.server.TLS = tc
	h.server.StartTLS()
	h.client, err = NewClient(ClientConfig{Address: h.server.URL, TLS: h.controller, NodeID: h.cfg.ID, Incarnation: h.agent.Incarnation(), ControllerIdentity: h.cfg.ControllerIdentity, ClusterID: h.cfg.ClusterID, Worker: h.cfg.Worker})
	mustOK(t, err)
	return h.client
}
func suspensionServices(t *testing.T, run func(*testing.T, *harness, *suspensionStateEngine, Service, bool)) {
	t.Helper()
	for _, local := range []bool{true, false} {
		t.Run(fmt.Sprintf("local=%t", local), func(t *testing.T) {
			r, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
			mustOK(t, err)
			t.Cleanup(func() { r.Close() })
			h := newHarnessConfig(t, r, 12000, 12003)
			e := &suspensionStateEngine{stateEngine: h.engine, paused: map[string]bool{}, freeze: map[string]string{}, pauseACK: map[string]bool{}, completed: map[string]worker.SuspensionIntent{}}
			s := startSuspensionHarness(t, h, e, local)
			run(t, h, e, s, local)
		})
	}
}
func sameSuspensionIdentity(t *testing.T, before, after core.Instance, state string) {
	t.Helper()
	if before.ID != after.ID || before.Owner != after.Owner || before.AccessToken != after.AccessToken || !slices.Equal(before.Ports, after.Ports) || before.StorageBindingID != after.StorageBindingID || before.StorageMode != after.StorageMode || before.TemplateID != after.TemplateID || before.CPUCount != after.CPUCount || before.MemoryMB != after.MemoryMB || before.DiskSizeMB != after.DiskSizeMB || !before.CreatedAt.Equal(after.CreatedAt) || !before.ExpiresAt.Equal(after.ExpiresAt) || after.State != state {
		t.Fatalf("suspension changed original binding or state: %s", after.State)
	}
}

func TestSuspensionHibernateRestartRetainsExactStorageSelection(t *testing.T) {
	suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, s Service, local bool) {
		ctx := context.Background()
		for _, selection := range []struct{ mode, binding string }{
			{"", "dataset-a"}, {"binding", "dataset-a"}, {"none", ""},
		} {
			request := h.request()
			request.StorageMode, request.StorageBindingID = selection.mode, selection.binding
			original, err := s.Create(ctx, request)
			mustOK(t, err)
			ext := s.(SuspensionService)
			paused, err := ext.Suspend(ctx, original.ID, "resident", "storage-pause")
			mustOK(t, err)
			sameSuspensionIdentity(t, original, paused, "paused")
			resident, err := ext.Resume(ctx, original.ID, "storage-resident-resume")
			mustOK(t, err)
			sameSuspensionIdentity(t, original, resident, "running")
			hibernated, err := ext.Suspend(ctx, original.ID, "hibernate", "storage-hibernate")
			mustOK(t, err)
			sameSuspensionIdentity(t, original, hibernated, "hibernated")
			record, err := h.agent.suspension(original.ID)
			mustOK(t, err)
			snapshot, phase, err := h.agent.journal.snapshot(record.SnapshotID)
			mustOK(t, err)
			storage, ok := h.agent.selectedStorage(selection.mode, selection.binding)
			if !ok || phase != "ready" || snapshot.StorageMode != selection.mode || snapshot.StorageBindingID != selection.binding || snapshot.Endpoint != storage.Endpoint || snapshot.Bucket != storage.Bucket || !h.agent.validRestoreSource(snapshot, original) {
				t.Fatal("hibernate changed canonical captured storage selection")
			}
			if selection.mode == "none" && (!storage.Empty() || snapshot.Endpoint != "" || snapshot.Bucket != "") {
				t.Fatal("hibernate invented a business binding for explicit none")
			}
			incarnation, pool := h.agent.Incarnation(), h.resources.Identity()
			h.stop()
			s = startSuspensionHarness(t, h, e, local)
			recovered, err := s.Instance(ctx, original.ID)
			mustOK(t, err)
			sameSuspensionIdentity(t, original, recovered, "hibernated")
			recoveredSnapshot, phase, err := h.agent.journal.snapshot(record.SnapshotID)
			mustOK(t, err)
			if phase != "ready" || recoveredSnapshot.StorageMode != snapshot.StorageMode || recoveredSnapshot.StorageBindingID != snapshot.StorageBindingID || recoveredSnapshot.Endpoint != snapshot.Endpoint || recoveredSnapshot.Bucket != snapshot.Bucket || !h.agent.validRestoreSource(recoveredSnapshot, recovered) || h.agent.Incarnation() != incarnation || h.resources.Identity() != pool {
				t.Fatal("restart changed storage metadata or journal custody")
			}
			resumed, err := s.(SuspensionService).Resume(ctx, original.ID, "storage-resume")
			mustOK(t, err)
			sameSuspensionIdentity(t, original, resumed, "running")
			if _, _, err = s.DataTarget(ctx, original.ID, original.AccessToken, core.EnvdPort); err != nil {
				t.Fatal("resumed storage selection did not regain authenticated readiness")
			}
			if len(e.artifacts) != 0 || h.agent.snapshotCount != 0 {
				t.Fatal("storage-mode continuation retained its retired recovery artifact")
			}
			mustOK(t, s.Remove(ctx, original.ID))
		}
	})
}

func TestExplicitSuspensionCyclesPreserveBindingAndOwnArtifacts(t *testing.T) {
	suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, s Service, local bool) {
		ctx := context.Background()
		i, err := s.Create(ctx, h.request())
		mustOK(t, err)
		ext := s.(SuspensionService)
		for cycle := range 2 {
			paused, err := ext.Suspend(ctx, i.ID, "resident", fmt.Sprintf("pause%d", cycle))
			mustOK(t, err)
			sameSuspensionIdentity(t, i, paused, "paused")
			assertSuspensionDataDenied(t, s, i)
			page, err := s.Instances(ctx, CatalogRequest{})
			mustOK(t, err)
			if len(page.Items) != 1 || page.Items[0].State != "paused" || page.Items[0].AccessToken != "" || page.Running != 0 {
				t.Fatal("paused catalog lost state or leaked token")
			}
			if h.agent.instanceCount != 1 || len(e.live) != 1 || len(h.agent.reservedPorts) != 1 {
				t.Fatal("resident suspension released responsibility")
			}
			hibernated, err := ext.Suspend(ctx, i.ID, "hibernate", fmt.Sprintf("hibernate%d", cycle))
			mustOK(t, err)
			sameSuspensionIdentity(t, i, hibernated, "hibernated")
			record, err := h.agent.suspension(i.ID)
			mustOK(t, err)
			if record.SnapshotID == "" || len(e.live) != 0 || len(e.artifacts) != 1 || h.agent.snapshotCount != 1 || h.agent.instanceCount != 1 || !slices.Equal(h.agent.reservedPorts[i.ID], i.Ports) {
				t.Fatal("hibernation confused logical admission with physical residency or artifact ownership")
			}
			if err = s.RemoveSnapshot(ctx, record.SnapshotID); err == nil {
				t.Fatal("owned recovery artifact removed")
			}
			assertSuspensionDataDenied(t, s, i)
			resumed, err := ext.Resume(ctx, i.ID, fmt.Sprintf("resume%d", cycle))
			mustOK(t, err)
			sameSuspensionIdentity(t, i, resumed, "running")
			if len(e.live) != 1 || len(e.artifacts) != 0 || h.agent.snapshotCount != 0 || h.agent.instanceCount != 1 {
				t.Fatal("resume lost resident or leaked recovery artifact")
			}
			if _, err = ext.Suspend(ctx, i.ID, "resident", fmt.Sprintf("pause%d", cycle)); !errors.Is(err, ErrConflict) {
				t.Fatal("old completed cycle accepted as current pause")
			}
		}
		if e.captures != 2 || e.restores != 2 {
			t.Fatal("cycles replayed capture or restore")
		}
		mustOK(t, s.Remove(ctx, i.ID))
	})
}

func TestResidentPauseMissingACKRequiresExplicitRedelivery(t *testing.T) {
	suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, s Service, local bool) {
		ctx := context.Background()
		i, err := s.Create(ctx, h.request())
		mustOK(t, err)
		ext := s.(SuspensionService)
		e.losePause = true
		if _, err = ext.Suspend(ctx, i.ID, "resident", "ack"); err == nil {
			t.Fatal("missing ACK reported completion")
		}
		calls := e.pauseCalls
		_, err = s.Reconcile(ctx, "pause:"+i.ID+":ack")
		mustOK(t, err)
		if e.pauseCalls != calls {
			t.Fatal("read-only reconciliation mutated native state")
		}
		paused, err := ext.Suspend(ctx, i.ID, "resident", "ack")
		mustOK(t, err)
		sameSuspensionIdentity(t, i, paused, "paused")
		resumed, err := ext.Resume(ctx, i.ID, "resume")
		mustOK(t, err)
		sameSuspensionIdentity(t, i, resumed, "running")
		mustOK(t, s.Remove(ctx, i.ID))
	})
}

func TestResidentResumeRunningProofPairsReconcileWithoutReplay(t *testing.T) {
	for _, stage := range []string{"resume-intent", "restored"} {
		for _, member := range []string{"generic", "strong"} {
			t.Run(stage+"/"+member, func(t *testing.T) {
				residentResumeProofLoss(t, stage, member)
			})
		}
	}
}

func TestResidentResumeLogsGenericProofErrorClass(t *testing.T) {
	suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, s Service, local bool) {
		ctx := context.Background()
		original, err := s.Create(ctx, h.request())
		mustOK(t, err)
		extension := s.(SuspensionService)
		_, err = extension.Suspend(ctx, original.ID, "resident", "pause")
		mustOK(t, err)
		e.residentProofFault = func(core.Instance) error {
			return fmt.Errorf("private-canary: %w", context.DeadlineExceeded)
		}
		var logs bytes.Buffer
		previous := log.Writer()
		log.SetOutput(&logs)
		defer log.SetOutput(previous)
		_, err = extension.Resume(ctx, original.ID, "resume")
		requirePending(t, err)
		if !strings.Contains(logs.String(), "reason=generic-running-proof") || !strings.Contains(logs.String(), "error_class=deadline") {
			t.Fatalf("missing underlying generic proof error class: %s", logs.String())
		}
		for _, private := range []string{"private-canary", original.ID, original.AccessToken} {
			if strings.Contains(logs.String(), private) {
				t.Fatal("suspension failure log disclosed private data")
			}
		}
	})
}

func residentResumeProofLoss(t *testing.T, failureStage, member string) {
	t.Helper()
	suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, s Service, local bool) {
		ctx := context.Background()
		original, err := s.Create(ctx, h.request())
		mustOK(t, err)
		extension := s.(SuspensionService)
		_, err = extension.Suspend(ctx, original.ID, "resident", "pause")
		mustOK(t, err)
		// First stop after the resume effect. A restored-stage refusal must
		// exercise a new delivery/recovery, not demand a second identical
		// proof immediately after recording the first successful one.
		initialDelivery := true
		unavailable := true
		e.mu.Lock()
		fault := func(i core.Instance) error {
			var stage string
			if err := h.agent.journal.db.QueryRow("SELECT json_extract(CAST(value AS TEXT),'$.stage') FROM authority WHERE key=?", "suspension:"+i.ID).Scan(&stage); err != nil {
				return err
			}
			e.mu.Lock()
			blocked := unavailable
			e.mu.Unlock()
			if (stage == failureStage || initialDelivery && stage == "resume-intent") && blocked {
				return errors.New("current native suspension inspection unavailable")
			}
			return nil
		}
		if member == "generic" {
			e.residentProofFault = fault
		} else {
			e.runningProofFault = fault
		}
		e.mu.Unlock()
		unknown, err := extension.Resume(ctx, original.ID, "resume")
		requirePending(t, err)
		if failureStage == "restored" {
			record, err := h.agent.suspension(original.ID)
			mustOK(t, err)
			q := command{Operation: "resume", ID: original.ID, Key: record.Key}
			var raw []byte
			mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM intents WHERE key=?", record.Key).Scan(&raw))
			mustOK(t, json.Unmarshal(raw, &q))
			mustOK(t, h.agent.suspensionStage(ctx, q, original, &record, "restored"))
			initialDelivery = false
			unknown, err = extension.Resume(ctx, original.ID, "resume")
			requirePending(t, err)
		}
		sameSuspensionIdentity(t, original, unknown, "unknown")
		current, err := s.Instance(ctx, original.ID)
		requirePending(t, err)
		sameSuspensionIdentity(t, original, current, "unknown")
		record, err := h.agent.suspension(original.ID)
		mustOK(t, err)
		if record.Stage != failureStage || record.Origin != "paused" || record.SnapshotID != "" {
			t.Fatal("proof loss did not retain the completed resident resume commitment")
		}
		if h.agent.instanceCount != 1 || !slices.Equal(h.agent.reservedPorts[original.ID], original.Ports) || h.agent.snapshotCount != 0 {
			t.Fatal("unknown resume released logical or port custody")
		}
		e.mu.Lock()
		_, live := e.live[original.ID]
		paused := e.paused[original.ID]
		e.mu.Unlock()
		if !live || paused {
			t.Fatal("proof failure changed the completed resident effect")
		}
		assertSuspensionDataDenied(t, s, original)
		e.mu.Lock()
		unavailable = false
		e.mu.Unlock()
		report, err := s.Reconcile(ctx, "resume:"+original.ID+":resume")
		mustOK(t, err)
		if report.Recovered != 1 || len(report.Unknown) != 0 {
			t.Fatal("read-only reconciliation did not recover the same completed resume")
		}
		running, err := s.Instance(ctx, original.ID)
		mustOK(t, err)
		sameSuspensionIdentity(t, original, running, "running")
		if e.resumes != 1 || e.captures != 0 || e.restores != 0 || len(e.live) != 1 || len(e.artifacts) != 0 ||
			h.agent.instanceCount != 1 || !slices.Equal(h.agent.reservedPorts[original.ID], original.Ports) {
			t.Fatal("read-only recovery replayed a mutation or changed retained custody")
		}
		mustOK(t, s.Remove(ctx, original.ID))
	})
}

func TestSuspensionLostCaptureAndRestoreACKNeverReplayNative(t *testing.T) {
	suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, s Service, local bool) {
		ctx := context.Background()
		i, err := s.Create(ctx, h.request())
		mustOK(t, err)
		e.loseCapture = true
		if _, err = s.(SuspensionService).Suspend(ctx, i.ID, "hibernate", "cut"); err == nil {
			t.Fatal("capture ACK failure hidden")
		}
		h.stop()
		s = startSuspensionHarness(t, h, e, local)
		if e.captures != 1 || len(e.live) != 1 {
			t.Fatal("startup replayed capture/removal")
		}
		hibernated, err := s.(SuspensionService).Suspend(ctx, i.ID, "hibernate", "cut")
		mustOK(t, err)
		sameSuspensionIdentity(t, i, hibernated, "hibernated")
		e.loseRestore = true
		if _, err = s.(SuspensionService).Resume(ctx, i.ID, "restore"); err == nil {
			t.Fatal("restore ACK failure hidden")
		}
		h.stop()
		s = startSuspensionHarness(t, h, e, local)
		resumed, err := s.(SuspensionService).Resume(ctx, i.ID, "restore")
		mustOK(t, err)
		sameSuspensionIdentity(t, i, resumed, "running")
		if e.captures != 1 || e.restores != 1 {
			t.Fatal("lost ACK replayed capture or restore")
		}
		mustOK(t, s.Remove(ctx, i.ID))
	})
}

func TestSuspensionCompletionJournalFailureRecoversWithoutLeaseReset(t *testing.T) {
	suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, s Service, local bool) {
		ctx := context.Background()
		i, err := s.Create(ctx, h.request())
		mustOK(t, err)
		faultCompletion(t, h)
		if _, err = s.(SuspensionService).Suspend(ctx, i.ID, "resident", "journal"); err == nil {
			t.Fatal("journal completion fault hidden")
		}
		clearCompletionFault(t, h)
		h.stop()
		s = startSuspensionHarness(t, h, e, local)
		paused, err := s.Instance(ctx, i.ID)
		mustOK(t, err)
		sameSuspensionIdentity(t, i, paused, "paused")
		if e.pauseCalls != 1 {
			t.Fatal("startup repeated pause effect")
		}
		mustOK(t, s.Remove(ctx, i.ID))
	})
}

type retiredHookSuspension struct{ *suspensionStateEngine }

func (e retiredHookSuspension) RestoreSuspended(context.Context, core.Instance, core.Storage, core.Snapshot, worker.SuspensionIntent) error {
	return errors.Join(worker.ErrRetiredCheckpointHooks, suspensionCleanFailure{})
}

func TestResumeRetiredHooksRetainsCheckpointAndRefusal(t *testing.T) {
	ctx := t.Context()
	h, base := autoPauseHarness(t, 12000, 12003)
	s := startRemoteSuspensionHarness(t, h, retiredHookSuspension{base}, false)
	i, err := s.Create(ctx, h.request())
	mustOK(t, err)
	ext := s.(SuspensionService)
	_, err = ext.Suspend(ctx, i.ID, "hibernate", "cut")
	mustOK(t, err)
	for range 2 {
		if _, err = ext.Resume(ctx, i.ID, "wake"); !errors.Is(err, worker.ErrRetiredCheckpointHooks) {
			t.Fatalf("resume lost hook refusal: %v", err)
		}
	}
	got, err := s.Instance(ctx, i.ID)
	mustOK(t, err)
	sameSuspensionIdentity(t, i, got, "hibernated")
	mustOK(t, s.Remove(ctx, i.ID))
}

func TestFailedSuspensionRestoreRetainsCheckpointAndUnknownFence(t *testing.T) {
	suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, s Service, local bool) {
		ctx := context.Background()
		i, err := s.Create(ctx, h.request())
		mustOK(t, err)
		ext := s.(SuspensionService)
		_, err = ext.Suspend(ctx, i.ID, "hibernate", "cut")
		mustOK(t, err)
		e.failRestoreClean = true
		if _, err = ext.Resume(ctx, i.ID, "clean-fail"); err == nil {
			t.Fatal("cleaned restore failure hidden")
		}
		hibernated, err := s.Instance(ctx, i.ID)
		mustOK(t, err)
		sameSuspensionIdentity(t, i, hibernated, "hibernated")
		if len(e.artifacts) != 1 || len(e.live) != 0 {
			t.Fatal("failed restore lost checkpoint or retained proved-absent resident")
		}
		e.failRestoreUnknown = true
		if _, err = ext.Resume(ctx, i.ID, "unknown"); err == nil {
			t.Fatal("unknown restore became ready")
		}
		attempts := e.restores
		if _, err = ext.Resume(ctx, i.ID, "unknown"); err == nil {
			t.Fatal("unknown restore repeated to success")
		}
		_, err = s.Reconcile(ctx, "resume:"+i.ID+":unknown")
		mustOK(t, err)
		if e.restores != attempts || len(e.artifacts) != 1 {
			t.Fatal("unknown restore replayed native or erased checkpoint")
		}
		assertSuspensionDataDenied(t, s, i)
		mustOK(t, s.Remove(ctx, i.ID))
		if len(e.artifacts) != 0 || h.agent.instanceCount != 0 || h.agent.snapshotCount != 0 {
			t.Fatal("delete leaked suspended responsibility")
		}
	})
}

func TestLatePauseCompletionCannotDefeatCancellation(t *testing.T) {
	suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, s Service, local bool) {
		ctx := context.Background()
		i, err := s.Create(ctx, h.request())
		mustOK(t, err)
		e.enteredPause, e.releasePause = make(chan struct{}), make(chan struct{})
		result := make(chan error, 1)
		go func() { _, err := s.(SuspensionService).Suspend(ctx, i.ID, "resident", "late"); result <- err }()
		<-e.enteredPause
		if err = s.Remove(ctx, i.ID); err == nil {
			t.Fatal("in-flight removal reported completed")
		}
		close(e.releasePause)
		if err = <-result; err == nil {
			t.Fatal("late pause defeated cancellation")
		}
		e.enteredPause, e.releasePause = nil, nil
		mustOK(t, s.Remove(ctx, i.ID))
		if len(e.live) != 0 || h.agent.instanceCount != 0 {
			t.Fatal("cancellation leaked resident responsibility")
		}
	})
}

func TestHibernationExpiresAtOriginalDeadlineAndCleansArtifact(t *testing.T) {
	suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, s Service, local bool) {
		ctx := context.Background()
		q := h.request()
		q.TimeoutSeconds = 2
		i, err := s.Create(ctx, q)
		mustOK(t, err)
		_, err = s.(SuspensionService).Suspend(ctx, i.ID, "hibernate", "expiry")
		mustOK(t, err)
		<-time.After(time.Until(i.ExpiresAt) + 10*time.Millisecond)
		if _, err = s.(SuspensionService).Resume(ctx, i.ID, "too-late"); err == nil {
			t.Fatal("expired suspension resumed")
		}
		requireEnvdNotFound(t, s, i)
		cleanupDeadline := time.Now().Add(4 * time.Second)
		for {
			h.agent.mu.Lock()
			_, phase, readErr := h.agent.journal.instance(i.ID)
			cleaned := readErr == nil && phase == "removed" && h.agent.instanceCount == 0 && h.agent.snapshotCount == 0
			h.agent.mu.Unlock()
			if cleaned {
				break
			}
			if time.Now().After(cleanupDeadline) {
				t.Fatal("expiry scheduler did not reclaim suspension")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if len(e.live) != 0 || len(e.artifacts) != 0 || h.agent.instanceCount != 0 || h.agent.snapshotCount != 0 {
			t.Fatal("expired hibernation retained cleanup responsibility")
		}
	})
}

func assertSuspensionDataDenied(t *testing.T, s Service, i core.Instance) {
	t.Helper()
	target, transport, err := s.DataTarget(context.Background(), i.ID, i.AccessToken, core.EnvdPort)
	if err != nil {
		return
	} // Local adapter gates before constructing a target.
	target.Path += "/files"
	req, err := http.NewRequest(http.MethodGet, target.String(), nil)
	mustOK(t, err)
	req.SetBasicAuth("user", "")
	res, err := transport.RoundTrip(req)
	mustOK(t, err) // Transport failure is not evidence of lifecycle denial.
	res.Body.Close()
	if res.StatusCode != http.StatusConflict && res.StatusCode != http.StatusGone && res.StatusCode != http.StatusUnauthorized && res.StatusCode != http.StatusForbidden {
		t.Fatalf("suspended data request did not reach the authoritative deny gate: %d", res.StatusCode)
	}
}

func TestSuspensionAdmissionLostACKNeverStartsUnacknowledgedEffect(t *testing.T) {
	suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, s Service, local bool) {
		ctx := context.Background()
		i, err := s.Create(ctx, h.request())
		mustOK(t, err)
		h.agent.mu.Lock()
		h.agent.journal.commitAdmission = func(tx *sql.Tx) error {
			if err := tx.Commit(); err != nil {
				return err
			}
			return errors.New("deterministic lost durable admission ACK")
		}
		h.agent.mu.Unlock()
		_, err = s.(SuspensionService).Suspend(ctx, i.ID, "hibernate", "admission")
		h.agent.mu.Lock()
		h.agent.journal.commitAdmission = nil
		h.agent.mu.Unlock()
		if err == nil || e.pauseCalls != 0 || e.captures != 0 || h.agent.snapshotCount != 1 {
			t.Fatal("unacknowledged accepted intent started native work or lost artifact budget")
		}
		_, err = s.Reconcile(ctx, "hibernate:"+i.ID+":admission")
		mustOK(t, err)
		if e.pauseCalls != 0 || e.captures != 0 {
			t.Fatal("reconciliation executed accepted intent")
		}
		hibernated, err := s.(SuspensionService).Suspend(ctx, i.ID, "hibernate", "admission")
		mustOK(t, err)
		sameSuspensionIdentity(t, i, hibernated, "hibernated")
		if e.captures != 1 || h.agent.snapshotCount != 1 {
			t.Fatal("accepted intent replay doubled capture or budget")
		}
		mustOK(t, s.Remove(ctx, i.ID))
	})
}

func TestHibernationCaptureCommitmentPrecedesResidentRemoval(t *testing.T) {
	suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, s Service, local bool) {
		ctx := context.Background()
		i, err := s.Create(ctx, h.request())
		mustOK(t, err)
		_, err = h.agent.journal.db.Exec("CREATE TRIGGER suspension_capture_commit_fault BEFORE UPDATE ON authority WHEN NEW.key GLOB 'suspension:*' AND json_extract(CAST(NEW.value AS TEXT),'$.stage')='captured' BEGIN SELECT RAISE(FAIL,'capture commitment unavailable'); END")
		mustOK(t, err)
		if _, err = s.(SuspensionService).Suspend(ctx, i.ID, "hibernate", "cut"); err == nil {
			t.Fatal("missing durable capture commitment hidden")
		}
		if len(e.live) != 1 || !e.paused[i.ID] || len(e.artifacts) != 1 {
			t.Fatal("resident removed before durable capture commitment")
		}
		_, err = h.agent.journal.db.Exec("DROP TRIGGER suspension_capture_commit_fault")
		mustOK(t, err)
		h.stop()
		s = startSuspensionHarness(t, h, e, local)
		if len(e.live) != 1 || e.captures != 1 {
			t.Fatal("witness recovery mutated native state")
		}
		hibernated, err := s.(SuspensionService).Suspend(ctx, i.ID, "hibernate", "cut")
		mustOK(t, err)
		sameSuspensionIdentity(t, i, hibernated, "hibernated")
		if e.captures != 1 || len(e.live) != 0 {
			t.Fatal("capture witness caused duplicate capture or failed removal")
		}
		mustOK(t, s.Remove(ctx, i.ID))
	})
}

func TestNativeOnlyPauseCannotAcquirePlatformProvenance(t *testing.T) {
	suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, s Service, local bool) {
		ctx := context.Background()
		i, err := s.Create(ctx, h.request())
		mustOK(t, err)
		e.mu.Lock()
		e.paused[i.ID] = true
		e.mu.Unlock()
		if _, err = s.(SuspensionService).Suspend(ctx, i.ID, "resident", "external"); err == nil {
			t.Fatal("external native pause adopted")
		}
		_, err = s.Reconcile(ctx, "pause:"+i.ID+":external")
		mustOK(t, err)
		if e.freeze[i.ID] != "" || e.resumes != 0 || !e.paused[i.ID] {
			t.Fatal("platform resumed native-only paused user code to establish freeze")
		}
		assertSuspensionDataDenied(t, s, i)
		mustOK(t, s.Remove(ctx, i.ID))
	})
}

func TestRunningObservationWithoutThawCompletionStaysFenced(t *testing.T) {
	suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, s Service, local bool) {
		ctx := context.Background()
		i, err := s.Create(ctx, h.request())
		mustOK(t, err)
		_, err = s.(SuspensionService).Suspend(ctx, i.ID, "hibernate", "cut")
		mustOK(t, err)
		e.failRestoreUnknown = true
		if _, err = s.(SuspensionService).Resume(ctx, i.ID, "unknown"); err == nil {
			t.Fatal("unknown restore completed")
		}
		// Model native restore taking effect while credential/thaw ACKs are
		// unavailable. Generic health is deliberately true; completion is not.
		e.mu.Lock()
		e.live[i.ID], e.paused[i.ID] = i, false
		e.mu.Unlock()
		mustOK(t, e.ProveInstance(ctx, i, e.storage))
		if _, err = s.(SuspensionService).Resume(ctx, i.ID, "unknown"); err == nil {
			t.Fatal("generic running observation promoted unproved thaw")
		}
		_, err = s.Reconcile(ctx, "resume:"+i.ID+":unknown")
		mustOK(t, err)
		if e.restores != 1 || len(e.artifacts) != 1 {
			t.Fatal("unknown restore replayed or released recovery custody")
		}
		assertSuspensionDataDenied(t, s, i)
		mustOK(t, s.Remove(ctx, i.ID))
	})
}

func TestHibernationBudgetsSeparateLogicalSlotsAndPhysicalResidents(t *testing.T) {
	suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, s Service, local bool) {
		ctx := context.Background()
		mustOK(t, s.ApplyPolicy(ctx, NodePolicy{Version: 1, MaxInstances: 2, MaxSnapshots: 1}))
		first, err := s.Create(ctx, h.request())
		mustOK(t, err)
		second, err := s.Create(ctx, h.request())
		mustOK(t, err)
		_, err = s.(SuspensionService).Suspend(ctx, first.ID, "hibernate", "first")
		mustOK(t, err)
		if len(e.live) != 1 || h.agent.instanceCount != 2 {
			t.Fatal("hibernation freed logical slot instead of physical resident")
		}
		if _, err = s.Create(ctx, h.request()); err == nil {
			t.Fatal("hibernation bypassed logical capacity")
		}
		if _, err = s.(SuspensionService).Suspend(ctx, second.ID, "hibernate", "second"); err == nil {
			t.Fatal("internal recovery artifact bypassed snapshot capacity")
		}
		running, err := s.Instance(ctx, second.ID)
		mustOK(t, err)
		if running.State != "running" {
			t.Fatal("rejected hibernation fenced unaffected resident")
		}
		_, err = s.(SuspensionService).Resume(ctx, first.ID, "resume")
		mustOK(t, err)
		_, err = s.(SuspensionService).Suspend(ctx, second.ID, "hibernate", "second")
		mustOK(t, err)
		mustOK(t, s.Remove(ctx, first.ID))
		mustOK(t, s.Remove(ctx, second.ID))
	})
}

func TestSuspensionRetainsAndReclaimsWholeApplicationPortSet(t *testing.T) {
	for _, local := range []bool{false, true} {
		t.Run(fmt.Sprintf("local=%t", local), func(t *testing.T) {
			resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
			mustOK(t, err)
			defer resources.Close()
			h := newHarnessConfig(t, resources, 20000, 20005)
			h.cfg.HTTPPorts = []int{8081, 8080}
			e := &suspensionStateEngine{stateEngine: h.engine, paused: map[string]bool{}, freeze: map[string]string{}, pauseACK: map[string]bool{}, completed: map[string]worker.SuspensionIntent{}}
			e.version, e.restoreVersion = "0.10.0-original", "0.11.0-resident"
			s := startSuspensionHarness(t, h, e, local)
			defer h.stop()
			ctx := context.Background()
			q := suspensionEnvdRequest(t, h)
			i, err := s.Create(ctx, q)
			mustOK(t, err)
			if !slices.Equal(i.GuestPorts(), []int{8080, 8081, core.EnvdPort}) || allocationRows(t, h.agent) != 3 {
				t.Fatal("initial complete allocation was not admitted")
			}
			ext := s.(SuspensionService)
			paused, err := ext.Suspend(ctx, i.ID, "resident", "pause-set")
			mustOK(t, err)
			sameSuspensionIdentity(t, i, paused, "paused")
			running, err := ext.Resume(ctx, i.ID, "resume-set")
			mustOK(t, err)
			sameSuspensionIdentity(t, i, running, "running")
			requireSuspensionEnvdReady(t, s, q, i, "0.11.0-resident")
			hibernated, err := ext.Suspend(ctx, i.ID, "hibernate", "hibernate-set")
			mustOK(t, err)
			sameSuspensionIdentity(t, i, hibernated, "hibernated")
			if !hibernated.EnvdObservation.IsZero() {
				t.Fatal("whole-port hibernation advertised the captured process sample")
			}
			e.restoreVersion = "0.12.0-restored"
			if allocationRows(t, h.agent) != 3 || !slices.Equal(h.agent.reservedPorts[i.ID], i.Ports) {
				t.Fatal("hibernation released part of the logical allocation")
			}
			h.stop()
			s = startSuspensionHarness(t, h, e, local)
			running, err = s.(SuspensionService).Resume(ctx, i.ID, "restore-set")
			mustOK(t, err)
			sameSuspensionIdentity(t, i, running, "running")
			requireSuspensionEnvdReady(t, s, q, i, "0.12.0-restored")
			if allocationRows(t, h.agent) != 3 {
				t.Fatal("same-instance restore replaced or lost captured allocation members")
			}
			mustOK(t, s.Remove(ctx, i.ID))
			if allocationRows(t, h.agent) != 0 || len(h.agent.freePorts) != 6 {
				t.Fatal("terminal deletion retained part of the original allocation")
			}
		})
	}
}

type preCaptureRefuseEngine struct {
	*suspensionStateEngine
	refuseOnce atomic.Bool
}

func (e *preCaptureRefuseEngine) CaptureSuspended(ctx context.Context, i core.Instance, id string, intent worker.SuspensionIntent) (string, error) {
	if e.refuseOnce.Swap(false) {
		return "", &preCaptureResourceError{err: worker.ErrResourceUnavailable}
	}
	return e.suspensionStateEngine.CaptureSuspended(ctx, i, id, intent)
}

func (e *preCaptureRefuseEngine) ProveSnapshotAbsent(_ context.Context, id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.artifacts[id]; ok {
		return errors.New("snapshot exists")
	}
	return nil
}

type preCaptureResourceError struct{ err error }

func (e *preCaptureResourceError) Error() string         { return e.err.Error() }
func (e *preCaptureResourceError) Unwrap() error         { return e.err }
func (e *preCaptureResourceError) CleanupComplete() bool { return true }
func (e *preCaptureResourceError) NativeStarted() bool   { return false }

func TestPreCaptureHibernateRefusalUnwindsToOriginAndReleasesSlot(t *testing.T) {
	for _, fromPaused := range []bool{false, true} {
		t.Run(fmt.Sprintf("fromPaused=%t", fromPaused), func(t *testing.T) {
			resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
			mustOK(t, err)
			defer resources.Close()
			h := newHarnessConfig(t, resources, 20000, 20005)
			base := &suspensionStateEngine{stateEngine: h.engine, paused: map[string]bool{}, freeze: map[string]string{}, pauseACK: map[string]bool{}, completed: map[string]worker.SuspensionIntent{}}
			base.version, base.restoreVersion = "0.10.0-orig", "0.10.0-unwind"
			e := &preCaptureRefuseEngine{suspensionStateEngine: base}
			s, err := NewLocal(h.cfg, e, h.resources)
			mustOK(t, err)
			h.agent = s.(*Agent)
			defer h.stop()

			ctx := context.Background()
			i, err := s.Create(ctx, suspensionEnvdRequest(t, h))
			mustOK(t, err)
			ext := s.(SuspensionService)
			if fromPaused {
				_, err = ext.Suspend(ctx, i.ID, "resident", "pause-first")
				mustOK(t, err)
			}

			e.refuseOnce.Store(true)
			_, err = ext.Suspend(ctx, i.ID, "hibernate", "hib-refuse")
			if !NotAccepted(err) {
				t.Fatalf("expected NotAccepted (503) refusal on pre-capture budget failure, got %v", err)
			}
			var naErr *Error
			if !errors.As(err, &naErr) || naErr.Code != "node_capacity" {
				t.Fatalf("expected node_capacity code, got %v", err)
			}

			// Snapshot slot must be released and sandbox must be cleanly back in its origin phase.
			h.agent.mu.Lock()
			snaps := h.agent.snapshotCount
			reserved := len(h.agent.reservedSnapshots)
			h.agent.mu.Unlock()
			if snaps != 0 || reserved != 0 {
				t.Fatalf("snapshot slot leaked after pre-capture hibernate refusal: count=%d reserved=%d", snaps, reserved)
			}
			got, err := s.Instance(ctx, i.ID)
			mustOK(t, err)
			wantState := "running"
			if fromPaused {
				wantState = "paused"
			}
			if got.State != wantState {
				t.Fatalf("sandbox state after refusal = %q, want %q", got.State, wantState)
			}
			if !fromPaused {
				if ver, ok := got.EnvdVersion(); !ok || ver == "" {
					t.Fatalf("after running-origin pre-capture unwind, EnvdObservation was lost: ok=%v ver=%q", ok, ver)
				}
			}
			// Replaying the exact refused hibernate operation returns node_capacity (never operation_conflict).
			_, replayErr := ext.Suspend(ctx, i.ID, "hibernate", "hib-refuse")
			var rErr *Error
			if !errors.As(replayErr, &rErr) || rErr.Code != "node_capacity" || !NotAccepted(replayErr) {
				t.Fatalf("replay of refused hibernate expected node_capacity, got %v", replayErr)
			}

			// Subsequent hibernate with a new operationID must succeed cleanly once capacity is available.
			hib, err := ext.Suspend(ctx, i.ID, "hibernate", "hib-retry-ok")
			mustOK(t, err)
			if hib.State != "hibernated" {
				t.Fatalf("retry hibernate state = %q, want hibernated", hib.State)
			}
			mustOK(t, s.Remove(ctx, i.ID))
		})
	}
}

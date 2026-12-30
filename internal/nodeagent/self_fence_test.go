package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

func fenceTestHarness(t *testing.T) (*harness, *volumeEngine) {
	t.Helper()
	r, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 4 << 30,
	}, &staticDiskObservationSource{obs: worker.ResourceObservation{CPUCount: 4, MemoryTotalBytes: 16 << 30, MemoryAvailableBytes: 12 << 30}})
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })
	h := newHarnessConfig(t, r, 12000, 12015)
	return h, fenceTestVolumeEngine(h)
}

func fenceTestVolumeEngine(h *harness) *volumeEngine {
	return &volumeEngine{suspensionStateEngine: &suspensionStateEngine{
		stateEngine: h.engine, paused: map[string]bool{}, freeze: map[string]string{}, pauseACK: map[string]bool{}, completed: map[string]worker.SuspensionIntent{},
	}}
}

func fenceTestController(t *testing.T, h *harness, handle http.HandlerFunc) {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/internal/nodes/heartbeat" || len(r.TLS.VerifiedChains) == 0 ||
			one(r, HeaderNodeID) != h.cfg.ID || one(r, HeaderClusterID) != h.cfg.ClusterID || one(r, HeaderGeneration) != "0" {
			t.Error("heartbeat omitted the authenticated node scope")
		}
		_, _ = io.Copy(io.Discard, r.Body)
		handle(w, r)
	}))
	var err error
	server.TLS, err = tlsMaterial(h.controller, h.cfg.ControllerIdentity)
	mustOK(t, err)
	server.StartTLS()
	t.Cleanup(server.Close)
	h.cfg.ControlPlaneURL = server.URL
}

func sendFenceHeartbeat(w http.ResponseWriter, node, incarnation string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(struct {
		HeartbeatFenceResponse
		Diagnostic bool `json:"diagnostic"`
	}{HeartbeatFenceResponse{Code: http.StatusConflict, ErrorCode: ErrorCodeNodeIncarnationFenced,
		Message: "node incarnation is fenced", NodeID: node, FencedIncarnation: incarnation}, true})
}

type fenceRecordingObjects struct {
	*volumes.MemoryObjectClient
	puts atomic.Int64
}

func (s *fenceRecordingObjects) PutObject(ctx context.Context, key string, data io.Reader, size int64, opts volumes.PutOptions) (volumes.ObjectInfo, error) {
	s.puts.Add(1)
	return s.MemoryObjectClient.PutObject(ctx, key, data, size, opts)
}

func fenceTestObjectVolumes(t *testing.T, wrap func(*volumes.SQLiteStore) volumes.Store, ids ...string) (*volumes.Manager, *volumes.SQLiteStore, *fenceRecordingObjects) {
	t.Helper()
	catalog, err := volumes.NewSQLiteStore(filepath.Join(t.TempDir(), "metadata.sqlite"))
	mustOK(t, err)
	t.Cleanup(func() { catalog.Close() })
	objects := &fenceRecordingObjects{MemoryObjectClient: volumes.NewMemoryObjectClient()}
	driver, err := volumes.NewObjectStoreDriver(volumes.ObjectStoreDriverConfig{Client: objects, SkipFormat: true, ScratchDir: t.TempDir()})
	mustOK(t, err)
	var store volumes.Store = catalog
	if wrap != nil {
		store = wrap(catalog)
	}
	manager, err := volumes.NewManager(volumes.ManagerConfig{Store: store, Driver: driver})
	mustOK(t, err)
	for _, id := range ids {
		_, err := manager.Create(t.Context(), volumes.VolumeSpec{ID: id, Name: id, SizeMiB: 1})
		mustOK(t, err)
	}
	return manager, catalog, objects
}

func assertFenceAdmission(t *testing.T, h *harness, reason string) {
	t.Helper()
	info, err := h.client.Info(t.Context())
	mustOK(t, err)
	gate := info.Placement.CreateGate
	if gate == nil || gate.ReasonCode != reason || info.AdmissionReasonCode != reason ||
		info.Heartbeat.Accepting != (reason == "") || (gate.State == "open") != (reason == "") {
		t.Fatalf("incorrect admission after fence check: heartbeat=%+v gate=%+v admission=%q", info.Heartbeat, gate, info.AdmissionReasonCode)
	}
}

func assertFenceRefusal(t *testing.T, reason string, err error) {
	t.Helper()
	var nodeErr *Error
	if !errors.As(err, &nodeErr) || nodeErr.Code != reason || !NotAccepted(err) {
		t.Fatalf("expected clean %q refusal, got %v", reason, err)
	}
}

func TestSelfFenceRefusesSnapshotAndLifecycleMutations(t *testing.T) {
	ctx := t.Context()
	h, backend := checkpointHarness(t, checkpointS3(t), "source-node")
	i, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	snap, err := h.client.Capture(ctx, i.ID, "before-fence")
	mustOK(t, err)
	h.agent.selfFence()

	_, err = h.client.Capture(ctx, i.ID, "after-fence")
	assertFenceRefusal(t, AdmissionFenceNodeFenced, err)
	_, err = h.client.RefreshStorage(ctx, i.ID, "after-fence")
	assertFenceRefusal(t, AdmissionFenceNodeFenced, err)
	_, err = h.client.PublishCheckpoint(ctx, snap.ID, "after-fence")
	assertFenceRefusal(t, AdmissionFenceNodeFenced, err)
	_, err = h.client.SetTimeout(ctx, TimeoutRequest{ID: i.ID, OperationID: "after-fence", TimeoutSeconds: 60})
	assertFenceRefusal(t, AdmissionFenceNodeFenced, err)
	for _, level := range []string{"resident", "hibernate", "remote"} {
		_, err = h.client.Suspend(ctx, i.ID, level, "after-fence")
		assertFenceRefusal(t, AdmissionFenceNodeFenced, err)
	}
	_, err = h.client.SyncTemplate(ctx, TemplateSyncRequest{TemplateID: "after-fence"})
	assertFenceRefusal(t, AdmissionFenceNodeFenced, err)

	// Remote hibernation can enter publication directly after command admission.
	q := command{Operation: "checkpointPublish", ID: snap.ID, Key: "publish:internal"}
	assertFenceRefusal(t, AdmissionFenceNodeFenced, remoteError(h.agent.publishCheckpoint(ctx, q, backend)))
}

func TestHeartbeat409FencedTerminatesLocalVMsAndClosesAdmission(t *testing.T) {
	ctx := t.Context()
	h, engine := fenceTestHarness(t)
	manager, catalog, objects := fenceTestObjectVolumes(t, nil, "work")
	h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
	fenceTestController(t, h, func(w http.ResponseWriter, r *http.Request) {
		sendFenceHeartbeat(w, one(r, HeaderNodeID), one(r, HeaderIncarnation))
	})
	startRemoteSuspensionHarness(t, h, engine, false)
	defer h.stop()
	waitBalloonCapacity(t, h.agent)
	s := h.agent
	req := h.request()
	req.Volumes = []VolumeAttachmentRequest{{VolumeID: "work"}}
	withVolume, err := s.Create(ctx, req)
	mustOK(t, err)
	stage := engine.drives[0].HostPath
	writeVolumeMarker(t, stage, "must not be published")
	plain, err := s.Create(ctx, h.request())
	mustOK(t, err)
	assertFenceAdmission(t, h, "")
	h.agent.mu.Lock()
	stream, finish, err := h.agent.registerDataStreamLocked(ctx, plain)
	h.agent.mu.Unlock()
	mustOK(t, err)
	defer finish()
	before := objects.puts.Load()

	h.agent.heartbeat(ctx)
	ids, err := engine.RunningIDs(ctx)
	mustOK(t, err)
	if len(ids) != 0 || objects.puts.Load() != before || !errors.Is(context.Cause(stream), errDataStreamRevoked) {
		t.Fatalf("node fence retained a VM or stream, or published dirty data: ids=%v stream=%v writes=%d", ids, context.Cause(stream), objects.puts.Load()-before)
	}
	if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fenced stage remains: %v", err)
	}
	if _, err := catalog.GetAttachment(ctx, "work", withVolume.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
		t.Fatalf("fenced attachment remains: %v", err)
	}
	assertFenceAdmission(t, h, AdmissionFenceNodeFenced)
	_, err = s.Create(ctx, h.request())
	assertFenceRefusal(t, AdmissionFenceNodeFenced, err)
	relay, err := http.NewRequestWithContext(ctx, http.MethodGet, h.server.URL+"/v1/executions/"+plain.ID+"/health", nil)
	mustOK(t, err)
	headers(relay, h.cfg.ID, h.agent.Incarnation(), h.cfg.ClusterID, plain.Owner.Generation)
	resp, err := h.client.http.Do(relay)
	mustOK(t, err)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("relay returned %d after fencing", resp.StatusCode)
	}
}

func TestHeartbeatTransient5xxNetworkAndNonFence409NeverKillVMs(t *testing.T) {
	h, engine := fenceTestHarness(t)
	const disconnected, wrongOwner, stalled = -1, -2, -3
	var mode atomic.Int32
	fenceTestController(t, h, func(w http.ResponseWriter, r *http.Request) {
		switch status := int(mode.Load()); status {
		case disconnected:
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
		case stalled:
			<-r.Context().Done()
		case wrongOwner:
			sendFenceHeartbeat(w, one(r, HeaderNodeID), "different-incarnation")
		case http.StatusConflict:
			w.WriteHeader(status)
			_, _ = io.WriteString(w, `{"code":409,"message":"node capability ownership changed"}`)
		default:
			w.WriteHeader(status)
		}
	})
	s := startRemoteSuspensionHarness(t, h, engine, false)
	defer h.stop()
	waitBalloonCapacity(t, h.agent)
	i, err := s.Create(t.Context(), h.request())
	mustOK(t, err)
	for _, status := range []int{500, 502, 503, 504, 429, disconnected, stalled, 409, wrongOwner} {
		mode.Store(int32(status))
		timeout := time.Second
		if status == stalled {
			timeout = 50 * time.Millisecond
		}
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		h.agent.heartbeat(ctx)
		cancel()
		ids, err := engine.RunningIDs(t.Context())
		mustOK(t, err)
		if len(ids) != 1 || !ids[i.ID] || h.agent.selfFenced.Load() {
			t.Fatalf("heartbeat %d killed an unfenced execution: %v", status, ids)
		}
		assertFenceAdmission(t, h, "")
	}
}

type blockingFenceDetachStore struct {
	*volumes.SQLiteStore
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *blockingFenceDetachStore) DetachVolume(ctx context.Context, id, sid string, token uint64, now time.Time) (volumes.Volume, error) {
	s.once.Do(func() { close(s.started) })
	select {
	case <-s.release:
		return s.SQLiteStore.DetachVolume(ctx, id, sid, token, now)
	case <-ctx.Done():
		return volumes.Volume{}, ctx.Err()
	}
}

func TestFenceRemovesNativeSandboxBeforeBlockedVolumeDetach(t *testing.T) {
	ctx := t.Context()
	h, engine := fenceTestHarness(t)
	store := &blockingFenceDetachStore{started: make(chan struct{}), release: make(chan struct{})}
	manager, catalog, objects := fenceTestObjectVolumes(t, func(s *volumes.SQLiteStore) volumes.Store {
		store.SQLiteStore = s
		return store
	}, "work")
	h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
	startRemoteSuspensionHarness(t, h, engine, false)
	a := h.agent
	waitBalloonCapacity(t, a)
	req := h.request()
	req.Volumes = []VolumeAttachmentRequest{{VolumeID: "work"}}
	i, err := a.Create(ctx, req)
	mustOK(t, err)
	stage := engine.drives[0].HostPath
	writeVolumeMarker(t, stage, "must not publish while fencing")
	before := objects.puts.Load()

	release := sync.OnceFunc(func() { close(store.release) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.selfFenceNode(ErrorCodeNodeIncarnationFenced)
	}()
	defer func() {
		release()
		<-done
	}()

	select {
	case <-store.started:
	case <-time.After(3 * time.Second):
		t.Fatal("fence did not reach detach")
	}
	running, err := engine.IsRunning(ctx, i)
	mustOK(t, err)
	if running {
		t.Fatal("detach reached the catalog before native removal")
	}
	if _, err := catalog.GetAttachment(ctx, "work", i.ID); err != nil {
		t.Fatalf("blocked detach did not retain the attachment: %v", err)
	}
	release()
	<-done
	if _, err := catalog.GetAttachment(ctx, "work", i.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
		t.Fatalf("detach did not return the fenced attachment: %v", err)
	}
	if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) || objects.puts.Load() != before {
		t.Fatalf("fence did not discard the dirty stage: stat=%v puts=%d", err, objects.puts.Load()-before)
	}
}

func TestFencePreservesAllStagesUntilNativeRemovalRetry(t *testing.T) {
	for _, fence := range []string{"node", "lease"} {
		t.Run(fence, func(t *testing.T) {
			ctx := t.Context()
			h, engine := fenceTestHarness(t)
			manager, catalog, objects := fenceTestObjectVolumes(t, func(s *volumes.SQLiteStore) volumes.Store {
				return fenceRenewalStore{SQLiteStore: s, err: volumes.ErrStaleFenceToken}
			}, "lost", "other")
			h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
			startRemoteSuspensionHarness(t, h, engine, false)
			a := h.agent
			waitBalloonCapacity(t, a)
			req := h.request()
			req.Volumes = []VolumeAttachmentRequest{{VolumeID: "lost"}, {VolumeID: "other", MountPath: "/data"}}
			i, err := a.Create(ctx, req)
			mustOK(t, err)
			drives := engine.drives
			for _, drive := range drives {
				writeVolumeMarker(t, drive.HostPath, "uncommitted "+drive.VolumeID)
			}
			before := objects.puts.Load()
			engine.mu.Lock()
			engine.removeErr = true
			engine.mu.Unlock()

			if fence == "node" {
				a.selfFenceNode(ErrorCodeNodeIncarnationFenced)
			} else {
				set, unlock := a.lockVolumes(i.ID)
				nodeFenced, triggers := a.renew(ctx, i.ID, set, true)
				unlock()
				if nodeFenced || len(triggers) != 1 || triggers[0].volumeID != "lost" {
					t.Fatalf("unexpected renewal fence: node=%t triggers=%+v", nodeFenced, triggers)
				}
				a.terminateVolumeFencedSandbox(i.ID, triggers[0].volumeID, triggers[0].code)
			}

			running, err := engine.IsRunning(ctx, i)
			mustOK(t, err)
			if !running {
				t.Fatal("failed native removal did not leave the sandbox running")
			}
			set, unlock := a.lockVolumes(i.ID)
			aborting := make(map[string]bool)
			for _, b := range set.bindings {
				aborting[b.VolumeID] = b.abort && b.staged != nil
			}
			unlock()
			if !aborting["lost"] || !aborting["other"] {
				t.Fatalf("failed native removal lost a stage or its abort flag: %v", aborting)
			}
			for _, drive := range drives {
				checkVolumeMarker(t, drive.HostPath, "uncommitted "+drive.VolumeID)
				if _, err := catalog.GetAttachment(ctx, drive.VolumeID, i.ID); err != nil {
					t.Fatalf("failed native removal detached %s: %v", drive.VolumeID, err)
				}
			}

			engine.mu.Lock()
			engine.removeErr = false
			engine.mu.Unlock()
			waitIdlePhase(t, a, i.ID, "removed", time.Now().Add(3*time.Second))
			running, err = engine.IsRunning(ctx, i)
			mustOK(t, err)
			if running || objects.puts.Load() != before {
				t.Fatalf("cancellation retry kept the sandbox alive or published dirty writes: running=%t puts=%d", running, objects.puts.Load()-before)
			}
			for _, drive := range drives {
				if _, err := os.Stat(drive.HostPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("successful retry retained stage for %s: %v", drive.VolumeID, err)
				}
				if _, err := catalog.GetAttachment(ctx, drive.VolumeID, i.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
					t.Fatalf("successful retry retained attachment for %s: %v", drive.VolumeID, err)
				}
			}
		})
	}
}

type fenceRenewalStore struct {
	*volumes.SQLiteStore
	err error
}

func (s fenceRenewalStore) RenewLease(ctx context.Context, id, sid string, token uint64, expiry, now time.Time) (volumes.Attachment, error) {
	if id == "lost" {
		return volumes.Attachment{}, s.err
	}
	return s.SQLiteStore.RenewLease(ctx, id, sid, token, expiry, now)
}

func TestVolumeLeaseAuthorityLostKillsOwningSandboxOnly(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"authority_lost", volumes.ErrStaleFenceToken},
		{"transient_until_expiry", &controllerVolumeRPCError{StatusCode: http.StatusServiceUnavailable, Transient: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			h, engine := fenceTestHarness(t)
			manager, catalog, objects := fenceTestObjectVolumes(t, func(s *volumes.SQLiteStore) volumes.Store {
				return fenceRenewalStore{SQLiteStore: s, err: tc.err}
			}, "lost", "kept")
			h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
			startRemoteSuspensionHarness(t, h, engine, false)
			defer h.stop()
			waitBalloonCapacity(t, h.agent)
			s := h.agent
			q := h.request()
			q.Volumes = []VolumeAttachmentRequest{{VolumeID: "lost"}}
			loser, err := s.Create(ctx, q)
			mustOK(t, err)
			stage := engine.drives[0].HostPath
			writeVolumeMarker(t, stage, "discard this")
			q = h.request()
			q.Volumes = []VolumeAttachmentRequest{{VolumeID: "kept"}}
			winner, err := s.Create(ctx, q)
			mustOK(t, err)
			writeVolumeMarker(t, engine.drives[0].HostPath, "leave this alone")
			before := objects.puts.Load()
			a := h.agent
			now := time.Now().UTC().Truncate(time.Millisecond)
			setWallTime(a, now)
			expires := now.Add(2 * time.Second)
			for _, id := range []string{loser.ID, winner.ID} {
				set, unlock := a.lockVolumes(id)
				set.bindings[0].renewal.next = now
				if id == loser.ID && tc.name == "transient_until_expiry" {
					set.bindings[0].LeaseExpiresAt = expires
				}
				a.scheduleVolumeRenewal(id, set)
				unlock()
			}
			a.expiryWheel.Advance(now.Add(100 * time.Millisecond))
			waitRenewal := func(id string, observed func() bool) {
				t.Helper()
				deadline := time.Now().Add(3 * time.Second)
				for !observed() {
					if time.Now().After(deadline) {
						t.Fatalf("no renewal observation for %s", id)
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
			waitRenewal(winner.ID, func() bool {
				status := a.volumeRenewals.snapshot(winner.ID)
				return status != nil && status.LastSuccessAt != nil
			})
			if tc.name == "transient_until_expiry" {
				waitRenewal(loser.ID, func() bool {
					status := a.volumeRenewals.snapshot(loser.ID)
					return status != nil && status.FenceRisk && status.LastErrorCode == "catalog_transient"
				})
				ids, err := engine.RunningIDs(ctx)
				mustOK(t, err)
				if len(ids) != 2 {
					t.Fatalf("transient error killed a sandbox before expiry: %v", ids)
				}
				setWallTime(a, expires)
				a.expiryWheel.Advance(expires.Add(100 * time.Millisecond))
			}
			waitIdlePhase(t, a, loser.ID, "removed", time.Now().Add(3*time.Second))
			ids, err := engine.RunningIDs(ctx)
			mustOK(t, err)
			if len(ids) != 1 || !ids[winner.ID] || a.selfFenced.Load() || objects.puts.Load() != before {
				t.Fatalf("volume fence affected the wrong authority or published dirty data: active=%v puts=%d", ids, objects.puts.Load()-before)
			}
			if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("volume fence retained working copy: %v", err)
			}
			lease, err := catalog.GetAttachment(ctx, "kept", winner.ID)
			mustOK(t, err)
			if lease.State != volumes.AttachmentStateAttached || lease.LeaseExpiresAt.Before(now.Add(volumes.MaxLeaseTTL-time.Second)) {
				t.Fatalf("other sandbox lease was not renewed: %+v", lease)
			}
			checkVolumeMarker(t, engine.drives[0].HostPath, "leave this alone")
			assertFenceAdmission(t, h, "")
		})
	}
}

// A launch already dispatched to the native helper may appear after the
// helper's first removal has completed, despite cancellation of the RPC.
type lateFenceStartupEngine struct {
	*stateEngine
	entered, launch, removed chan struct{}
	firstRemoval             sync.Once
}

func (e *lateFenceStartupEngine) Provision(ctx context.Context, i core.Instance, storage core.Storage) (core.LifecycleResult, error) {
	close(e.entered)
	<-e.launch
	return e.stateEngine.Provision(context.WithoutCancel(ctx), i, storage)
}

func (e *lateFenceStartupEngine) Remove(ctx context.Context, i core.Instance) error {
	err := e.stateEngine.Remove(ctx, i)
	e.firstRemoval.Do(func() { close(e.removed) })
	return err
}

func TestControllerFenceSignalCancelsAndReclaimsLateStartup(t *testing.T) {
	h, _ := fenceTestHarness(t)
	engine := &lateFenceStartupEngine{stateEngine: h.engine, entered: make(chan struct{}), launch: make(chan struct{}), removed: make(chan struct{})}
	startRemoteSuspensionHarness(t, h, engine, false)
	defer h.stop()
	var release sync.Once
	defer release.Do(func() { close(engine.launch) })
	waitBalloonCapacity(t, h.agent)
	req := h.request()
	a := h.agent
	started := make(chan error, 1)
	go func() {
		_, err := a.Create(t.Context(), req)
		started <- err
	}()
	wait := func(ch <-chan struct{}, event string) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatalf("no %s", event)
		}
	}
	wait(engine.entered, "native startup")
	_, unlock := a.lockVolumes(req.ID)
	a.signalControllerFence()
	unlock()
	wait(engine.removed, "initial fence teardown")
	release.Do(func() { close(engine.launch) })
	select {
	case err := <-started:
		if err == nil {
			t.Fatal("in-flight startup succeeded after node fence")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight startup did not settle")
	}
	waitIdlePhase(t, a, req.ID, "removed", time.Now().Add(3*time.Second))
	ids, err := engine.RunningIDs(t.Context())
	mustOK(t, err)
	if len(ids) != 0 {
		t.Fatalf("native launch crossed node fence: %v", ids)
	}
	assertFenceAdmission(t, h, AdmissionFenceNodeFenced)
}

func awaitFenceEvent(t *testing.T, done <-chan struct{}, event string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("no %s", event)
	}
}

type blockingFenceRemoveEngine struct {
	*stateEngine
	entered, release chan struct{}
	once             sync.Once
}

func (e *blockingFenceRemoveEngine) Remove(ctx context.Context, i core.Instance) error {
	e.once.Do(func() { close(e.entered) })
	<-e.release
	return e.stateEngine.Remove(ctx, i)
}

func TestFencePersistsBeforeNativeTeardownSettles(t *testing.T) {
	h, _ := fenceTestHarness(t)
	e := &blockingFenceRemoveEngine{stateEngine: h.engine, entered: make(chan struct{}), release: make(chan struct{})}
	s := startRemoteSuspensionHarness(t, h, e, false)
	a := h.agent
	waitBalloonCapacity(t, a)
	_, err := s.Create(t.Context(), h.request())
	mustOK(t, err)

	release := sync.OnceFunc(func() { close(e.release) })
	defer release()
	a.signalControllerFence()
	awaitFenceEvent(t, e.entered, "native removal")
	a.joinFencePersistence()
	var incarnation string
	mustOK(t, a.journal.reader().QueryRow("SELECT value FROM authority WHERE key='fenced_incarnation'").Scan(&incarnation))
	if incarnation != a.Incarnation() {
		t.Fatalf("durable fence = %q, want %q", incarnation, a.Incarnation())
	}
	release()
}

func TestFenceKillsWithWriterBlockedAndJoinsPersistenceOnClose(t *testing.T) {
	h, e := fenceTestHarness(t)
	s := startRemoteSuspensionHarness(t, h, e, false)
	a := h.agent
	waitBalloonCapacity(t, a)
	i, err := s.Create(t.Context(), h.request())
	mustOK(t, err)

	writer, err := a.journal.db.BeginTx(t.Context(), nil)
	mustOK(t, err)
	defer writer.Rollback()
	_, err = writer.Exec("UPDATE authority SET value=value")
	mustOK(t, err)
	fenced := make(chan struct{})
	go func() {
		a.selfFence()
		close(fenced)
	}()
	awaitFenceEvent(t, fenced, "bounded fence return with locked journal writer")
	if alive, err := e.IsRunning(t.Context(), i); alive || err != nil {
		t.Fatalf("locked writer prevented native removal: alive=%v err=%v", alive, err)
	}
	closed := make(chan struct{})
	go func() {
		a.Close()
		close(closed)
	}()
	awaitFenceEvent(t, a.lifeCtx.Done(), "node shutdown")
	mustOK(t, writer.Commit())
	awaitFenceEvent(t, closed, "joined shutdown")
	h.stop()

	reopened, err := New(h.cfg, e, h.resources)
	if reopened != nil {
		reopened.Close()
	}
	if !errors.Is(err, errControllerNodeFenced) {
		t.Fatalf("joining close failed to preserve the fence: %v", err)
	}
}

func TestFenceRetryPersistsAfterTeardownConverged(t *testing.T) {
	// Drive the retry tick directly, without a second fence signal or shutdown.
	a := &Agent{journal: newCacheJournal(t)}
	a.markSelfFenced()
	_, err := a.journal.db.Exec(`CREATE TRIGGER reject_fence BEFORE INSERT ON authority
		WHEN NEW.key='fenced_incarnation' BEGIN SELECT RAISE(ABORT,'temporary fence write failure'); END`)
	mustOK(t, err)
	awaitFenceEvent(t, a.persistFence(), "initial fence write")
	_, err = a.journal.db.Exec("DROP TRIGGER reject_fence")
	mustOK(t, err)

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	a.retryFencedTeardown(cancelled)
	a.joinFencePersistence()
	var incarnation string
	if err := a.journal.reader().QueryRow("SELECT value FROM authority WHERE key='fenced_incarnation'").Scan(&incarnation); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unexpected durable marker before live retry: %q, %v", incarnation, err)
	}

	a.retryFencedTeardown(t.Context())
	a.joinFencePersistence()
	mustOK(t, a.journal.reader().QueryRow("SELECT value FROM authority WHERE key='fenced_incarnation'").Scan(&incarnation))
	if incarnation != a.Incarnation() {
		t.Fatalf("retry persisted %q, want %q", incarnation, a.Incarnation())
	}
}

func TestFenceDrainRetriesFailedPersistence(t *testing.T) {
	h, e := fenceTestHarness(t)
	startRemoteSuspensionHarness(t, h, e, false)
	a := h.agent
	_, err := a.journal.db.Exec(`CREATE TRIGGER reject_fence BEFORE INSERT ON authority
		WHEN NEW.key='fenced_incarnation' BEGIN SELECT RAISE(ABORT,'temporary fence write failure'); END`)
	mustOK(t, err)
	a.selfFence()
	var incarnation string
	if err := a.journal.reader().QueryRow("SELECT value FROM authority WHERE key='fenced_incarnation'").Scan(&incarnation); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected injected fence write failure, got marker %q, error %v", incarnation, err)
	}
	_, err = a.journal.db.Exec("DROP TRIGGER reject_fence")
	mustOK(t, err)
	a.drainControllerFence()
	a.joinFencePersistence()
	mustOK(t, a.journal.reader().QueryRow("SELECT value FROM authority WHERE key='fenced_incarnation'").Scan(&incarnation))
	if incarnation != a.Incarnation() {
		t.Fatalf("drain did not retry the exact incarnation: %q", incarnation)
	}
}

type lateFenceEffect struct {
	entered, cancelled, release chan struct{}
}

func newLateFenceEffect() *lateFenceEffect {
	return &lateFenceEffect{entered: make(chan struct{}), cancelled: make(chan struct{}), release: make(chan struct{})}
}

// Model a process start/thaw that is already dispatched to the native helper
// when cancellation arrives but whose effect is not observed until later.
func (e *lateFenceEffect) launch(ctx context.Context, engine *stateEngine, i core.Instance) error {
	close(e.entered)
	<-ctx.Done()
	close(e.cancelled)
	<-e.release
	engine.mu.Lock()
	engine.live[i.ID] = i
	engine.mu.Unlock()
	return nil
}

func TestRemovalSettlesPendingSibling(t *testing.T) {
	for _, winner := range []string{"remove:", "fence-remove:"} {
		for _, via := range []string{"executor", "witness"} {
			t.Run(winner+via, func(t *testing.T) {
				h, e := autoPauseHarness(t, 12000, 12003)
				startSuspensionHarness(t, h, e, true)
				a, ctx := h.agent, t.Context()
				i, err := a.Create(ctx, h.request())
				mustOK(t, err)
				first := "remove:"
				if winner == first {
					first = "fence-remove:"
				}
				remove := func(prefix string) error {
					return remoteError(a.execute(ctx, command{Operation: "remove", ID: i.ID, Key: prefix + i.ID}))
				}
				e.mu.Lock()
				e.removeErr = true
				e.mu.Unlock()
				requirePending(t, remove(first))
				e.mu.Lock()
				e.removeErr = false
				e.mu.Unlock()
				if via == "witness" {
					faultCompletion(t, h)
					requirePending(t, remove(winner))
					clearCompletionFault(t, h)
					report, err := a.Reconcile(ctx, winner+i.ID)
					mustOK(t, err)
					if report.Recovered != 1 {
						t.Fatalf("witness did not settle removal: %+v", report)
					}
				} else {
					mustOK(t, remove(winner))
				}
				success, err := json.Marshal(response{})
				mustOK(t, err)
				var done int
				mustOK(t, a.journal.reader().QueryRow(`SELECT count(*) FROM operations WHERE sid=? AND key IN (?,?)
					AND phase='done' AND result=?`, i.ID, first+i.ID, winner+i.ID, success).Scan(&done))
				if done != 2 {
					t.Fatalf("expected two successful removal outcomes, got %d", done)
				}
				a.mu.Lock()
				a.terminalSeen = map[string]time.Time{i.ID: a.wallTime().Add(-a.terminalRetentionWindow() - time.Minute)}
				a.mu.Unlock()
				if a.pruneTerminalEntities() != 1 {
					t.Fatal("pending sibling blocked GC")
				}
			})
		}
	}
}

func TestFenceInitialWaveOutrunsBlockedOperationSettlement(t *testing.T) {
	h, _ := fenceTestHarness(t)
	startRemoteSuspensionHarness(t, h, h.engine, true)
	a := h.agent
	// More unresolved operations than teardown workers. Each represents a
	// dispatch with an unacknowledged effect, even after its VM is removed.
	ops := make(map[string]*fencedOp, 12)
	finish := sync.OnceFunc(func() {
		for id, op := range ops {
			a.finishFencedOp(id, op)
		}
	})
	defer finish()
	for range 12 {
		id, err := a.newID(false)
		mustOK(t, err)
		a.mu.Lock()
		_, op := a.beginFencedOpLocked(t.Context(), id)
		a.mu.Unlock()
		h.engine.mu.Lock()
		h.engine.live[id] = core.Instance{ID: id}
		h.engine.mu.Unlock()
		ops[id] = op
	}
	fenced := make(chan struct{})
	go func() {
		a.selfFence()
		close(fenced)
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for {
		live, err := h.engine.RunningIDs(ctx)
		mustOK(t, err)
		if len(live) == 0 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("initial kill was blocked on settlement; survivors: %v", live)
		case <-time.After(time.Millisecond):
		}
	}
	finish()
	awaitFenceEvent(t, fenced, "operation settlement")
}

type lateFenceStepEngine struct {
	*nativeStepEngine
	effect *lateFenceEffect
}

func (e *lateFenceStepEngine) RestoreStepInPlace(ctx context.Context, i core.Instance, _ core.Storage, _ core.Snapshot) error {
	return e.effect.launch(ctx, e.stateEngine, i)
}

type lateFenceSuspensionEngine struct {
	*remoteSuspensionEngine
	effect *lateFenceEffect
}

func (e *lateFenceSuspensionEngine) ResumeResident(ctx context.Context, i core.Instance, _ core.Storage, _ worker.SuspensionIntent) error {
	return e.effect.launch(ctx, e.stateEngine, i)
}

func (e *lateFenceSuspensionEngine) RestoreSuspended(ctx context.Context, i core.Instance, _ core.Storage, _ core.Snapshot, _ worker.SuspensionIntent) error {
	return e.effect.launch(ctx, e.stateEngine, i)
}

func (e *lateFenceSuspensionEngine) RestoreSuspendedCheckpoint(ctx context.Context, i core.Instance, _ core.Storage, _ core.Snapshot, _ checkpointstore.RuntimeIdentity, _ worker.SuspensionIntent) error {
	return e.effect.launch(ctx, e.stateEngine, i)
}

func verifyConvergedFence(t *testing.T, h *harness, effect *lateFenceEffect, result <-chan error, target, unrelated core.Instance) {
	t.Helper()
	a := h.agent
	release := sync.OnceFunc(func() { close(effect.release) })
	defer release()
	awaitFenceEvent(t, effect.entered, "native operation dispatch")
	fenced := make(chan struct{})
	go func() {
		a.selfFence()
		close(fenced)
	}()
	awaitFenceEvent(t, effect.cancelled, "native operation context cancellation")

	// The operation is still blocked. Initial removal must reach the other
	// execution and cannot discharge the target's custody prematurely.
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for {
		ids, err := h.engine.RunningIDs(ctx)
		mustOK(t, err)
		if !ids[target.ID] && !ids[unrelated.ID] {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("initial kill waited on a blocked operation: %v", ids)
		case <-time.After(time.Millisecond):
		}
	}
	select {
	case <-fenced:
		t.Fatal("fence returned while the operation could still start a VM")
	default:
	}
	release()
	select {
	case err := <-result:
		requirePending(t, err)
	case <-ctx.Done():
		t.Fatal("fenced operation did not return")
	}
	awaitFenceEvent(t, fenced, "second native removal")
	ids, err := h.engine.RunningIDs(t.Context())
	mustOK(t, err)
	if ids[target.ID] || ids[unrelated.ID] {
		t.Fatalf("fenced operation escaped native convergence: %v", ids)
	}
}

func TestFenceConvergesAfterLateRewind(t *testing.T) {
	h, _ := fenceTestHarness(t)
	e := &lateFenceStepEngine{nativeStepEngine: &nativeStepEngine{stateEngine: h.engine}, effect: newLateFenceEffect()}
	s := startRemoteSuspensionHarness(t, h, e, true)
	waitBalloonCapacity(t, h.agent)
	i, err := s.Create(t.Context(), h.request())
	mustOK(t, err)
	unrelated, err := s.Create(t.Context(), h.request())
	mustOK(t, err)
	id := rewindIdentity(i)
	a := h.agent
	step := rewindTestCapture(t, a.rewind, id, "fence")
	result := make(chan error, 1)
	go func() {
		_, err := a.rewind.Rewind(t.Context(), RewindRequest{Identity: id, Step: step.Name})
		result <- err
	}()
	verifyConvergedFence(t, h, e.effect, result, i, unrelated)
}

func TestFenceConvergesAfterLateSuspensionRestore(t *testing.T) {
	for _, mode := range []string{"resident", "hibernate", "remote"} {
		t.Run(mode, func(t *testing.T) {
			h, base := fenceTestHarness(t)
			if mode != "resident" {
				store := remoteSuspensionS3(t)
				h.cfg.CheckpointStore = &store.config
				h.cfg.HTTPPorts = []int{8080, 3000}
			}
			model := newCheckpointModel(h.engine)
			model.poolUUID = h.resources.Identity()
			remote := &remoteSuspensionEngine{
				suspensionStateEngine: base.suspensionStateEngine, checkpointBackend: model, model: model,
				portable: map[string]string{}, restoreIntents: map[string]worker.SuspensionIntent{},
			}
			e := &lateFenceSuspensionEngine{remoteSuspensionEngine: remote, effect: newLateFenceEffect()}
			s := startRemoteSuspensionHarness(t, h, e, true)
			waitBalloonCapacity(t, h.agent)
			i, err := s.Create(t.Context(), h.request())
			mustOK(t, err)
			unrelated, err := s.Create(t.Context(), h.request())
			mustOK(t, err)
			ext := s.(SuspensionService)
			_, err = ext.Suspend(t.Context(), i.ID, mode, "cut")
			mustOK(t, err)
			result := make(chan error, 1)
			go func() {
				_, err := ext.Resume(t.Context(), i.ID, "fenced")
				result <- err
			}()
			verifyConvergedFence(t, h, e.effect, result, i, unrelated)
		})
	}
}

type fenceRecoveryEngine struct {
	*suspensionStateEngine
	proof      *lateFenceEffect
	recovering atomic.Bool
}

func (e *fenceRecoveryEngine) ProveSuspensionRunning(ctx context.Context, _ core.Instance, _ core.Storage, _ worker.SuspensionIntent) (core.LifecycleResult, error) {
	if !e.recovering.Load() {
		return core.LifecycleResult{}, errors.New("thaw completion probe unavailable")
	}
	close(e.proof.entered)
	<-ctx.Done()
	close(e.proof.cancelled)
	<-e.proof.release
	// The in-flight proof can return a running observation from before kill.
	return core.LifecycleResult{}, nil
}

func TestFenceCancelsSuspensionRecoveryBeforeReadyCommit(t *testing.T) {
	h, base := fenceTestHarness(t)
	e := &fenceRecoveryEngine{suspensionStateEngine: base.suspensionStateEngine, proof: newLateFenceEffect()}
	s := startRemoteSuspensionHarness(t, h, e, true)
	a := h.agent
	waitBalloonCapacity(t, a)
	i, err := s.Create(t.Context(), h.request())
	mustOK(t, err)
	ext := s.(SuspensionService)
	_, err = ext.Suspend(t.Context(), i.ID, "resident", "freeze")
	mustOK(t, err)
	_, err = ext.Resume(t.Context(), i.ID, "thaw")
	requirePending(t, err)

	type outcome struct {
		report ReconcileReport
		err    error
	}
	done := make(chan outcome, 1)
	e.recovering.Store(true)
	go func() {
		report, err := s.Reconcile(t.Context(), "resume:"+i.ID+":thaw")
		done <- outcome{report, err}
	}()
	release := sync.OnceFunc(func() { close(e.proof.release) })
	defer release()
	awaitFenceEvent(t, e.proof.entered, "in-flight recovery proof")
	a.signalControllerFence()
	awaitFenceEvent(t, e.proof.cancelled, "recovery proof cancellation")
	release()
	select {
	case out := <-done:
		mustOK(t, out.err)
		if out.report.Recovered != 0 || len(out.report.Unknown) != 1 || out.report.Unknown[0].Entity != i.ID {
			t.Fatalf("fenced recovery advertised ready or lost uncertainty: %+v", out.report)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("fenced recovery did not settle")
	}
}

// Ensure the fencing wire helper cannot mistake an incomplete response for
// authority, even if a future controller adds diagnostics.
func TestHeartbeatFenceRequiresExactIdentityAndConflict(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		ok     bool
	}{
		{409, `{"error_code":"node_incarnation_fenced","nodeId":"node","fencedIncarnation":"boot","extra":42}`, true},
		{503, `{"error_code":"node_incarnation_fenced","nodeId":"node","fencedIncarnation":"boot"}`, false},
		{409, `{"error_code":"node_incarnation_fenced","nodeId":"other","fencedIncarnation":"boot"}`, false},
		{409, `{"error_code":"node_incarnation_fenced","nodeId":"node"}`, false},
		{409, `{"error_code":"node_incarnation_fenced","nodeId":"node","fencedIncarnation":"boot"`, false},
	} {
		if got := parseHeartbeatFence(tc.status, []byte(tc.body), "node", "boot"); got != tc.ok {
			t.Errorf("status=%d body=%s: fenced=%t, want %t", tc.status, tc.body, got, tc.ok)
		}
	}
}

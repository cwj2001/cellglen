package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/nodeagent/checkpointtest"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/cwj2001/cellglen/internal/volumes"
)

type volumeRecoveryFixture struct {
	recoveryFixture
	pg        testpg.Config
	leases    *PostgresFailoverLeaseStore
	manager   *volumes.Manager
	clock     time.Time
	mu        sync.Mutex
	intercept func(http.ResponseWriter, *http.Request) bool
}

func newVolumeRecoveryFixture(t *testing.T) *volumeRecoveryFixture {
	t.Helper()
	f := &volumeRecoveryFixture{pg: testpg.New(t), clock: time.Now()}
	objects := make(map[string][]byte)
	cfg := checkpointtest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.intercept == nil || !f.intercept(w, r) {
			checkpointtest.ServeObjects(w, r, objects)
		}
	}))
	store, err := checkpointstore.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.recoveryFixture = recoveryOnNodes(t, store, "node-a", "node-b")
	f.a.cfg.CheckpointStore = &cfg
	f.a.cfg.DataDir, f.a.cfg.PostgresDSNFile, f.a.cfg.PostgresSchema = f.pg.DataDir, f.pg.DSNFile, f.pg.Schema
	f.a.cfg.Volumes = &VolumesConfig{Enabled: true, Backend: "object"}
	f.a.router.byID["node-b"].info.SupportsRelocatableVolumes = true
	api, err := openVolumes(t.Context(), &f.a.cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { api.store.Close() })
	f.manager, f.a.volumes = api.manager, api
	f.restartController(t)
	return f
}

func (f *volumeRecoveryFixture) restartController(t *testing.T) {
	t.Helper()
	f.leases = openTestFailoverLeases(t, f.pg, func() time.Time { return f.clock })
	cfg := *f.a.cfg.NodeFailover
	cfg.Now = func() time.Time { return f.clock }
	cfg.Leases = f.leases
	controller, err := f.a.newNodeFailover(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.a = controller.cfg.Observer.(*serverFailover)
	f.a.failover = controller
}

func (f *volumeRecoveryFixture) interceptS3(hook func(http.ResponseWriter, *http.Request) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.intercept = hook
}

func (f *volumeRecoveryFixture) addReceiver(t *testing.T, id string, capability bool) (*executionNode, *checkpointHTTPAuthority) {
	t.Helper()
	target := &checkpointHTTPAuthority{accepted: make(map[string]checkpointHTTPAccepted)}
	node := checkpointHTTPNode(id, target)
	node.info.SupportsRelocatableVolumes = capability
	if err := f.a.router.install(node); err != nil {
		t.Fatal(err)
	}
	return node, target
}

func testWorkspaceRef(slot int, id, mount string, readOnly bool) checkpointstore.WorkspaceVolumeRef {
	return checkpointstore.WorkspaceVolumeRef{Slot: slot, VolumeID: id, MountPath: mount, ReadOnly: readOnly, SizeBytes: 8 << 20,
		ManifestKey:    "checkpoints/volume-store/volumes/" + id + "/manifests/00000000000000000001-00000000000000000001.json",
		ManifestSHA256: strings.Repeat("a", 64), ImageSHA256: strings.Repeat("b", 64)}
}

func setLeasedCapture(spec *checkpointstore.ForkSpec, refs ...checkpointstore.WorkspaceVolumeRef) {
	spec.WorkspaceLeases = checkpointstore.WorkspaceLeased
	spec.WorkspaceVolumes = refs
}

func (f *volumeRecoveryFixture) publishLeased(t *testing.T, refs ...checkpointstore.WorkspaceVolumeRef) (checkpointstore.Receipt, map[string]uint64) {
	t.Helper()
	ctx := t.Context()
	tokens := make(map[string]uint64, len(refs))
	for _, ref := range refs {
		// Provision catalog metadata only. This exercises the controller's
		// actual PG lease transfer; StagePinned runs on the node, not here.
		v, err := f.a.volumes.store.CreateVolume(ctx, volumes.Volume{
			ID: ref.VolumeID, Name: ref.VolumeID, MountPath: ref.MountPath, SizeMiB: ref.SizeBytes >> 20,
			State: volumes.VolumeStateAvailable, Filesystem: volumes.FilesystemExt4, Revision: 1, CreatedAt: f.clock, UpdatedAt: f.clock,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, lease, err := f.manager.Attach(ctx, volumes.AttachSpec{VolumeID: v.ID, SandboxID: f.id, NodeID: f.source.config.ID, MountPath: ref.MountPath, ReadOnly: ref.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := f.manager.PrepareSuspend(ctx, v.ID, f.id, lease.FenceToken); err != nil {
			t.Fatal(err)
		}
		tokens[v.ID] = lease.FenceToken
	}
	base := checkpointtest.Publish(t, f.a.checkpoints, "base", []byte("base"), nil)
	r := f.publish(t, base, "leased-head", func(spec *checkpointstore.ForkSpec) { setLeasedCapture(spec, refs...) })
	f.pin(t, r, f.clock)
	return r, tokens
}

func (f *volumeRecoveryFixture) pins(t *testing.T, r checkpointstore.Receipt) []checkpointstore.Pin {
	t.Helper()
	pins, err := f.a.checkpoints.ListPins(t.Context(), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	return pins
}

func (f *volumeRecoveryFixture) pending(t *testing.T, r checkpointstore.Receipt) VolumeHandoff {
	t.Helper()
	handoff, ok, err := f.leases.PendingVolumeHandoff(t.Context(), f.id, r.ManifestSHA256)
	if err != nil || !ok {
		t.Fatalf("expected relocated %s: ok=%v err=%v", r.ID, ok, err)
	}
	return handoff
}

func (f *volumeRecoveryFixture) acquire(t *testing.T) RelocationLease {
	t.Helper()
	lease, ok, err := f.leases.TryAcquireRelocationLease(t.Context(), f.id, f.source.config.ID, "probe", time.Minute)
	if err != nil || !ok {
		t.Fatalf("acquire source %s: ok=%v err=%v", f.id, ok, err)
	}
	store := f.leases
	t.Cleanup(func() {
		if err := store.ReleaseRelocationLease(context.Background(), lease); err != nil {
			t.Error(err)
		}
	})
	return lease
}

func (f *volumeRecoveryFixture) assertBindings(t *testing.T, node, id string, tokens map[string]uint64, bump uint64, state volumes.AttachmentState) {
	t.Helper()
	attachments, err := f.manager.ListNodeAttachments(t.Context(), node)
	if err != nil || len(attachments) != len(tokens) {
		t.Fatalf("bindings on %s: %+v, %v", node, attachments, err)
	}
	for _, a := range attachments {
		if token, ok := tokens[a.VolumeID]; !ok || a.NodeID != node || a.SandboxID != id || a.State != state || a.FenceToken != token+bump {
			t.Fatalf("wrong relocated binding: %+v, original tokens=%v bump=%d", a, tokens, bump)
		}
	}
}

type workspaceFailoverReceiver struct {
	nodeagent.Service
	restore func(context.Context, checkpointstore.Receipt, nodeagent.CreateRequest) (core.Instance, error)
}

func (r workspaceFailoverReceiver) RestoreCheckpoint(ctx context.Context, receipt checkpointstore.Receipt, command nodeagent.CreateRequest) (core.Instance, error) {
	return r.restore(ctx, receipt, command)
}

type workspaceFailoverSelector func(context.Context, FailoverSandbox, []ObservedNodeHealth) (ObservedNodeHealth, error)

func (s workspaceFailoverSelector) SelectTarget(ctx context.Context, sb FailoverSandbox, nodes []ObservedNodeHealth) (ObservedNodeHealth, error) {
	return s(ctx, sb, nodes)
}

func matchingPrimaryPin(r *http.Request, receipt checkpointstore.Receipt, sandboxID string) bool {
	return strings.HasSuffix(r.URL.Path, "/v1/pins/"+receipt.ID+"/"+sandboxID+".json")
}

func denyTestS3Operation(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(w, "<Error><Code>AccessDenied</Code></Error>")
}

func TestFailoverVolumeHandoffReplaysAfterPinCrash(t *testing.T) {
	ctx := t.Context()
	f := newVolumeRecoveryFixture(t)
	r, tokens := f.publishLeased(t, testWorkspaceRef(0, "work", "/workspace", false), testWorkspaceRef(3, "cache", "/mnt/cache", true))
	if err := f.a.checkpoints.BackfillNodePins(ctx); err != nil {
		t.Fatal(err)
	}
	b := f.a.router.byID["node-b"]
	c, other := f.addReceiver(t, "node-c", false)
	// An older, higher-capacity peer must not get a leased checkpoint.
	c.config.MaxInstances = b.config.MaxInstances + 10
	bid, err := replacementID(b.info.RouteTag, f.id, r.ManifestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	f.interceptS3(func(w http.ResponseWriter, request *http.Request) bool {
		if request.Method == http.MethodPut && matchingPrimaryPin(request, r, bid) {
			denyTestS3Operation(w)
			return true
		}
		return false
	})
	if err := f.a.failover.ReconcileOnce(ctx); err == nil {
		t.Fatal("expected the replacement pin write to fail after PG committed")
	}
	intent := f.pending(t, r)
	if intent.TargetSandboxID != bid || !intent.RestoreCommand.AdoptVolumeLeases || intent.RestoreCommand.TimeoutSeconds != 60 || f.target.contacts != 0 || other.contacts != 0 {
		t.Fatalf("pin failure dispatched or lost its exact command: %+v, B=%d C=%d", intent, f.target.contacts, other.contacts)
	}
	if pins := f.pins(t, r); len(pins) != 1 || pins[0].SandboxID != f.id {
		t.Fatalf("source pin changed before receiver admission: %+v", pins)
	}
	f.assertBindings(t, "node-b", bid, tokens, 1, volumes.AttachmentStateSuspendedBound)

	f.interceptS3(nil)
	f.restartController(t)
	list, err := f.a.ListNodeSandboxes(ctx, "node-a")
	if err != nil || len(list) != 1 || list[0].PendingReplacementID != "" || list[0].PendingHandoffNodeID != "node-b" || list[0].PendingHandoffSandboxID != bid {
		t.Fatalf("S3 truth and PG intent were not independently discovered: %+v, %v", list, err)
	}
	if err := f.a.VerifyPinnedCheckpoint(ctx, list[0]); err != nil {
		t.Fatal(err)
	}
	b.heartbeat.ActiveInstances = b.config.MaxInstances
	b.info.SupportsRelocatableVolumes = false
	c.info.SupportsRelocatableVolumes = true
	if err := f.a.failover.ReconcileOnce(ctx); !errors.Is(err, ErrNoHealthyTarget) || f.target.contacts != 0 || other.contacts != 0 {
		t.Fatalf("pending handoff moved to a different node or an unsupported receiver: %v, B=%d C=%d", err, f.target.contacts, other.contacts)
	}
	f.restartController(t)
	b.info.SupportsRelocatableVolumes = true
	// An operator fence can precede observation of drain on this replica.
	// Even replay-only traffic must not reach the retired incarnation.
	f.a.cfg.NodeFailover.FencedIncarnations = map[string]string{b.config.ID: b.info.Owner.Incarnation}
	if err := f.a.failover.ReconcileOnce(ctx); !errors.Is(err, ErrNoHealthyTarget) || f.target.contacts != 0 || other.contacts != 0 {
		t.Fatalf("replayed or redirected a fenced handoff: %v, B=%d C=%d", err, f.target.contacts, other.contacts)
	}
	f.assertBindings(t, "node-b", bid, tokens, 1, volumes.AttachmentStateSuspendedBound)
	f.a.cfg.NodeFailover.FencedIncarnations = nil
	f.restartController(t)
	b.heartbeat.ReadyTemplates = []string{"other-template"}
	f.a.cfg.DefaultTimeoutSeconds = 180
	f.a.failover.cfg.Selector = workspaceFailoverSelector(func(_ context.Context, _ FailoverSandbox, _ []ObservedNodeHealth) (ObservedNodeHealth, error) {
		t.Error("a custom selector intercepted a pending handoff")
		return ObservedNodeHealth{NodeID: "node-c"}, nil
	})
	var deliveries []nodeagent.CreateRequest
	b.service = workspaceFailoverReceiver{Service: f.target, restore: func(ctx context.Context, receipt checkpointstore.Receipt, req nodeagent.CreateRequest) (core.Instance, error) {
		deliveries = append(deliveries, req)
		if hasPin, err := f.a.checkpoints.HasPin(ctx, receipt.ID, req.ID); err != nil || !hasPin {
			t.Errorf("receiver reached without its replacement pin: %v, %v", hasPin, err)
		}
		return f.target.RestoreCheckpoint(ctx, receipt, req)
	}}
	f.target.lostRestoreACK = true
	if err := f.a.failover.ReconcileOnce(ctx); err == nil || f.target.creates != 1 {
		t.Fatalf("expected loss of restore ACK, err=%v creates=%d", err, f.target.creates)
	}
	if again := f.pending(t, r); again.AttemptEpoch != intent.AttemptEpoch || !reflect.DeepEqual(again.RelocatedTokens, intent.RelocatedTokens) {
		t.Fatalf("replay moved custody again: %+v vs %+v", again, intent)
	}
	seenSourceDeletion := false
	f.interceptS3(func(w http.ResponseWriter, req *http.Request) bool {
		if req.Method == http.MethodDelete && strings.HasSuffix(req.URL.Path, "/v1/node-pins/node-a/"+r.ID+"/"+f.id+".json") {
			// The secondary index is not custody. A failure here must not
			// prevent PG completion after the primary is gone.
			denyTestS3Operation(w)
			return true
		}
		if req.Method == http.MethodDelete && matchingPrimaryPin(req, r, f.id) {
			seenSourceDeletion = true
			if _, pending, err := f.leases.PendingVolumeHandoff(req.Context(), f.id, r.ManifestSHA256); err != nil || !pending {
				t.Errorf("handoff completed before source pin deletion: pending=%v, %v", pending, err)
			}
		}
		return false
	})
	f.clock = f.clock.Add(time.Second)
	b.draining = true
	reconcileFailover(t, f.a.failover)
	f.mu.Lock()
	deleted := seenSourceDeletion
	f.mu.Unlock()
	if !deleted || f.target.creates != 1 || len(deliveries) != 2 || other.contacts != 0 || !reflect.DeepEqual(deliveries[0], intent.RestoreCommand) {
		t.Fatalf("wrong receiver replay: deleted=%v deliveries=%+v B=%d C=%d", deleted, deliveries, f.target.creates, other.contacts)
	}
	expectedReplay := intent.RestoreCommand
	expectedReplay.CheckpointAdmission = nodeagent.CheckpointReplayOnly
	if !reflect.DeepEqual(deliveries[1], expectedReplay) {
		t.Fatalf("replay changed its operation identity: %+v vs %+v", deliveries[1], expectedReplay)
	}
	if pins := f.pins(t, r); len(pins) != 1 || pins[0].SandboxID != bid || pins[0].AdoptedFrom != f.id {
		t.Fatalf("incorrect final checkpoint pin: %+v", pins)
	}
	if _, result, err := f.leases.BeginVolumeHandoff(ctx, f.acquire(t), intent); err != nil || result != HandoffCompleted {
		t.Fatalf("successful pin transfer did not complete the handoff: %v, %v", result, err)
	}
}

func TestFailoverVolumeHandoffRollbackProofAndOrdering(t *testing.T) {
	for _, tc := range []struct {
		name          string
		receiverErr   error
		attach        bool
		loseHold      bool
		rollback      bool
		failPinDelete bool
	}{
		{name: "not-accepted", receiverErr: &nodeagent.Error{Code: "not_accepted", Cleaned: true}, rollback: true},
		{name: "verified-abort", receiverErr: &nodeagent.Error{Code: "restore_failed", Started: true, Cleaned: true, VolumesAbortedSuspended: true}, rollback: true, failPinDelete: true},
		{name: "uncertain", receiverErr: io.EOF},
		{name: "native-cleanup-only", receiverErr: &nodeagent.Error{Code: "restore_failed", Started: true, Cleaned: true}},
		{name: "pending-proof", receiverErr: &nodeagent.Error{Code: "operation_pending", Started: true, Pending: true, Cleaned: true, VolumesAbortedSuspended: true}},
		{name: "still-attached", receiverErr: &nodeagent.Error{Code: "restore_failed", Started: true, Cleaned: true, VolumesAbortedSuspended: true}, attach: true},
		{name: "expired-hold", receiverErr: &nodeagent.Error{Code: "restore_failed", Started: true, Cleaned: true, VolumesAbortedSuspended: true}, loseHold: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := newVolumeRecoveryFixture(t)
			r, tokens := f.publishLeased(t, testWorkspaceRef(1, "work", "/workspace", false))
			b := f.a.router.byID["node-b"]
			bid, err := replacementID(b.info.RouteTag, f.id, r.ManifestSHA256)
			if err != nil {
				t.Fatal(err)
			}
			_, other := f.addReceiver(t, "node-c", true)
			deleteCalls := 0
			f.interceptS3(func(w http.ResponseWriter, req *http.Request) bool {
				if req.Method != http.MethodDelete || !matchingPrimaryPin(req, r, bid) {
					return false
				}
				deleteCalls++
				if _, done, err := f.leases.RolledBackVolumeHandoff(req.Context(), f.id, r.ManifestSHA256); !done || err != nil {
					t.Errorf("target pin deletion preceded the rollback commit: %v, %v", done, err)
				}
				if tc.failPinDelete {
					denyTestS3Operation(w)
					return true
				}
				return false
			})
			attach := tc.attach
			b.service = workspaceFailoverReceiver{Service: f.target, restore: func(ctx context.Context, _ checkpointstore.Receipt, command nodeagent.CreateRequest) (core.Instance, error) {
				if attach {
					attach = false
					if _, _, err := f.manager.ReattachOnResume(ctx, volumes.ReattachSpec{VolumeID: "work", SandboxID: command.ID, NodeID: "node-b", FenceToken: tokens["work"] + 1, PreserveFenceToken: true}); err != nil {
						t.Error(err)
					}
				}
				if tc.loseHold {
					f.clock = f.clock.Add(3 * time.Minute)
				}
				return core.Instance{}, tc.receiverErr
			}}
			err = f.a.failover.ReconcileOnce(ctx)
			if !errors.Is(err, tc.receiverErr) || tc.attach && !errors.Is(err, ErrVolumeHandoffConflict) || tc.loseHold && !errors.Is(err, ErrRelocationLeaseHeld) {
				t.Fatalf("unexpected relocation outcome: %v", err)
			}
			f.mu.Lock()
			deletes := deleteCalls
			f.mu.Unlock()
			if !tc.rollback {
				if f.pending(t, r).TargetSandboxID != bid || len(f.pins(t, r)) != 2 || deletes != 0 {
					t.Fatalf("uncertain receiver lost custody, pin deletes=%d", deletes)
				}
				state := volumes.AttachmentStateSuspendedBound
				if tc.attach {
					state = volumes.AttachmentStateAttached
				}
				f.assertBindings(t, "node-b", bid, tokens, 1, state)
				f.restartController(t)
				if err := f.a.failover.ReconcileOnce(ctx); !errors.Is(err, tc.receiverErr) || other.contacts != 0 {
					t.Fatalf("uncertain handoff rerouted: %v, other contacts=%d", err, other.contacts)
				}
				return
			}
			wantPins := 1
			if tc.failPinDelete {
				wantPins++
			}
			if pins := f.pins(t, r); len(pins) != wantPins || deletes != 1 {
				t.Fatalf("rollback pins=%+v deletes=%d", pins, deletes)
			}
			f.assertBindings(t, "node-a", f.id, tokens, 2, volumes.AttachmentStateSuspendedBound)
			f.restartController(t)
			f.interceptS3(func(_ http.ResponseWriter, req *http.Request) bool {
				if req.Method == http.MethodDelete && matchingPrimaryPin(req, r, bid) {
					if _, ok, err := f.leases.RolledBackVolumeHandoff(req.Context(), f.id, r.ManifestSHA256); err != nil || !ok {
						t.Errorf("next handoff started before stale pin cleanup: %v, %v", ok, err)
					}
				}
				return false
			})
			reconcileFailover(t, f.a.failover)
			pins := f.pins(t, r)
			if len(pins) != 1 || pins[0].NodeID != "node-c" || other.creates != 1 {
				t.Fatalf("fresh target after rollback: %+v, creates=%d", pins, other.creates)
			}
			f.assertBindings(t, "node-c", pins[0].SandboxID, tokens, 3, volumes.AttachmentStateSuspendedBound)
		})
	}
}

func TestFailoverVolumeCapabilityVerifiedAtDispatch(t *testing.T) {
	ctx := t.Context()
	f := newVolumeRecoveryFixture(t)
	r, tokens := f.publishLeased(t, testWorkspaceRef(0, "work", "/workspace", false))
	_, unsupported := f.addReceiver(t, "node-old", false)
	list, err := f.a.ListNodeSandboxes(ctx, "node-a")
	if err != nil || len(list) != 1 {
		t.Fatalf("discover leased capture: %+v %v", list, err)
	}
	// Adoption is an internal authority, not an HTTP restore request option.
	gateway := checkpointHTTPServer(t, f.a.router, 60)
	body := fmt.Appendf(nil, `{"nodeID":"node-b","manifestSHA256":%q,"adoptVolumeLeases":true}`, r.ManifestSHA256)
	if status, msg := checkpointHTTPRequest(t, gateway, http.MethodPost, "/v1/checkpoints/"+r.ID+"/restore", body); status != http.StatusBadRequest || f.target.contacts != 0 {
		t.Fatalf("public restore admitted internal lease adoption: %d, %s", status, msg)
	}
	lease := f.acquire(t)
	if _, err := f.a.RestoreSandbox(ctx, RelocationRestoreRequest{Sandbox: list[0], Lease: lease, TargetNodeID: "node-old"}); !errors.Is(err, ErrNoHealthyTarget) {
		t.Fatalf("bypassed capability check at dispatch: %v", err)
	}
	withoutRefs := list[0]
	withoutRefs.WorkspaceVolumes = nil
	if _, err := f.a.RestoreSandbox(ctx, RelocationRestoreRequest{Sandbox: withoutRefs, Lease: lease, TargetNodeID: "node-b"}); !errors.Is(err, checkpointstore.ErrConflict) {
		t.Fatalf("discarded immutable volume evidence: %v", err)
	}
	f.assertBindings(t, "node-a", f.id, tokens, 0, volumes.AttachmentStateSuspendedBound)
	if unsupported.contacts != 0 || len(f.pins(t, r)) != 1 {
		t.Fatal("unverified restore affected a receiver or its pin")
	}
}

func TestFailoverVolumeMultiHopAndGenerationIsolation(t *testing.T) {
	ctx := t.Context()
	f := newVolumeRecoveryFixture(t)
	r, tokens := f.publishLeased(t, testWorkspaceRef(1, "work", "/workspace", false))
	original := f.id
	reconcileFailover(t, f.a.failover)
	first := f.pins(t, r)
	if len(first) != 1 || first[0].NodeID != "node-b" || first[0].AdoptedFrom != original {
		t.Fatalf("first hop: %+v", first)
	}
	// Fresh controller with no knowledge of A's route. The still-suspended
	// binding on B may follow the same immutable capture; A's completed PG
	// row must not be reused for (B, same digest).
	prev := f.a
	f.recoveryFixture = recoveryOnNodes(t, prev.checkpoints, "node-b", "node-c")
	f.a.cfg = prev.cfg
	f.a.volumes = prev.volumes
	f.a.router.byID["node-c"].info.SupportsRelocatableVolumes = true
	f.id = first[0].SandboxID
	f.restartController(t)
	reconcileFailover(t, f.a.failover)
	second := f.pins(t, r)
	if len(second) != 1 || second[0].NodeID != "node-c" || second[0].AdoptedFrom != f.id || f.target.creates != 1 {
		t.Fatalf("second hop: %+v, creates=%d", second, f.target.creates)
	}
	f.assertBindings(t, "node-c", second[0].SandboxID, tokens, 2, volumes.AttachmentStateSuspendedBound)

	prev = f.a
	f.recoveryFixture = recoveryOnNodes(t, prev.checkpoints, "node-c", "node-d")
	f.a.cfg = prev.cfg
	f.a.volumes = prev.volumes
	f.a.router.byID["node-d"].info.SupportsRelocatableVolumes = true
	f.id = second[0].SandboxID
	f.restartController(t)
	ref := testWorkspaceRef(1, "work", "/workspace", false)
	drift := ref
	drift.MountPath = "/data/other"
	bad := f.publish(t, r, "drift", func(spec *checkpointstore.ForkSpec) { setLeasedCapture(spec, drift) })
	f.pin(t, bad, second[0].PinnedAt.Add(time.Minute))
	if err := f.a.failover.ReconcileOnce(ctx); !errors.Is(err, ErrVolumeHandoffDrift) {
		t.Fatalf("expected typed inventory drift for the new capture: %v", err)
	}
	f.assertBindings(t, "node-c", f.id, tokens, 2, volumes.AttachmentStateSuspendedBound)
	if f.target.contacts != 0 {
		t.Fatal("drift reached the receiver")
	}
	// A digest-scoped refusal must not poison a subsequent incremental
	// generation of this exact sandbox under the same fence.
	desc, spec, err := f.a.checkpoints.InspectFork(ctx, bad)
	if err != nil {
		t.Fatal(err)
	}
	setLeasedCapture(&spec, ref)
	archive := filepath.Join(t.TempDir(), "diff")
	if err := checkpointtest.WriteArchive(ctx, archive, []byte(`{"capture":"fixture"}`), []byte("newer"), true); err != nil {
		t.Fatal(err)
	}
	newer, err := f.a.checkpoints.PublishIncremental(ctx, "fresh-generation", archive, spec, checkpointstore.ParentRef{CheckpointID: bad.ID, BaseArchiveSHA256: desc.ArchiveSHA256, BaseArchiveBytes: desc.ArchiveBytes})
	if err != nil {
		t.Fatal(err)
	}
	f.pin(t, newer, second[0].PinnedAt.Add(2*time.Minute))
	reconcileFailover(t, f.a.failover)
	pins := f.pins(t, newer)
	if len(pins) != 1 || pins[0].NodeID != "node-d" || f.target.accepted[pins[0].SandboxID].receipt != newer || len(f.pins(t, bad)) != 0 || len(f.pins(t, r)) != 0 {
		t.Fatalf("wrong manifest restored or superseded archive still pinned: %+v", pins)
	}
	f.assertBindings(t, "node-d", pins[0].SandboxID, tokens, 3, volumes.AttachmentStateSuspendedBound)
}

func TestFailoverUnsupportedCaptureIsIsolated(t *testing.T) {
	ctx := t.Context()
	s3 := checkpointtest.New(t)
	store, err := checkpointstore.Open(s3.Config)
	if err != nil {
		t.Fatal(err)
	}
	f := newRecoveryFixture(t, store)
	base := checkpointtest.Publish(t, store, "base", []byte("base"), nil)
	f.pin(t, base, time.Now().UTC())
	unknown := f.publish(t, base, "unsupported", func(spec *checkpointstore.ForkSpec) {
		setLeasedCapture(spec, testWorkspaceRef(0, "work", "/workspace", false))
	})
	// Keep the receipt and fork hashes valid while emulating a capture
	// format this controller does not support.
	s3.Mu.Lock()
	manifestKey := s3.Config.Prefix + "/v1/manifests/" + unknown.ID
	manifest := s3.Objects[manifestKey]
	var refs struct{ Spec struct{ SHA256 string } }
	decodeErr := json.Unmarshal(manifest, &refs)
	specPrefix := s3.Config.Prefix + "/v1/specs/"
	before := s3.Objects[specPrefix+refs.Spec.SHA256]
	after := bytes.Replace(before, []byte(`"captureVersion":3`), []byte(`"captureVersion":9`), 1)
	specSHA := fmt.Sprintf("%x", sha256.Sum256(after))
	s3.Objects[specPrefix+specSHA] = after
	foreign := bytes.Replace(manifest, []byte(refs.Spec.SHA256), []byte(specSHA), 1)
	s3.Objects[manifestKey] = foreign
	unknown.ManifestSHA256 = fmt.Sprintf("%x", sha256.Sum256(foreign))
	s3.Mu.Unlock()
	if decodeErr != nil || len(before) == 0 || bytes.Equal(before, after) {
		t.Fatalf("could not create authenticated unsupported capture: %v", decodeErr)
	}
	f.pin(t, unknown, time.Now().UTC())
	good := f
	good.id, err = core.NewExecutionID(f.source.info.RouteTag, false)
	if err != nil {
		t.Fatal(err)
	}
	known := checkpointtest.Publish(t, store, "known", []byte("known"), nil)
	good.pin(t, known, time.Now().UTC())
	if err := f.a.failover.ReconcileOnce(ctx); !errors.Is(err, checkpointstore.ErrCorrupt) {
		t.Fatalf("unsupported capture did not surface a per-sandbox error: %v", err)
	}
	if f.target.creates != 1 {
		t.Fatalf("independent supported sandbox was blocked or older pin used: %d restores", f.target.creates)
	}
	for _, accepted := range f.target.accepted {
		if accepted.receipt != known || accepted.request.AdoptVolumeLeases {
			t.Fatalf("restored the wrong checkpoint: %+v", accepted)
		}
	}
}

func TestFailoverCapabilityFromNodeInfoObservations(t *testing.T) {
	d, nodes := capacityTestRouter(t, 1)
	n := nodes[0]
	a := &serverFailover{Server: &Server{sandboxGateway: &sandboxGateway{router: d}}}
	capacityObserve(t, d, n, func(info *nodeagent.NodeInfo) { info.SupportsRelocatableVolumes = true })
	health, err := a.ObserveNodes(t.Context())
	if err != nil || len(health) != 1 || !health[0].SupportsRelocatableVolumes {
		t.Fatalf("complete Info did not advertise volume capability: %+v, %v", health, err)
	}
	info := n.info
	info.SupportsRelocatableVolumes = false
	if !d.refreshAdmission(n, info) {
		t.Fatal("valid Info refresh was refused")
	}
	health, err = a.ObserveNodes(t.Context())
	if err != nil || len(health) != 1 || health[0].SupportsRelocatableVolumes {
		t.Fatalf("admission refresh left a stale capability: %+v, %v", health, err)
	}
}

package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/jackc/pgx/v5/stdlib"
)

const (
	handoffTestSource = "sb-source"
	handoffTestTarget = "sb-target"
	handoffTestFrom   = "node-a"
	handoffTestTo     = "node-b"
)

var handoffTestDigest = strings.Repeat("a", 64)

func requireHandoffOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func requireHandoffError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}

type handoffPGFixture struct {
	cfg     testpg.Config
	db      *sql.DB
	leases  *PostgresFailoverLeaseStore
	catalog *volumes.PostgresStore
	timeNS  atomic.Int64
}

func newHandoffPGFixture(t *testing.T) *handoffPGFixture {
	t.Helper()
	f := &handoffPGFixture{cfg: testpg.New(t)}
	f.timeNS.Store(time.Unix(1760000000, 987654000).UnixNano())
	db, defaultStatementTimeoutInjected := openHandoffTestDB(t, f.cfg, true)
	f.db = db
	var err error
	f.catalog, err = volumes.NewPostgresStore(t.Context(), db, defaultStatementTimeoutInjected)
	requireHandoffOK(t, err)
	// Deliberately neither share the volume pool nor set search_path on the
	// failover pool; the handoff must qualify every table in the same schema.
	f.leases = f.peer(t, f.now)
	return f
}

func openHandoffTestDB(t *testing.T, pg testpg.Config, volumePath bool) (*sql.DB, bool) {
	t.Helper()
	cfg, defaultStatementTimeoutInjected, err := store.ReadPostgresConfigForMigration(pg.DSNFile, store.PostgresTLSStrict)
	requireHandoffOK(t, err)
	delete(cfg.RuntimeParams, "search_path")
	if volumePath {
		cfg.RuntimeParams["search_path"] = `"` + pg.Schema + `"`
	}
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(8)
	t.Cleanup(func() { _ = db.Close() })
	return db, defaultStatementTimeoutInjected
}

func (f *handoffPGFixture) now() time.Time { return time.Unix(0, f.timeNS.Load()).UTC() }

func (f *handoffPGFixture) peer(t *testing.T, clock func() time.Time) *PostgresFailoverLeaseStore {
	t.Helper()
	db, defaultStatementTimeoutInjected := openHandoffTestDB(t, f.cfg, false)
	s, err := NewPostgresFailoverLeaseStore(t.Context(), db, f.cfg.Schema, clock, defaultStatementTimeoutInjected)
	requireHandoffOK(t, err)
	return s
}

func acquireHandoffTestLease(t *testing.T, s *PostgresFailoverLeaseStore, sandbox, node string) RelocationLease {
	t.Helper()
	lease, ok, err := s.TryAcquireRelocationLease(t.Context(), sandbox, node, "holder", time.Minute)
	requireHandoffOK(t, err)
	if !ok {
		t.Fatalf("could not acquire hold for %s/%s", sandbox, node)
	}
	return lease
}

func (f *handoffPGFixture) binding(t *testing.T, id, sid, node string, slot int, readOnly bool) (checkpointstore.WorkspaceVolumeRef, volumes.Attachment) {
	t.Helper()
	ctx, then := t.Context(), f.now().Add(-time.Hour)
	_, err := f.catalog.CreateVolume(ctx, volumes.Volume{ID: id, Name: id, SizeMiB: 1, CreatedAt: then})
	requireHandoffOK(t, err)
	mount := "/data/" + id
	_, a, err := f.catalog.AttachVolume(ctx, volumes.AttachSpec{VolumeID: id, SandboxID: sid, NodeID: node, MountPath: mount, ReadOnly: readOnly}, then)
	requireHandoffOK(t, err)
	_, err = f.catalog.ConfirmAttach(ctx, id, sid, a.FenceToken, then.Add(time.Second))
	requireHandoffOK(t, err)
	_, a, err = f.catalog.PrepareSuspend(ctx, id, sid, a.FenceToken, then.Add(2*time.Second))
	requireHandoffOK(t, err)
	return checkpointstore.WorkspaceVolumeRef{
		Slot: slot, VolumeID: id, MountPath: mount, ReadOnly: readOnly, SizeBytes: 1 << 20,
		ManifestKey:    "test/volumes/" + id + "/manifests/00000000000000000001-00000000000000000001.json",
		ManifestSHA256: strings.Repeat("b", 64), ImageSHA256: strings.Repeat("c", 64),
	}, a
}

func desiredHandoff(source, from, target, to string, refs ...checkpointstore.WorkspaceVolumeRef) VolumeHandoff {
	return VolumeHandoff{
		SourceSandboxID: source, CheckpointDigest: handoffTestDigest, SourceNodeID: from,
		TargetSandboxID: target, TargetNodeID: to, TargetIncarnation: "inc-1",
		RestoreCommand: nodeagent.CreateRequest{
			ID: target, OperationID: target, TemplateID: "base", TimeoutSeconds: 432,
			AdoptCheckpointPin: true, AdoptVolumeLeases: true,
			TemplateManifestSHA256: strings.Repeat("d", 64),
			LazyTemplateSync:       &nodeagent.TemplateSyncRequest{TemplateID: "base", BuildID: "build-1"},
			Metadata:               map[string]string{"original": "command"},
		},
		ExpectedVolumes: refs,
	}
}

func (f *handoffPGFixture) move(t *testing.T, lease RelocationLease, desired VolumeHandoff) VolumeHandoff {
	t.Helper()
	h, result, err := f.leases.BeginVolumeHandoff(t.Context(), lease, desired)
	requireHandoffOK(t, err)
	if result != HandoffMoved {
		t.Fatalf("begin = %v, want moved", result)
	}
	return h
}

func (f *handoffPGFixture) snapshot(t *testing.T) string {
	t.Helper()
	var snapshot string
	err := f.db.QueryRowContext(t.Context(), `SELECT jsonb_build_array(
		(SELECT jsonb_agg(to_jsonb(v) ORDER BY id) FROM volume_catalog v),
		(SELECT jsonb_agg(to_jsonb(a) ORDER BY rowid) FROM volume_attachments a),
		(SELECT jsonb_agg(to_jsonb(h) ORDER BY source_sandbox_id, checkpoint_digest)
		 FROM cellglen_failover_volume_handoffs h))::text`).Scan(&snapshot)
	requireHandoffOK(t, err)
	return snapshot
}

func (f *handoffPGFixture) requireSnapshot(t *testing.T, before string) {
	t.Helper()
	if after := f.snapshot(t); after != before {
		t.Fatalf("unexpected catalog/handoff mutation:\nbefore %s\n after %s", before, after)
	}
}

func (f *handoffPGFixture) exec(t *testing.T, stmt string, args ...any) {
	t.Helper()
	_, err := f.db.ExecContext(t.Context(), stmt, args...)
	requireHandoffOK(t, err)
}

func requireSameHandoff(t *testing.T, got, want VolumeHandoff) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("handoff = %+v, want %+v", got, want)
	}
}

func TestPostgresVolumeHandoffReplayAndCompletion(t *testing.T) {
	f := newHandoffPGFixture(t)
	ctx := t.Context()
	z, oldZ := f.binding(t, "z-first", handoffTestSource, handoffTestFrom, 0, true)
	a, oldA := f.binding(t, "a-second", handoffTestSource, handoffTestFrom, 5, false)
	_, reader, err := f.catalog.AttachVolume(ctx, volumes.AttachSpec{VolumeID: z.VolumeID, SandboxID: "sb-reader", NodeID: "node-reader", ReadOnly: true}, f.now())
	requireHandoffOK(t, err)
	beforeZ, err := f.catalog.GetVolume(ctx, z.VolumeID)
	requireHandoffOK(t, err)
	beforeA, err := f.catalog.GetVolume(ctx, a.VolumeID)
	requireHandoffOK(t, err)
	peer := f.peer(t, f.now)
	lease := acquireHandoffTestLease(t, f.leases, handoffTestSource, handoffTestFrom)
	desired := desiredHandoff(handoffTestSource, handoffTestFrom, handoffTestTarget, handoffTestTo, z, a)
	desired.AttemptEpoch = 900
	desired.RelocatedTokens = map[string]uint64{z.VolumeID: 900}
	moved := f.move(t, lease, desired)
	if moved.AttemptEpoch != 1 || moved.RelocatedTokens[z.VolumeID] != reader.FenceToken+1 || moved.RelocatedTokens[a.VolumeID] != oldA.FenceToken+1 {
		t.Fatalf("wrong epoch or fences: %+v", moved)
	}
	desired.AttemptEpoch, desired.RelocatedTokens = moved.AttemptEpoch, moved.RelocatedTokens
	requireSameHandoff(t, moved, desired)
	found, ok, err := peer.PendingVolumeHandoff(ctx, handoffTestSource, handoffTestDigest)
	requireHandoffOK(t, err)
	if !ok {
		t.Fatal("relocated receiver missing before pin creation")
	}
	requireSameHandoff(t, found, moved)
	if _, ok, err := peer.PendingVolumeHandoff(ctx, handoffTestSource, strings.Repeat("e", 64)); err != nil || ok {
		t.Fatalf("pending lookup matched the wrong digest: %v, %v", ok, err)
	}
	target, err := f.catalog.ListNodeAttachments(ctx, handoffTestTo)
	requireHandoffOK(t, err)
	if len(target) != 2 {
		t.Fatalf("target attachments = %+v", target)
	}
	for i, original := range []volumes.Attachment{oldZ, oldA} {
		// Catalog lock order is not persisted drive order.
		want := original
		want.SandboxID, want.NodeID = handoffTestTarget, handoffTestTo
		want.FenceToken, want.UpdatedAt = moved.RelocatedTokens[original.VolumeID], f.now()
		if target[i] != want {
			t.Fatalf("attachment %d = %+v, want %+v", i, target[i], want)
		}
		_, err = f.catalog.DetachVolume(ctx, original.VolumeID, original.SandboxID, original.FenceToken, f.now())
		requireHandoffError(t, err, volumes.ErrStaleFenceToken)
	}
	for _, original := range []volumes.Volume{beforeZ, beforeA} {
		v, err := f.catalog.GetVolume(ctx, original.ID)
		requireHandoffOK(t, err)
		if v.FenceToken != moved.RelocatedTokens[original.ID] || v.Revision != original.Revision+1 ||
			v.State != volumes.VolumeStateAttached || !v.UpdatedAt.Equal(f.now()) || !v.CreatedAt.Equal(original.CreatedAt) {
			t.Fatalf("catalog volume = %+v, before %+v", v, original)
		}
	}
	gotReader, err := f.catalog.GetAttachment(ctx, reader.VolumeID, reader.SandboxID)
	requireHandoffOK(t, err)
	if gotReader != reader {
		t.Fatalf("unrelated reader changed: %+v -> %+v", reader, gotReader)
	}
	for _, binding := range target {
		_, adopted, err := f.catalog.ReattachOnResume(ctx, volumes.ReattachSpec{
			VolumeID: binding.VolumeID, SandboxID: binding.SandboxID, NodeID: binding.NodeID,
			FenceToken: binding.FenceToken, PreserveFenceToken: true,
		}, f.now())
		requireHandoffOK(t, err)
		if adopted.State != volumes.AttachmentStateAttached || adopted.FenceToken != binding.FenceToken {
			t.Fatalf("receiver reattach changed relocated token: %+v", adopted)
		}
	}
	before := f.snapshot(t)
	candidate := desiredHandoff(handoffTestSource, handoffTestFrom, "sb-other", "node-c")
	candidate.TargetIncarnation = "inc-other"
	candidate.RestoreCommand.TimeoutSeconds = 985
	candidate.RestoreCommand.Metadata = map[string]string{"changed": "config"}
	f.timeNS.Add(int64(time.Second))
	replay, result, err := peer.BeginVolumeHandoff(ctx, lease, candidate)
	requireHandoffOK(t, err)
	if result != HandoffReplay {
		t.Fatalf("begin replay = %v", result)
	}
	requireSameHandoff(t, replay, moved)
	wantWire, err := json.Marshal(desired.RestoreCommand)
	requireHandoffOK(t, err)
	wire, err := json.Marshal(replay.RestoreCommand)
	requireHandoffOK(t, err)
	if string(wire) != string(wantWire) {
		t.Fatalf("replay command changed on the wire:\n%s\n%s", wantWire, wire)
	}
	requireHandoffError(t, peer.CompleteVolumeHandoff(ctx, handoffTestSource, handoffTestDigest, candidate.TargetSandboxID), ErrVolumeHandoffConflict)
	requireHandoffError(t, peer.CompleteVolumeHandoff(ctx, handoffTestSource, "other-digest", handoffTestTarget), ErrVolumeHandoffConflict)
	f.requireSnapshot(t, before)

	requireHandoffOK(t, peer.CompleteVolumeHandoff(ctx, handoffTestSource, handoffTestDigest, handoffTestTarget))
	if _, ok, err := peer.PendingVolumeHandoff(ctx, handoffTestSource, handoffTestDigest); err != nil || ok {
		t.Fatalf("completed receiver is still pending: %v, %v", ok, err)
	}
	done := f.snapshot(t)
	f.timeNS.Add(int64(time.Second))
	requireHandoffOK(t, f.leases.CompleteVolumeHandoff(ctx, handoffTestSource, handoffTestDigest, handoffTestTarget))
	completed, result, err := peer.BeginVolumeHandoff(ctx, lease, candidate)
	requireHandoffOK(t, err)
	if result != HandoffCompleted {
		t.Fatalf("begin after completion = %v", result)
	}
	requireSameHandoff(t, completed, moved)
	requireHandoffError(t, peer.RollbackVolumeHandoff(ctx, lease, moved), ErrVolumeHandoffConflict)
	f.requireSnapshot(t, done)
}

func TestPostgresVolumeHandoffDriftWritesNothing(t *testing.T) {
	for _, kind := range []string{"missing", "extra", "empty", "duplicate", "mount", "readonly", "size", "active", "wrong-node", "target-occupied", "bad-catalog-fence"} {
		t.Run(kind, func(t *testing.T) {
			f := newHandoffPGFixture(t)
			first, a := f.binding(t, "a-first", handoffTestSource, handoffTestFrom, 0, false)
			last, _ := f.binding(t, "z-last", handoffTestSource, handoffTestFrom, 7, false)
			h := desiredHandoff(handoffTestSource, handoffTestFrom, handoffTestTarget, handoffTestTo, first, last)
			switch kind {
			case "missing":
				h.ExpectedVolumes[1].VolumeID = "missing"
			case "extra":
				f.binding(t, "extra", handoffTestSource, handoffTestFrom, 2, false)
			case "empty":
				h.ExpectedVolumes = nil
			case "duplicate":
				h.ExpectedVolumes[1] = first
			case "mount":
				h.ExpectedVolumes[1].MountPath = "/data/other"
			case "readonly":
				h.ExpectedVolumes[1].ReadOnly = true
			case "size":
				h.ExpectedVolumes[1].SizeBytes *= 2
			case "active":
				f.exec(t, `UPDATE volume_attachments SET state='attached' WHERE volume_id=$1`, last.VolumeID)
			case "wrong-node":
				f.exec(t, `UPDATE volume_attachments SET node_id='node-other' WHERE volume_id=$1`, last.VolumeID)
			case "target-occupied":
				f.binding(t, "occupied", handoffTestTarget, "node-other", 0, false)
			case "bad-catalog-fence":
				f.exec(t, `UPDATE volume_catalog SET fence_token=0 WHERE id=$1`, a.VolumeID)
			}
			// A sequence is not rolled back: detect even attempted mutation
			// before the complete inventory was verified.
			f.exec(t, `CREATE SEQUENCE handoff_write_probe;
				CREATE FUNCTION observe_handoff_write() RETURNS trigger LANGUAGE plpgsql SET search_path FROM CURRENT AS $$ BEGIN
					PERFORM nextval('handoff_write_probe'); RETURN NEW;
				END; $$;
				CREATE TRIGGER volume_written BEFORE UPDATE ON volume_catalog FOR EACH ROW EXECUTE FUNCTION observe_handoff_write();
				CREATE TRIGGER attachment_written BEFORE UPDATE ON volume_attachments FOR EACH ROW EXECUTE FUNCTION observe_handoff_write();
				CREATE TRIGGER handoff_written BEFORE INSERT OR UPDATE ON cellglen_failover_volume_handoffs FOR EACH ROW EXECUTE FUNCTION observe_handoff_write()`)
			before := f.snapshot(t)
			lease := acquireHandoffTestLease(t, f.leases, handoffTestSource, handoffTestFrom)
			_, _, err := f.leases.BeginVolumeHandoff(t.Context(), lease, h)
			requireHandoffError(t, err, ErrVolumeHandoffDrift)
			if errors.Is(err, ErrVolumeHandoffConflict) {
				t.Fatalf("inventory drift misclassified as recoverable conflict: %v", err)
			}
			f.requireSnapshot(t, before)
			var attempted bool
			requireHandoffOK(t, f.db.QueryRowContext(t.Context(), `SELECT is_called FROM handoff_write_probe`).Scan(&attempted))
			if attempted {
				t.Fatal("handoff issued a write before detecting drift")
			}
		})
	}
}

func TestPostgresVolumeHandoffTransactionFailure(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		t.Run(fmt.Sprintf("rollback=%v", rollback), func(t *testing.T) {
			f := newHandoffPGFixture(t)
			a, _ := f.binding(t, "a-first", handoffTestSource, handoffTestFrom, 0, false)
			z, _ := f.binding(t, "z-last", handoffTestSource, handoffTestFrom, 1, false)
			h := desiredHandoff(handoffTestSource, handoffTestFrom, handoffTestTarget, handoffTestTo, a, z)
			lease := acquireHandoffTestLease(t, f.leases, handoffTestSource, handoffTestFrom)
			if rollback {
				h = f.move(t, lease, h)
			}
			// The last catalog write fails after earlier mutations in the
			// transaction. No lease moves or intent changes may survive.
			f.exec(t, `UPDATE volume_catalog SET revision=$1 WHERE id=$2`, int64(math.MaxInt64), z.VolumeID)
			before := f.snapshot(t)
			var err error
			if rollback {
				err = f.leases.RollbackVolumeHandoff(t.Context(), lease, h)
			} else {
				_, _, err = f.leases.BeginVolumeHandoff(t.Context(), lease, h)
			}
			var state interface{ SQLState() string }
			if !errors.As(err, &state) || state.SQLState() != "22003" {
				t.Fatalf("expected failing catalog update, got %v", err)
			}
			f.requireSnapshot(t, before)
		})
	}
}

func TestPostgresVolumeHandoffRollbackEpochs(t *testing.T) {
	f := newHandoffPGFixture(t)
	ctx := t.Context()
	ref, original := f.binding(t, "workspace", handoffTestSource, handoffTestFrom, 3, false)
	desired := desiredHandoff(handoffTestSource, handoffTestFrom, handoffTestTarget, handoffTestTo, ref)
	lease := acquireHandoffTestLease(t, f.leases, handoffTestSource, handoffTestFrom)
	moved := f.move(t, lease, desired)
	f.timeNS.Add(int64(time.Second))
	_, binding, err := f.catalog.ReattachOnResume(ctx, volumes.ReattachSpec{
		VolumeID: ref.VolumeID, SandboxID: handoffTestTarget, NodeID: handoffTestTo,
		FenceToken: moved.RelocatedTokens[ref.VolumeID], PreserveFenceToken: true,
	}, f.now())
	requireHandoffOK(t, err)
	before := f.snapshot(t)
	requireHandoffError(t, f.leases.RollbackVolumeHandoff(ctx, lease, moved), ErrVolumeHandoffConflict)
	f.requireSnapshot(t, before)
	_, _, err = f.catalog.PrepareSuspend(ctx, ref.VolumeID, handoffTestTarget, binding.FenceToken, f.now())
	requireHandoffOK(t, err)
	v, err := f.catalog.GetVolume(ctx, ref.VolumeID)
	requireHandoffOK(t, err)
	f.timeNS.Add(int64(time.Second))
	requireHandoffOK(t, f.leases.RollbackVolumeHandoff(ctx, lease, moved))
	back, err := f.catalog.GetAttachment(ctx, ref.VolumeID, handoffTestSource)
	requireHandoffOK(t, err)
	if back.FenceToken != binding.FenceToken+1 || back.NodeID != handoffTestFrom ||
		back.State != volumes.AttachmentStateSuspendedBound || !back.UpdatedAt.Equal(f.now()) {
		t.Fatalf("original owner not restored with a fresh fence: %+v", back)
	}
	restored, err := f.catalog.GetVolume(ctx, ref.VolumeID)
	requireHandoffOK(t, err)
	if restored.Revision != v.Revision+1 || restored.FenceToken != back.FenceToken || !restored.UpdatedAt.Equal(f.now()) {
		t.Fatalf("rollback catalog volume = %+v, before %+v", restored, v)
	}
	_, err = f.catalog.DetachVolume(ctx, ref.VolumeID, handoffTestTarget, binding.FenceToken, f.now())
	requireHandoffError(t, err, volumes.ErrStaleFenceToken)
	_, err = f.catalog.DetachVolume(ctx, ref.VolumeID, handoffTestSource, original.FenceToken, f.now())
	requireHandoffError(t, err, volumes.ErrStaleFenceToken)
	if _, ok, err := f.leases.PendingVolumeHandoff(ctx, handoffTestSource, handoffTestDigest); err != nil || ok {
		t.Fatalf("rolled back handoff is still pending: %v, %v", ok, err)
	}
	rolledBack, ok, err := f.leases.RolledBackVolumeHandoff(ctx, handoffTestSource, handoffTestDigest)
	requireHandoffOK(t, err)
	if !ok {
		t.Fatal("lost rolled-back pin identity")
	}
	requireSameHandoff(t, rolledBack, moved)
	requireHandoffError(t, f.leases.RollbackVolumeHandoff(ctx, lease, moved), ErrVolumeHandoffConflict)
	requireHandoffError(t, f.leases.CompleteVolumeHandoff(ctx, handoffTestSource, handoffTestDigest, handoffTestTarget), ErrVolumeHandoffConflict)

	// Even retrying the same receiver has a new epoch and token; a stale
	// proof must not roll it back. A later attempt can choose another node.
	desired.RestoreCommand.TimeoutSeconds++
	second := f.move(t, lease, desired)
	if second.AttemptEpoch != moved.AttemptEpoch+1 || second.RelocatedTokens[ref.VolumeID] != back.FenceToken+1 ||
		second.RestoreCommand.TimeoutSeconds != desired.RestoreCommand.TimeoutSeconds {
		t.Fatalf("wrong second attempt: %+v", second)
	}
	if _, ok, err := f.leases.RolledBackVolumeHandoff(ctx, handoffTestSource, handoffTestDigest); err != nil || ok {
		t.Fatalf("new attempt still advertises rolled-back target: %v, %v", ok, err)
	}
	before = f.snapshot(t)
	requireHandoffError(t, f.leases.RollbackVolumeHandoff(ctx, lease, moved), ErrVolumeHandoffConflict)
	f.requireSnapshot(t, before)
	requireHandoffOK(t, f.leases.RollbackVolumeHandoff(ctx, lease, second))
	third := f.move(t, lease, desiredHandoff(handoffTestSource, handoffTestFrom, "sb-third", "node-c", ref))
	if third.AttemptEpoch != second.AttemptEpoch+1 || third.TargetNodeID != "node-c" ||
		third.RelocatedTokens[ref.VolumeID] != second.RelocatedTokens[ref.VolumeID]+2 {
		t.Fatalf("wrong third attempt: %+v", third)
	}
}

func TestPostgresVolumeHandoffRejectsUnverifiedRollback(t *testing.T) {
	for _, change := range []string{"new-token", "missing-target", "wrong-target-node", "occupied-source", "tampered-receiver"} {
		t.Run(change, func(t *testing.T) {
			f := newHandoffPGFixture(t)
			ctx := t.Context()
			first, _ := f.binding(t, "a-first", handoffTestSource, handoffTestFrom, 0, false)
			last, _ := f.binding(t, "z-last", handoffTestSource, handoffTestFrom, 7, false)
			lease := acquireHandoffTestLease(t, f.leases, handoffTestSource, handoffTestFrom)
			moved := f.move(t, lease, desiredHandoff(handoffTestSource, handoffTestFrom, handoffTestTarget, handoffTestTo, first, last))
			switch change {
			case "new-token":
				_, attached, err := f.catalog.ReattachOnResume(ctx, volumes.ReattachSpec{
					VolumeID: last.VolumeID, SandboxID: handoffTestTarget, NodeID: handoffTestTo, FenceToken: moved.RelocatedTokens[last.VolumeID],
				}, f.now())
				requireHandoffOK(t, err)
				_, _, err = f.catalog.PrepareSuspend(ctx, last.VolumeID, handoffTestTarget, attached.FenceToken, f.now())
				requireHandoffOK(t, err)
				// The caller cannot substitute a different token for the
				// fence recorded with the relocated attempt.
				moved.RelocatedTokens[last.VolumeID] = attached.FenceToken
			case "missing-target":
				_, err := f.catalog.DetachVolume(ctx, last.VolumeID, handoffTestTarget, moved.RelocatedTokens[last.VolumeID], f.now())
				requireHandoffOK(t, err)
			case "wrong-target-node":
				f.exec(t, `UPDATE volume_attachments SET node_id='node-other' WHERE volume_id=$1`, last.VolumeID)
			case "occupied-source":
				f.binding(t, "occupied", handoffTestSource, handoffTestFrom, 1, false)
			case "tampered-receiver":
				moved.TargetIncarnation = "different-incarnation"
			}
			before := f.snapshot(t)
			err := f.leases.RollbackVolumeHandoff(ctx, lease, moved)
			requireHandoffError(t, err, ErrVolumeHandoffConflict)
			f.requireSnapshot(t, before)
		})
	}
}

func TestPostgresVolumeHandoffRejectsStaleHold(t *testing.T) {
	for _, injected := range []bool{false, true} {
		t.Run(fmt.Sprintf("injected=%v", injected), func(t *testing.T) {
			f := newHandoffPGFixture(t)
			ctx := t.Context()
			s := f.leases
			if !injected {
				s = f.peer(t, nil)
			}
			ref, _ := f.binding(t, "workspace", handoffTestSource, handoffTestFrom, 0, false)
			desired := desiredHandoff(handoffTestSource, handoffTestFrom, handoffTestTarget, handoffTestTo, ref)
			lease := acquireHandoffTestLease(t, s, handoffTestSource, handoffTestFrom)
			before := f.snapshot(t)
			for _, invalid := range []RelocationLease{{}, {SandboxID: lease.SandboxID, SourceNodeID: lease.SourceNodeID, Token: "wrong"},
				{SandboxID: lease.SandboxID, SourceNodeID: "other", Token: lease.Token}} {
				_, _, err := s.BeginVolumeHandoff(ctx, invalid, desired)
				requireHandoffError(t, err, ErrRelocationLeaseHeld)
			}
			expire := func(l RelocationLease) {
				if injected {
					f.timeNS.Store(l.ExpiresAt.UnixNano())
				} else {
					f.exec(t, `UPDATE cellglen_failover_leases SET expires_at=clock_timestamp()-interval '1 second' WHERE sandbox_id=$1`, l.SandboxID)
				}
			}
			expire(lease)
			// A caller-provided expiry is not authoritative.
			lease.ExpiresAt = time.Now().Add(time.Hour)
			_, _, err := s.BeginVolumeHandoff(ctx, lease, desired)
			requireHandoffError(t, err, ErrRelocationLeaseHeld)
			f.requireSnapshot(t, before)
			next := acquireHandoffTestLease(t, s, handoffTestSource, handoffTestFrom)
			moved, result, err := s.BeginVolumeHandoff(ctx, next, desired)
			requireHandoffOK(t, err)
			if result != HandoffMoved {
				t.Fatalf("begin with successor hold = %v", result)
			}
			before = f.snapshot(t)
			_, _, err = s.BeginVolumeHandoff(ctx, lease, desired)
			requireHandoffError(t, err, ErrRelocationLeaseHeld)
			requireHandoffError(t, s.RollbackVolumeHandoff(ctx, lease, moved), ErrRelocationLeaseHeld)
			expire(next)
			requireHandoffError(t, s.RollbackVolumeHandoff(ctx, next, moved), ErrRelocationLeaseHeld)
			f.requireSnapshot(t, before)
			last := acquireHandoffTestLease(t, s, handoffTestSource, handoffTestFrom)
			requireHandoffOK(t, s.RollbackVolumeHandoff(ctx, last, moved))
		})
	}
}

func TestPostgresVolumeHandoffMultiHop(t *testing.T) {
	f := newHandoffPGFixture(t)
	ctx := t.Context()
	ref, original := f.binding(t, "workspace", handoffTestSource, handoffTestFrom, 4, false)
	leaseA := acquireHandoffTestLease(t, f.leases, handoffTestSource, handoffTestFrom)
	first := f.move(t, leaseA, desiredHandoff(handoffTestSource, handoffTestFrom, handoffTestTarget, handoffTestTo, ref))
	_, activeB, err := f.catalog.ReattachOnResume(ctx, volumes.ReattachSpec{
		VolumeID: ref.VolumeID, SandboxID: handoffTestTarget, NodeID: handoffTestTo,
		FenceToken: first.RelocatedTokens[ref.VolumeID], PreserveFenceToken: true,
	}, f.now())
	requireHandoffOK(t, err)
	requireHandoffOK(t, f.leases.CompleteVolumeHandoff(ctx, first.SourceSandboxID, first.CheckpointDigest, first.TargetSandboxID))
	_, _, err = f.catalog.PrepareSuspend(ctx, ref.VolumeID, activeB.SandboxID, activeB.FenceToken, f.now())
	requireHandoffOK(t, err)
	leaseB := acquireHandoffTestLease(t, f.leases, handoffTestTarget, handoffTestTo)
	second := f.move(t, leaseB, desiredHandoff(handoffTestTarget, handoffTestTo, "sb-third", "node-c", ref))
	if second.AttemptEpoch != 1 || first.CheckpointDigest != second.CheckpointDigest ||
		second.RelocatedTokens[ref.VolumeID] != original.FenceToken+2 {
		t.Fatalf("second hop did not advance custody independently: %+v", second)
	}
	for _, old := range []volumes.Attachment{original, activeB} {
		_, err := f.catalog.DetachVolume(ctx, ref.VolumeID, old.SandboxID, old.FenceToken, f.now())
		requireHandoffError(t, err, volumes.ErrStaleFenceToken)
	}
	_, activeC, err := f.catalog.ReattachOnResume(ctx, volumes.ReattachSpec{
		VolumeID: ref.VolumeID, SandboxID: second.TargetSandboxID, NodeID: second.TargetNodeID,
		FenceToken: second.RelocatedTokens[ref.VolumeID], PreserveFenceToken: true,
	}, f.now())
	requireHandoffOK(t, err)
	if activeC.State != volumes.AttachmentStateAttached || activeC.FenceToken != original.FenceToken+2 {
		t.Fatalf("wrong active third owner: %+v", activeC)
	}
}

type handoffBeginResult struct {
	h      VolumeHandoff
	result HandoffResult
	err    error
}

func TestPostgresVolumeHandoffConcurrentReplay(t *testing.T) {
	f := newHandoffPGFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ref, original := f.binding(t, "workspace", handoffTestSource, handoffTestFrom, 0, false)
	lease := acquireHandoffTestLease(t, f.leases, handoffTestSource, handoffTestFrom)
	peer := f.peer(t, f.now)
	start := make(chan struct{})
	out := make(chan handoffBeginResult, 8)
	for i := range cap(out) {
		s := []*PostgresFailoverLeaseStore{f.leases, peer}[i%2]
		go func() {
			<-start
			desired := desiredHandoff(handoffTestSource, handoffTestFrom, fmt.Sprintf("sb-%d", i), fmt.Sprintf("node-%d", i), ref)
			desired.RestoreCommand.TimeoutSeconds += i
			h, result, err := s.BeginVolumeHandoff(ctx, lease, desired)
			out <- handoffBeginResult{h, result, err}
		}()
	}
	close(start)
	var persisted VolumeHandoff
	moved := 0
	for i := range cap(out) {
		r := <-out
		requireHandoffOK(t, r.err)
		switch r.result {
		case HandoffMoved:
			moved++
		case HandoffReplay:
		default:
			t.Fatalf("unexpected result %v", r.result)
		}
		if i == 0 {
			persisted = r.h
		} else {
			requireSameHandoff(t, r.h, persisted)
		}
	}
	if moved != 1 || persisted.RelocatedTokens[ref.VolumeID] != original.FenceToken+1 {
		t.Fatalf("got %d committed handoffs with fence %+v", moved, persisted.RelocatedTokens)
	}
}

func TestPostgresVolumeHandoffContestedTarget(t *testing.T) {
	f := newHandoffPGFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	first, _ := f.binding(t, "first", handoffTestSource, handoffTestFrom, 0, false)
	second, original := f.binding(t, "second", "sb-other", "node-other", 0, false)
	lease := acquireHandoffTestLease(t, f.leases, handoffTestSource, handoffTestFrom)
	other := acquireHandoffTestLease(t, f.leases, "sb-other", "node-other")
	start := make(chan struct{})
	out := make(chan handoffBeginResult, 2)
	for i, l := range []RelocationLease{lease, other} {
		ref := []checkpointstore.WorkspaceVolumeRef{first, second}[i]
		go func() {
			<-start
			h, result, err := f.leases.BeginVolumeHandoff(ctx, l, desiredHandoff(l.SandboxID, l.SourceNodeID, handoffTestTarget, handoffTestTo, ref))
			out <- handoffBeginResult{h, result, err}
		}()
	}
	close(start)
	winner, loser := <-out, <-out
	if winner.err != nil {
		winner, loser = loser, winner
	}
	requireHandoffOK(t, winner.err)
	requireHandoffError(t, loser.err, ErrVolumeHandoffDrift)
	bindings, err := f.catalog.ListNodeAttachments(ctx, handoffTestTo)
	requireHandoffOK(t, err)
	if winner.result != HandoffMoved || len(bindings) != 1 || bindings[0].FenceToken != original.FenceToken+1 ||
		bindings[0].VolumeID != winner.h.ExpectedVolumes[0].VolumeID {
		t.Fatalf("contended target merged or lost a binding: %+v", bindings)
	}
}

func waitHandoffTestBlocked(t *testing.T, ctx context.Context, db *sql.DB, waiter, blocker int) {
	t.Helper()
	ticker := time.NewTicker(2 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		err := db.QueryRowContext(ctx, `SELECT $1=ANY(pg_blocking_pids($2))`, blocker, waiter).Scan(&blocked)
		requireHandoffOK(t, err)
		if blocked {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("handoff did not acquire locks in the expected order")
		case <-ticker.C:
		}
	}
}

func TestPostgresVolumeHandoffLocking(t *testing.T) {
	for _, mode := range []string{"expiry-while-locking-hold", "expiry-while-locking-parent", "new-target-while-locking-parent", "rollback-expiry-while-locking-parent"} {
		t.Run(mode, func(t *testing.T) {
			f := newHandoffPGFixture(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			// Bind in reverse catalog order to distinguish drive order.
			z, _ := f.binding(t, "z-first", handoffTestSource, handoffTestFrom, 0, false)
			a, _ := f.binding(t, "a-second", handoffTestSource, handoffTestFrom, 1, false)
			lease := acquireHandoffTestLease(t, f.leases, handoffTestSource, handoffTestFrom)
			h := desiredHandoff(handoffTestSource, handoffTestFrom, handoffTestTarget, handoffTestTo, z, a)
			rollback := mode == "rollback-expiry-while-locking-parent"
			if rollback {
				h = f.move(t, lease, h)
			}
			waiter := f.peer(t, f.now)
			waiter.db.SetMaxOpenConns(1)
			var waiterPID, blockerPID int
			requireHandoffOK(t, waiter.db.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&waiterPID))
			blocker, err := f.db.BeginTx(ctx, nil)
			requireHandoffOK(t, err)
			defer blocker.Rollback()
			requireHandoffOK(t, blocker.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&blockerPID))
			blockedHold := mode == "expiry-while-locking-hold"
			lockedID := z.VolumeID
			if blockedHold {
				lockedID = handoffTestSource
				requireHandoffOK(t, blocker.QueryRowContext(ctx, `SELECT sandbox_id FROM cellglen_failover_leases WHERE sandbox_id=$1 FOR UPDATE`, lockedID).Scan(&lockedID))
			} else {
				requireHandoffOK(t, blocker.QueryRowContext(ctx, `SELECT id FROM volume_catalog WHERE id=$1 FOR UPDATE`, lockedID).Scan(&lockedID))
			}
			out := make(chan error, 1)
			go func() {
				if rollback {
					out <- waiter.RollbackVolumeHandoff(ctx, lease, h)
					return
				}
				_, _, err := waiter.BeginVolumeHandoff(ctx, lease, h)
				out <- err
			}()
			waitHandoffTestBlocked(t, ctx, f.db, waiterPID, blockerPID)
			if !blockedHold {
				var id string
				err := f.db.QueryRowContext(ctx, `SELECT id FROM volume_catalog WHERE id=$1 FOR UPDATE NOWAIT`, a.VolumeID).Scan(&id)
				var state interface{ SQLState() string }
				if !errors.As(err, &state) || state.SQLState() != "55P03" {
					t.Fatalf("smaller catalog parent was not locked first: %v", err)
				}
				requireHandoffOK(t, f.db.QueryRowContext(ctx, `SELECT sandbox_id FROM cellglen_failover_leases WHERE sandbox_id=$1 FOR SHARE NOWAIT`, lease.SandboxID).Scan(&id))
				err = f.db.QueryRowContext(ctx, `SELECT sandbox_id FROM cellglen_failover_leases WHERE sandbox_id=$1 FOR UPDATE NOWAIT`, lease.SandboxID).Scan(&id)
				if !errors.As(err, &state) || state.SQLState() != "55P03" {
					t.Fatalf("source hold not protected while blocked on parent: %v", err)
				}
			}
			want := ErrRelocationLeaseHeld
			if mode == "new-target-while-locking-parent" {
				// This parent was not covered by the original lock query.
				f.binding(t, "unrelated", handoffTestTarget, "node-other", 0, false)
				want = ErrVolumeHandoffDrift
			} else {
				f.timeNS.Store(lease.ExpiresAt.UnixNano())
			}
			before := f.snapshot(t)
			requireHandoffOK(t, blocker.Commit())
			requireHandoffError(t, <-out, want)
			f.requireSnapshot(t, before)
		})
	}
}

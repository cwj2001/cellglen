package volumes

import (
	"context"
	"database/sql"
	"os"
	"slices"
	"testing"
	"time"
)

const (
	relocateSource = "sb-source"
	relocateTarget = "sb-target"
	relocateFrom   = "node-source"
	relocateTo     = "node-target"
	relocateOther  = "node-other"
)

func TestRelocateSuspendedAttachments(t *testing.T) {
	for _, backend := range []struct {
		name string
		open func(*testing.T) Store
	}{
		{"SQLite", openTestSQLite},
		{"Postgres", openTestPostgres},
	} {
		t.Run(backend.name, func(t *testing.T) {
			t.Run("TransferRetryAndRollback", func(t *testing.T) { testRelocateTransfer(t, backend.open(t)) })
			for _, state := range []AttachmentState{AttachmentStateAttached, AttachmentStateAttaching, AttachmentStateDetaching} {
				t.Run("RefuseSource-"+string(state), func(t *testing.T) { testRelocateRefusesSource(t, backend.open(t), state) })
			}
			t.Run("TargetOnly", func(t *testing.T) { testRelocateTargetOnly(t, backend.open(t)) })
			t.Run("RefuseMisdirectedNodeRetry", func(t *testing.T) { testRelocateRefusesMisdirectedNodeRetry(t, backend.open(t)) })
			t.Run("RefuseWrongSourceNode", func(t *testing.T) { testRelocateRefusesWrongSourceNode(t, backend.open(t)) })
			t.Run("RefuseOccupiedTarget", func(t *testing.T) { testRelocateRefusesOccupiedTarget(t, backend.open(t), relocateTo) })
			t.Run("RefuseOccupiedTargetOnOtherNode", func(t *testing.T) { testRelocateRefusesOccupiedTarget(t, backend.open(t), relocateOther) })
			t.Run("RefuseSharedVolumeOnOtherNode", func(t *testing.T) { testRelocateRefusesSharedVolumeOnOtherNode(t, backend.open(t)) })
			t.Run("NoLeasesAndInvalidInput", func(t *testing.T) { testRelocateNoLeasesAndInvalidInput(t, backend.open(t)) })
			t.Run("ObjectPublication", func(t *testing.T) { testRelocateObjectPublication(t, backend.open(t)) })
		})
	}
}

func createRelocateBinding(t *testing.T, m *Manager, spec AttachSpec, state AttachmentState) Attachment {
	t.Helper()
	ctx := t.Context()
	_, err := m.Create(ctx, VolumeSpec{ID: spec.VolumeID, Name: spec.VolumeID, SizeMiB: 1})
	requireOK(t, err)
	if state == AttachmentStateAttaching {
		_, a, err := m.BeginAttach(ctx, spec)
		requireOK(t, err)
		return a
	}
	_, a, err := m.Attach(ctx, spec)
	requireOK(t, err)
	switch state {
	case AttachmentStateSuspendedBound:
		_, a, err = m.PrepareSuspend(ctx, a.VolumeID, a.SandboxID, a.FenceToken)
		requireOK(t, err)
	case AttachmentStateDetaching:
		// Seed a persisted detaching binding; there is no public transition to it.
		var db *sql.DB
		switch s := m.store.(type) {
		case *SQLiteStore:
			db = s.db
		case *PostgresStore:
			db = s.db
		default:
			t.Fatal("detaching fixture needs a SQL store")
		}
		_, err := db.ExecContext(ctx, `UPDATE volume_attachments SET state=$1 WHERE volume_id=$2 AND sandbox_id=$3`, state, a.VolumeID, a.SandboxID)
		requireOK(t, err)
		a.State = state
	}
	return a
}

func requireRelocateBindings(t *testing.T, got, want []Attachment) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("bindings = %+v, want %+v", got, want)
	}
}

func requireRelocationRejected(t *testing.T, m *Manager, fromID, fromNode, toID, toNode string, bindings ...Attachment) {
	t.Helper()
	ctx := t.Context()
	wantByNode := map[string][]Attachment{fromNode: nil}
	wantByNode[toNode] = nil
	before := make(map[string]Volume, len(bindings))
	for _, a := range bindings {
		wantByNode[a.NodeID] = append(wantByNode[a.NodeID], a)
		if _, ok := before[a.VolumeID]; ok {
			continue
		}
		v, err := m.Get(ctx, a.VolumeID)
		requireOK(t, err)
		before[a.VolumeID] = v
	}

	got, err := m.RelocateSuspendedAttachments(ctx, fromID, fromNode, toID, toNode, MaxLeaseTTL)
	requireError(t, err, ErrUnsupportedState)
	requireRelocateBindings(t, got, nil)
	for node, want := range wantByNode {
		got, err := m.ListNodeAttachments(ctx, node)
		requireOK(t, err)
		requireRelocateBindings(t, got, want)
	}
	for id, v := range before {
		after, err := m.Get(ctx, id)
		requireOK(t, err)
		if after.FenceToken != v.FenceToken || after.Revision != v.Revision {
			t.Fatalf("refused relocation mutated catalog: %+v -> %+v", v, after)
		}
	}
}

func testRelocateTransfer(t *testing.T, s Store) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	// Start with expired suspended leases; equal creation times also make
	// an accidental volume-ID sort visibly reverse the drive order.
	clock := time.Now().UTC().Add(-time.Hour)
	const ttl = 4 * time.Minute
	m, err := NewManager(ManagerConfig{Store: s, Clock: func() time.Time { return clock }, DefaultLeaseTTL: ttl})
	requireOK(t, err)
	first := createRelocateBinding(t, m, AttachSpec{VolumeID: "z-first", SandboxID: relocateSource, NodeID: relocateFrom, MountPath: "/mnt/first", ReadOnly: true}, AttachmentStateSuspendedBound)
	second := createRelocateBinding(t, m, AttachSpec{VolumeID: "a-second", SandboxID: relocateSource, NodeID: relocateFrom, MountPath: "/mnt/second"}, AttachmentStateSuspendedBound)
	_, reader, err := m.Attach(ctx, AttachSpec{VolumeID: first.VolumeID, SandboxID: "sb-reader", NodeID: "node-reader", ReadOnly: true})
	requireOK(t, err)

	const callers = 8
	type result struct {
		attachments []Attachment
		err         error
	}
	start := make(chan struct{})
	results := make(chan result, callers)
	for range callers {
		go func() {
			<-start
			leases, err := m.RelocateSuspendedAttachments(ctx, relocateSource, relocateFrom, relocateTarget, relocateTo, 0)
			results <- result{leases, err}
		}()
	}
	close(start)
	winner := <-results
	requireOK(t, winner.err)
	for range callers - 1 {
		r := <-results
		requireOK(t, r.err)
		requireRelocateBindings(t, r.attachments, winner.attachments)
	}
	moved := winner.attachments
	if len(moved) != 2 {
		t.Fatalf("relocation returned %+v", moved)
	}
	for i, old := range []Attachment{first, second} {
		got := moved[i]
		want := old
		want.SandboxID, want.NodeID = relocateTarget, relocateTo
		want.FenceToken++
		if i == 0 {
			// A different reader owns the latest pre-relocation catalog fence.
			want.FenceToken = reader.FenceToken + 1
		}
		want.UpdatedAt, want.LeaseExpiresAt = got.UpdatedAt, got.UpdatedAt.Add(ttl)
		if got != want || !got.LeaseExpiresAt.After(old.LeaseExpiresAt) || got.UpdatedAt != moved[0].UpdatedAt {
			t.Fatalf("moved drive %d = %+v, want %+v with refreshed expiry", i, got, want)
		}
		v, err := m.Get(ctx, old.VolumeID)
		requireOK(t, err)
		if v.FenceToken != want.FenceToken || v.State != VolumeStateAttached {
			t.Fatalf("catalog after relocation: %+v", v)
		}
		_, err = m.RenewLease(ctx, old.VolumeID, old.SandboxID, old.FenceToken, ttl)
		requireError(t, err, ErrStaleFenceToken)
	}
	got, err := m.ListNodeAttachments(ctx, relocateFrom)
	requireOK(t, err)
	requireRelocateBindings(t, got, nil)
	got, err = m.ListNodeAttachments(ctx, relocateTo)
	requireOK(t, err)
	requireRelocateBindings(t, got, moved)
	unchanged, err := s.GetAttachment(ctx, reader.VolumeID, reader.SandboxID)
	requireOK(t, err)
	if unchanged != reader {
		t.Fatalf("unrelated reader changed: %+v -> %+v", reader, unchanged)
	}

	// A lost reply cannot be replayed to a different node, even though the
	// source no longer has leases and the requested target node is empty.
	requireRelocationRejected(t, m, relocateSource, relocateFrom, relocateTarget, relocateOther, moved...)
	got, err = m.RelocateSuspendedAttachments(ctx, relocateSource, relocateFrom, relocateTarget, relocateTo, MaxLeaseTTL)
	requireOK(t, err)
	requireRelocateBindings(t, got, moved)
	back, err := m.RelocateSuspendedAttachments(ctx, relocateTarget, relocateTo, relocateSource, relocateFrom, MaxLeaseTTL)
	requireOK(t, err)
	if len(back) != len(moved) {
		t.Fatalf("rollback returned %+v", back)
	}
	for i, a := range back {
		want := moved[i]
		want.SandboxID, want.NodeID, want.FenceToken = relocateSource, relocateFrom, want.FenceToken+1
		want.UpdatedAt, want.LeaseExpiresAt = a.UpdatedAt, a.UpdatedAt.Add(MaxLeaseTTL)
		if a != want {
			t.Fatalf("rollback drive %d = %+v, want %+v", i, a, want)
		}
		_, err := m.Detach(ctx, a.VolumeID, relocateTarget, moved[i].FenceToken)
		requireError(t, err, ErrStaleFenceToken)
	}
	got, err = m.ListNodeAttachments(ctx, relocateFrom)
	requireOK(t, err)
	requireRelocateBindings(t, got, back)

	moved, err = m.RelocateSuspendedAttachments(ctx, relocateSource, relocateFrom, relocateTarget, relocateTo, ttl)
	requireOK(t, err)
	if len(moved) != 2 {
		t.Fatalf("relocation after rollback returned %+v", moved)
	}
	clock = time.Now().UTC()
	_, adopted, err := m.ReattachOnResume(ctx, ReattachSpec{VolumeID: moved[0].VolumeID, SandboxID: relocateTarget, NodeID: relocateTo, FenceToken: moved[0].FenceToken})
	requireOK(t, err)
	got, err = m.RelocateSuspendedAttachments(ctx, relocateSource, relocateFrom, relocateTarget, relocateTo, MaxLeaseTTL)
	requireOK(t, err)
	requireRelocateBindings(t, got, []Attachment{adopted, moved[1]})
}

func testRelocateRefusesSource(t *testing.T, s Store, liveState AttachmentState) {
	m, _ := testManager(t, s, nil)
	first := createRelocateBinding(t, m, AttachSpec{VolumeID: "first", SandboxID: relocateSource, NodeID: relocateFrom}, AttachmentStateSuspendedBound)
	live := createRelocateBinding(t, m, AttachSpec{VolumeID: "live", SandboxID: relocateSource, NodeID: relocateFrom}, liveState)
	requireRelocationRejected(t, m, relocateSource, relocateFrom, relocateTarget, relocateTo, first, live)
}

func testRelocateTargetOnly(t *testing.T, s Store) {
	ctx := t.Context()
	m, _ := testManager(t, s, nil)
	attaching := createRelocateBinding(t, m, AttachSpec{VolumeID: "starting", SandboxID: relocateTarget, NodeID: relocateTo}, AttachmentStateAttaching)
	got, err := m.RelocateSuspendedAttachments(ctx, relocateSource, relocateFrom, relocateTarget, relocateTo, MaxLeaseTTL)
	requireOK(t, err)
	requireRelocateBindings(t, got, []Attachment{attaching})
	detaching := createRelocateBinding(t, m, AttachSpec{VolumeID: "stopping", SandboxID: relocateTarget, NodeID: relocateTo}, AttachmentStateDetaching)
	got, err = m.RelocateSuspendedAttachments(ctx, relocateSource, relocateFrom, relocateTarget, relocateTo, MaxLeaseTTL)
	requireError(t, err, ErrUnsupportedState)
	requireRelocateBindings(t, got, nil)
	got, err = m.ListNodeAttachments(ctx, relocateTo)
	requireOK(t, err)
	requireRelocateBindings(t, got, []Attachment{attaching, detaching})
}

func testRelocateRefusesMisdirectedNodeRetry(t *testing.T, s Store) {
	ctx := t.Context()
	m, _ := testManager(t, s, nil)
	createRelocateBinding(t, m, AttachSpec{VolumeID: "suspended", SandboxID: relocateSource, NodeID: relocateFrom}, AttachmentStateSuspendedBound)
	moved, err := m.RelocateSuspendedAttachments(ctx, relocateSource, relocateFrom, relocateSource, relocateTo, MaxLeaseTTL)
	requireOK(t, err)
	if len(moved) != 1 || moved[0].NodeID != relocateTo {
		t.Fatalf("relocation returned %+v", moved)
	}
	requireRelocationRejected(t, m, relocateSource, relocateFrom, relocateSource, relocateOther, moved...)
}

func testRelocateRefusesWrongSourceNode(t *testing.T, s Store) {
	m, _ := testManager(t, s, nil)
	source := createRelocateBinding(t, m, AttachSpec{VolumeID: "wrong-source", SandboxID: relocateSource, NodeID: relocateOther}, AttachmentStateSuspendedBound)
	target := createRelocateBinding(t, m, AttachSpec{VolumeID: "at-target", SandboxID: relocateTarget, NodeID: relocateTo}, AttachmentStateSuspendedBound)
	requireRelocationRejected(t, m, relocateSource, relocateFrom, relocateTarget, relocateTo, source, target)
}

func testRelocateRefusesOccupiedTarget(t *testing.T, s Store, targetNode string) {
	m, _ := testManager(t, s, nil)
	source := createRelocateBinding(t, m, AttachSpec{VolumeID: "suspended", SandboxID: relocateSource, NodeID: relocateFrom}, AttachmentStateSuspendedBound)
	target := createRelocateBinding(t, m, AttachSpec{VolumeID: "occupied", SandboxID: relocateTarget, NodeID: targetNode}, AttachmentStateAttached)
	requireRelocationRejected(t, m, relocateSource, relocateFrom, relocateTarget, relocateTo, source, target)
}

func testRelocateRefusesSharedVolumeOnOtherNode(t *testing.T, s Store) {
	ctx := t.Context()
	m, _ := testManager(t, s, nil)
	source := createRelocateBinding(t, m, AttachSpec{VolumeID: "shared", SandboxID: relocateSource, NodeID: relocateFrom, ReadOnly: true}, AttachmentStateSuspendedBound)
	_, target, err := m.Attach(ctx, AttachSpec{VolumeID: source.VolumeID, SandboxID: relocateTarget, NodeID: relocateOther, ReadOnly: true})
	requireOK(t, err)
	requireRelocationRejected(t, m, relocateSource, relocateFrom, relocateTarget, relocateTo, source, target)
}

func testRelocateNoLeasesAndInvalidInput(t *testing.T, s Store) {
	ctx := t.Context()
	m, _ := testManager(t, s, nil)
	// A binding on the source node but in another sandbox is not moved.
	other := createRelocateBinding(t, m, AttachSpec{VolumeID: "unrelated", SandboxID: "sb-other", NodeID: relocateFrom}, AttachmentStateAttached)
	got, err := m.RelocateSuspendedAttachments(ctx, relocateSource, relocateFrom, relocateTarget, relocateTo, 0)
	requireOK(t, err)
	if got != nil {
		t.Fatalf("no matching leases should return nil, got %+v", got)
	}
	got, err = m.ListNodeAttachments(ctx, relocateFrom)
	requireOK(t, err)
	requireRelocateBindings(t, got, []Attachment{other})

	for _, tc := range []struct {
		fromID, fromNode, toID, toNode string
		ttl                            time.Duration
	}{
		{"", relocateFrom, relocateTarget, relocateTo, 0},
		{relocateSource, "bad/node", relocateTarget, relocateTo, 0},
		{relocateSource, relocateFrom, "", relocateTo, 0},
		{relocateSource, relocateFrom, relocateTarget, "bad/node", 0},
		{relocateSource, relocateFrom, relocateTarget, relocateTo, -1},
		{relocateSource, relocateFrom, relocateTarget, relocateTo, MaxLeaseTTL + 1},
		{relocateSource, relocateFrom, relocateSource, relocateFrom, 0},
	} {
		for _, r := range []SuspendedAttachmentRelocator{m, s.(SuspendedAttachmentRelocator)} {
			_, err := r.RelocateSuspendedAttachments(ctx, tc.fromID, tc.fromNode, tc.toID, tc.toNode, tc.ttl)
			requireError(t, err, ErrInvalidInput)
		}
	}
}

type storeWithoutRelocation struct{ Store }

func TestRelocateSuspendedAttachmentsUnsupportedStore(t *testing.T) {
	m, _ := testManager(t, storeWithoutRelocation{openTestSQLite(t)}, nil)
	got, err := m.RelocateSuspendedAttachments(t.Context(), relocateSource, relocateFrom, relocateTarget, relocateTo, 0)
	requireError(t, err, ErrUnsupportedState)
	requireRelocateBindings(t, got, nil)
}

func testRelocateObjectPublication(t *testing.T, s Store) {
	ctx := t.Context()
	client := NewMemoryObjectClient()
	d := objectForTest(t, client)
	m, _ := testManager(t, s, d)
	source := createRelocateBinding(t, m, AttachSpec{VolumeID: "vol_test", SandboxID: relocateSource, NodeID: relocateFrom}, AttachmentStateAttached)
	stage := func(token uint64) *StagedVolume {
		t.Helper()
		staged, err := m.Stage(ctx, source.VolumeID, token, t.TempDir())
		requireOK(t, err)
		t.Cleanup(func() { requireOK(t, staged.Release()) })
		return staged
	}
	readHead := func() VolumeHead { return readJSON[VolumeHead](t, client, testPrefix+"head.json") }
	committed := stage(source.FenceToken)
	writeBlock(t, committed, 0, "source committed")
	requireOK(t, m.SyncAndRelease(ctx, committed))
	before := readHead()
	stale, staleDriver := stage(source.FenceToken), stage(source.FenceToken)
	writeBlock(t, stale, 0, "source stale")
	writeBlock(t, staleDriver, 0, "driver stale")
	_, _, err := m.PrepareSuspend(ctx, source.VolumeID, source.SandboxID, source.FenceToken)
	requireOK(t, err)

	// Moving only the node is valid and must fence even when the binding key
	// (volume ID and sandbox ID) stays the same.
	moved, err := m.RelocateSuspendedAttachments(ctx, source.SandboxID, source.NodeID, source.SandboxID, relocateTo, MaxLeaseTTL)
	requireOK(t, err)
	if len(moved) != 1 || moved[0].FenceToken != source.FenceToken+1 || moved[0].NodeID != relocateTo {
		t.Fatalf("relocation returned %+v", moved)
	}
	_, adopted, err := m.ReattachOnResume(ctx, ReattachSpec{VolumeID: source.VolumeID, SandboxID: source.SandboxID, NodeID: relocateTo, FenceToken: moved[0].FenceToken, PreserveFenceToken: true})
	requireOK(t, err)
	requireError(t, m.SyncAndRelease(ctx, stale), ErrStaleFenceToken)
	_, err = os.Stat(stale.HostPath)
	requireError(t, err, os.ErrNotExist)
	if head := readHead(); head != before {
		t.Fatalf("object head changed before target sync: %+v -> %+v", before, head)
	}

	target := stage(adopted.FenceToken)
	checkBlock(t, target, 0, "source committed")
	writeBlock(t, target, 0, "target committed")
	requireOK(t, m.SyncAndRelease(ctx, target))
	winning := readHead()
	if winning.FenceToken != moved[0].FenceToken || winning.Generation != before.Generation+1 {
		t.Fatalf("target did not advance object head: %+v -> %+v", before, winning)
	}
	requireError(t, d.SyncAndRelease(ctx, staleDriver), ErrStaleFenceToken)
	if head := readHead(); head != winning {
		t.Fatalf("stale object driver changed winning head: %+v -> %+v", winning, head)
	}
	checkBlock(t, stage(adopted.FenceToken), 0, "target committed")
}

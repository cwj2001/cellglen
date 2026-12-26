package checkpointstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNodePinValidationAndExactRetry(t *testing.T) {
	f, wire := newExpectedReceiptFixture(t)
	s := f.open(t)
	ctx := t.Context()
	pin := checkpointTestPin(Receipt{ID: "checkpoint", ManifestSHA256: digest([]byte("manifest"))}, "sandbox-1")
	pin.AdoptedFrom = "sandbox-0"
	for _, nodeID := range []string{"", ".", "..", ".hidden", "node/other", "node\\other", "node\x00", "node\n", "node bad", strings.Repeat("a", 129)} {
		bad := pin
		bad.NodeID = nodeID
		if err := s.PutPin(ctx, bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("PutPin on node %q: %v", nodeID, err)
		}
		if _, err := s.ListNodePins(ctx, nodeID); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ListNodePins on node %q: %v", nodeID, err)
		}
	}
	if got := wire.requests.Load(); got != 0 {
		t.Fatalf("Open or invalid nodes issued %d S3 requests", got)
	}

	// Fail only the index write after the primary commits. This leaves the
	// checkpoint pinned, and retrying must copy the original bytes, not the
	// retry timestamp, to the missing index.
	const primary = "operator/v1/pins/checkpoint/sandbox-1.json"
	const index = "operator/v1/node-pins/test-node/checkpoint/sandbox-1.json"
	f.mu.Lock()
	f.putObject(index, []byte(`{}`))
	f.mu.Unlock()
	if err := s.PutPin(ctx, pin); !errors.Is(err, ErrConflict) {
		t.Fatalf("PutPin over conflicting index: %v", err)
	}
	f.mu.Lock()
	original := f.objects[primary]
	delete(f.objects, index)
	f.mu.Unlock()
	want, err := json.Marshal(pin)
	if err != nil || !bytes.Equal(original, want) {
		t.Fatalf("primary JSON = %q, want %q (%v)", original, want, err)
	}
	pin.PinnedAt = pin.PinnedAt.Add(time.Hour)
	for range 2 {
		if err := s.PutPin(ctx, pin); err != nil {
			t.Fatalf("retry PutPin: %v", err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.objects) != 2 || !bytes.Equal(f.objects[primary], original) || !bytes.Equal(f.objects[index], original) || f.puts[primary] != 1 || f.puts[index] != 2 {
		t.Fatalf("retry did not preserve the original pin at both exact keys: objects=%v puts=%v", f.objects, f.puts)
	}
}

func TestBackfillNodePinsMixedRolloutAndRestart(t *testing.T) {
	f := newS3Fixture(t)
	s := f.open(t)
	ctx := t.Context()
	archive := privateArchive(t, []byte("archive"))
	publish := func(id string) Pin {
		t.Helper()
		r, err := s.Publish(ctx, id, archive, forkSpec())
		if err != nil {
			t.Fatal(err)
		}
		return checkpointTestPin(r, "sandbox")
	}
	legacy, dual := publish("a-legacy"), publish("b-dual")
	legacyJSON, err := json.MarshalIndent(legacy, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	const marker = "operator/v1/node-pins/.indexed"
	const legacyIndex = "operator/v1/node-pins/test-node/a-legacy/sandbox.json"
	f.mu.Lock()
	f.listPageSize = 1
	f.putObject("operator/v1/pins/a-legacy/sandbox.json", legacyJSON)
	f.mu.Unlock()
	if err := s.PutPin(ctx, dual); err != nil {
		t.Fatal(err)
	}
	assertPins := func(want ...Pin) {
		t.Helper()
		got, err := s.ListNodePins(ctx, "test-node")
		if err != nil || len(got) != len(want) {
			t.Fatalf("node pins = %+v, %v; want %+v", got, err, want)
		}
		for i := range want {
			if got[i].Pin != want[i] {
				t.Fatalf("node pin %d = %+v, want %+v", i, got[i].Pin, want[i])
			}
		}
	}
	assertPins(legacy, dual) // A nonempty node index must not hide the legacy pin.

	late := publish("z-late")
	const latePrimary = "operator/v1/pins/z-late/sandbox.json"
	f.mu.Lock()
	f.putObject(latePrimary, []byte(`{}`))
	f.mu.Unlock()
	if err := s.BackfillNodePins(ctx); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("backfill over corrupt primary: %v", err)
	}
	f.mu.Lock()
	partial, markedEarly := f.objects[legacyIndex], f.objects[marker] != nil
	f.mu.Unlock()
	if markedEarly || !bytes.Equal(partial, legacyJSON) {
		t.Fatalf("failed backfill: copied %q, marked = %t", partial, markedEarly)
	}
	lateJSON, err := json.Marshal(late)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.putObject(latePrimary, lateJSON)
	f.mu.Unlock()
	assertPins(legacy, dual, late) // Still unmarked, despite partial backfill.

	for range 2 {
		if err := s.BackfillNodePins(ctx); err != nil {
			t.Fatalf("restart backfill: %v", err)
		}
	}
	f.mu.Lock()
	marked, copies := f.objects[marker] != nil, f.puts[legacyIndex]
	f.mu.Unlock()
	if !marked || copies != 1 {
		t.Fatalf("completed backfill: marked = %t, legacy copies = %d", marked, copies)
	}
	assertPins(legacy, dual, late)
}

func TestIndexedNodePinsReadsOnlyScopedAuthoritativePeers(t *testing.T) {
	f := newS3Fixture(t)
	s := f.open(t)
	ctx := t.Context()
	if err := s.BackfillNodePins(ctx); err != nil { // An empty store can be marked explicitly.
		t.Fatal(err)
	}
	archive := privateArchive(t, []byte("archive"))
	publish := func(id string) Receipt {
		t.Helper()
		r, err := s.Publish(ctx, id, archive, forkSpec())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	one, two, other, retired := publish("ck"), publish("ck-extended"), publish("outside"), publish("retired")
	first, second, peer := checkpointTestPin(one, "a"), checkpointTestPin(one, "a-b"), checkpointTestPin(one, "peer")
	peer.NodeID, peer.AdoptedFrom = "test-node-other", first.SandboxID
	secondGroup, unrelated := checkpointTestPin(two, "b"), checkpointTestPin(other, "foreign")
	unrelated.NodeID = peer.NodeID
	for _, pin := range []Pin{first, second, peer, secondGroup, unrelated, checkpointTestPin(retired, "retired")} {
		if err := s.PutPin(ctx, pin); err != nil {
			t.Fatal(err)
		}
	}
	var wireMu sync.Mutex
	lists, reads := map[string]int{}, map[string]int{}
	f.mu.Lock()
	f.listPageSize = 1
	// A node-index body is only a hint; authoritative bytes come from pins/.
	f.putObject("operator/v1/node-pins/test-node/ck/a.json", []byte(`invalid`))
	delete(f.objects, "operator/v1/node-pins/test-node/ck/a-b.json")
	f.putObject("operator/v1/tombstones/retired.json", []byte(`{}`))
	f.beforeObjectRequest = func(r *http.Request, key string) {
		if r.Method != http.MethodGet {
			return
		}
		wireMu.Lock()
		defer wireMu.Unlock()
		if q := r.URL.Query(); q.Get("list-type") == "2" {
			lists[q.Get("prefix")]++
		} else {
			reads[key]++
		}
	}
	f.mu.Unlock()
	got, err := s.ListNodePins(ctx, "test-node")
	if err != nil || len(got) != 3 {
		t.Fatalf("indexed discovery: %+v, %v", got, err)
	}
	for i, want := range []Pin{secondGroup, second, first} {
		peers := []Pin{second, first, peer}
		if i == 0 {
			peers = []Pin{secondGroup}
		}
		if got[i].Pin != want || got[i].ManifestVersion != 1 || !reflect.DeepEqual(got[i].Peers, peers) {
			t.Errorf("indexed pin %d: %+v; want pin %+v and peers %+v", i, got[i], want, peers)
		}
	}
	wireMu.Lock()
	wantLists := map[string]int{
		"operator/v1/node-pins/test-node/": 3, "operator/v1/pins/ck/": 3, "operator/v1/pins/ck-extended/": 1,
	}
	wantReads := map[string]int{
		"operator/v1/manifests/ck": 1, "operator/v1/manifests/ck-extended": 1,
		"operator/v1/pins/ck/a.json": 1, "operator/v1/pins/ck/a-b.json": 1, "operator/v1/pins/ck/peer.json": 1, "operator/v1/pins/ck-extended/b.json": 1,
	}
	if !reflect.DeepEqual(lists, wantLists) || !reflect.DeepEqual(reads, wantReads) {
		t.Errorf("indexed LIST pages = %v, GETs = %v; want %v and %v", lists, reads, wantLists, wantReads)
	}
	wireMu.Unlock()

	peer.ManifestSHA256 = digest([]byte("wrong"))
	wrong, err := json.Marshal(peer)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.putObject("operator/v1/pins/ck/peer.json", wrong)
	f.mu.Unlock()
	if _, err := s.ListNodePins(ctx, "test-node"); !errors.Is(err, ErrConflict) {
		t.Fatalf("mismatched authoritative peer: %v", err)
	}
}

func TestNodePinTombstoneRollsBackBothWrites(t *testing.T) {
	f := newS3Fixture(t)
	s := f.open(t)
	ctx := t.Context()
	pin := checkpointTestPin(Receipt{ID: "late-pin", ManifestSHA256: digest([]byte("manifest"))}, "sandbox")
	const primary = "operator/v1/pins/late-pin/sandbox.json"
	const index = "operator/v1/node-pins/test-node/late-pin/sandbox.json"
	const tombstone = "operator/v1/tombstones/late-pin.json"
	f.mu.Lock()
	f.beforePut = func(_ context.Context, key string) {
		if key == index {
			f.mu.Lock()
			f.putObject(tombstone, []byte(`{}`))
			f.mu.Unlock()
		}
	}
	f.mu.Unlock()
	if err := s.PutPin(ctx, pin); !errors.Is(err, ErrConflict) {
		t.Fatalf("PutPin racing tombstone: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.puts[primary] != 1 || f.puts[index] != 1 || f.objects[primary] != nil || f.objects[index] != nil || f.objects[tombstone] == nil || !reflect.DeepEqual(f.deletes, []string{primary, index}) {
		t.Fatalf("tombstone rollback: puts = %v, objects = %v, deletes = %v", f.puts, f.objects, f.deletes)
	}
}

func TestNodePinPrimaryFirstCrashAndOrphanGC(t *testing.T) {
	f := newS3Fixture(t)
	const primary = "operator/v1/pins/removed/sandbox.json"
	const index = "operator/v1/node-pins/test-node/removed/sandbox.json"
	const marker = "operator/v1/node-pins/.indexed"
	const livePrimary = "operator/v1/pins/live/sandbox.json"
	const liveIndex = "operator/v1/node-pins/elsewhere/live/sandbox.json"
	const orphanPrimary = "operator/v1/pins/crashed/sandbox.json"
	const orphanIndex = "operator/v1/node-pins/elsewhere/crashed/sandbox.json"
	const restoredPrimary = "operator/v1/pins/restored/sandbox.json"
	const restoredIndex = "operator/v1/node-pins/elsewhere/restored/sandbox.json"
	var failDelete atomic.Bool
	var gcWire atomic.Bool
	var liveReads, orphanReads atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/private-checkpoints/")
		if r.Method == http.MethodDelete && key == index && failDelete.Load() {
			s3Error(w, http.StatusForbidden, "AccessDenied")
			return
		}
		if gcWire.Load() && r.Method == http.MethodGet {
			switch key {
			case livePrimary, liveIndex:
				liveReads.Add(1)
			case orphanPrimary:
				orphanReads.Add(1)
			case restoredPrimary:
				// A writer repinned after the mark phase listed primaries.
				f.mu.Lock()
				f.putObject(restoredPrimary, f.objects[restoredIndex])
				f.mu.Unlock()
			}
		}
		f.serve(w, r)
	}))
	server.TLS = f.server.TLS.Clone()
	server.StartTLS()
	t.Cleanup(server.Close)
	f.config.Endpoint = server.URL
	s := f.open(t)
	ctx := t.Context()
	if err := s.BackfillNodePins(ctx); err != nil {
		t.Fatal(err)
	}
	pin := checkpointTestPin(Receipt{ID: "removed", ManifestSHA256: digest([]byte("manifest"))}, "sandbox")
	if err := s.PutPin(ctx, pin); err != nil {
		t.Fatal(err)
	}
	failDelete.Store(true)
	if err := s.DeletePin(ctx, pin.CheckpointID, pin.SandboxID); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("DeletePin with unavailable index: %v", err)
	}
	f.mu.Lock()
	primaryRemoved, indexRetained := f.objects[primary] == nil, f.objects[index] != nil
	f.mu.Unlock()
	if !primaryRemoved || !indexRetained {
		t.Fatalf("delete must remove primary before index, primary removed = %t, index retained = %t", primaryRemoved, indexRetained)
	}
	if err := s.DeletePin(ctx, pin.CheckpointID, pin.SandboxID); err != nil {
		t.Fatalf("retry after primary removal: %v", err)
	}
	if got, err := s.ListNodePins(ctx, pin.NodeID); err != nil || len(got) != 0 {
		t.Fatalf("stale index with a missing manifest and primary: %+v, %v", got, err)
	}
	failDelete.Store(false)
	if got, err := s.ListNodePins(ctx, pin.NodeID); err != nil || len(got) != 0 {
		t.Fatalf("stale index cleanup: %+v, %v", got, err)
	}

	live := pin
	live.CheckpointID, live.NodeID = "live", "elsewhere"
	if err := s.PutPin(ctx, live); err != nil {
		t.Fatal(err)
	}
	restored := live
	restored.CheckpointID = "restored"
	data, err := json.Marshal(restored)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	leaseJSON, err := json.Marshal(gcLease{Holder: "owner", ExpiresAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	staleCleaned := f.objects[index] == nil
	f.putObject(orphanIndex, []byte(`{}`))
	f.putObject(restoredIndex, data)
	f.putObject("operator/v1/gc/lease.json", leaseJSON)
	f.mu.Unlock()
	if !staleCleaned {
		t.Fatal("discovery did not remove the stale index")
	}
	if _, err := s.RunGC(ctx, GCOptions{Now: func() time.Time { return now }}); !errors.Is(err, ErrGCLeaseHeld) {
		t.Fatalf("GC without lease: %v", err)
	}
	if report, err := s.RunGC(ctx, GCOptions{DryRun: true}); err != nil || report.ReclaimableNodePins != 2 || report.DeletedNodePins != 0 {
		t.Fatalf("dry-run orphan sweep: %+v, %v", report, err)
	}
	f.mu.Lock()
	stillPresent := f.objects[orphanIndex] != nil && f.objects[restoredIndex] != nil
	delete(f.objects, "operator/v1/gc/lease.json")
	f.mu.Unlock()
	if !stillPresent {
		t.Fatal("dry run or lease contention removed an orphan")
	}
	gcWire.Store(true)
	report, err := s.RunGC(ctx, GCOptions{})
	if err != nil || report.ReclaimableNodePins != 2 || report.DeletedNodePins != 1 || orphanReads.Load() != 1 || liveReads.Load() != 1 {
		t.Fatalf("orphan sweep: %+v, %v (live GETs %d, orphan GETs %d)", report, err, liveReads.Load(), orphanReads.Load())
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, key := range []string{livePrimary, liveIndex, restoredPrimary, restoredIndex, marker} {
		if f.objects[key] == nil {
			t.Errorf("GC removed or lost %s", key)
		}
	}
	if f.objects[orphanIndex] != nil {
		t.Error("GC did not remove the orphan node index")
	}
}

func TestDeleteCorruptPrimaryPinUnblocksCheckpointGC(t *testing.T) {
	f := newS3Fixture(t)
	const primary = "operator/v1/pins/corrupt/sandbox.json"
	const index = "operator/v1/node-pins/test-node/corrupt/sandbox.json"
	var denyRead, denyRemove atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/private-checkpoints/"+primary &&
			(r.Method == http.MethodGet && denyRead.Load() || r.Method == http.MethodDelete && denyRemove.Load()) {
			s3Error(w, http.StatusForbidden, "AccessDenied")
			return
		}
		f.serve(w, r)
	}))
	server.TLS = f.server.TLS.Clone()
	server.StartTLS()
	t.Cleanup(server.Close)
	f.config.Endpoint = server.URL
	s := f.open(t)
	ctx := t.Context()
	r, err := s.Publish(ctx, "corrupt", privateArchive(t, []byte("archive")), forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	pin := checkpointTestPin(r, "sandbox")
	if err := s.PutPin(ctx, pin); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Delete(ctx, r.ID); !errors.Is(err, ErrPinned) {
		t.Fatalf("Delete with live pin: %v", err)
	}
	// Structurally valid JSON with the wrong identity must not supply a node
	// for unpin. Even the index under the apparent node must be left to GC.
	badPin := pin
	badPin.NodeID, badPin.SandboxID = "wrong-node", "wrong-sandbox"
	badJSON, err := json.Marshal(badPin)
	if err != nil {
		t.Fatal(err)
	}
	const guessedIndex = "operator/v1/node-pins/wrong-node/corrupt/sandbox.json"
	f.mu.Lock()
	f.putObject(primary, badJSON)
	f.putObject(guessedIndex, badJSON)
	f.mu.Unlock()
	if _, err := s.Delete(ctx, r.ID); !errors.Is(err, ErrPinned) {
		t.Fatalf("Delete with corrupt primary: %v", err)
	}
	if report, err := s.RunGC(ctx, GCOptions{DryRun: true}); err != nil || report.ReclaimableNodePins != 0 || report.PinnedManifests != 1 {
		t.Fatalf("GC with a corrupt primary must protect both hints and the manifest: %+v, %v", report, err)
	}
	deletePin := func() error { return s.DeletePin(ctx, r.ID, pin.SandboxID) }
	denyRead.Store(true)
	if err := deletePin(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("DeletePin with unreadable backend: %v", err)
	}
	denyRead.Store(false)
	denyRemove.Store(true)
	if err := deletePin(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("DeletePin with unavailable primary removal: %v", err)
	}
	denyRemove.Store(false)
	if err := deletePin(); err != nil {
		t.Fatalf("DeletePin with corrupt primary: %v", err)
	}
	f.mu.Lock()
	deletes := append([]string(nil), f.deletes...)
	primaryRemoved, indexesRetained := f.objects[primary] == nil, f.objects[index] != nil && f.objects[guessedIndex] != nil
	f.mu.Unlock()
	if !primaryRemoved || !indexesRetained || !reflect.DeepEqual(deletes, []string{primary}) {
		t.Fatalf("unpin deletes %v, primary removed=%t, indexes retained=%t", deletes, primaryRemoved, indexesRetained)
	}
	tombstone, err := s.Delete(ctx, r.ID)
	if err != nil {
		t.Fatalf("Delete after corrupt primary unpin: %v", err)
	}
	now := tombstone.DeletedAt.Add(2 * DefaultGCGracePeriod)
	report, err := s.RunGC(ctx, GCOptions{Now: func() time.Time { return now }})
	if err != nil || report.DeletedManifests != 1 || report.DeletedTombstones != 1 || report.DeletedNodePins != 2 {
		t.Fatalf("GC after corrupt primary unpin: %+v, %v", report, err)
	}
}

func TestWrongNodeHintCleanupAndUnindexedSibling(t *testing.T) {
	f := newS3Fixture(t)
	s := f.open(t)
	ctx := t.Context()
	if err := s.BackfillNodePins(ctx); err != nil {
		t.Fatal(err)
	}
	r, err := s.Publish(ctx, "handoff", privateArchive(t, []byte("archive")), forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	moved, sibling := checkpointTestPin(r, "moved"), checkpointTestPin(r, "sibling")
	oldNode := moved.NodeID
	moved.NodeID = "new-node"
	for _, pin := range []Pin{moved, sibling} {
		if err := s.PutPin(ctx, pin); err != nil {
			t.Fatal(err)
		}
	}
	movedPrimary := s.key("pins", pinPath(r.ID, moved.SandboxID))
	movedIndex := s.nodePinKey(moved.NodeID, r.ID, moved.SandboxID)
	siblingPrimary := s.key("pins", pinPath(r.ID, sibling.SandboxID))
	staleIndex := s.nodePinKey(oldNode, r.ID, moved.SandboxID)
	secondStaleIndex := s.nodePinKey("older-node", r.ID, moved.SandboxID)
	f.mu.Lock()
	// Only a wrong-node hint remains for the old node, but it still leads to
	// the valid sibling through the authoritative checkpoint directory.
	delete(f.objects, s.nodePinKey(oldNode, r.ID, sibling.SandboxID))
	f.putObject(staleIndex, []byte(`{}`))
	f.mu.Unlock()
	got, err := s.ListNodePins(ctx, oldNode)
	if err != nil || len(got) != 1 || got[0].Pin != sibling || !reflect.DeepEqual(got[0].Peers, []Pin{moved, sibling}) {
		t.Fatalf("discovery through stale hint: %+v, %v", got, err)
	}
	assertObjects := func(absent, present []string) {
		t.Helper()
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, key := range absent {
			if f.objects[key] != nil {
				t.Errorf("stale hint %s still exists", key)
			}
		}
		for _, key := range present {
			if f.objects[key] == nil {
				t.Errorf("lost authoritative pin or valid index %s", key)
			}
		}
	}
	valid := []string{movedPrimary, movedIndex, siblingPrimary}
	assertObjects([]string{staleIndex}, valid)

	var movedReads, siblingReads atomic.Int32
	f.mu.Lock()
	f.putObject(staleIndex, []byte(`{}`))
	f.putObject(secondStaleIndex, []byte(`{}`))
	f.beforeObjectRequest = func(r *http.Request, key string) {
		if r.Method == http.MethodGet {
			switch key {
			case movedPrimary:
				movedReads.Add(1)
			case siblingPrimary:
				siblingReads.Add(1)
			}
		}
	}
	f.mu.Unlock()
	stale := []string{staleIndex, secondStaleIndex}
	report, err := s.RunGC(ctx, GCOptions{DryRun: true})
	if err != nil || report.ReclaimableNodePins != 2 || report.DeletedNodePins != 0 || movedReads.Load() != 1 || siblingReads.Load() != 0 {
		t.Fatalf("dry-run wrong-node cleanup: %+v, %v (moved GETs %d, unindexed GETs %d)", report, err, movedReads.Load(), siblingReads.Load())
	}
	assertObjects(nil, append(valid, stale...))
	report, err = s.RunGC(ctx, GCOptions{})
	if err != nil || report.ReclaimableNodePins != 2 || report.DeletedNodePins != 2 || report.PinnedManifests != 1 {
		t.Fatalf("GC wrong-node cleanup: %+v, %v", report, err)
	}
	assertObjects(stale, valid)
}

func TestNodePinCleanupRechecksPrimaryOwner(t *testing.T) {
	for _, gc := range []bool{false, true} {
		operation := "list"
		if gc {
			operation = "gc"
		}
		for _, corrupt := range []bool{false, true} {
			change := "repinned"
			if corrupt {
				change = "corrupt"
			}
			t.Run(operation+"/"+change, func(t *testing.T) {
				f := newS3Fixture(t)
				s := f.open(t)
				ctx := t.Context()
				if err := s.BackfillNodePins(ctx); err != nil {
					t.Fatal(err)
				}
				pin := checkpointTestPin(Receipt{ID: "moving", ManifestSHA256: digest([]byte("manifest"))}, "sandbox")
				index := s.nodePinKey(pin.NodeID, pin.CheckpointID, pin.SandboxID)
				primary := s.key("pins", pinPath(pin.CheckpointID, pin.SandboxID))
				repinned, err := json.Marshal(pin)
				if err != nil {
					t.Fatal(err)
				}
				if corrupt {
					repinned = []byte(`{}`)
				}
				moved := pin
				moved.NodeID = "new-node"
				movedJSON, err := json.Marshal(moved)
				if err != nil {
					t.Fatal(err)
				}
				var reads atomic.Int32
				f.mu.Lock()
				f.putObject(primary, movedJSON)
				f.putObject(index, []byte(`{}`))
				f.beforeObjectRequest = func(r *http.Request, key string) {
					if r.Method == http.MethodGet && key == primary && reads.Add(1) == 2 {
						// Change the primary exactly at the cleanup recheck.
						f.mu.Lock()
						f.putObject(primary, repinned)
						f.mu.Unlock()
					}
				}
				f.mu.Unlock()
				if gc {
					report, err := s.RunGC(ctx, GCOptions{})
					if err != nil || report.ReclaimableNodePins != 1 || report.DeletedNodePins != 0 {
						t.Fatalf("GC did not revalidate the stale hint: %+v, %v", report, err)
					}
				} else if got, err := s.ListNodePins(ctx, pin.NodeID); err != nil || len(got) != 0 {
					t.Fatalf("discovery before recheck: %+v, %v", got, err)
				}
				f.mu.Lock()
				defer f.mu.Unlock()
				if reads.Load() != 2 || f.objects[index] == nil || !bytes.Equal(f.objects[primary], repinned) {
					t.Fatalf("changed primary or hint was lost after %d reads", reads.Load())
				}
			})
		}
	}
}

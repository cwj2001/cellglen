package checkpointstore

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

func checkpointTestPin(receipt Receipt, sandbox string) Pin {
	return Pin{
		Version:        1,
		CheckpointID:   receipt.ID,
		ManifestSHA256: receipt.ManifestSHA256,
		SandboxID:      sandbox,
		NodeID:         "test-node",
		PinnedAt:       time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC),
	}
}

func assertMaterializedArchive(t *testing.T, ctx context.Context, store *Store, receipt Receipt, want string) {
	t.Helper()
	bundle, err := store.Materialize(ctx, receipt, privateDestination(t))
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	defer func() {
		if err := bundle.Close(); err != nil {
			t.Error(err)
		}
	}()
	file, err := bundle.NativeArchive()
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(file)
	if err != nil || string(got) != want {
		t.Fatalf("materialized archive = %q, err = %v; want %q", got, err, want)
	}
}

func TestPinKeyValidation(t *testing.T) {
	f, wire := newExpectedReceiptFixture(t)
	s := f.open(t)
	r := Receipt{Version: 1, ID: "checkpoint", ManifestSHA256: digest([]byte("manifest"))}
	for _, sandbox := range []string{"", ".", "..", ".hidden", "/absolute", "a/b", "a b", strings.Repeat("x", 129)} {
		if err := s.PutPin(t.Context(), checkpointTestPin(r, sandbox)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("PutPin(%q): %v", sandbox, err)
		}
		if _, err := s.HasPin(t.Context(), r.ID, sandbox); !errors.Is(err, ErrInvalid) {
			t.Fatalf("HasPin(%q): %v", sandbox, err)
		}
		if err := s.DeletePin(t.Context(), r.ID, sandbox); !errors.Is(err, ErrInvalid) {
			t.Fatalf("DeletePin(%q): %v", sandbox, err)
		}
	}
	if wire.requests.Load() != 0 {
		t.Fatal("invalid pin key reached S3")
	}
}

func TestPinAdoptionIsImmutableAcrossRetries(t *testing.T) {
	f := newS3Fixture(t)
	store := f.open(t)
	ctx := t.Context()
	r, err := store.Publish(ctx, "adopted", privateArchive(t, []byte("checkpoint")), forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	pin := checkpointTestPin(r, "replacement")
	pin.AdoptedFrom = "predecessor"
	if err := store.PutPin(ctx, pin); err != nil {
		t.Fatal(err)
	}
	retry := pin
	retry.PinnedAt = pin.PinnedAt.Add(time.Hour)
	if err := store.PutPin(ctx, retry); err != nil {
		t.Fatal(err)
	}
	for _, change := range []struct {
		from string
		want error
	}{
		{"", ErrConflict}, {"unrelated", ErrConflict}, {"replacement", ErrInvalid}, {"bad/path", ErrInvalid},
	} {
		retry.AdoptedFrom = change.from
		if err := store.PutPin(ctx, retry); !errors.Is(err, change.want) {
			t.Fatalf("adoption from %q: %v", change.from, err)
		}
	}
	retry = pin
	retry.NodeID = "other-node"
	if err := store.PutPin(ctx, retry); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed pin owner: %v", err)
	}
	pins, err := store.ListNodePins(ctx, pin.NodeID)
	if err != nil || len(pins) != 1 || pins[0].Pin != pin {
		t.Fatalf("lost original adoption: %+v, %v", pins, err)
	}
}

func TestCheckpointPinTombstoneAndList(t *testing.T) {
	ctx := context.Background()
	f := newS3Fixture(t)
	store := f.open(t)
	const data = "checkpoint archive available through the grace window"
	archive := privateArchive(t, []byte(data))
	for _, id := range []string{"z-last", "a-first"} {
		if _, err := store.Publish(ctx, id, archive, forkSpec()); err != nil {
			t.Fatal(err)
		}
	}
	receipt, err := store.Publish(ctx, "m-retired", archive, forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	createdAt := time.Date(2025, 6, 7, 8, 9, 10, 0, time.FixedZone("test", 3600))
	f.mu.Lock()
	f.lastMod[store.key("manifests", receipt.ID)] = createdAt
	f.listPageSize = 1 // Force continuation even when the Store page is larger.
	f.mu.Unlock()

	pin := checkpointTestPin(receipt, "sandbox-1")
	other := checkpointTestPin(receipt, "sandbox-2")
	for _, p := range []Pin{pin, pin, other} {
		if err := store.PutPin(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	foreign := pin
	foreign.ManifestSHA256 = digest([]byte("another manifest"))
	if err := store.PutPin(ctx, foreign); !errors.Is(err, ErrConflict) {
		t.Fatalf("PutPin with different manifest digest: got %v, want ErrConflict", err)
	}
	pins, err := store.ListPins(ctx, receipt.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pins) != 2 {
		t.Fatalf("ListPins returned %d pins, want 2", len(pins))
	}
	wantPins := map[string]Pin{pin.SandboxID: pin, other.SandboxID: other}
	for _, p := range pins {
		if want, ok := wantPins[p.SandboxID]; !ok || p != want {
			t.Fatalf("unexpected pin: %+v", p)
		}
		delete(wantPins, p.SandboxID)
	}
	if present, err := store.HasPin(ctx, receipt.ID, pin.SandboxID); err != nil || !present {
		t.Fatalf("HasPin = %t, %v; want true", present, err)
	}
	if _, err := store.Delete(ctx, receipt.ID); !errors.Is(err, ErrPinned) {
		t.Fatalf("Delete pinned checkpoint: got %v, want ErrPinned", err)
	}

	page, err := store.List(ctx, ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 3 || page.Items[0].ID != "a-first" || page.Items[2].ID != "z-last" || page.NextCursor != "" {
		t.Fatalf("default List page = %+v", page)
	}
	summary := page.Items[1]
	if summary.ID != receipt.ID || summary.Version != receipt.Version || summary.ManifestSHA256 != receipt.ManifestSHA256 ||
		summary.ArchiveBytes != int64(len(data)) || summary.TotalBytes != int64(len(data)) ||
		summary.BaseArchiveBytes != 0 || summary.ParentCheckpointID != "" || !summary.CreatedAt.Equal(createdAt) || summary.CreatedAt.Location() != time.UTC ||
		!summary.Pinned || summary.PinnedCount != 2 {
		t.Fatalf("unexpected pinned summary: %+v", summary)
	}
	if _, err := store.Inspect(ctx, receipt); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Resolve(ctx, receipt.ID, receipt.ManifestSHA256); err != nil || got != receipt {
		t.Fatalf("Resolve pinned checkpoint = %+v, %v", got, err)
	}

	for _, sandbox := range []string{pin.SandboxID, pin.SandboxID, other.SandboxID} {
		if err := store.DeletePin(ctx, receipt.ID, sandbox); err != nil {
			t.Fatal(err)
		}
	}
	if present, err := store.HasPin(ctx, receipt.ID, pin.SandboxID); err != nil || present {
		t.Fatalf("HasPin after DeletePin = %t, %v; want false", present, err)
	}
	tombstone, err := store.Delete(ctx, receipt.ID)
	if err != nil || tombstone.Version != 1 || tombstone.ID != receipt.ID || tombstone.ManifestSHA256 != receipt.ManifestSHA256 || tombstone.DeletedAt.IsZero() {
		t.Fatalf("Delete unpinned checkpoint = %+v, %v", tombstone, err)
	}
	if _, err := store.Delete(ctx, receipt.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete tombstoned checkpoint: got %v, want ErrNotFound", err)
	}
	if _, err := store.Resolve(ctx, receipt.ID, receipt.ManifestSHA256); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Resolve tombstoned checkpoint: got %v, want ErrNotFound", err)
	}
	if _, err := store.Inspect(ctx, receipt); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Inspect tombstoned checkpoint: got %v, want ErrNotFound", err)
	}
	assertMaterializedArchive(t, ctx, store, receipt, data)

	page, err = store.List(ctx, ListOptions{Limit: 1})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != "a-first" || page.NextCursor != "a-first" {
		t.Fatalf("first List page = %+v, %v", page, err)
	}
	page, err = store.List(ctx, ListOptions{Limit: 1, Cursor: page.NextCursor})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != "z-last" || page.NextCursor != "" {
		t.Fatalf("last List page = %+v, %v", page, err)
	}
	for _, limit := range []int{-1, 201} {
		if _, err := store.List(ctx, ListOptions{Limit: limit}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("List with limit %d: got %v, want ErrInvalid", limit, err)
		}
	}
}

func TestGCProtectsExpiredTombstoneWithPin(t *testing.T) {
	ctx := context.Background()
	f := newS3Fixture(t)
	store := f.open(t)
	const data = "only this old pinned checkpoint references the archive"
	receipt, err := store.Publish(ctx, "pinned-expired", privateArchive(t, []byte(data)), forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	pin := checkpointTestPin(receipt, "sandbox-1")
	if err := store.PutPin(ctx, pin); err != nil {
		t.Fatal(err)
	}
	// Seed a tombstone alongside the pin to exercise GC's independent fail-safe.
	// Backdate referenced blobs as well so they cannot be saved by the blob grace window.
	now := pin.PinnedAt.Add(3 * DefaultGCGracePeriod)
	old := now.Add(-2 * DefaultGCGracePeriod)
	tombstone, err := json.Marshal(Tombstone{Version: 1, ID: receipt.ID, ManifestSHA256: receipt.ManifestSHA256, DeletedAt: old})
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.putObject(store.key("tombstones", receipt.ID+".json"), tombstone)
	for key := range f.objects {
		f.lastMod[key] = old
	}
	f.mu.Unlock()

	report, err := store.RunGC(ctx, GCOptions{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if report.PinnedManifests != 1 || report.ExpiredManifests != 0 || report.DeletedManifests != 0 || report.DeletedTombstones != 0 || report.ReclaimableArchives != 0 || report.ReclaimableSpecs != 0 {
		t.Fatalf("GC did not preserve expired-but-pinned checkpoint: %+v", report)
	}
	if present, err := store.HasPin(ctx, receipt.ID, pin.SandboxID); err != nil || !present {
		t.Fatalf("HasPin after GC = %t, %v; want true", present, err)
	}
	if _, err := store.Resolve(ctx, receipt.ID, receipt.ManifestSHA256); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Resolve after GC: got %v, want retained tombstone", err)
	}
	assertMaterializedArchive(t, ctx, store, receipt, data)
}

func TestCheckpointPinDeleteInterleavings(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pinWins bool
		want    error
	}{
		{name: "delete rechecks after pin wins", pinWins: true, want: ErrPinned},
		{name: "pin rechecks after delete wins", want: ErrConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			f := newS3Fixture(t)
			store := f.open(t)
			receipt, err := store.Publish(ctx, "contested", privateArchive(t, []byte("checkpoint archive")), forkSpec())
			if err != nil {
				t.Fatal(err)
			}
			pin := checkpointTestPin(receipt, "sandbox-1")
			late := func() error { return store.PutPin(ctx, pin) }
			early := func() error {
				_, err := store.Delete(ctx, receipt.ID)
				return err
			}
			blockedKey := store.key("pins", receipt.ID+"/"+pin.SandboxID+".json")
			if tc.pinWins {
				late, early = early, late
				blockedKey = store.key("tombstones", receipt.ID+".json")
			}

			blocked, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			f.mu.Lock()
			f.beforePut = func(reqCtx context.Context, key string) {
				if key == blockedKey {
					once.Do(func() { close(blocked) })
					select {
					case <-release:
					case <-reqCtx.Done():
					}
				}
			}
			f.mu.Unlock()
			done := make(chan error, 1)
			go func() { done <- late() }()
			select {
			case <-blocked:
			case err := <-done:
				t.Fatalf("operation finished before the blocked PUT: %v", err)
			case <-ctx.Done():
				t.Fatal("operation did not reach its PUT")
			}
			if err := early(); err != nil {
				t.Fatalf("competing operation failed before the blocked PUT: %v", err)
			}
			close(release)
			select {
			case err := <-done:
				if !errors.Is(err, tc.want) {
					t.Fatalf("operation after competing commit: got %v, want %v", err, tc.want)
				}
			case <-ctx.Done():
				t.Fatal("operation did not finish after releasing the PUT")
			}
			if present, err := store.HasPin(ctx, receipt.ID, pin.SandboxID); err != nil || present != tc.pinWins {
				t.Fatalf("HasPin = %t, %v; want %t", present, err, tc.pinWins)
			}
			_, err = store.Resolve(ctx, receipt.ID, receipt.ManifestSHA256)
			if (tc.pinWins && err != nil) || (!tc.pinWins && !errors.Is(err, ErrNotFound)) {
				t.Fatalf("Resolve after pin wins = %t: %v", tc.pinWins, err)
			}
		})
	}
}

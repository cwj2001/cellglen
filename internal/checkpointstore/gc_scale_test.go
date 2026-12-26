package checkpointstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunGCConcurrentMarkAndBackgroundLeaseRenewal(t *testing.T) {
	const manifests, expired, concurrency = 500, 200, 8
	const ttl, renew = 150 * time.Millisecond, 50 * time.Millisecond
	f := newS3Fixture(t)
	s := f.open(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	receipt, err := s.Publish(ctx, "seed", privateArchive(t, []byte("shared archive")), forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	seed, _, err := s.readManifest(ctx, receipt.ID)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * DefaultGCGracePeriod)
	for i := range manifests {
		seed.ID = fmt.Sprintf("ck-%03d", i)
		data, err := json.Marshal(seed)
		if err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		f.putObject(s.key("manifests", seed.ID), data)
		f.mu.Unlock()
		if i < expired {
			seedGCTombstone(t, f, s, Receipt{ID: seed.ID, ManifestSHA256: digest(data)}, old)
		}
	}

	var manifestReads, maxManifestReads, tombstoneReads, maxTombstoneReads atomic.Int32
	start := time.Now()
	f.mu.Lock()
	delete(f.objects, s.key("manifests", receipt.ID))
	f.beforeObjectRequest = func(r *http.Request, key string) {
		if r.Method != http.MethodGet {
			return
		}
		var active, peak *atomic.Int32
		switch {
		case strings.HasPrefix(key, s.prefix("manifests")):
			active, peak = &manifestReads, &maxManifestReads
		case strings.HasPrefix(key, s.prefix("tombstones")):
			active, peak = &tombstoneReads, &maxTombstoneReads
		default:
			return
		}
		n := active.Add(1)
		defer active.Add(-1)
		for high := peak.Load(); n > high && !peak.CompareAndSwap(high, n); high = peak.Load() {
		}
		delay := 2 * time.Millisecond
		if key == s.key("manifests", "ck-000") {
			// Guarantee the mark phase outlives the original lease regardless
			// of how much of the other GET latency is hidden by parallelism.
			delay = max(delay, time.Until(start.Add(350*time.Millisecond)))
		}
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-r.Context().Done():
		}
	}
	f.mu.Unlock()
	// Keep a real moving clock while allowing additional scheduling slack for
	// 150ms leases under the race detector on a busy CI worker.
	now := func() time.Time { return start.Add(time.Since(start) / 2) }
	got, err := s.RunGC(ctx, GCOptions{LeaseDuration: ttl, RenewInterval: renew, Concurrency: concurrency, Now: now})
	if err != nil || got.LeaseRenewals < 2 || got.DeletedManifests != expired || got.DeletedTombstones != expired || got.LiveManifests != manifests-expired {
		t.Fatalf("fleet GC did not finish its mark/sweep: %+v (%v)", got, err)
	}
	for phase, peak := range map[string]int32{"manifests": maxManifestReads.Load(), "tombstones": maxTombstoneReads.Load()} {
		if peak < 2 || peak > concurrency {
			t.Errorf("%s GET concurrency = %d, want 2..%d", phase, peak, concurrency)
		}
	}
	lease, _, err := s.readGCLease(ctx, s.key("gc", gcLeaseName))
	if err != nil || lease.ExpiresAt.After(now()) || !lease.ExpiresAt.After(start.Add(ttl)) {
		t.Fatalf("renewed lease not released after original expiry: %+v (%v)", lease, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range manifests {
		id := fmt.Sprintf("ck-%03d", i)
		if exists := f.objects[s.key("manifests", id)] != nil; exists != (i >= expired) {
			t.Errorf("GC left manifest %s present=%t", id, exists)
		}
		if f.objects[s.key("tombstones", id+".json")] != nil {
			t.Errorf("GC kept expired tombstone for %s", id)
		}
	}
}

func TestRunGCLeaseLossMidSweepCancelsImmediately(t *testing.T) {
	f := newS3Fixture(t)
	s := f.open(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	data := []byte("unreferenced archive")
	key, leaseKey := s.key("archives", digest(data)), s.key("gc", gcLeaseName)
	winner, err := json.Marshal(gcLease{Holder: "successor", ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	var replace sync.Once
	blockedCanceled := make(chan struct{})
	f.mu.Lock()
	f.putObject(key, data)
	f.lastMod[key] = time.Now().Add(-2 * DefaultGCGracePeriod)
	f.beforeObjectRequest = func(r *http.Request, target string) {
		if r.Method != http.MethodHead || target != key {
			return
		}
		replace.Do(func() {
			f.mu.Lock()
			f.putObject(leaseKey, winner)
			f.mu.Unlock()
			// A sweep blocked in the SDK must be canceled on the next 412,
			// not only at the next per-object safety check.
			<-r.Context().Done()
			close(blockedCanceled)
		})
	}
	f.mu.Unlock()
	got, err := s.RunGC(ctx, GCOptions{LeaseDuration: time.Second, RenewInterval: 50 * time.Millisecond})
	if !errors.Is(err, ErrGCLeaseHeld) || got.ReclaimableArchives != 1 || got.DeletedArchives != 0 {
		t.Fatalf("lease loss did not cancel the in-flight sweep: %+v (%v)", got, err)
	}
	select {
	case <-blockedCanceled:
	case <-ctx.Done():
		t.Fatal("blocked sweep did not observe cancellation")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.deletes) != 0 || !bytes.Equal(f.objects[key], data) || !bytes.Equal(f.objects[leaseKey], winner) || f.ifMatches[leaseKey] != got.LeaseRenewals+1 {
		t.Fatal("GC continued after the first failed renewal or modified the successor's lease")
	}
}

func TestRunGCStraysAndCorruptManifestFaultTolerance(t *testing.T) {
	fixture := newMultipartFixture(t, false)
	f := fixture.base
	s := f.open(t)
	ctx := t.Context()
	old := time.Now().Add(-2 * DefaultGCGracePeriod)
	for _, id := range []string{"pinned", "expired"} {
		r, err := s.Publish(ctx, id, privateArchive(t, []byte(id)), forkSpec())
		if err != nil {
			t.Fatal(err)
		}
		seedGCTombstone(t, f, s, r, old)
	}
	strays := []string{
		s.key("manifests", ".unexpected"), s.key("tombstones", "unexpected.txt"), s.key("pins", "pinned/not-a-pin"),
		s.key("archives", "unexpected"), s.key("specs", "unexpected"), s.key("uffd", "unexpected"),
	}
	orphan := []byte("potentially referenced archive")
	orphanKey := s.key("archives", digest(orphan))
	f.mu.Lock()
	for _, key := range strays {
		f.putObject(key, []byte("stray"))
		f.lastMod[key] = old
	}
	f.objects[orphanKey], f.lastMod[orphanKey] = orphan, old
	f.mu.Unlock()
	got, err := s.RunGC(ctx, GCOptions{DryRun: true})
	if err != nil || got.SkippedCorruptObjects != len(strays) || got.PinnedManifests != 1 || got.ExpiredManifests != 1 || got.BlobSweepSkipped {
		t.Fatalf("malformed keys blocked mark or failed to protect a pin: %+v (%v)", got, err)
	}

	broken := s.key("manifests", "broken")
	f.mu.Lock()
	f.putObject(broken, []byte(`{"garbage":true}`))
	fixture.uploads["stale"] = &multipartSession{key: orphanKey, initiated: old}
	f.mu.Unlock()
	got, err = s.RunGC(ctx, GCOptions{})
	if err != nil || got.SkippedCorruptObjects != 4 || got.CorruptManifests != 1 || !got.BlobSweepSkipped ||
		got.PinnedManifests != 1 || got.DeletedManifests != 1 || got.DeletedTombstones != 1 || got.AbortedMultipartUploads != 1 ||
		got.ReclaimableArchives != 0 || got.ReclaimedBytes != 0 {
		t.Fatalf("corrupt live manifest did not isolate the blob sweep: %+v (%v)", got, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, key := range append(strays, broken, orphanKey, s.key("manifests", "pinned"), s.key("tombstones", "pinned.json")) {
		if f.objects[key] == nil {
			t.Errorf("GC did not preserve %s", key)
		}
	}
	if f.objects[s.key("manifests", "expired")] != nil || f.objects[s.key("tombstones", "expired.json")] != nil || fixture.uploads["stale"] != nil {
		t.Fatal("GC failed to clean safe metadata and uploads")
	}
}

func TestRunGCMismatchedIncrementalParentSkipsBlobSweep(t *testing.T) {
	f := newS3Fixture(t)
	s := f.open(t)
	ctx := t.Context()
	archives := newIncrementalArchives(t)
	base, err := s.Publish(ctx, "base", privateArchive(t, archives.full), forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	child, err := s.PublishIncremental(ctx, "child", privateArchive(t, archives.diff), forkSpec(), ParentRef{
		CheckpointID: base.ID, BaseArchiveSHA256: digest(archives.full), BaseArchiveBytes: int64(len(archives.full)),
	})
	if err != nil {
		t.Fatal(err)
	}
	m, _, err := s.readManifest(ctx, child.ID)
	if err != nil {
		t.Fatal(err)
	}
	m.BaseArchive.SHA256 = digest([]byte("different archive for the named parent"))
	mutated, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * DefaultGCGracePeriod)
	seedGCTombstone(t, f, s, base, old)
	f.mu.Lock()
	f.putObject(s.key("manifests", child.ID), mutated)
	for key := range f.objects {
		f.lastMod[key] = old
	}
	f.mu.Unlock()
	got, err := s.RunGC(ctx, GCOptions{})
	if err != nil || got.CorruptManifests != 1 || got.SkippedCorruptObjects != 1 || !got.BlobSweepSkipped ||
		got.DeletedManifests != 1 || got.DeletedTombstones != 1 || got.DeletedArchives != 0 || got.DeletedSpecs != 0 {
		t.Fatalf("inconsistent lineage prevented safe cleanup or authorized blob deletion: %+v (%v)", got, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.objects[s.key("archives", digest(archives.full))] == nil || f.objects[s.key("manifests", base.ID)] != nil {
		t.Fatal("GC failed to preserve the inconsistent parent's archive while removing its expired manifest")
	}
}

func TestRunGCMissingOrUnreadableManifest(t *testing.T) {
	for _, tc := range []struct {
		name string
		code error
	}{
		{"disappeared", ErrNotFound},
		{"bad bytes", ErrCorrupt},
		{"unavailable", ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newS3Fixture(t)
			s := f.open(t)
			data := []byte("unknown manifest bytes")
			key := s.key("manifests", "aged")
			old := time.Now().Add(-2 * DefaultGCGracePeriod)
			seedGCTombstone(t, f, s, Receipt{ID: "aged", ManifestSHA256: digest(data)}, old)
			seedGCTombstone(t, f, s, Receipt{ID: "orphan", ManifestSHA256: digest(data)}, old)
			f.mu.Lock()
			f.putObject(key, data)
			if tc.code == ErrUnavailable {
				f.manifestReadsToFail = 100
			}
			if tc.code == ErrNotFound {
				f.beforeObjectRequest = func(r *http.Request, target string) {
					if r.Method == http.MethodGet && target == key {
						f.mu.Lock()
						delete(f.objects, key)
						f.mu.Unlock()
					}
				}
			}
			f.mu.Unlock()
			got, err := s.RunGC(t.Context(), GCOptions{})
			if tc.code == ErrUnavailable {
				if !errors.Is(err, ErrUnavailable) || got.DeletedTombstones != 0 {
					t.Fatalf("partial mark authorized deletion: %+v (%v)", got, err)
				}
			} else if err != nil || got.DeletedTombstones != 1 || got.DeletedManifests != 0 || got.BlobSweepSkipped != (tc.code == ErrCorrupt) {
				t.Fatalf("ambiguous tombstone did not preserve its manifest state: %+v (%v)", got, err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.objects[s.key("tombstones", "aged.json")] == nil ||
				(f.objects[s.key("tombstones", "orphan.json")] != nil) != (tc.code == ErrUnavailable) ||
				(f.objects[key] != nil) != (tc.code != ErrNotFound) {
				t.Fatal("GC mutated metadata without proof of eligibility")
			}
		})
	}
}

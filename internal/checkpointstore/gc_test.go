package checkpointstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"
)

func TestLeaseSafetyMargin(t *testing.T) {
	for lease, want := range map[time.Duration]time.Duration{
		time.Minute:      15 * time.Second,
		5 * time.Minute:  time.Minute,
		10 * time.Second: 5 * time.Second,
	} {
		if got := leaseSafetyMargin(lease); got != want {
			t.Errorf("margin for %v = %v, want %v", lease, got, want)
		}
	}
}

func TestRunGCGracePeriod(t *testing.T) {
	s := newS3Fixture(t).open(t)
	for _, opts := range []GCOptions{
		{GracePeriod: 5*time.Hour - 1, LeaseDuration: time.Hour},
		{GracePeriod: 2*time.Hour - time.Nanosecond},
		{GracePeriod: time.Second},
	} {
		if _, err := s.RunGC(t.Context(), opts); !errors.Is(err, ErrInvalid) {
			t.Fatalf("unsafe sweep %+v: %v", opts, err)
		}
		opts.DryRun = true
		if r, err := s.RunGC(t.Context(), opts); err != nil || r.GracePeriod != opts.GracePeriod {
			t.Fatalf("dry run %+v: %+v (%v)", opts, r, err)
		}
	}
	for _, opts := range []GCOptions{
		{GracePeriod: 2 * time.Hour},
		{GracePeriod: 5 * time.Hour, LeaseDuration: time.Hour},
	} {
		if _, err := s.RunGC(t.Context(), opts); err != nil {
			t.Fatalf("valid sweep %+v: %v", opts, err)
		}
	}
}

func TestRunGCLeaseAcquisitionUsesInjectedClock(t *testing.T) {
	f := newS3Fixture(t)
	s := f.open(t)
	const duration = time.Minute
	start := time.Date(2040, 1, 2, 3, 4, 5, 0, time.FixedZone("fixture", 3600))
	// The acquisition consumed all but the 15-second safety margin.
	acquired := start.Add(45 * time.Second)
	leaseKey := s.key("gc", gcLeaseName)
	var listRequests int
	f.mu.Lock()
	f.beforeObjectRequest = func(r *http.Request, _ string) {
		if r.URL.Query().Get("list-type") == "2" {
			f.mu.Lock()
			listRequests++
			f.mu.Unlock()
		}
	}
	f.mu.Unlock()
	now := func() time.Time {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.puts[leaseKey] != 0 {
			return acquired
		}
		return start
	}
	report, err := s.RunGC(t.Context(), GCOptions{LeaseDuration: duration, Now: now})
	if !errors.Is(err, ErrGCLeaseHeld) || report.ScannedAt != start.UTC() {
		t.Fatalf("lease aged during acquisition: %+v (%v)", report, err)
	}
	lease, _, err := s.readGCLease(t.Context(), leaseKey)
	if err != nil || !lease.ExpiresAt.Equal(acquired) {
		t.Fatalf("release did not use the injected clock: %+v (%v)", lease, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if listRequests != 0 {
		t.Fatalf("GC started marking with no safe lease window: %d lists", listRequests)
	}
}

func TestRunGCMarksAndSweeps(t *testing.T) {
	fixture := newMultipartFixture(t, false)
	f := fixture.base
	s := f.open(t)
	ctx := context.Background()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cutoff := now.Add(-DefaultGCGracePeriod)
	old := cutoff.Add(-time.Second)
	var full, diff bytes.Buffer
	descriptor := []byte(`{"checkpoint":"test"}`)
	basePath := privateArchive(t, bytes.Repeat([]byte{'b'}, SparsePageSize))
	if err := WriteFullArchive(ctx, &full, descriptor, []ArchiveSourceMember{{Name: "disk", Path: basePath}}); err != nil {
		t.Fatal(err)
	}
	w, err := NewDiffArchiveWriterWithWorkers(&diff, descriptor, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.BeginMember("disk", SparsePageSize, ArchiveMemberModeOverlay); err != nil {
		t.Fatal(err)
	}
	extent := make([]byte, SparsePageSize)
	copy(extent, "updated")
	if err := w.WriteExtent(0, extent); err != nil {
		t.Fatal(err)
	}
	if err := w.EndMember(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	publish := func(id string, archive []byte) (Receipt, string, string) {
		t.Helper()
		spec := forkSpec()
		spec.SourceID = id // Distinct spec blobs make parent-spec marking observable.
		r, err := s.Publish(ctx, id, privateArchive(t, archive), spec)
		if err != nil {
			t.Fatal(err)
		}
		m, _, err := s.readManifest(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return r, s.key("archives", m.Archive.SHA256), s.key("specs", m.Spec.SHA256)
	}
	parent, parentArchive, parentSpec := publish("parent", full.Bytes())
	spec := forkSpec()
	if _, err := s.PublishIncremental(ctx, "child", privateArchive(t, diff.Bytes()), spec, ParentRef{
		CheckpointID: parent.ID, BaseArchiveSHA256: digest(full.Bytes()), BaseArchiveBytes: int64(full.Len()),
	}); err != nil {
		t.Fatal(err)
	}
	pinned, pinnedArchive, pinnedSpec := publish("pinned", []byte("pinned archive"))
	aged, agedArchive, agedSpec := publish("aged", []byte("expired archive"))
	young, youngArchive, youngSpec := publish("young", []byte("recently tombstoned archive"))
	pin := Pin{Version: 1, CheckpointID: pinned.ID, ManifestSHA256: pinned.ManifestSHA256, SandboxID: "active.sandbox", NodeID: "node", PinnedAt: old}
	if err := s.PutPin(ctx, pin); err != nil {
		t.Fatal(err)
	}
	// Model a pre-existing tombstone alongside an active pin, and a tombstone
	// whose manifest was already deleted by an interrupted sweep.
	for _, entry := range []struct {
		receipt Receipt
		deleted time.Time
	}{{parent, old}, {pinned, old}, {aged, old}, {young, cutoff}, {Receipt{ID: "orphan", ManifestSHA256: digest([]byte("gone"))}, old}} {
		seedGCTombstone(t, f, s, entry.receipt, entry.deleted)
	}
	nonempty := []byte("orphaned bytes")
	orphanArchive := s.key("archives", digest(nonempty))
	orphanSpec := s.key("specs", digest(nonempty))
	inFlightArchive := s.key("archives", digest([]byte("in flight")))
	inFlightSpec := s.key("specs", digest([]byte("in flight")))
	f.mu.Lock()
	for key := range f.objects {
		f.lastMod[key] = old
	}
	f.objects[orphanArchive], f.lastMod[orphanArchive] = nonempty, old
	f.objects[orphanSpec], f.lastMod[orphanSpec] = nonempty, old
	f.objects[inFlightArchive], f.lastMod[inFlightArchive] = []byte("in flight"), cutoff
	f.objects[inFlightSpec], f.lastMod[inFlightSpec] = []byte("in flight"), now
	f.listPageSize = 1 // Exercise both object and multipart pagination.
	fixture.uploads["upload-fresh"] = &multipartSession{key: inFlightArchive, initiated: cutoff}
	fixture.uploads["upload-stale"] = &multipartSession{key: inFlightArchive, initiated: old}
	fixture.uploads["upload-other-prefix"] = &multipartSession{key: "other/v1/archives/blob", initiated: old}
	wantBytes := int64(len(f.objects[agedArchive]) + len(f.objects[agedSpec]) + 2*len(nonempty))
	f.mu.Unlock()

	opts := GCOptions{DryRun: true, Now: func() time.Time { return now }}
	want := GCReport{
		DryRun: true, ScannedAt: now, GracePeriod: DefaultGCGracePeriod, LiveManifests: 3, PinnedManifests: 1,
		ExpiredManifests: 2, ReclaimableArchives: 2, ReclaimableSpecs: 2, ProtectedYoungBlobs: 2,
		StaleMultipartUploads: 1, ReclaimableBytes: wantBytes,
	}
	got, err := s.RunGC(ctx, opts)
	if err != nil || got != want {
		t.Fatalf("dry run: got %+v (%v), want %+v", got, err, want)
	}
	f.mu.Lock()
	dryRunDeletes, dryRunAborts, dryRunLeasePuts := len(f.deletes), fixture.aborts, f.puts[s.key("gc", gcLeaseName)]
	f.mu.Unlock()
	if dryRunDeletes != 0 || dryRunAborts != 0 || dryRunLeasePuts != 0 {
		t.Fatal("dry run mutated the store")
	}

	opts.DryRun = false
	want.DryRun = false
	want.DeletedManifests, want.DeletedTombstones = 2, 3
	want.DeletedArchives, want.DeletedSpecs = 2, 2
	want.AbortedMultipartUploads, want.ReclaimedBytes = 1, wantBytes
	got, err = s.RunGC(ctx, opts)
	if err != nil || got != want {
		t.Fatalf("sweep: got %+v (%v), want %+v", got, err, want)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, key := range []string{parentArchive, parentSpec, pinnedArchive, pinnedSpec, youngArchive, youngSpec,
		inFlightArchive, inFlightSpec, s.key("manifests", "child"), s.key("manifests", young.ID), s.key("manifests", pinned.ID),
		s.key("tombstones", pinned.ID+".json"), s.key("tombstones", young.ID+".json"), s.key("pins", pinPath(pinned.ID, pin.SandboxID)),
		s.key("archives", digest(diff.Bytes())),
	} {
		if _, ok := f.objects[key]; !ok {
			t.Errorf("deleted protected object %s", key)
		}
	}
	wantedOrder := [][]string{
		{s.key("manifests", aged.ID), s.key("manifests", parent.ID)},
		{s.key("tombstones", aged.ID+".json"), s.key("tombstones", "orphan.json"), s.key("tombstones", parent.ID+".json")},
		{agedArchive, orphanArchive},
		{agedSpec, orphanSpec},
	}
	at := 0
	for _, group := range wantedOrder {
		if at+len(group) > len(f.deletes) {
			t.Fatalf("missing sweep deletions: %v", f.deletes)
		}
		actual := slices.Clone(f.deletes[at : at+len(group)])
		slices.Sort(actual)
		slices.Sort(group)
		if !slices.Equal(actual, group) {
			t.Fatalf("sweep deletion order at %d: got %v, want %v", at, actual, group)
		}
		for _, key := range group {
			if _, ok := f.objects[key]; ok {
				t.Errorf("swept object still exists: %s", key)
			}
		}
		at += len(group)
	}
	if at != len(f.deletes) || fixture.aborts != 1 || len(fixture.uploads) != 2 || fixture.uploads["upload-fresh"] == nil || fixture.uploads["upload-other-prefix"] == nil {
		t.Fatal("sweep mutated objects or uploads beyond its plan")
	}
}

func TestRunGCMarksAndSweepsRangeCompanions(t *testing.T) {
	ctx := t.Context()
	f := newS3Fixture(t)
	s := f.open(t)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cutoff := now.Add(-MinGCGracePeriod)
	old := cutoff.Add(-time.Second)
	publish := func(id string, data []byte) Receipt {
		t.Helper()
		r, err := s.Publish(ctx, id, privateArchive(t, data), forkSpec())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	live, expired := []byte("live archive"), []byte("expired archive")
	publish("live", live)
	archives := newIncrementalArchives(t)
	base := publish("base", archives.full)
	if _, err := s.PublishIncremental(ctx, "child", privateArchive(t, archives.diff), forkSpec(), ParentRef{
		CheckpointID: base.ID, BaseArchiveSHA256: digest(archives.full), BaseArchiveBytes: int64(len(archives.full)),
	}); err != nil {
		t.Fatal(err)
	}
	seedGCTombstone(t, f, s, publish("expired", expired), old)

	var protected, reclaimable []string
	wantBytes := int64(len(expired))
	f.mu.Lock()
	// The child's BaseArchive is the only remaining reference to its base.
	delete(f.objects, s.key("manifests", base.ID))
	for key := range f.objects {
		f.lastMod[key] = old
	}
	for _, kind := range []string{"uffd", "uffd2", "uffd-meta"} {
		data := []byte(kind + " companion")
		for _, archive := range [][]byte{live, archives.full, archives.diff} {
			key := s.key(kind, digest(archive))
			f.objects[key], f.lastMod[key] = data, old
			protected = append(protected, key)
		}
		young := s.key(kind, digest([]byte("young")))
		f.objects[young], f.lastMod[young] = data, cutoff
		protected = append(protected, young)
		for _, archive := range [][]byte{[]byte("orphan"), expired} {
			key := s.key(kind, digest(archive))
			f.objects[key], f.lastMod[key] = data, old
			reclaimable = append(reclaimable, key)
			wantBytes += int64(len(data))
		}
	}
	f.mu.Unlock()

	for _, dryRun := range []bool{true, false} {
		want := GCReport{
			DryRun: dryRun, ScannedAt: now, GracePeriod: MinGCGracePeriod,
			LiveManifests: 2, ExpiredManifests: 1, ProtectedYoungBlobs: 3,
			ReclaimableArchives: 1, ReclaimableRangeChunks: 4, ReclaimableRangeMeta: 2,
			ReclaimableBytes: wantBytes,
		}
		if !dryRun {
			want.DeletedManifests, want.DeletedTombstones, want.DeletedArchives = 1, 1, 1
			want.DeletedRangeChunks, want.DeletedRangeMeta, want.ReclaimedBytes = 4, 2, wantBytes
		}
		got, err := s.RunGC(ctx, GCOptions{DryRun: dryRun, GracePeriod: MinGCGracePeriod, Now: func() time.Time { return now }})
		if err != nil || got != want {
			t.Fatalf("dryRun=%t: got %+v (%v), want %+v", dryRun, got, err, want)
		}
		f.mu.Lock()
		if dryRun && (len(f.deletes) != 0 || f.puts[s.key("gc", gcLeaseName)] != 0) {
			t.Error("dry run mutated the store")
		}
		for _, k := range protected {
			if _, ok := f.objects[k]; !ok {
				t.Errorf("dryRun=%t: deleted protected companion %s", dryRun, k)
			}
		}
		for _, k := range reclaimable {
			if _, ok := f.objects[k]; ok != dryRun {
				t.Errorf("dryRun=%t: reclaimable companion %s present=%t", dryRun, k, ok)
			}
		}
		f.mu.Unlock()
	}
}

func TestRunGCSkipsInvalidRangeCompanionKeys(t *testing.T) {
	f := newS3Fixture(t)
	s := f.open(t)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var keys []string
	f.mu.Lock()
	for _, kind := range []string{"uffd", "uffd2", "uffd-meta"} {
		key := s.key(kind, "not-a-digest")
		keys = append(keys, key)
		f.putObject(key, []byte("companion"))
		f.lastMod[key] = now.Add(-2 * DefaultGCGracePeriod)
	}
	f.mu.Unlock()
	opts := GCOptions{Now: func() time.Time { return now }}
	if got, err := s.RunGC(t.Context(), opts); err != nil || got.SkippedCorruptObjects != 3 || got.ReclaimableBytes != 0 || got.ReclaimedBytes != 0 {
		t.Fatalf("malformed range companion keys: %+v (%v)", got, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, key := range keys {
		if f.objects[key] == nil {
			t.Errorf("GC deleted an unrecognized range companion key %s", key)
		}
	}
}

func TestRunGCLeaseContentionAndTakeover(t *testing.T) {
	f := newMultipartFixture(t, false).base
	s := f.open(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	key := s.key("gc", gcLeaseName)
	opts := GCOptions{Now: func() time.Time { return now }}
	entered, release := make(chan struct{}), make(chan struct{})
	firstOpts := GCOptions{Now: func() time.Time {
		f.mu.Lock()
		_, held := f.objects[key]
		f.mu.Unlock()
		if held {
			select {
			case <-entered:
			default:
				close(entered)
			}
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		return now
	}}
	first := make(chan error, 1)
	go func() {
		_, err := s.RunGC(ctx, firstOpts)
		first <- err
	}()
	select {
	case <-entered:
	case err := <-first:
		t.Fatalf("first GC did not hold a lease: %v", err)
	case <-ctx.Done():
		t.Fatal("lease owner did not reach the sweep")
	}
	if _, err := s.RunGC(ctx, opts); !errors.Is(err, ErrGCLeaseHeld) {
		t.Fatalf("active owner was not protected: %v", err)
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	released, _, err := s.readGCLease(ctx, key)
	if err != nil || !released.ExpiresAt.Equal(now) {
		t.Fatalf("first release: %+v (%v)", released, err)
	}
	if _, err := s.RunGC(ctx, opts); err != nil {
		t.Fatalf("released lease was not replaced immediately: %v", err)
	}
	next, _, err := s.readGCLease(ctx, key)
	if err != nil || next.Holder == released.Holder || !next.ExpiresAt.Equal(now) {
		t.Fatalf("second release: %+v (%v)", next, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ifMatches[key] != 3 || f.puts[key] != 4 || len(f.deletes) != 0 {
		t.Fatal("takeover and both releases must use If-Match")
	}
}

func TestRunGCLeaseTakeoverDoesNotOverwriteConcurrentWinner(t *testing.T) {
	f := newS3Fixture(t)
	s := f.open(t)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	key := s.key("gc", gcLeaseName)
	expired, err := json.Marshal(gcLease{Holder: "expired", ExpiresAt: now})
	if err != nil {
		t.Fatal(err)
	}
	winner, err := json.Marshal(gcLease{Holder: "winner", ExpiresAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.objects[key], f.etag[key], f.lastMod[key] = expired, "expired-etag", now
	puts := 0
	f.beforePut = func(_ context.Context, target string) {
		if target == key {
			f.mu.Lock()
			defer f.mu.Unlock()
			puts++
			if puts == 2 {
				// Another collector won after our contender's stale-lease GET.
				f.objects[key], f.etag[key] = winner, "winner-etag"
			}
		}
	}
	f.mu.Unlock()
	if _, err := s.RunGC(context.Background(), GCOptions{Now: func() time.Time { return now }}); !errors.Is(err, ErrGCLeaseHeld) {
		t.Fatalf("losing stale-lease contender was not fenced: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !bytes.Equal(f.objects[key], winner) || f.ifMatches[key] != 1 || len(f.deletes) != 0 {
		t.Fatal("losing contender overwrote or removed the winning lease")
	}
}

func TestRunGCReleaseRequiresSameHolder(t *testing.T) {
	f := newS3Fixture(t)
	s := f.open(t)
	key := s.key("gc", gcLeaseName)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	replacement, err := json.Marshal(gcLease{Holder: "new-owner", ExpiresAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	// Switch owners after the collector acquired its lease but before release.
	_, err = s.RunGC(t.Context(), GCOptions{Now: func() time.Time {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.puts[key] == 1 {
			f.putObject(key, replacement)
		}
		return now
	}})
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !bytes.Equal(f.objects[key], replacement) || len(f.deletes) != 0 {
		t.Fatal("collector removed another holder's lease")
	}
}

func TestRunGCReleaseDoesNotOverwriteSuccessor(t *testing.T) {
	f := newS3Fixture(t)
	s := f.open(t)
	key := s.key("gc", gcLeaseName)
	winner, err := json.Marshal(gcLease{Holder: "successor", ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.beforePut = func(_ context.Context, target string) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if target == key && f.puts[key] == 1 {
			f.putObject(key, winner) // Between the release GET and PUT.
		}
	}
	f.mu.Unlock()
	if _, err := s.RunGC(t.Context(), GCOptions{}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !bytes.Equal(f.objects[key], winner) || f.ifMatches[key] != 1 || len(f.deletes) != 0 {
		t.Fatal("release clobbered the successor's lease")
	}
}

func TestRunGCStopsSweepingWhenLeaseExpires(t *testing.T) {
	for _, tc := range []struct {
		elapsed time.Duration
		deleted int
	}{
		{45 * time.Second, 0}, // Mark used the entire sweep window.
		{46 * time.Second, 1},
		{time.Minute, 1},
	} {
		t.Run(tc.elapsed.String(), func(t *testing.T) {
			f := newS3Fixture(t)
			s := f.open(t)
			now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
			marked := false
			f.mu.Lock()
			f.beforeObjectRequest = func(r *http.Request, _ string) {
				// Multipart listing is the final mark step. Advance the clock
				// no earlier than this, so the lease was safe at acquisition.
				if r.URL.Query().Has("uploads") {
					f.mu.Lock()
					marked = true
					f.mu.Unlock()
				}
			}
			for _, data := range [][]byte{[]byte("first orphan"), []byte("second orphan")} {
				key := s.key("archives", digest(data))
				f.objects[key], f.lastMod[key] = data, now.Add(-2*DefaultGCGracePeriod)
			}
			f.mu.Unlock()
			r, err := s.RunGC(t.Context(), GCOptions{LeaseDuration: time.Minute, Now: func() time.Time {
				f.mu.Lock()
				defer f.mu.Unlock()
				if marked && len(f.deletes) >= tc.deleted {
					return now.Add(tc.elapsed)
				}
				return now
			}})
			if !errors.Is(err, ErrGCLeaseHeld) || r.ReclaimableArchives != 2 || r.DeletedArchives != tc.deleted {
				t.Fatalf("lease did not fence subsequent deletions: %+v (%v)", r, err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.deletes) != tc.deleted || tc.elapsed == time.Minute && f.puts[s.key("gc", gcLeaseName)] != 1 {
				t.Fatal("expired lease was released or sweep continued past its deadline")
			}
		})
	}
}

func TestCompanionSweepFencesConcurrentRefresh(t *testing.T) {
	for _, mode := range []string{"same-etag", "new-etag", "busy"} {
		t.Run(mode, func(t *testing.T) {
			f := newS3Fixture(t)
			collector, publisher := f.open(t), f.open(t)
			ctx := t.Context()
			sha := digest([]byte("archive"))
			key := collector.key("uffd-meta", sha)
			data := []byte("immutable companion")
			ref := objectRef{digest(data), int64(len(data))}
			report := GCReport{ScannedAt: time.Now(), GracePeriod: MinGCGracePeriod}
			f.mu.Lock()
			f.putObject(key, data)
			f.lastMod[key] = report.ScannedAt.Add(-2 * report.GracePeriod)
			oldETag := f.etag[key]
			f.mu.Unlock()
			plan, err := collector.markGC(ctx, DefaultGCConcurrency, &report)
			if err != nil || report.ReclaimableRangeMeta != 1 {
				t.Fatalf("mark: %+v (%v)", report, err)
			}

			var sawHead, raced bool
			f.mu.Lock()
			f.beforeObjectRequest = func(r *http.Request, k string) {
				if k != key {
					return
				}
				f.mu.Lock()
				defer f.mu.Unlock()
				switch r.Method {
				case http.MethodHead:
					sawHead = true
				case http.MethodDelete:
					if mode == "new-etag" {
						// A remote copy at the server, after the last HEAD but
						// before it evaluates the DELETE's precondition.
						f.putObject(key, data)
						raced = true
					}
				}
			}
			f.mu.Unlock()
			var release func()
			defer func() {
				if release != nil {
					release()
				}
			}()
			check := func() error {
				f.mu.Lock()
				interleave := sawHead && !raced && mode != "new-etag"
				if interleave {
					raced = true
				}
				f.mu.Unlock()
				if !interleave {
					return nil
				}
				if mode == "busy" {
					_, release, err = publisher.companionLease(ctx, key)
					return err
				}
				if err := publisher.VerifyRangeMeta(ctx, sha, ref); err != nil {
					return err
				}
				// A self-copy is allowed to keep its original content ETag.
				f.mu.Lock()
				f.etag[key] = oldETag
				f.mu.Unlock()
				return nil
			}
			if err := collector.sweepGC(ctx, plan, &report, check); err != nil {
				t.Fatal(err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if !raced || report.DeletedRangeMeta != 0 || report.ReclaimedBytes != 0 || !bytes.Equal(f.objects[key], data) {
				t.Fatalf("swept refreshed or contended companion: %+v", report)
			}
		})
	}
}

func TestRunGCRechecksLeaseBeforeDeletingRangeCompanions(t *testing.T) {
	for _, kind := range []string{"uffd", "uffd2", "uffd-meta"} {
		t.Run(kind, func(t *testing.T) {
			f := newS3Fixture(t)
			s := f.open(t)
			now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
			const leaseDuration = time.Minute
			data := []byte("orphan companion")
			key := s.key(kind, digest(data))
			expired := false
			f.mu.Lock()
			f.objects[key], f.lastMod[key] = data, now.Add(-2*DefaultGCGracePeriod)
			f.beforeObjectRequest = func(r *http.Request, target string) {
				if r.Method == http.MethodHead && target == key {
					// The lease expired during the sweep's post-mark stat.
					f.mu.Lock()
					expired = true
					f.mu.Unlock()
				}
			}
			f.mu.Unlock()
			got, err := s.RunGC(t.Context(), GCOptions{LeaseDuration: leaseDuration, Now: func() time.Time {
				f.mu.Lock()
				defer f.mu.Unlock()
				if expired {
					return now.Add(leaseDuration)
				}
				return now
			}})
			if !errors.Is(err, ErrGCLeaseHeld) || got.ReclaimableBytes != int64(len(data)) ||
				got.DeletedRangeChunks != 0 || got.DeletedRangeMeta != 0 || got.ReclaimedBytes != 0 {
				t.Fatalf("expired lease did not fence companion deletion: %+v (%v)", got, err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.objects[key] == nil || len(f.deletes) != 0 {
				t.Fatal("GC deleted a companion after its lease expired")
			}
		})
	}
}

func TestRunGCInvalidMetadataFailsClosed(t *testing.T) {
	fixture := newMultipartFixture(t, false)
	f := fixture.base
	s := f.open(t)
	ctx := context.Background()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	data := []byte("retained archive")
	r, err := s.Publish(ctx, "retained", privateArchive(t, data), forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	old := now.Add(-2 * DefaultGCGracePeriod)
	archiveKey := s.key("archives", digest(data))
	tombstoneKey := s.key("tombstones", r.ID+".json")
	f.mu.Lock()
	f.lastMod[archiveKey] = old
	f.objects[tombstoneKey], f.lastMod[tombstoneKey] = []byte(`{"unparseable":true}`), old
	f.mu.Unlock()
	opts := GCOptions{Now: func() time.Time { return now }}
	got, err := s.RunGC(ctx, opts)
	if err != nil || got.SkippedCorruptObjects != 1 || got.LiveManifests != 1 || got.ReclaimableArchives != 0 || got.DeletedTombstones != 0 {
		t.Fatalf("invalid tombstone did not protect the live checkpoint: %+v (%v)", got, err)
	}

	orphan := []byte("another orphan")
	orphanKey := s.key("archives", digest(orphan))
	f.mu.Lock()
	fixture.uploads["bad-initiation-time"] = &multipartSession{key: orphanKey}
	f.mu.Unlock()
	t.Run("malformed upload does not block valid cleanup", func(t *testing.T) {
		f.mu.Lock()
		f.objects[orphanKey], f.lastMod[orphanKey] = orphan, old
		f.mu.Unlock()
		got, err := s.RunGC(ctx, opts)
		if err != nil || got.SkippedCorruptObjects != 2 || got.ReclaimableArchives != 1 || got.DeletedArchives != 1 || got.AbortedMultipartUploads != 0 {
			t.Fatalf("malformed multipart upload blocked safe cleanup: %+v (%v)", got, err)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.objects[archiveKey] == nil || f.objects[orphanKey] != nil || f.objects[tombstoneKey] == nil ||
			fixture.uploads["bad-initiation-time"] == nil {
			t.Fatal("GC failed to distinguish unknown metadata from an orphaned archive")
		}
	})
	t.Run("corrupt live manifest blocks the blob sweep", func(t *testing.T) {
		keys := []string{orphanKey}
		for _, kind := range []string{"uffd", "uffd2", "uffd-meta"} {
			keys = append(keys, s.key(kind, digest(orphan)))
		}
		f.mu.Lock()
		for _, key := range keys {
			f.objects[key], f.lastMod[key] = orphan, old
		}
		f.putObject(s.key("manifests", "broken"), []byte(`{"invalid":true}`))
		f.mu.Unlock()
		for _, dryRun := range []bool{true, false} {
			opts.DryRun = dryRun
			got, err := s.RunGC(ctx, opts)
			if err != nil || !got.BlobSweepSkipped || got.CorruptManifests != 1 || got.SkippedCorruptObjects != 3 ||
				got.ReclaimableArchives != 0 || got.ReclaimableRangeChunks != 0 || got.ReclaimableRangeMeta != 0 ||
				got.ReclaimableBytes != 0 || got.ReclaimedBytes != 0 {
				t.Fatalf("dryRun=%t: unknown blob references did not block blob cleanup: %+v (%v)", dryRun, got, err)
			}
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, key := range keys {
			if f.objects[key] == nil {
				t.Errorf("GC deleted %s, potentially referenced by a corrupt manifest", key)
			}
		}
	})
}

func seedGCTombstone(t *testing.T, f *s3Fixture, s *Store, receipt Receipt, deletedAt time.Time) {
	t.Helper()
	data, err := json.Marshal(Tombstone{Version: 1, ID: receipt.ID, ManifestSHA256: receipt.ManifestSHA256, DeletedAt: deletedAt})
	if err != nil {
		t.Fatal(err)
	}
	key := s.key("tombstones", receipt.ID+".json")
	f.mu.Lock()
	f.objects[key], f.lastMod[key] = data, deletedAt
	f.mu.Unlock()
}

package store

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/templatebuild"
)

func templateReservation(id, alias string) templatebuild.BuildRecord {
	now := time.Now().UTC()
	return templatebuild.BuildRecord{
		Spec:    templatebuild.BuildSpec{TemplateID: id, Alias: alias, BaseImage: "alpine", CPUCount: 2, MemoryMB: 256, DiskSizeMB: 32, Tags: []string{"v1"}, BuildArgs: map[string]string{"APP": "test"}},
		BuildID: "build-" + id, Status: "building", CreatedAt: now, UpdatedAt: now,
	}
}

func TestManagedTemplateTransactions(t *testing.T) {
	t.Run("SQLite", func(t *testing.T) {
		dir := localTestDir(t)
		open := func() *Store {
			s, err := OpenLocal(t.Context(), dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			return s
		}
		s := open()
		testManagedTemplates(t, s, s)
		testInterruptedTemplates(t, s, open)
	})
	t.Run("PostgreSQL", func(t *testing.T) {
		s, cfg := privateStore(t)
		open := func(cfg Config) *Store {
			db, err := Open(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			return db
		}
		peerConfig := cfg
		peerConfig.DataDir = localTestDir(t)
		peer := open(peerConfig)
		testManagedTemplates(t, s, peer)
		live := templateReservation("live", "live")
		if err := peer.ReserveTemplate(t.Context(), live); err != nil {
			t.Fatal(err)
		}
		testInterruptedTemplates(t, s, func() *Store { return open(cfg) })
		if got, err := peer.LookupTemplate(t.Context(), "live"); err != nil || !reflect.DeepEqual(got, templatebuild.SanitizeRecord(live)) {
			t.Fatalf("another controller's restart interrupted a live build: %+v, %v", got, err)
		}
	})
}

func TestManagedTemplateAliasOwnership(t *testing.T) {
	check := func(t *testing.T, s *Store) {
		ctx := t.Context()
		for _, rec := range []templatebuild.BuildRecord{templateReservation("runtime", "py"), templateReservation("other", "other")} {
			if err := s.ReserveTemplate(ctx, rec); err != nil {
				t.Fatal(err)
			}
		}
		for _, tc := range []struct {
			name, target string
			want         error
		}{
			{"py", "runtime", nil},
			{"py", "other", templatebuild.ErrConflict},
			{"py", "missing", templatebuild.ErrNotFound},
			{"fresh", "missing", templatebuild.ErrNotFound},
		} {
			if err := s.UpsertTemplateAlias(ctx, tc.name, tc.target); !errors.Is(err, tc.want) {
				t.Fatalf("%s -> %s: %v, want %v", tc.name, tc.target, err, tc.want)
			}
		}
		if got, err := s.LookupTemplate(ctx, "py"); err != nil || got.Spec.TemplateID != "runtime" {
			t.Fatalf("reservation lost its alias: %+v, %v", got, err)
		}
	}
	t.Run("SQLite", func(t *testing.T) {
		s, err := OpenLocal(t.Context(), localTestDir(t))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		check(t, s)
	})
	t.Run("PostgreSQL", func(t *testing.T) {
		s, _ := privateStore(t)
		check(t, s)
	})
}

func TestManagedTemplateLookupWithAliases(t *testing.T) {
	testTemplateProvenanceBackends(t, func(t *testing.T, open func() *Store, _ int) {
		ctx := t.Context()
		s := open()
		source := templateReservation("source", "source-original")
		now := source.UpdatedAt.Add(templatebuild.DefaultTemplateLeaseStaleTTL)
		target := templateReservation("target", "target-original")
		target.Spec.Dockerfile = "FROM alpine\n"
		target.CreatedAt, target.UpdatedAt = now, now
		for _, rec := range []templatebuild.BuildRecord{source, target} {
			if err := s.ReserveTemplate(ctx, rec); err != nil {
				t.Fatal(err)
			}
		}
		point := func(alias, id string) {
			t.Helper()
			if err := s.UpsertTemplateAlias(ctx, alias, id); err != nil {
				t.Fatal(err)
			}
		}
		point("z-last", source.Spec.TemplateID)
		point("stable", source.Spec.TemplateID)
		point("a-first", source.Spec.TemplateID)
		point("other", target.Spec.TemplateID)
		check := func(store *Store, name string, want templatebuild.BuildRecord, wantAliases ...string) {
			t.Helper()
			got, aliases, err := store.LookupTemplateWithAliases(ctx, name)
			if err != nil || !reflect.DeepEqual(got, want) || !slices.Equal(aliases, wantAliases) {
				t.Fatalf("lookup %q: got build %q/status %q and aliases %v (%v), want %q/%q and %v",
					name, got.BuildID, got.Status, aliases, err, want.BuildID, want.Status, wantAliases)
			}
		}
		check(s, "stable", templatebuild.SanitizeRecord(source), "a-first", "source-original", "stable", "z-last")

		// Reassign the lookup name when its original build is marked stale.
		// The reread must resolve both the record and aliases of the new target.
		peer := &Store{db: s.db, local: s.local, controller: "peer", Now: func() time.Time { return now }}
		peer.OnTemplateChange = func(rec templatebuild.BuildRecord) {
			if rec.BuildID != source.BuildID || rec.Status != templatebuild.StatusError {
				t.Fatal("lookup did not reconcile the stale source build")
			}
			point("stable", target.Spec.TemplateID)
		}
		check(peer, "stable", templatebuild.SanitizeRecord(target), "other", "stable", "target-original")
		stale := templatebuild.SanitizeRecord(source)
		stale.Status, stale.Error = templatebuild.StatusError, abandonedTemplateBuild
		stale.UpdatedAt, stale.FinishedAt = now, now
		check(s, "source", stale, "a-first", "source-original", "z-last")

		published := target
		published.Status, published.ManifestSHA256 = templatebuild.StatusReady, strings.Repeat("a", 64)
		if err := s.UpdateTemplateBuild(ctx, published); err != nil {
			t.Fatal(err)
		}
		deleting, err := s.BeginTemplateDelete(ctx, target.Spec.TemplateID)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.CompleteTemplateDelete(ctx, deleting); err != nil {
			t.Fatal(err)
		}
		replacement := templateReservation(target.Spec.TemplateID, target.Spec.TemplateID)
		replacement.BuildID = "replacement"
		if err := s.ReserveTemplate(ctx, replacement); err != nil {
			t.Fatal(err)
		}
		check(s, target.Spec.TemplateID, templatebuild.SanitizeRecord(replacement))
		for _, name := range []string{"other", "stable", "target-original"} {
			if _, _, err := s.LookupTemplateWithAliases(ctx, name); !errors.Is(err, templatebuild.ErrNotFound) {
				t.Fatalf("recreated template inherited name %q: %v", name, err)
			}
		}
		point("stable", replacement.Spec.TemplateID)
		check(s, "stable", templatebuild.SanitizeRecord(replacement), "stable")
	})
}

func testOCIRefRepoint(t *testing.T, a, b *Store) {
	t.Helper()
	ctx := t.Context()
	geometry := "1:128:32:0:false:false"
	publish := func(rec templatebuild.BuildRecord) {
		t.Helper()
		if err := a.ReserveTemplate(ctx, rec); err != nil {
			t.Fatal(err)
		}
		rec.Status, rec.ManifestSHA256 = templatebuild.StatusReady, strings.Repeat("a", 64)
		if err := a.UpdateTemplateBuild(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"one", "two"} {
		rec := templateReservation(name, name)
		publish(rec)
		if err := a.UpsertOCIRef(ctx, "image:latest", "amd64", geometry, "digest-"+name, name, rec.BuildID); err != nil {
			t.Fatal(err)
		}
		if err := b.UpsertTemplateAlias(ctx, "stable", name); err != nil {
			t.Fatal(err)
		}
		if got, err := a.LookupTemplate(ctx, "stable"); err != nil || got.Spec.TemplateID != name || got.Spec.Alias != name {
			t.Fatalf("mutable name did not follow immutable build: %+v %v", got, err)
		}
	}
	if err := b.UpsertTemplateAlias(ctx, "one", "two"); !errors.Is(err, templatebuild.ErrConflict) {
		t.Fatalf("replaced a canonical ID: %v", err)
	}
	digest, id, buildID, err := b.LookupOCIRef(ctx, "image:latest", "amd64", geometry)
	if err != nil || digest != "digest-two" || id != "two" || buildID != "build-two" {
		t.Fatalf("wrong ref %q/%q/%q: %v", digest, id, buildID, err)
	}
	remove := func(id string) {
		t.Helper()
		rec, err := b.BeginTemplateDelete(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.CompleteTemplateDelete(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	remove("one")
	remove(id)
	if _, _, _, err := a.LookupOCIRef(ctx, "image:latest", "amd64", geometry); !errors.Is(err, templatebuild.ErrNotFound) {
		t.Fatalf("deleted build retained its OCI mapping: %v", err)
	}
	replacement := templateReservation(id, id)
	replacement.BuildID = "replacement"
	publish(replacement)
	if err := b.UpsertOCIRef(ctx, "image:latest", "amd64", geometry, digest, id, buildID); !errors.Is(err, templatebuild.ErrConflict) {
		t.Fatalf("stale pull attached its tag to the replacement: %v", err)
	}
	if _, _, _, err := a.LookupOCIRef(ctx, "image:latest", "amd64", geometry); !errors.Is(err, templatebuild.ErrNotFound) {
		t.Fatalf("stale pull recreated the deleted mapping: %v", err)
	}
	remove(id)
}

func TestManagedTemplateRemovalWorkSurvivesRestartAndNameReuse(t *testing.T) {
	t.Run("SQLite", func(t *testing.T) {
		dir := localTestDir(t)
		open := func() *Store {
			db, err := OpenLocal(t.Context(), dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			return db
		}
		db := open()
		testTemplateRemovalWork(t, db, func() *Store {
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			return open()
		})
	})
	t.Run("PostgreSQL", func(t *testing.T) {
		db, cfg := privateStore(t)
		testTemplateRemovalWork(t, db, func() *Store {
			cfg.DataDir = localTestDir(t)
			peer, err := Open(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { peer.Close() })
			return peer
		})
	})
}

func testTemplateRemovalWork(t *testing.T, db *Store, open func() *Store) {
	t.Helper()
	ctx := t.Context()
	rec := templateReservation("runtime", "python")
	rec.Status, rec.ManifestSHA256 = templatebuild.StatusReady, strings.Repeat("a", 64)
	rec.SyncedNodes = []string{"legacy-decommissioned"}
	if err := db.ReserveTemplate(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateTemplateBuild(ctx, rec); err != nil {
		t.Fatal(err)
	}
	for _, node := range []string{"joined-later", "online"} {
		if err := db.RecordTemplateInstall(ctx, rec, node); err != nil {
			t.Fatal(err)
		}
	}
	deleting, err := db.BeginTemplateDelete(ctx, rec.Spec.TemplateID)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.RecordTemplateInstall(ctx, rec, "late-stale-sync"); !errors.Is(err, templatebuild.ErrConflict) {
		t.Fatalf("install started after delete took ownership: %v", err)
	}
	pending, err := db.RecordTemplateRemovals(ctx, deleting, map[string]bool{"online": true}, []string{"fenced"})
	slices.Sort(pending)
	if err != nil || !slices.Equal(pending, []string{"fenced", "joined-later", "legacy-decommissioned"}) {
		t.Fatalf("wrong removal work set: %v, %v", pending, err)
	}
	if err := db.CompleteTemplateDelete(ctx, deleting); err != nil {
		t.Fatal(err)
	}
	db = open()
	replacement := rec
	replacement.BuildID = "replacement"
	if err := db.ReserveTemplate(ctx, replacement); err != nil {
		t.Fatal(err)
	}
	want := templatebuild.TemplateRemoval{TemplateID: rec.Spec.TemplateID, BuildID: rec.BuildID}
	for _, node := range pending {
		work, err := db.PendingTemplateRemovals(ctx, node)
		if err != nil || !slices.Equal(work, []templatebuild.TemplateRemoval{want}) {
			t.Fatalf("reopened replay for %s != %v: %v, %v", node, want, work, err)
		}
	}
	if err := db.AcknowledgeTemplateRemoval(ctx, "fenced", want); err != nil {
		t.Fatal(err)
	}
	for _, node := range []string{"fenced", "online", "late-stale-sync"} {
		if work, err := db.PendingTemplateRemovals(ctx, node); err != nil || len(work) != 0 {
			t.Fatalf("unexpected replay work for %s: %v, %v", node, work, err)
		}
	}
	if got, err := db.LookupTemplate(ctx, replacement.Spec.Alias); err != nil || got.BuildID != replacement.BuildID {
		t.Fatalf("old replay affected replacement reservation: %+v %v", got, err)
	}
}

func testManagedTemplates(t *testing.T, a, b *Store) {
	t.Helper()
	ctx := t.Context()
	testOCIRefRepoint(t, a, b)
	// Reverse the ID/alias order: each claimant needs both of the same names.
	start := make(chan struct{})
	results := make(chan error, 2)
	claims := []templatebuild.BuildRecord{templateReservation("runtime", "py"), templateReservation("py", "runtime")}
	for i, db := range []*Store{a, b} {
		rec := claims[i]
		go func() {
			<-start
			results <- db.ReserveTemplate(ctx, rec)
		}()
	}
	close(start)
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, templatebuild.ErrConflict) {
		t.Fatalf("concurrent reservations: %v, %v", first, second)
	}
	rec, err := a.LookupTemplate(ctx, "py")
	if err != nil {
		t.Fatal(err)
	}
	id, alias := rec.Spec.TemplateID, rec.Spec.Alias
	if id == claims[1].Spec.TemplateID {
		a, b = b, a
	}
	if other, err := b.LookupTemplate(ctx, "runtime"); err != nil || !reflect.DeepEqual(other, rec) {
		t.Fatalf("namespace split across controllers: %+v, %v", other, err)
	}
	for _, conflict := range []templatebuild.BuildRecord{
		templateReservation(id, "available"), templateReservation(alias, "available"),
		templateReservation("available", id), templateReservation("available", alias),
	} {
		if err := b.ReserveTemplate(ctx, conflict); !errors.Is(err, templatebuild.ErrConflict) {
			t.Fatalf("accepted conflicting reservation %+v: %v", conflict.Spec, err)
		}
		if _, err := a.LookupTemplate(ctx, "available"); !errors.Is(err, templatebuild.ErrNotFound) {
			t.Fatalf("partial reservation survived rollback: %v", err)
		}
	}
	if _, err := b.BeginTemplateDelete(ctx, id); !errors.Is(err, templatebuild.ErrBuildInProgress) {
		t.Fatalf("delete during build: %v", err)
	}
	unpublished := rec
	rec.ManifestSHA256, rec.BundleSHA256, rec.BundleBytes = strings.Repeat("a", 64), strings.Repeat("b", 64), 54321
	rec.UpdatedAt = time.Now().UTC()
	if err := a.UpdateTemplateBuild(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if got, err := b.LookupTemplate(ctx, alias); err != nil || !reflect.DeepEqual(got, rec) {
		t.Fatalf("published identity unavailable during sync: %+v, %v", got, err)
	}
	if err := b.RecordTemplateInstall(ctx, unpublished, "waiting"); err != nil {
		t.Fatalf("building generation should accept an existing queue waiter: %v", err)
	}
	rec.Status, rec.SyncedNodes, rec.SyncErrors = "ready", []string{"node-a"}, map[string]string{"node-b": "offline"}
	rec.UpdatedAt = time.Now().UTC()
	rec.FinishedAt = rec.UpdatedAt
	if err := a.UpdateTemplateBuild(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if list, err := b.ListManagedTemplates(ctx); err != nil || !reflect.DeepEqual(list, []templatebuild.BuildRecord{rec}) {
		t.Fatalf("finished build not visible: %+v, %v", list, err)
	}
	if err := b.RecordTemplateInstall(ctx, unpublished, "late"); !errors.Is(err, templatebuild.ErrConflict) {
		t.Fatalf("empty-manifest building record authorized a ready publication: %v", err)
	}
	if err := b.RecordTemplateInstall(ctx, rec, "ready"); err != nil {
		t.Fatal(err)
	}
	if got, err := a.TemplateInstallHistory(ctx, "late"); err != nil || len(got) != 0 {
		t.Fatalf("stale record became delivery history: %v %v", got, err)
	}
	if got, err := a.LookupTemplateInstall(ctx, "waiting", rec.BuildID); err != nil || !reflect.DeepEqual(got, rec) {
		t.Fatalf("queued delivery lost its generation: %+v, %v", got, err)
	}
	previous, err := b.BeginTemplateDelete(ctx, id)
	if err != nil || !reflect.DeepEqual(previous, rec) {
		t.Fatalf("begin deletion: %+v, %v", previous, err)
	}
	if got, err := a.LookupTemplate(ctx, alias); err != nil || got.Status != "deleting" {
		t.Fatalf("delete not visible: %+v, %v", got, err)
	}
	if _, err := a.BeginTemplateDelete(ctx, id); !errors.Is(err, templatebuild.ErrConflict) {
		t.Fatalf("concurrent deletion: %v", err)
	}
	if err := b.AbortTemplateDelete(ctx, previous); err != nil {
		t.Fatal(err)
	}
	if got, err := a.BeginTemplateDelete(ctx, id); err != nil || got.Status != "ready" {
		t.Fatalf("retry after abort: %+v, %v", got, err)
	}
	partial := rec
	partial.Status = templatebuild.StatusDeleting
	if err := a.AbortTemplateDelete(ctx, partial); err != nil {
		t.Fatal(err)
	}
	if err := a.CompleteTemplateDelete(ctx, rec); !errors.Is(err, templatebuild.ErrConflict) {
		t.Fatalf("released owner completed deletion: %v", err)
	}
	if err := a.AbortTemplateDelete(ctx, rec); !errors.Is(err, templatebuild.ErrConflict) {
		t.Fatalf("released owner republished build: %v", err)
	}
	retry, err := b.BeginTemplateDelete(ctx, id)
	if err != nil || retry.Status != templatebuild.StatusDeleting || retry.BuildID != rec.BuildID {
		t.Fatalf("retry of partial delete: %+v, %v", retry, err)
	}
	if _, err := a.BeginTemplateDelete(ctx, id); !errors.Is(err, templatebuild.ErrConflict) {
		t.Fatalf("concurrent retry: %v", err)
	}
	if err := b.CompleteTemplateDelete(ctx, retry); err != nil {
		t.Fatal(err)
	}
	if _, err := b.BeginTemplateDelete(ctx, id); !errors.Is(err, templatebuild.ErrNotFound) {
		t.Fatalf("deleted record retained: %v", err)
	}
	next := templateReservation(id, alias)
	next.BuildID = "replacement"
	if err := b.ReserveTemplate(ctx, next); err != nil {
		t.Fatal(err)
	}
	if err := a.UpdateTemplateBuild(ctx, rec); !errors.Is(err, templatebuild.ErrConflict) {
		t.Fatalf("stale build overwrote replacement: %v", err)
	}
	next.Status, next.Error, next.FinishedAt = "error", "builder failed", time.Now().UTC()
	if err := b.UpdateTemplateBuild(ctx, next); err != nil {
		t.Fatal(err)
	}
	if _, err := b.BeginTemplateDelete(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := b.CompleteTemplateDelete(ctx, rec); !errors.Is(err, templatebuild.ErrConflict) {
		t.Fatalf("stale delete affected replacement: %v", err)
	}
	if err := b.AbortTemplateDelete(ctx, next); err != nil {
		t.Fatal(err)
	}
	if got, err := a.LookupTemplate(ctx, alias); err != nil || got.Status != "error" || got.Error != next.Error {
		t.Fatalf("aborted deletion lost failure: %+v, %v", got, err)
	}
}

func testInterruptedTemplates(t *testing.T, s *Store, reopen func() *Store) {
	t.Helper()
	ctx := t.Context()
	for _, id := range []string{"syncing", "removing"} {
		rec := templateReservation(id, id+"-name")
		if err := s.ReserveTemplate(ctx, rec); err != nil {
			t.Fatal(err)
		}
		rec.ManifestSHA256, rec.BundleSHA256, rec.BundleBytes = strings.Repeat("c", 64), strings.Repeat("d", 64), 123
		if id == "removing" {
			rec.Status, rec.FinishedAt = "ready", time.Now().UTC()
		}
		if err := s.UpdateTemplateBuild(ctx, rec); err != nil {
			t.Fatal(err)
		}
		if id == "removing" {
			if _, err := s.BeginTemplateDelete(ctx, id); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen()
	for _, id := range []string{"syncing", "removing"} {
		rec, err := s.LookupTemplate(ctx, id+"-name")
		if err != nil || rec.Status != "error" || rec.BuildID != "build-"+id || !strings.Contains(rec.Error, "restart") || rec.FinishedAt.IsZero() || rec.ManifestSHA256 != strings.Repeat("c", 64) || rec.BundleSHA256 != strings.Repeat("d", 64) || rec.BundleBytes != 123 {
			t.Fatalf("interrupted build not recoverable: %+v, %v", rec, err)
		}
		if _, err := s.BeginTemplateDelete(ctx, id); err != nil {
			t.Fatal(err)
		}
		if err := s.CompleteTemplateDelete(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
}

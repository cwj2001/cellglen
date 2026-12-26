package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/templatebuild"
)

func TestManagedTemplateStaleBuildAndDeleteCASTakeover(t *testing.T) {
	t.Run("SQLite", func(t *testing.T) {
		a, err := OpenLocal(t.Context(), localTestDir(t))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.Close() })
		// OpenLocal deliberately excludes a second owner. Exercise both SQL
		// ownership fences on the real, single-connection SQLite store.
		b := &Store{db: a.db, local: true, controller: "peer"}
		testManagedTemplateLease(t, a, b)
	})
	t.Run("PostgreSQL", func(t *testing.T) {
		a, cfg := privateStore(t)
		cfg.DataDir = localTestDir(t)
		b, err := Open(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { b.Close() })
		testManagedTemplateLease(t, a, b)
	})
}

func testManagedTemplateLease(t *testing.T, a, b *Store) {
	t.Helper()
	ctx := t.Context()
	now := time.Unix(1_800_000_000, 0).UTC()
	clock := func() time.Time { return now }
	a.Now, b.Now = clock, clock
	ttl := templatebuild.DefaultTemplateLeaseStaleTTL
	heartbeat := templatebuild.DefaultTemplateLeaseHeartbeat
	reserve := func(t *testing.T, id string) templatebuild.BuildRecord {
		t.Helper()
		rec := templateReservation(id, id+"-alias")
		rec.CreatedAt, rec.UpdatedAt = now, now
		if err := a.ReserveTemplate(ctx, rec); err != nil {
			t.Fatal(err)
		}
		return rec
	}
	lookup := func(t *testing.T, db *Store, name, status string) templatebuild.BuildRecord {
		t.Helper()
		rec, err := db.LookupTemplate(ctx, name)
		if err != nil || rec.Status != status {
			t.Fatalf("lookup %q = %+v, %v, want status %q", name, rec, err, status)
		}
		return rec
	}
	t.Run("fresh building and CAS against a renewal", func(t *testing.T) {
		rec := reserve(t, "tpl-build")
		id := rec.Spec.TemplateID
		if _, err := b.BeginTemplateDelete(ctx, id); !errors.Is(err, templatebuild.ErrBuildInProgress) {
			t.Fatalf("fresh build admitted deletion: %v", err)
		}
		if changed, err := b.FailStaleTemplateBuild(ctx, id, rec.BuildID, now.Add(-ttl), now); changed || err != nil {
			t.Fatalf("fresh build failed: %v, %v", changed, err)
		}

		now = now.Add(ttl)
		if changed, err := a.FailStaleTemplateBuild(ctx, id, rec.BuildID, now.Add(-ttl), now); changed || err != nil {
			t.Fatalf("owner failed its own build: %v, %v", changed, err)
		}
		if _, err := a.BeginTemplateDelete(ctx, id); !errors.Is(err, templatebuild.ErrBuildInProgress) {
			t.Fatalf("owner took over its own build: %v", err)
		}
		if err := a.HeartbeatTemplate(ctx, id, rec.BuildID, rec.Status, now); err != nil {
			t.Fatal(err)
		}
		if changed, err := b.failStaleTemplateBuild(ctx, rec, a.controller, now); changed || err != nil {
			t.Fatalf("a stale snapshot fenced a renewed build: %v, %v", changed, err)
		}
		rec.ManifestSHA256, rec.BundleSHA256, rec.BundleBytes = strings.Repeat("a", 64), strings.Repeat("b", 64), 4096
		if err := a.UpdateTemplateBuild(ctx, rec); err != nil {
			t.Fatal(err)
		}
		if got := lookup(t, b, id, templatebuild.StatusBuilding); !got.UpdatedAt.Equal(now) || got.ManifestSHA256 != rec.ManifestSHA256 {
			t.Fatalf("publication lost a later heartbeat: %+v", got)
		}

		now = now.Add(ttl)
		if changed, err := b.FailStaleTemplateBuild(ctx, id, rec.BuildID, now.Add(-ttl), now); !changed || err != nil {
			t.Fatalf("abandoned build not failed: %v, %v", changed, err)
		}
		if err := a.HeartbeatTemplate(ctx, id, rec.BuildID, rec.Status, now.Add(heartbeat)); !errors.Is(err, templatebuild.ErrConflict) {
			t.Fatalf("late build heartbeat was not fenced: %v", err)
		}
		rec.Status, rec.UpdatedAt, rec.FinishedAt = templatebuild.StatusReady, now.Add(heartbeat), now.Add(heartbeat)
		if err := a.UpdateTemplateBuild(ctx, rec); !errors.Is(err, templatebuild.ErrConflict) {
			t.Fatalf("late build publication was not fenced: %v", err)
		}
		if got := lookup(t, b, rec.Spec.Alias, templatebuild.StatusError); got.Error != abandonedTemplateBuild ||
			!got.UpdatedAt.Equal(now) || !got.FinishedAt.Equal(now) || got.ManifestSHA256 != rec.ManifestSHA256 ||
			got.BundleSHA256 != rec.BundleSHA256 || got.BundleBytes != rec.BundleBytes {
			t.Fatalf("failure lost publication identity or was overwritten: %+v", got)
		}
	})
	t.Run("stale building takeover and abort", func(t *testing.T) {
		rec := reserve(t, "tpl-stale-build")
		now = now.Add(ttl + time.Nanosecond)
		previous, err := b.BeginTemplateDelete(ctx, rec.Spec.TemplateID)
		if err != nil || previous.Status != templatebuild.StatusBuilding || previous.BuildID != rec.BuildID {
			t.Fatalf("stale building takeover = %+v, %v", previous, err)
		}
		if got := lookup(t, a, rec.Spec.Alias, templatebuild.StatusDeleting); got.Error != "stale template build taken over for deletion" {
			t.Fatalf("missing takeover state: %+v", got)
		}
		if err := a.HeartbeatTemplate(ctx, rec.Spec.TemplateID, rec.BuildID, rec.Status, now); !errors.Is(err, templatebuild.ErrConflict) {
			t.Fatalf("abandoned builder renewed after deletion takeover: %v", err)
		}
		now = now.Add(time.Second)
		if err := b.AbortTemplateDelete(ctx, previous); err != nil {
			t.Fatal(err)
		}
		if got := lookup(t, b, rec.Spec.Alias, templatebuild.StatusError); got.Error != "stale template build aborted during delete" || !got.FinishedAt.Equal(now) {
			t.Fatalf("aborted takeover resurrected the abandoned build: %+v", got)
		}
	})
	t.Run("stale deleting with eight contenders", func(t *testing.T) {
		rec := reserve(t, "tpl-delete")
		id := rec.Spec.TemplateID
		rec.Status, rec.ManifestSHA256, rec.FinishedAt = templatebuild.StatusReady, strings.Repeat("e", 64), now
		if err := a.UpdateTemplateBuild(ctx, rec); err != nil {
			t.Fatal(err)
		}
		previous, err := a.BeginTemplateDelete(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		for range 5 {
			now = now.Add(heartbeat)
			if err := a.HeartbeatTemplate(ctx, id, rec.BuildID, templatebuild.StatusDeleting, now); err != nil {
				t.Fatal(err)
			}
			if _, err := b.BeginTemplateDelete(ctx, id); !errors.Is(err, templatebuild.ErrConflict) {
				t.Fatalf("heartbeating delete admitted a takeover: %v", err)
			}
		}
		now = now.Add(ttl + time.Nanosecond)
		type result struct {
			previous templatebuild.BuildRecord
			err      error
		}
		const contenders = 8
		start, results := make(chan struct{}), make(chan result, contenders)
		for range contenders {
			go func() {
				<-start
				got, err := b.BeginTemplateDelete(ctx, id)
				results <- result{got, err}
			}()
		}
		close(start)
		var winner templatebuild.BuildRecord
		wins := 0
		for range contenders {
			r := <-results
			if r.err == nil {
				wins++
				winner = r.previous
			} else if !errors.Is(r.err, templatebuild.ErrConflict) {
				t.Errorf("losing contender = %v, want ErrConflict", r.err)
			}
		}
		if wins != 1 || winner.Status != templatebuild.StatusDeleting || winner.BuildID != rec.BuildID {
			t.Fatalf("won %d/%d attempts; winning record = %+v", wins, contenders, winner)
		}
		if err := a.HeartbeatTemplate(ctx, id, rec.BuildID, templatebuild.StatusDeleting, now); !errors.Is(err, templatebuild.ErrConflict) {
			t.Fatalf("abandoned delete renewed after takeover: %v", err)
		}
		if err := a.AbortTemplateDelete(ctx, previous); !errors.Is(err, templatebuild.ErrConflict) {
			t.Fatalf("abandoned delete rolled back takeover: %v", err)
		}
		if err := a.CompleteTemplateDelete(ctx, previous); !errors.Is(err, templatebuild.ErrConflict) {
			t.Fatalf("abandoned delete removed successor's reservation: %v", err)
		}
		lookup(t, a, rec.Spec.Alias, templatebuild.StatusDeleting)
		if err := b.CompleteTemplateDelete(ctx, winner); err != nil {
			t.Fatal(err)
		}
		if _, err := a.LookupTemplate(ctx, rec.Spec.Alias); !errors.Is(err, templatebuild.ErrNotFound) {
			t.Fatalf("winning delete did not release the alias: %v", err)
		}
	})
	t.Run("lazy read and reservation conflict", func(t *testing.T) {
		read := reserve(t, "tpl-read")
		conflict := reserve(t, "tpl-conflict")
		b.StaleTemplateTTL = 3 * time.Second
		now = now.Add(b.StaleTemplateTTL - time.Nanosecond)
		lookup(t, b, read.Spec.Alias, templatebuild.StatusBuilding)
		now = now.Add(time.Nanosecond)
		if got := lookup(t, b, read.Spec.Alias, templatebuild.StatusError); got.Error != abandonedTemplateBuild || !got.FinishedAt.Equal(now) {
			t.Fatalf("read did not reconcile the abandoned reservation: %+v", got)
		}
		contender := templateReservation("tpl-contender", conflict.Spec.Alias)
		if err := b.ReserveTemplate(ctx, contender); !errors.Is(err, templatebuild.ErrConflict) {
			t.Fatalf("alias claimed without deleting the failed build: %v", err)
		}
		if got := lookup(t, a, conflict.Spec.TemplateID, templatebuild.StatusError); got.Error != abandonedTemplateBuild || !got.FinishedAt.Equal(now) {
			t.Fatalf("conflict did not reconcile the stale alias: %+v", got)
		}
		if _, err := b.LookupTemplate(ctx, contender.Spec.TemplateID); !errors.Is(err, templatebuild.ErrNotFound) {
			t.Fatalf("failed claim left a partial reservation: %v", err)
		}
	})
}

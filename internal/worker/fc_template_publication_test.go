package worker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func workerBundleGeneration(t *testing.T, f *Firecracker, id, generation string) (TemplateBundleSource, func(context.Context, string) error) {
	t.Helper()
	spec, m, _ := quotaTemplateSpec(t, f.Config())
	spec.ID = id
	fcMust(t, os.WriteFile(filepath.Join(spec.Dir, "snapshot.state"), []byte(generation), 0600))
	m, err := m.Measure(spec.Dir)
	fcMust(t, err)
	writeFCTemplateManifest(t, spec.Dir, m)
	return packWorkerTemplate(t, spec)
}

func waitForBundleCache(t *testing.T, ctx context.Context, f *Firecracker, identity string, ready func(*fcTemplateCache) bool) {
	t.Helper()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		if f.tplMu.TryRLock() {
			cache := f.templateCaches[identity]
			found := cache != nil && ready(cache)
			f.tplMu.RUnlock()
			if found {
				return
			}
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatalf("worker did not reach cache gate: %v", ctx.Err())
		}
	}
}

func TestFirecrackerPreparedPublicationDoesNotWaitForFiles(t *testing.T) {
	f := dynamicFirecrackerFixture(t, false)
	first, unpackFirst := workerBundleGeneration(t, f, "app", "first")
	next, unpackNext := workerBundleGeneration(t, f, "app", "next")
	_, err := f.InstallTemplateBundle(t.Context(), first, unpackFirst)
	fcMust(t, err)
	pin, err := f.PrepareTemplateBundle(t.Context(), next, 0, unpackNext)
	fcMust(t, err)
	defer pin.Release()

	// A fresh preparation cannot read or commit anything while the template
	// parent is locked. It must not block registration of a verified pin.
	parent, err := lockFCTemplateParent(filepath.Dir(f.templateBundleDir(next.ManifestSHA256)), unix.LOCK_EX)
	fcMust(t, err)
	defer parent.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	adopted := make(chan error, 1)
	go func() {
		other, err := f.PrepareTemplateBundle(ctx, next, 0, nil)
		if err == nil {
			other.Release()
		}
		adopted <- err
	}()
	waitForBundleCache(t, ctx, f, next.ManifestSHA256, func(c *fcTemplateCache) bool { return c.preparing != nil })
	assertAlias := func(want string) {
		t.Helper()
		got, release, ok := f.AcquireTemplatePin(first.ID)
		if !ok || got.ManifestSHA256 != want {
			t.Fatalf("active alias = %s, want %s", got.ManifestSHA256, want)
		}
		release()
	}
	settle := func(committed bool) func() {
		t.Helper()
		type result struct {
			cleanup func()
			err     error
		}
		done := make(chan result, 1)
		go func() {
			update, err := pin.StagePublication()
			var cleanup func()
			if err == nil {
				cleanup = update(committed)
			}
			done <- result{cleanup, err}
		}()
		select {
		case got := <-done:
			fcMust(t, got.err)
			return got.cleanup
		case <-ctx.Done():
			t.Fatal("in-memory publication waited on another preparation or parent flock")
			return nil
		}
	}
	if cleanup := settle(false); cleanup != nil {
		t.Fatal("failed authority write retired the serving alias")
	}
	assertAlias(first.ManifestSHA256)
	cleanup := settle(true)
	assertAlias(next.ManifestSHA256)
	if cleanup == nil || !f.TemplateBundleResident(first.ManifestSHA256) {
		t.Fatal("previous files were not left for deferred cleanup")
	}
	reclaimed := make(chan struct{})
	go func() {
		cleanup()
		close(reclaimed)
	}()
	waitForBundleCache(t, ctx, f, first.ManifestSHA256, func(c *fcTemplateCache) bool { return c.reclaiming != nil })
	if duplicateCleanup := settle(true); duplicateCleanup != nil {
		t.Fatal("publishing the pinned generation again retired a backing")
	}
	fcMust(t, parent.Close())
	select {
	case <-reclaimed:
	case <-ctx.Done():
		t.Fatal("previous cache did not settle after the parent was unlocked")
	}
	select {
	case err := <-adopted:
		fcMust(t, err)
	case <-ctx.Done():
		t.Fatal("prepared cache could not be read after the parent was unlocked")
	}
	if f.TemplateBundleResident(first.ManifestSHA256) {
		t.Fatal("old cache survived its deferred cleanup")
	}
}

func TestFirecrackerBundleConcurrentQuotaHandoff(t *testing.T) {
	for _, mode := range []string{"cold", "adopt"} {
		t.Run(mode, func(t *testing.T) {
			f := dynamicFirecrackerFixture(t, false)
			first, unpackFirst := workerBundleGeneration(t, f, "first", "one")
			second, unpackSecond := workerBundleGeneration(t, f, "second", "two")
			third, unpackThird := workerBundleGeneration(t, f, "third", "three")
			budget := TemplateBundleCacheBytes(first.Files) + TemplateBundleCacheBytes(second.Files)
			if mode == "adopt" {
				// An on-disk copy predates the dynamic registry and quota.
				_, err := f.InstallTemplateBundle(t.Context(), first, unpackFirst)
				fcMust(t, err)
				f.dynamicTemplates, f.templateCaches = nil, nil
				unpackFirst = nil
			}
			disk := testDiskConfig(f.w.config.Home)
			disk.CacheBudgetBytes = budget
			disk.CacheBudgetInodes = 2 * DefaultTemplateCacheHostInodes
			f.w.resources, _ = openDiskNumeric(t, filepath.Join(t.TempDir(), "resources"), disk, testDiskFrame(), Guaranteed)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			type result struct {
				prepared PreparedTemplateBundle
				err      error
			}
			results := make(chan result, 2)
			prepareAsync := func(src TemplateBundleSource, unpack func(context.Context, string) error) {
				go func() {
					prepared, err := f.PrepareTemplateBundle(ctx, src, budget, unpack)
					results <- result{prepared, err}
				}()
			}
			func() {
				// Both identities fit exactly. Stop them as their worker-budget
				// admissions hand off to the host ledger, before stage/fsync.
				f.w.resources.mu.Lock()
				defer f.w.resources.mu.Unlock()
				prepareAsync(first, unpackFirst)
				waitForBundleCache(t, ctx, f, first.ManifestSHA256, func(c *fcTemplateCache) bool { return c.reserving != 0 })
				prepareAsync(second, unpackSecond)
				waitForBundleCache(t, ctx, f, second.ManifestSHA256, func(c *fcTemplateCache) bool { return c.reserving != 0 })
				refused := make(chan error, 1)
				go func() {
					p, err := f.PrepareTemplateBundle(ctx, third, budget, unpackThird)
					if p != nil {
						p.Release()
					}
					refused <- err
				}()
				select {
				case err := <-refused:
					if !errors.Is(err, ErrTemplateBundleCacheAdmission) {
						t.Fatalf("a third cache passed dynamic admission: %v", err)
					}
				case <-ctx.Done():
					t.Fatal("a third cache raced past dynamic admission into the host ledger")
				}
			}()
			for range 2 {
				select {
				case r := <-results:
					fcMust(t, r.err)
					defer r.prepared.Release()
				case <-ctx.Done():
					t.Fatal("both quota reservations did not settle")
				}
			}
			status := f.w.resources.Status()
			if status.CommittedCacheBytes != budget || status.CommittedCacheInodes != disk.CacheBudgetInodes {
				t.Fatalf("two admitted caches should fill quota once: %d bytes, %d inodes", status.CommittedCacheBytes, status.CommittedCacheInodes)
			}
			ids, err := f.EvictIdleTemplatesForBundle(first, budget, func([]string) bool { return true })
			if err != nil || len(ids) != 0 {
				t.Fatalf("an already charged identity was counted twice: %v, %v", ids, err)
			}
		})
	}
}

package templatebuild

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestManagerKeepsFinalLogsWhenNodeDeletionRollsBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		metadata := newBuildLogMetadata()
		cfg := lifecycleConfig(t, FakeBuilder{})
		finalWritten, finishPut := make(chan struct{}), make(chan struct{})
		allowPutReturn := sync.OnceFunc(func() { close(finishPut) })
		defer allowPutReturn()
		deleting, finishDelete := make(chan struct{}), make(chan struct{})
		allowRollback := sync.OnceFunc(func() { close(finishDelete) })
		defer allowRollback()
		owner, store := newBuildLogManager(t, cfg, metadata, func(context.Context, BuildRecord) ([]string, map[string]string, error) {
			return nil, nil, errors.New("node sync failed")
		}, nil)
		store.finalPut = func(ctx context.Context, id, build string, data []byte) error {
			if err := store.LocalArtifactStore.putFinalBuildLogs(ctx, id, build, data); err != nil {
				return err
			}
			close(finalWritten)
			<-finishPut
			return nil
		}
		remote, _ := newBuildLogManager(t, cfg, metadata, nil, func(context.Context, BuildRecord) error {
			close(deleting)
			<-finishDelete
			return MarkDeleteNoEffect(ErrTemplateInUse)
		})
		rec := startLifecycleBuild(t, t.Context(), owner, "published")
		synctest.Wait()
		select {
		case <-finalWritten:
		default:
			t.Fatal("expected a final log prewrite after the sync error")
		}
		stale, err := metadata.LookupTemplate(t.Context(), rec.Spec.TemplateID)
		if err != nil || stale.ManifestSHA256 == "" {
			t.Fatalf("bundle must be published before the terminal transition: %v, %+v", err, stale)
		}
		// Simulate another controller failing the stale build before taking the
		// deletion lease. The old builder is still returning from its PUT.
		stale.Status = StatusError
		if err := metadata.UpdateTemplateBuild(t.Context(), stale); err != nil {
			t.Fatal(err)
		}
		deleted := make(chan error, 1)
		go func() { deleted <- remote.DeleteTemplate(t.Context(), rec.Spec.TemplateID) }()
		<-deleting
		allowPutReturn()
		synctest.Wait()
		got := lifecycleStatus(t, remote, rec, 0)
		if got.Status != StatusDeleting || len(got.Logs) == 0 || got.Logs[len(got.Logs)-1] != "sync template bundle: node sync failed" {
			t.Fatalf("failed terminal update reclaimed the deleting build's final logs: %+v", got)
		}
		allowRollback()
		if err := <-deleted; !errors.Is(err, ErrTemplateInUse) {
			t.Fatalf("delete result = %v, want ErrTemplateInUse", err)
		}
		requireReplicaLogs(t, lifecycleStatus(t, remote, rec, 0), StatusError, got.LogOffset, got.Logs...)
	})
}

func TestManagerKeepsLateFailureMarkerAndLogsWhenPinAdoptionRollsBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg, bases, _ := sharedBaseLifecycleConfig(t, false)
		cfg.Builder = lifecycleBuilderFunc(func(context.Context, BuildRequest, func(string)) (BuildArtifact, error) {
			return BuildArtifact{}, errors.New("failed before publication")
		})
		metadata := &gatedBuildLogMetadata{memoryMetadata: newBuildLogMetadata()}
		deleting, continueDelete := make(chan struct{}), make(chan struct{})
		allowPinAdoption := sync.OnceFunc(func() { close(continueDelete) })
		defer allowPinAdoption()
		metadata.begin = func(ctx context.Context, id string) (BuildRecord, error) {
			rec, err := metadata.memoryMetadata.BeginTemplateDelete(ctx, id)
			if err == nil {
				close(deleting)
				<-continueDelete
			}
			return rec, err
		}
		owner, store := newBuildLogManager(t, cfg, metadata, nil, nil)
		remote, _ := newBuildLogManager(t, cfg, metadata, nil, nil)
		marked, finishMark := make(chan struct{}), make(chan struct{})
		allowMarkReturn := sync.OnceFunc(func() { close(finishMark) })
		defer allowMarkReturn()
		store.markFailed = func(ctx context.Context, id, build string) error {
			if err := store.LocalArtifactStore.markBuildFailed(ctx, id, build); err != nil {
				return err
			}
			close(marked)
			<-finishMark
			return nil
		}
		rec := startLifecycleBuild(t, t.Context(), owner, "pin-error")
		synctest.Wait()
		select {
		case <-marked:
		default:
			t.Fatal("build failed without publishing a failure marker")
		}
		if err := os.WriteFile(filepath.Join(bases.dir, "bases.json"), []byte("{"), 0600); err != nil {
			t.Fatal(err)
		}
		deleted := make(chan error, 1)
		go func() { deleted <- remote.DeleteTemplate(t.Context(), rec.Spec.TemplateID) }()
		<-deleting
		allowMarkReturn()
		synctest.Wait()
		requireReplicaLogs(t, lifecycleStatus(t, remote, rec, 0), StatusDeleting, 0, "build template: failed before publication")
		allowPinAdoption()
		if err := <-deleted; err == nil {
			t.Fatal("deletion unexpectedly adopted pins from a corrupt index")
		}
		requireReplicaLogs(t, lifecycleStatus(t, remote, rec, 0), StatusError, 0, "build template: failed before publication")
		if _, err := store.GetManifest(t.Context(), rec.Spec.TemplateID, rec.BuildID); !errors.Is(err, ErrBuildFailed) {
			t.Fatalf("rollback lost the late failure marker: %v", err)
		}
	})
}

func TestManagerDeleteCleansLateOldGenerationLogsAcrossStates(t *testing.T) {
	for _, status := range []string{StatusBuilding, StatusError, StatusDeleting} {
		t.Run(status, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				metadata := &gatedBuildLogMetadata{memoryMetadata: newBuildLogMetadata()}
				// memoryMetadata acts as a single owner. Model the stale-building
				// takeover allowed to a different owner in the production store.
				if status == StatusBuilding {
					metadata.begin = func(_ context.Context, id string) (BuildRecord, error) {
						metadata.mu.Lock()
						defer metadata.mu.Unlock()
						current := metadata.names[id]
						prev := cloneRecord(*current)
						current.Status = StatusDeleting
						metadata.deletingActive[id] = true
						return prev, nil
					}
				}
				committing, commit := make(chan struct{}), make(chan struct{})
				committed, returnCommit := make(chan struct{}), make(chan struct{})
				allowCommit := sync.OnceFunc(func() { close(commit) })
				allowCleanup := sync.OnceFunc(func() { close(returnCommit) })
				defer allowCommit()
				defer allowCleanup()
				metadata.complete = func(ctx context.Context, rec BuildRecord) error {
					close(committing)
					<-commit
					err := metadata.memoryMetadata.CompleteTemplateDelete(ctx, rec)
					close(committed)
					<-returnCommit
					return err
				}
				cfg := lifecycleConfig(t, lifecycleBuilderFunc(func(ctx context.Context, _ BuildRequest, logf func(string)) (BuildArtifact, error) {
					logf("replacement local")
					<-ctx.Done()
					return BuildArtifact{}, ctx.Err()
				}))
				m, store := newBuildLogManager(t, cfg, metadata, nil, nil)
				remote, _ := newBuildLogManager(t, cfg, metadata, nil, nil)
				old := seedBuildLogRecord(t, metadata.memoryMetadata, "reused", "old-build", status)
				seedStoredBuildLogs(t, store.LocalArtifactStore, old, false, "old live")
				seedStoredBuildLogs(t, store.LocalArtifactStore, old, true, "old final")
				var cleanupBudget time.Duration
				store.deleteLogs = func(ctx context.Context, id, build string) error {
					deadline, _ := ctx.Deadline()
					cleanupBudget = time.Until(deadline)
					return store.LocalArtifactStore.deleteBuildLogs(ctx, id, build)
				}
				requestCtx, cancel := context.WithCancel(t.Context())
				defer cancel()
				deleted := make(chan error, 1)
				go func() { deleted <- m.DeleteTemplate(requestCtx, old.Spec.TemplateID) }()
				<-committing
				// An in-flight upload can land after the initial bundle delete.
				seedStoredBuildLogs(t, store.LocalArtifactStore, old, false, "late old live")
				seedStoredBuildLogs(t, store.LocalArtifactStore, old, true, "late old final")
				if err := store.LocalArtifactStore.markBuildFailed(t.Context(), old.Spec.TemplateID, old.BuildID); err != nil {
					t.Fatal(err)
				}
				allowCommit()
				<-committed
				replacement := startLifecycleBuild(t, t.Context(), m, old.Spec.TemplateID)
				synctest.Wait()
				seedStoredBuildLogs(t, store.LocalArtifactStore, replacement, false, "replacement durable live")
				seedStoredBuildLogs(t, store.LocalArtifactStore, replacement, true, "replacement durable final")
				cancel()
				allowCleanup()
				if err := <-deleted; err != nil {
					t.Fatal(err)
				}
				if cleanupBudget != 5*time.Second {
					t.Fatalf("post-commit cleanup budget = %s, want 5s", cleanupBudget)
				}
				assertBuildLogsBytes(t, store, old.Spec.TemplateID, old.BuildID, nil, nil)
				if _, err := store.GetManifest(t.Context(), old.Spec.TemplateID, old.BuildID); !errors.Is(err, ErrNotFound) || errors.Is(err, ErrBuildFailed) {
					t.Fatalf("late failure marker was not reclaimed: %v", err)
				}
				if _, err := remote.GetBuild(t.Context(), old.Spec.TemplateID, old.BuildID, 0); !errors.Is(err, ErrNotFound) {
					t.Fatalf("superseded build remains visible: %v", err)
				}
				// The distinct local and durable strings detect accidental detach
				// of the replacement buffer even if storage fallback still works.
				requireReplicaLogs(t, lifecycleStatus(t, m, replacement, 0), StatusBuilding, 0, "replacement local")
				requireReplicaLogs(t, lifecycleStatus(t, remote, replacement, 0), StatusBuilding, 0, "replacement durable live")
				if _, err := store.LocalArtifactStore.getFinalBuildLogs(t.Context(), replacement.Spec.TemplateID, replacement.BuildID); err != nil {
					t.Fatalf("replacement final object was deleted: %v", err)
				}
			})
		})
	}
}

func TestManagerReclaimsLogsWhenLeaseIsLostDuringFinalWrite(t *testing.T) {
	for _, tc := range []struct {
		name              string
		replace, shutdown bool
	}{
		{name: "deleted"},
		{name: "superseded", replace: true},
		{name: "superseded during shutdown", replace: true, shutdown: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				finish := make(chan struct{})
				cfg := lifecycleConfig(t, lifecycleBuilderFunc(func(ctx context.Context, _ BuildRequest, logf func(string)) (BuildArtifact, error) {
					logf("before lease loss")
					select {
					case <-finish:
						return BuildArtifact{}, errors.New("finished")
					case <-ctx.Done():
						return BuildArtifact{}, ctx.Err()
					}
				}))
				cfg.HeartbeatInterval = time.Second
				metadata := &gatedBuildLogMetadata{memoryMetadata: newBuildLogMetadata()}
				var terminalUpdates int
				metadata.update = func(ctx context.Context, rec BuildRecord) error {
					terminalUpdates++
					return metadata.memoryMetadata.UpdateTemplateBuild(ctx, rec)
				}
				m, store := newBuildLogManager(t, cfg, metadata, nil, nil)
				var reclaimBudget time.Duration
				store.deleteLogs = func(ctx context.Context, id, build string) error {
					deadline, _ := ctx.Deadline()
					reclaimBudget = time.Until(deadline)
					return store.LocalArtifactStore.deleteBuildLogs(ctx, id, build)
				}
				var putCause error
				store.finalPut = func(ctx context.Context, id, build string, data []byte) error {
					if err := store.LocalArtifactStore.putFinalBuildLogs(ctx, id, build, data); err != nil {
						return err
					}
					<-ctx.Done()
					putCause = context.Cause(ctx)
					return ctx.Err()
				}
				old := startLifecycleBuild(t, t.Context(), m, "leased")
				synctest.Wait()
				time.Sleep(buildLogFlushInterval)
				synctest.Wait()
				if _, err := store.LocalArtifactStore.getLiveBuildLogs(t.Context(), old.Spec.TemplateID, old.BuildID); err != nil {
					t.Fatalf("initial live logs not published: %v", err)
				}
				var closed chan error
				if tc.shutdown {
					closed = make(chan error, 1)
					go func() { closed <- m.Close() }()
				} else {
					close(finish)
				}
				synctest.Wait()
				if _, err := store.LocalArtifactStore.getFinalBuildLogs(t.Context(), old.Spec.TemplateID, old.BuildID); err != nil {
					t.Fatalf("final write did not reach the store: %v", err)
				}
				// Remove the metadata without touching the two objects. The old
				// builder must discover the loss and clean only its own keys.
				stale := old
				stale.Status = StatusError
				if err := metadata.memoryMetadata.UpdateTemplateBuild(t.Context(), stale); err != nil {
					t.Fatal(err)
				}
				if _, err := metadata.BeginTemplateDelete(t.Context(), old.Spec.TemplateID); err != nil {
					t.Fatal(err)
				}
				if err := metadata.CompleteTemplateDelete(t.Context(), old); err != nil {
					t.Fatal(err)
				}
				if tc.replace {
					rec := seedBuildLogRecord(t, metadata.memoryMetadata, old.Spec.TemplateID, "replacement", StatusBuilding)
					seedStoredBuildLogs(t, store.LocalArtifactStore, rec, false, "replacement intact")
				}
				time.Sleep(time.Second)
				synctest.Wait()
				if tc.shutdown {
					select {
					case err := <-closed:
						if err != nil {
							t.Fatal(err)
						}
					default:
						t.Fatal("lease loss did not promptly release Close")
					}
				}
				if !errors.Is(putCause, ErrConflict) || terminalUpdates != 0 {
					t.Fatalf("write canceled with %v, terminal updates = %d; want lease conflict and no commit", putCause, terminalUpdates)
				}
				assertBuildLogsBytes(t, store, old.Spec.TemplateID, old.BuildID, nil, nil)
				if reclaimBudget != 5*time.Second {
					t.Fatalf("orphan log cleanup budget = %s, want 5s", reclaimBudget)
				}
				if tc.replace {
					reader := m
					if tc.shutdown {
						reader, _ = newBuildLogManager(t, cfg, metadata, nil, nil)
					}
					rec, err := reader.GetLatestBuild(t.Context(), old.Spec.TemplateID)
					if err != nil || rec.BuildID != "replacement" {
						t.Fatalf("replacement lookup = %+v, %v", rec, err)
					}
					requireReplicaLogs(t, rec, StatusBuilding, 0, "replacement intact")
				}
			})
		})
	}
}

package templatebuild

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestManagerRenewsRunningAndQueuedBuildsAndCancelsAfterLeaseLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan string, 2)
		canceled := make(chan error, 2)
		cfg := lifecycleConfig(t, lifecycleBuilderFunc(func(ctx context.Context, req BuildRequest, _ func(string)) (BuildArtifact, error) {
			started <- req.Spec.TemplateID
			<-ctx.Done()
			canceled <- context.Cause(ctx)
			return BuildArtifact{}, ctx.Err()
		}))
		cfg.HeartbeatInterval = time.Second
		m := newLifecycleManager(t, cfg, nil)
		active := startLifecycleBuild(t, t.Context(), m, "active")
		if got := <-started; got != "active" {
			t.Fatalf("started %q, want active", got)
		}
		queued := startLifecycleBuild(t, t.Context(), m, "queued")
		synctest.Wait()
		time.Sleep(cfg.HeartbeatInterval)
		synctest.Wait()
		for _, rec := range []BuildRecord{active, queued} {
			got := lifecycleStatus(t, m, rec, 0)
			if got.Status != StatusBuilding || !got.UpdatedAt.Equal(rec.UpdatedAt.Add(cfg.HeartbeatInterval)) {
				t.Fatalf("%s was not renewed: %+v", rec.Spec.TemplateID, got)
			}
		}
		loseLease := func(rec BuildRecord) {
			t.Helper()
			rec.Status, rec.Error = StatusError, "abandoned by controller"
			rec.UpdatedAt, rec.FinishedAt = time.Now(), time.Now()
			if err := m.metadata.UpdateTemplateBuild(t.Context(), rec); err != nil {
				t.Fatal(err)
			}
			time.Sleep(cfg.HeartbeatInterval)
			synctest.Wait()
		}
		loseLease(queued)
		select {
		case err := <-canceled:
			t.Fatalf("losing the queued build canceled the active build: %v", err)
		default:
		}
		loseLease(active)
		select {
		case err := <-canceled:
			if !errors.Is(err, ErrConflict) {
				t.Fatalf("build cancellation cause = %v, want ErrConflict", err)
			}
		default:
			t.Fatal("builder continued after lease loss")
		}
		select {
		case id := <-started:
			t.Fatalf("fenced queued build started after slot release: %q", id)
		default:
		}
		for _, rec := range []BuildRecord{active, queued} {
			got := lifecycleStatus(t, m, rec, 0)
			if got.Status != StatusError || got.Error != "abandoned by controller" {
				t.Fatalf("late build work changed the new authority's status: %+v", got)
			}
			if len(got.Logs) != 1 || !strings.Contains(got.Logs[0], "lease lost") {
				t.Fatalf("missing local lease diagnostic for %s: %q", rec.BuildID, got.Logs)
			}
		}
		time.Sleep(completedBuildLogTTL)
		if got := lifecycleStatus(t, m, active, 0); len(got.Logs) != 0 || len(m.logs) != 0 || m.completedLogBytes != 0 {
			t.Fatal("lost leases left active or persisted logs behind")
		}
		requireEmptyBuildWorkspace(t, cfg)
	})
}

type heartbeatMetadata struct {
	*memoryMetadata
	renew func(context.Context, string, string, string, time.Time) error
}

func (m heartbeatMetadata) HeartbeatTemplate(ctx context.Context, templateID, buildID, status string, now time.Time) error {
	return m.renew(ctx, templateID, buildID, status, now)
}

func TestManagerDeleteLeaseIgnoresTransientFailureAndCancelsAfterLeaseLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := lifecycleConfig(t, FakeBuilder{})
		cfg.HeartbeatInterval = time.Second
		metadata := heartbeatMetadata{memoryMetadata: &memoryMetadata{names: make(map[string]*BuildRecord), deletingActive: make(map[string]bool)}}
		attempt := 0
		metadata.renew = func(ctx context.Context, templateID, buildID, status string, now time.Time) error {
			attempt++
			if attempt == 1 {
				return context.DeadlineExceeded
			}
			if _, err := metadata.LookupTemplate(ctx, templateID); err != nil {
				return err
			}
			return metadata.memoryMetadata.HeartbeatTemplate(ctx, templateID, buildID, status, now)
		}
		entered := make(chan BuildRecord, 1)
		canceled := make(chan error, 1)
		m, err := NewManager(cfg, metadata, nil, func(ctx context.Context, rec BuildRecord) error {
			entered <- rec
			<-ctx.Done()
			canceled <- context.Cause(ctx)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.Close() })
		rec := startLifecycleBuild(t, t.Context(), m, "runtime")
		synctest.Wait()
		if got := lifecycleStatus(t, m, rec, 0); got.Status != StatusReady {
			t.Fatalf("build not published: %+v", got)
		}
		done := make(chan error, 1)
		go func() { done <- m.DeleteTemplate(t.Context(), rec.Spec.TemplateID) }()
		previous := <-entered
		time.Sleep(cfg.HeartbeatInterval)
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("transient heartbeat failure stopped deletion: %v", err)
		default:
		}
		time.Sleep(cfg.HeartbeatInterval)
		synctest.Wait()
		if got := lifecycleStatus(t, m, rec, 0); got.Status != StatusDeleting || !got.UpdatedAt.Equal(time.Now()) {
			t.Fatalf("deletion did not renew after a transient failure: %+v", got)
		}
		// Simulate another authority already removing the metadata. Cancel
		// the stale operation before it can move from node work to the bundle.
		if err := metadata.CompleteTemplateDelete(t.Context(), previous); err != nil {
			t.Fatal(err)
		}
		time.Sleep(cfg.HeartbeatInterval)
		synctest.Wait()
		select {
		case err := <-canceled:
			if !errors.Is(err, ErrNotFound) {
				t.Fatalf("delete cancellation cause = %v, want ErrNotFound", err)
			}
		default:
			t.Fatal("node removal continued after loss of authority")
		}
		select {
		case err := <-done:
			if !errors.Is(err, ErrNotFound) {
				t.Fatalf("fenced delete returned %v, want ErrNotFound", err)
			}
		default:
			t.Fatal("delete did not finish after loss of authority")
		}
		if _, err := m.store.GetManifest(t.Context(), rec.Spec.TemplateID, rec.BuildID); err != nil {
			t.Fatalf("fenced controller removed the remaining bundle: %v", err)
		}
	})
}

func TestManagerJoinsInFlightHeartbeatBeforeFinishingBuild(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		finishBuilder := make(chan struct{})
		allowHeartbeatExit := make(chan struct{})
		releaseHeartbeat := sync.OnceFunc(func() { close(allowHeartbeatExit) })
		defer releaseHeartbeat()
		stoppingHeartbeat := make(chan struct{})
		cfg := lifecycleConfig(t, lifecycleBuilderFunc(func(ctx context.Context, _ BuildRequest, _ func(string)) (BuildArtifact, error) {
			select {
			case <-finishBuilder:
				return BuildArtifact{}, errors.New("builder failed")
			case <-ctx.Done():
				return BuildArtifact{}, ctx.Err()
			}
		}))
		cfg.HeartbeatInterval = time.Second
		metadata := heartbeatMetadata{
			memoryMetadata: &memoryMetadata{names: make(map[string]*BuildRecord), deletingActive: make(map[string]bool)},
			renew: func(ctx context.Context, _, _, _ string, _ time.Time) error {
				<-ctx.Done()
				close(stoppingHeartbeat)
				<-allowHeartbeatExit
				return ctx.Err()
			},
		}
		m, err := NewManager(cfg, metadata, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.Close() })
		rec := startLifecycleBuild(t, t.Context(), m, "runtime")
		synctest.Wait()
		time.Sleep(cfg.HeartbeatInterval)
		synctest.Wait()
		close(finishBuilder)
		synctest.Wait()
		select {
		case <-stoppingHeartbeat:
		default:
			t.Fatal("build finish did not cancel the in-flight heartbeat")
		}
		if got := lifecycleStatus(t, m, rec, 0); got.Status != StatusBuilding {
			t.Fatalf("terminal update raced the in-flight heartbeat: %+v", got)
		}
		releaseHeartbeat()
		synctest.Wait()
		if got := lifecycleStatus(t, m, rec, 0); got.Status != StatusError || !strings.Contains(got.Error, "builder failed") {
			t.Fatalf("terminal update did not follow heartbeat shutdown: %+v", got)
		}
	})
}

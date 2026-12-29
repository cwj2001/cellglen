package nodeagent

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/worker"
)

type sharedPullTestStore struct {
	templatebuild.ArtifactStore
	opens atomic.Int32
	first func(context.Context) error
	next  func(context.Context) error
}

func (s *sharedPullTestStore) OpenBundle(ctx context.Context, id, build string) (io.ReadCloser, templatebuild.BundleManifest, error) {
	gate := s.next
	if s.opens.Add(1) == 1 {
		gate = s.first
	}
	if gate != nil {
		if err := gate(ctx); err != nil {
			return nil, templatebuild.BundleManifest{}, err
		}
	}
	return s.ArtifactStore.OpenBundle(ctx, id, build)
}

func awaitTemplateEvent[T any](t *testing.T, ctx context.Context, ch <-chan T, event string) T {
	t.Helper()
	select {
	case got := <-ch:
		return got
	case <-ctx.Done():
		t.Fatalf("waiting for %s: %v", event, ctx.Err())
		var zero T
		return zero
	}
}

func waitForTemplateWaiters(t *testing.T, ctx context.Context, a *Agent, req TemplateSyncRequest, n int) *templatePull {
	t.Helper()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		a.templatePullMu.Lock()
		flight := a.templatePulls[req]
		ready := flight != nil && flight.waiters == n
		a.templatePullMu.Unlock()
		if ready {
			return flight
		}
		awaitTemplateEvent(t, ctx, tick.C, "shared template waiters")
	}
}

func syncTemplateAsync(a *Agent, ctx context.Context, req TemplateSyncRequest) <-chan error {
	out := make(chan error, 1)
	go func() {
		_, err := a.SyncTemplate(ctx, req)
		out <- err
	}()
	return out
}

func TestSharedTemplatePullKeepsLiveWaiter(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started := make(chan context.Context, 1)
	allow := make(chan struct{})
	f := newTemplateSyncFixture(t, false, nil)
	store := &sharedPullTestStore{ArtifactStore: f.store, first: func(run context.Context) error {
		started <- run
		select {
		case <-allow:
			return nil
		case <-run.Done():
			return run.Err()
		}
	}}
	f.agent.templateStore = store
	req := f.publish(t, "shared", "first")
	request, cancelRequest := context.WithCancel(ctx)
	defer cancelRequest()
	leader := syncTemplateAsync(f.agent, request, req)
	run := awaitTemplateEvent(t, ctx, started, "first bundle open")
	follower := syncTemplateAsync(f.agent, ctx, req)
	waitForTemplateWaiters(t, ctx, f.agent, req, 2)
	cancelRequest()
	requireTemplateCode(t, awaitTemplateEvent(t, ctx, leader, "cancelled waiter"), "request_cancelled")
	if run.Err() != nil {
		t.Fatal("leaving first waiter cancelled the shared bundle open")
	}
	close(allow)
	mustOK(t, awaitTemplateEvent(t, ctx, follower, "live waiter"))
	if store.opens.Load() != 1 || !f.agent.templateReady(req.TemplateID) {
		t.Fatal("the live waiter did not complete the original pull")
	}
}

func TestLastTemplateWaiterCancelsWithoutErasingNewFlight(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	first, next := make(chan context.Context, 1), make(chan context.Context, 1)
	finishOld, allowNew := make(chan struct{}), make(chan struct{})
	unblockOld := sync.OnceFunc(func() { close(finishOld) })
	defer unblockOld()
	f := newTemplateSyncFixture(t, false, nil)
	store := &sharedPullTestStore{ArtifactStore: f.store, first: func(run context.Context) error {
		first <- run
		<-run.Done()
		<-finishOld
		return run.Err()
	}, next: func(run context.Context) error {
		next <- run
		select {
		case <-allowNew:
			return nil
		case <-run.Done():
			return run.Err()
		}
	}}
	f.agent.templateStore = store
	req := f.publish(t, "shared", "first")
	request, cancelRequest := context.WithCancel(ctx)
	defer cancelRequest()
	leader := syncTemplateAsync(f.agent, request, req)
	oldRun := awaitTemplateEvent(t, ctx, first, "first bundle open")
	oldFlight := waitForTemplateWaiters(t, ctx, f.agent, req, 1)
	cancelRequest()
	requireTemplateCode(t, awaitTemplateEvent(t, ctx, leader, "last waiter departure"), "request_cancelled")
	awaitTemplateEvent(t, ctx, oldRun.Done(), "cancellation of old bundle open")
	newLeader := syncTemplateAsync(f.agent, ctx, req)
	// The worker serializes extraction by identity. The successor flight
	// must exist before old cleanup, even if it is still waiting on disk.
	waitForTemplateWaiters(t, ctx, f.agent, req, 1)
	unblockOld()
	newRun := awaitTemplateEvent(t, ctx, next, "new bundle open after old cancellation")
	awaitTemplateEvent(t, ctx, oldFlight.done, "old flight completion")
	newFollower := syncTemplateAsync(f.agent, ctx, req)
	waitForTemplateWaiters(t, ctx, f.agent, req, 2)
	if newRun.Err() != nil || store.opens.Load() != 2 {
		t.Fatal("completion of the cancelled flight disturbed its successor")
	}
	close(allowNew)
	mustOK(t, awaitTemplateEvent(t, ctx, newLeader, "new leader"))
	mustOK(t, awaitTemplateEvent(t, ctx, newFollower, "new follower"))
}

func TestTemplateCloseJoinsCancelledSharedPull(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started := make(chan context.Context, 1)
	finish := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(finish) })
	defer unblock()
	f := newTemplateSyncFixture(t, false, nil)
	f.agent.templateStore = &sharedPullTestStore{ArtifactStore: f.store, first: func(run context.Context) error {
		started <- run
		<-run.Done()
		<-finish
		return run.Err()
	}}
	req := f.publish(t, "shared", "first")
	waiter := syncTemplateAsync(f.agent, ctx, req)
	run := awaitTemplateEvent(t, ctx, started, "bundle open")
	closed := make(chan error, 1)
	go func() { closed <- f.agent.Close() }()
	awaitTemplateEvent(t, ctx, run.Done(), "template lifetime cancellation")
	requireTemplateCode(t, awaitTemplateEvent(t, ctx, waiter, "waiter during Close"), "request_cancelled")
	select {
	case err := <-closed:
		t.Fatalf("Close returned before the worker settled: %v", err)
	default:
	}
	unblock()
	mustOK(t, awaitTemplateEvent(t, ctx, closed, "template shutdown join"))
	if f.agent.templateReady(req.TemplateID) {
		t.Fatal("cancelled flight published a template while closing")
	}
}

func TestTemplatePublishAuthorityFailureLeavesAliasAndAdmissionLocksFree(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	f := quotaTemplateHarness(t)
	native := startResidencyTestEngine(t, &f)
	first := f.publish(t, "app", "first")
	next := f.publish(t, "app", "next")
	_, err := f.agent.SyncTemplate(ctx, first)
	mustOK(t, err)
	_, err = f.agent.journal.db.ExecContext(ctx, `CREATE TRIGGER refuse_template_replacement BEFORE UPDATE ON authority
		WHEN OLD.key = 'dynamic-template:app' BEGIN SELECT RAISE(ABORT, 'test denied replacement'); END`)
	mustOK(t, err)
	// Occupy the sole writer so preparation can finish but the commit cannot.
	conn, err := f.agent.journal.db.Conn(ctx)
	mustOK(t, err)
	defer conn.Close()
	staged, reclaiming := make(chan struct{}, 1), make(chan struct{}, 1)
	finishReclaim := make(chan struct{})
	unblockReclaim := sync.OnceFunc(func() { close(finishReclaim) })
	defer unblockReclaim()
	native.OnStage = func(identity string) {
		if identity == next.ManifestSHA256 {
			staged <- struct{}{}
		}
	}
	native.OnRelease = func(identity string) {
		if identity == next.ManifestSHA256 {
			reclaiming <- struct{}{}
			<-finishReclaim
		}
	}
	result := syncTemplateAsync(f.agent, ctx, next)
	awaitTemplateEvent(t, ctx, staged, "prepared native alias staging")
	fenced := make(chan string, 1)
	a := f.agent
	go func() {
		a.mu.Lock()
		id := a.templatePublication
		a.mu.Unlock()
		fenced <- id
	}()
	if got := awaitTemplateEvent(t, ctx, fenced, "admission mutex while SQLite is blocked"); got != next.TemplateID {
		t.Fatalf("authority wait fenced %q, not the replacing alias", got)
	}
	catalogContains := func(req TemplateSyncRequest) bool {
		for _, entry := range f.agent.templateCatalog() {
			if entry.TemplateID == req.TemplateID && entry.ManifestSHA256 == req.ManifestSHA256 && entry.Ready {
				return true
			}
		}
		return false
	}
	if f.agent.templateReady(next.TemplateID) || !catalogContains(first) || catalogContains(next) {
		t.Fatal("outstanding authority write did not fence admission without changing the advertised catalog")
	}
	assertOldAlias := func() {
		t.Helper()
		meta, release, ok := native.AcquireTemplatePin(first.TemplateID)
		if !ok || meta.ManifestSHA256 != first.ManifestSHA256 {
			t.Fatal("worker served the uncommitted generation")
		}
		release()
	}
	assertOldAlias()
	mustOK(t, conn.Close())
	awaitTemplateEvent(t, ctx, reclaiming, "failed publication cleanup")
	unlocked := make(chan struct{})
	go func() {
		a.templateMu.Lock()
		a.mu.Lock()
		a.mu.Unlock()
		a.templateMu.Unlock()
		close(unlocked)
	}()
	awaitTemplateEvent(t, ctx, unlocked, "agent locks while the failed generation is reclaimed")
	assertOldAlias()
	if !f.agent.templateReady(first.TemplateID) || !catalogContains(first) {
		t.Fatal("failed publication left the old generation unavailable")
	}
	unblockReclaim()
	requireTemplateCode(t, awaitTemplateEvent(t, ctx, result, "failed publication"), "template_registration_failed")
	var raw []byte
	mustOK(t, f.agent.journal.db.QueryRowContext(ctx, "SELECT value FROM authority WHERE key=?", templateKey+first.TemplateID).Scan(&raw))
	var reg templateRegistration
	if !decodeTemplateRegistration(raw, first.TemplateID, &reg) || !first.matches(reg.Bundle) || native.TemplateBundleResident(next.ManifestSHA256) {
		t.Fatal("failed publication changed authority or left a second physical cache")
	}
}

func TestTemplateEvictionFailsClosedOnAmbiguousCustody(t *testing.T) {
	for _, tc := range []struct{ name, kind, raw string }{
		{"missing-fork", "snapshot", "{}"},
		{"malformed-payload", "instance", "{"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := quotaTemplateHarness(t)
			first := f.publish(t, "kept", "first")
			next := f.publish(t, "incoming", "next")
			b, err := f.store.GetManifest(ctx, first.TemplateID, first.BuildID)
			mustOK(t, err)
			other, err := f.store.GetManifest(ctx, next.TemplateID, next.BuildID)
			mustOK(t, err)
			f.cfg.TemplateCacheMaxBytes = max(worker.TemplateBundleCacheBytes(templateBundleSource(b).Files), worker.TemplateBundleCacheBytes(templateBundleSource(other).Files))
			native := startResidencyTestEngine(t, &f)
			_, err = f.agent.SyncTemplate(ctx, first)
			mustOK(t, err)
			_, err = f.agent.journal.db.ExecContext(ctx, `INSERT INTO bindings(id,kind,payload,phase) VALUES('ambiguous',?,?,'ready')`, tc.kind, []byte(tc.raw))
			mustOK(t, err)
			_, err = f.agent.SyncTemplate(ctx, next)
			requireTemplateCode(t, err, "node_capacity")
			if !native.TemplateBundleResident(first.ManifestSHA256) || !f.agent.templateReady(first.TemplateID) {
				t.Fatal("uncertain custody authorized eviction")
			}
			_, err = f.agent.journal.db.ExecContext(ctx, "DELETE FROM bindings WHERE id='ambiguous'")
			mustOK(t, err)
			_, err = f.agent.SyncTemplate(ctx, next)
			mustOK(t, err)
			if native.TemplateBundleResident(first.ManifestSHA256) || !f.agent.templateReady(next.TemplateID) {
				t.Fatal("clear custody did not restore eviction and admission")
			}
		})
	}
}

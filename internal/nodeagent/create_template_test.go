package nodeagent

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/worker"
)

type buildWaitStore struct {
	templatebuild.ArtifactStore
	get func(context.Context, string, string) (templatebuild.BundleManifest, error)
}

func (s buildWaitStore) GetManifest(ctx context.Context, id, build string) (templatebuild.BundleManifest, error) {
	return s.get(ctx, id, build)
}

type buildWaitPinEngine struct {
	*templateSyncTestEngine
	pins atomic.Int32
}

func (e *buildWaitPinEngine) AcquireTemplatePin(id string) (worker.TemplateMetadata, func(), bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	m, ok := e.installed[id]
	if !ok {
		return m, nil, false
	}
	e.pins.Add(1)
	return m, func() { e.pins.Add(-1) }, true
}

func (e *buildWaitPinEngine) Provision(ctx context.Context, i core.Instance, storage core.Storage) (core.LifecycleResult, error) {
	if i.TemplateID != e.defaultID && e.pins.Load() == 0 {
		return core.LifecycleResult{}, errors.New("native dispatch lacked a template pin")
	}
	return e.templateSyncTestEngine.Provision(ctx, i, storage)
}

func newBuildWaitFixture(t *testing.T, get func(templatebuild.ArtifactStore) func(context.Context, string, string) (templatebuild.BundleManifest, error)) (templateSyncFixture, *buildWaitPinEngine) {
	t.Helper()
	r, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 30, StartupCPUMilliPerVCPU: 250,
	}, overflowObservation{})
	mustOK(t, err)
	t.Cleanup(func() { mustOK(t, r.Close()) })
	h := newHarnessConfig(t, r, 41500, 41504)
	h.cfg.TemplateCacheDir = filepath.Join(t.TempDir(), "cache")
	h.cfg.TemplateStore = &templatebuild.StoreConfig{LocalDir: filepath.Join(t.TempDir(), "shared")}
	store, err := templatebuild.OpenStore(*h.cfg.TemplateStore)
	mustOK(t, err)
	engine := &buildWaitPinEngine{templateSyncTestEngine: &templateSyncTestEngine{
		stateEngine: h.engine, defaultID: h.cfg.TemplateID, installed: make(map[string]worker.TemplateMetadata),
	}}
	service, err := NewLocal(h.cfg, engine, r)
	mustOK(t, err)
	h.agent = service.(*Agent)
	if get != nil {
		h.agent.templateStore = buildWaitStore{h.agent.templateStore, get(store)}
	}
	deadline := time.Now().Add(2 * time.Second)
	for !r.Admission(r.StartupCPUDemand(2), 128<<20).Accepting {
		if time.Now().After(deadline) {
			t.Fatal("startup capacity observation unavailable")
		}
		time.Sleep(time.Millisecond)
	}
	return templateSyncFixture{harness: h, service: service, store: store}, engine
}

func awaitedBuildRequest(f templateSyncFixture, id, build string) CreateRequest {
	q := createIntentRequest(f.harness)
	q.Async = true
	q.TemplateID = id
	q.AwaitTemplateBuildID = build
	q.ProfileHint = &imagespec.Profile{CPUCount: 2, MemoryMB: 128, DiskSizeMB: 1}
	q.TemplateBuildTimeoutSeconds = 10
	return q
}

func beginBuildWait(t *testing.T, ctx context.Context, a *Agent, q CreateRequest) core.Instance {
	t.Helper()
	i, err := a.Create(ctx, q)
	mustOK(t, err)
	if i.State != "queued" || i.ID != q.ID || i.AccessToken == "" || i.CPUCount != q.ProfileHint.CPUCount || i.MemoryMB != q.ProfileHint.MemoryMB || i.DiskSizeMB != q.ProfileHint.DiskSizeMB {
		t.Fatalf("build wait did not reserve its requested geometry: %+v", i)
	}
	return i
}

func TestAwaitedTemplateCreateWakesOnCatalogPublication(t *testing.T) {
	polling := make(chan struct{}, 1)
	f, engine := newBuildWaitFixture(t, func(templatebuild.ArtifactStore) func(context.Context, string, string) (templatebuild.BundleManifest, error) {
		// Only bulk SyncTemplate can see the finished build in this case.
		return func(ctx context.Context, _, _ string) (templatebuild.BundleManifest, error) {
			select {
			case polling <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return templatebuild.BundleManifest{}, ctx.Err()
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	q := awaitedBuildRequest(f, "dynamic-app", "build-one")
	client, disconnect := context.WithCancel(ctx)
	queued := beginBuildWait(t, client, f.agent, q)
	disconnect()
	lookupCreateResult(t, f.service, q, true, "accepted", "pending")
	replay, err := f.service.Create(ctx, q)
	mustOK(t, err)
	if replay.State != "queued" || replay.AccessToken != queued.AccessToken {
		t.Fatalf("replay changed the accepted wait: %+v", replay)
	}
	conflict := q
	conflict.AwaitTemplateBuildID = "build-two"
	_, err = f.service.Create(ctx, conflict)
	requireTemplateCode(t, err, "operation_conflict")

	select {
	case <-polling:
	case <-ctx.Done():
		t.Fatal("fallback poll never started")
	}
	bundle := f.publish(t, q.TemplateID, q.AwaitTemplateBuildID)
	_, err = f.agent.SyncTemplate(ctx, bundle)
	mustOK(t, err)
	i, err := f.agent.WaitReady(ctx, q.ID)
	mustOK(t, err)
	if i.State != "running" || i.AccessToken != queued.AccessToken || engine.pins.Load() != 0 {
		t.Fatalf("published build did not finish its pinned start: state=%s pins=%d", i.State, engine.pins.Load())
	}
	lookupCreateResult(t, f.service, q, true, "accepted", "ready")
}

func TestAwaitedTemplateCreatePullsExactBuildWithoutNotification(t *testing.T) {
	requested := make(chan [2]string, 1)
	f, _ := newBuildWaitFixture(t, func(store templatebuild.ArtifactStore) func(context.Context, string, string) (templatebuild.BundleManifest, error) {
		return func(ctx context.Context, id, build string) (templatebuild.BundleManifest, error) {
			select {
			case requested <- [2]string{id, build}:
			default:
			}
			return store.GetManifest(ctx, id, build)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	q := awaitedBuildRequest(f, "dynamic-app", "build-two")
	f.publish(t, q.TemplateID, "build-one")
	f.publish(t, q.TemplateID, q.AwaitTemplateBuildID)
	invalid := q
	invalid.ProfileHint = &imagespec.Profile{}
	_, err := f.service.Create(ctx, invalid)
	requireTemplateCode(t, err, "invalid_request")
	beginBuildWait(t, ctx, f.agent, q)
	i, err := f.agent.WaitReady(ctx, q.ID)
	mustOK(t, err)
	if i.State != "running" {
		t.Fatalf("fallback installation did not boot: %s", i.State)
	}
	select {
	case got := <-requested:
		if got != [2]string{q.TemplateID, q.AwaitTemplateBuildID} {
			t.Fatalf("fallback looked up the wrong generation: %v", got)
		}
	default:
		t.Fatal("startup did not consult the artifact store")
	}
}

func requireBuildWaitReleased(t *testing.T, f templateSyncFixture, id string) {
	t.Helper()
	f.agent.mu.Lock()
	defer f.agent.mu.Unlock()
	if f.agent.starts.byID[id] != nil || f.agent.starts.queued != 0 || f.agent.active[id] || f.agent.reservedPorts[id] != nil || f.agent.instanceCount != 0 {
		t.Fatal("ended build wait retained startup budget, instance or ports")
	}
	f.engine.mu.Lock()
	defer f.engine.mu.Unlock()
	if f.engine.starts != 0 {
		t.Fatal("ended build wait reached native provision")
	}
}

func TestAwaitedTemplateCreateSettlesFailureWithoutNativeEffects(t *testing.T) {
	for _, name := range []string{"build error", "build timeout", "lease expiry", "profile mismatch"} {
		t.Run(name, func(t *testing.T) {
			f, _ := newBuildWaitFixture(t, func(store templatebuild.ArtifactStore) func(context.Context, string, string) (templatebuild.BundleManifest, error) {
				return func(ctx context.Context, id, build string) (templatebuild.BundleManifest, error) {
					if name == "build error" {
						return templatebuild.BundleManifest{}, errors.Join(templatebuild.ErrBuildFailed, templatebuild.ErrNotFound)
					}
					return store.GetManifest(ctx, id, build)
				}
			})
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			q := awaitedBuildRequest(f, "dynamic-app", "build-one")
			code := templateBuildFailed
			switch name {
			case "build timeout":
				q.TemplateBuildTimeoutSeconds = 1
			case "lease expiry":
				q.TimeoutSeconds = 1
				code = "expired"
			case "profile mismatch":
				f.publish(t, q.TemplateID, q.AwaitTemplateBuildID)
				q.ProfileHint.MemoryMB = 256
			}
			beginBuildWait(t, ctx, f.agent, q)
			i, err := f.agent.WaitReady(ctx, q.ID)
			requireTemplateCode(t, err, code)
			if name == "lease expiry" {
				// A readiness waiter can observe the deadline before its
				// expiry worker settles the durable record.
				out := f.agent.execute(ctx, command{Operation: "remove", ID: q.ID, Key: "remove:" + q.ID, expiry: true})
				if out.Code != "" {
					t.Fatalf("expiry did not settle: %s", out.Code)
				}
			}
			requireBuildWaitReleased(t, f, q.ID)
			if name != "lease expiry" {
				if i.State != "failed" || i.AccessToken != "" {
					t.Fatalf("failed build exposed an execution token or live state: %+v", i)
				}
				replay, err := f.service.Create(ctx, q)
				requireTemplateCode(t, err, code)
				if replay.State != "failed" || replay.AccessToken != "" {
					t.Fatalf("create replay lost the terminal build failure: %+v", replay)
				}
			}
			result := lookupCreateResult(t, f.service, q, true, "accepted", "failed")
			if result.Code != code {
				t.Fatalf("journal lost failure cause: %s", result.Code)
			}
		})
	}
}

func TestAwaitedTemplateCreateRemovalCancelsFallback(t *testing.T) {
	started, cancelled := make(chan struct{}, 1), make(chan struct{}, 1)
	f, _ := newBuildWaitFixture(t, func(templatebuild.ArtifactStore) func(context.Context, string, string) (templatebuild.BundleManifest, error) {
		return func(ctx context.Context, _, _ string) (templatebuild.BundleManifest, error) {
			select {
			case started <- struct{}{}:
			default:
			}
			<-ctx.Done()
			select {
			case cancelled <- struct{}{}:
			default:
			}
			return templatebuild.BundleManifest{}, ctx.Err()
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	q := awaitedBuildRequest(f, "dynamic-app", "build-one")
	beginBuildWait(t, ctx, f.agent, q)
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("fallback poll never started")
	}
	mustOK(t, f.service.Remove(ctx, q.ID))
	select {
	case <-cancelled:
	case <-ctx.Done():
		t.Fatal("removal did not interrupt the manifest read")
	}
	requireBuildWaitReleased(t, f, q.ID)
	_, err := f.service.Create(ctx, q)
	requireTemplateCode(t, err, "not_found")
	lookupCreateResult(t, f.service, q, true, "accepted", "gone")
}

func TestAwaitedTemplateCreateDoesNotBlockNativeQueue(t *testing.T) {
	f, _ := newBuildWaitFixture(t, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	f.agent.mu.Lock()
	f.agent.starts.limit = 1
	f.agent.mu.Unlock()
	missing := awaitedBuildRequest(f, "dynamic-app", "build-one")
	beginBuildWait(t, ctx, f.agent, missing)

	warm := f.request()
	warm.Async = true
	_, err := f.service.Create(ctx, warm)
	mustOK(t, err)
	i, err := f.agent.WaitReady(ctx, warm.ID)
	mustOK(t, err)
	if i.State != "running" {
		t.Fatalf("build waiter blocked unrelated native startup: %s", i.State)
	}
	q, err := f.service.Instance(ctx, missing.ID)
	mustOK(t, err)
	if q.State != "queued" {
		t.Fatalf("absent template unexpectedly left the build queue: %s", q.State)
	}
	mustOK(t, f.service.Remove(ctx, missing.ID))
}

func TestLazyTemplateCreatePinsAndReplaysWithoutFetchHint(t *testing.T) {
	f, engine := newBuildWaitFixture(t, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	bundle := f.publish(t, "dynamic-app", "build-one")
	q := createIntentRequest(f.harness)
	q.TemplateID, q.TemplateManifestSHA256, q.LazyTemplateSync = bundle.TemplateID, bundle.ManifestSHA256, &bundle
	i, err := f.service.Create(ctx, q)
	mustOK(t, err)
	if i.State != "running" || engine.pins.Load() != 0 {
		t.Fatalf("lazy create did not finish or release its pin: state=%s pins=%d", i.State, engine.pins.Load())
	}
	q.LazyTemplateSync = nil
	replay, err := f.service.Create(ctx, q)
	mustOK(t, err)
	if replay.ID != i.ID || replay.AccessToken != i.AccessToken {
		t.Fatal("warm replay lost the accepted lazy create")
	}
	lookupCreateResult(t, f.service, q, true, "accepted", "ready")
}

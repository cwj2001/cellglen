//go:build linux

package nodeagent

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/cwj2001/cellglen/internal/worker"
)

type forkTestBackend struct {
	mu                    sync.Mutex
	spawned               []ForkSpawnSpec
	destroyed             []SandboxIdentity
	inFlight, maxInFlight int
	block                 <-chan struct{}
	fail                  map[int]error
	wrongID               bool
	destroy               func(context.Context, SandboxIdentity) error
}

func (b *forkTestBackend) SpawnFromStep(_ context.Context, spec ForkSpawnSpec) (SandboxIdentity, error) {
	b.mu.Lock()
	b.spawned = append(b.spawned, spec)
	b.inFlight++
	b.maxInFlight = max(b.maxInFlight, b.inFlight)
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		b.inFlight--
		b.mu.Unlock()
	}()
	if b.block != nil {
		<-b.block
	}
	if err := b.fail[spec.Branch]; err != nil {
		return SandboxIdentity{}, err
	}
	id := SandboxIdentity{SandboxID: spec.SandboxID, AccessToken: spec.AccessToken}
	if b.wrongID {
		id.SandboxID = "unexpected"
	}
	return id, nil
}

func (b *forkTestBackend) DestroyFork(ctx context.Context, id SandboxIdentity) error {
	b.mu.Lock()
	b.destroyed = append(b.destroyed, id)
	b.mu.Unlock()
	if b.destroy != nil {
		return b.destroy(ctx, id)
	}
	return nil
}

func forkTestSetup(t *testing.T, steps *rewindTestBackend, b *forkTestBackend, cache *worker.SharedChunkCache) (*StepForker, ForkFromStepRequest) {
	t.Helper()
	m := rewindTestManager(t, steps, RewindConfig{MaxStepsPerSandbox: 1})
	id := rewindTestIdentity("source")
	rewindTestCapture(t, m, id, "start")
	f, err := NewStepForker(m, b, cache)
	if err != nil {
		t.Fatal(err)
	}
	return f, ForkFromStepRequest{SourceSandboxID: id.SandboxID, StepName: "start", Count: 5}
}

func TestForkFromStepRejectsRolloutClockBeforeStepLookup(t *testing.T) {
	b := &forkTestBackend{}
	f, req := forkTestSetup(t, &rewindTestBackend{}, b, nil)
	req.StepName = "missing"
	for _, clock := range []int64{-1, maxRolloutClockUnix + 1} {
		req.Deterministic = &DeterministicRolloutSpec{FixedClockUnix: clock}
		if _, err := f.ForkFromStep(t.Context(), req); !errors.Is(err, ErrInvalidRolloutClock) {
			t.Fatalf("clock %d: expected clock rejection before step lookup, got %v", clock, err)
		}
	}
	if len(b.spawned) != 0 {
		t.Fatal("invalid clock spawned branches")
	}
}

func TestForkFromStep(t *testing.T) {
	steps := &rewindTestBackend{capture: func(SandboxIdentity, string) (StepArtifact, error) {
		return StepArtifact{Ref: "shared-diff", Meta: map[string]string{"format": "FCSDC1"}}, nil
	}}
	b := &forkTestBackend{}
	cache := worker.NewSharedChunkCache(1 << 20)
	f, req := forkTestSetup(t, steps, b, cache)
	req.Deterministic = &DeterministicRolloutSpec{Seed: 42, FixedClockUnix: 1700000000}
	got, err := f.ForkFromStep(t.Context(), req)
	if err != nil || got.Created != 5 || got.Failed != 0 || len(got.Branches) != 5 || len(b.spawned) != 5 || len(b.destroyed) != 0 {
		t.Fatalf("created %d, failed %d, spawned %d, destroyed %d: %v", got.Created, got.Failed, len(b.spawned), len(b.destroyed), err)
	}
	if got.SourceSandboxID != req.SourceSandboxID || got.Step != req.StepName || got.Artifact.Ref != "shared-diff" {
		t.Fatal("wrong source checkpoint")
	}
	ids, tokens := map[string]bool{}, map[string]bool{}
	for _, spec := range b.spawned {
		i := spec.Branch
		if !ValidRewindSandboxID(spec.SandboxID) || ids[spec.SandboxID] || spec.AccessToken == "" || tokens[spec.AccessToken] {
			t.Fatalf("branch %d: invalid or duplicate credentials", i)
		}
		ids[spec.SandboxID], tokens[spec.AccessToken] = true, true
		branch := got.Branches[i]
		if branch.Branch != i || branch.Err != nil || branch.RolledBack ||
			branch.Identity.SandboxID != spec.SandboxID || branch.Identity.AccessToken != spec.AccessToken {
			t.Fatalf("branch %d: wrong identity or status: %v", i, branch.Err)
		}
		if !spec.Source.Equal(rewindTestIdentity("source")) || spec.Step != got.Step ||
			spec.Artifact.Ref != got.Artifact.Ref || spec.Cache != cache {
			t.Fatalf("branch %d did not share the source checkpoint and cache", i)
		}
		if spec.Artifact.Meta["format"] != "FCSDC1" || spec.Deterministic == nil ||
			spec.Deterministic.Seed != 42+uint64(i) || spec.Deterministic.FixedClockUnix != 1700000000 {
			t.Fatalf("branch %d: metadata %v, deterministic %+v", i, spec.Artifact.Meta, spec.Deterministic)
		}
		spec.Artifact.Meta["format"] = "changed"
		spec.Deterministic.Seed = 0
	}
	if got.Artifact.Meta["format"] != "FCSDC1" || req.Deterministic.Seed != 42 {
		t.Fatal("branch mutated the result or request")
	}
	got.Artifact.Meta["format"] = "changed"
	if rewindTestSteps(t, f.steps, req.SourceSandboxID)[0].Artifact.Meta["format"] != "FCSDC1" {
		t.Fatal("fork mutated the stored checkpoint")
	}
}

func TestForkFromStepConcurrency(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		b := &forkTestBackend{block: release}
		f, req := forkTestSetup(t, &rewindTestBackend{}, b, nil)
		req.Count, req.Concurrency = 16, 3
		done := rewindTestAsync(func() error { _, err := f.ForkFromStep(t.Context(), req); return err })
		synctest.Wait()
		close(release)
		if err := <-done; err != nil || len(b.spawned) != 16 || b.maxInFlight > 3 {
			t.Fatalf("spawned %d, peak in flight %d: %v", len(b.spawned), b.maxInFlight, err)
		}
	})
}

func TestForkFromStepPin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		deletes := 0
		steps := &rewindTestBackend{remove: func(context.Context, string, StepArtifact) error {
			deletes++
			return nil
		}}
		release := make(chan struct{})
		b := &forkTestBackend{block: release}
		f, req := forkTestSetup(t, steps, b, nil)
		ctx, id := t.Context(), rewindTestIdentity(req.SourceSandboxID)
		done := rewindTestAsync(func() error { _, err := f.ForkFromStep(ctx, req); return err })
		synctest.Wait()
		if len(b.spawned) == 0 {
			t.Error("no blocked spawn")
		}
		_, evict := f.steps.CaptureStep(ctx, CaptureStepRequest{Identity: id, Step: "new"})
		_, overwrite := f.steps.CaptureStep(ctx, CaptureStepRequest{Identity: id, Step: req.StepName, Overwrite: true})
		_, rewind := f.steps.Rewind(ctx, RewindRequest{Identity: id, Step: req.StepName})
		_, fork := f.ForkFromStep(ctx, req)
		purge := f.steps.PurgeSandbox(ctx, req.SourceSandboxID)
		for _, err := range []error{evict, overwrite, rewind, fork, purge} {
			if !errors.Is(err, ErrRewindInProgress) {
				t.Errorf("mutation during fork: %v", err)
			}
		}
		if deletes != 0 {
			t.Errorf("deleted %d pinned artifacts", deletes)
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		rewindTestCapture(t, f.steps, id, "new")
		if err := f.steps.PurgeSandbox(ctx, req.SourceSandboxID); err != nil || deletes != 2 {
			t.Fatalf("purge after fork: %v, deletes %d", err, deletes)
		}
	})
}

func TestForkFromStepPartialFailure(t *testing.T) {
	failure := errors.New("spawn failed")
	b := &forkTestBackend{fail: map[int]error{2: failure}}
	f, req := forkTestSetup(t, &rewindTestBackend{}, b, nil)
	got, err := f.ForkFromStep(t.Context(), req)
	if err != nil || got.Created != 4 || got.Failed != 1 || len(b.spawned) != 5 || len(b.destroyed) != 0 {
		t.Fatalf("created %d, failed %d, destroyed %d: %v", got.Created, got.Failed, len(b.destroyed), err)
	}
	for _, spec := range b.spawned {
		branch := got.Branches[spec.Branch]
		if spec.Deterministic != nil || spec.Cache != nil || branch.RolledBack {
			t.Fatalf("unexpected configuration or rollback for branch %d", spec.Branch)
		}
		if spec.Branch == 2 {
			if !errors.Is(branch.Err, failure) || branch.Identity != (SandboxIdentity{}) {
				t.Fatalf("failed branch: %v", branch.Err)
			}
		} else if branch.Err != nil || branch.Identity.SandboxID != spec.SandboxID {
			t.Fatalf("live branch %d: %v", spec.Branch, branch.Err)
		}
	}
}

func TestForkFromStepRollback(t *testing.T) {
	failure := errors.New("spawn failed")
	b := &forkTestBackend{fail: map[int]error{2: failure}}
	f, req := forkTestSetup(t, &rewindTestBackend{}, b, nil)
	req.RollbackOnError, req.Concurrency = true, 1
	b.destroy = func(ctx context.Context, _ SandboxIdentity) error {
		if err := f.steps.PurgeSandbox(ctx, req.SourceSandboxID); !errors.Is(err, ErrRewindInProgress) {
			t.Errorf("source not pinned during rollback: %v", err)
		}
		return nil
	}
	got, err := f.ForkFromStep(t.Context(), req)
	if !errors.Is(err, ErrForkRolledBack) || !errors.Is(err, failure) || got.Created != 0 || got.Failed != 3 {
		t.Fatalf("created %d, failed %d: %v", got.Created, got.Failed, err)
	}
	if len(b.spawned) != 3 || len(b.destroyed) != 2 {
		t.Fatalf("spawned %d, destroyed %d", len(b.spawned), len(b.destroyed))
	}
	for i, branch := range got.Branches {
		if i < 2 {
			if !branch.RolledBack || branch.Err != nil || !slices.Contains(b.destroyed, branch.Identity) ||
				branch.Identity.SandboxID != b.spawned[i].SandboxID {
				t.Fatalf("branch %d not rolled back", i)
			}
			continue
		}
		want := context.Canceled
		if i == 2 {
			want = failure
		}
		if !errors.Is(branch.Err, want) || branch.RolledBack || branch.Identity != (SandboxIdentity{}) {
			t.Fatalf("branch %d: %v, want %v", i, branch.Err, want)
		}
	}
}

func TestForkFromStepCanceledRollback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		release := make(chan struct{})
		failure := errors.New("destroy failed")
		b := &forkTestBackend{block: release, destroy: func(cleanup context.Context, _ SandboxIdentity) error {
			if _, ok := cleanup.Deadline(); !ok || cleanup.Err() != nil {
				t.Error("cleanup must have its own live deadline")
			}
			return failure
		}}
		f, req := forkTestSetup(t, &rewindTestBackend{}, b, nil)
		req.RollbackOnError, req.Concurrency = true, 1
		var got ForkFromStepResult
		done := rewindTestAsync(func() error {
			var err error
			got, err = f.ForkFromStep(ctx, req)
			return err
		})
		synctest.Wait()
		cancel()
		close(release)
		err := <-done
		if !errors.Is(err, ErrForkRolledBack) || !errors.Is(err, context.Canceled) || !errors.Is(err, failure) {
			t.Fatalf("rollback error: %v", err)
		}
		if len(b.spawned) != 1 || len(b.destroyed) != 1 || got.Created != 1 || got.Failed != 4 {
			t.Fatalf("spawned %d, destroyed %d, live %d, failed %d", len(b.spawned), len(b.destroyed), got.Created, got.Failed)
		}
		if live := got.Branches[0]; live.RolledBack || !errors.Is(live.Err, failure) || !live.Identity.Equal(b.destroyed[0]) {
			t.Fatal("lost a live branch after destroy failed")
		}
	})
}

func TestForkFromStepIdentityMismatch(t *testing.T) {
	b := &forkTestBackend{wrongID: true}
	f, req := forkTestSetup(t, &rewindTestBackend{}, b, nil)
	req.Count = 1
	got, err := f.ForkFromStep(t.Context(), req)
	if err != nil || got.Created != 0 || got.Failed != 1 ||
		!errors.Is(got.Branches[0].Err, ErrRewindIdentityMismatch) || got.Branches[0].Identity != (SandboxIdentity{}) {
		t.Fatalf("identity mismatch: created %d, failed %d: %v", got.Created, got.Failed, err)
	}
	if len(b.destroyed) != 1 || b.destroyed[0].SandboxID != "unexpected" {
		t.Fatal("did not destroy the identity returned by the backend")
	}
}

func TestForkFromStepValidation(t *testing.T) {
	b := &forkTestBackend{}
	f, req := forkTestSetup(t, &rewindTestBackend{}, b, nil)
	if _, err := NewStepForker(nil, b, nil); !errors.Is(err, ErrRewindBackendUnavailable) {
		t.Errorf("nil steps: %v", err)
	}
	if _, err := NewStepForker(f.steps, nil, nil); !errors.Is(err, ErrRewindBackendUnavailable) {
		t.Errorf("nil backend: %v", err)
	}
	for _, tc := range []struct {
		source, step string
		count        int
		want         error
	}{
		{"source", "start", 0, ErrInvalidForkCount},
		{"source", "start", 65, ErrInvalidForkCount},
		{"source", "bad/name", 1, ErrInvalidStepName},
		{"bad/id", "start", 1, ErrInvalidSandboxID},
		{"source", "missing", 1, ErrStepNotFound},
		{"missing", "start", 1, ErrSandboxNotFound},
	} {
		req.SourceSandboxID, req.StepName, req.Count = tc.source, tc.step, tc.count
		if _, err := f.ForkFromStep(t.Context(), req); !errors.Is(err, tc.want) {
			t.Errorf("%+v: %v, want %v", req, err, tc.want)
		}
	}
	if len(b.spawned) != 0 {
		t.Fatal("spawned a branch for an invalid request")
	}
}

func TestForkFromStepCanceled(t *testing.T) {
	b := &forkTestBackend{}
	f, req := forkTestSetup(t, &rewindTestBackend{}, b, nil)
	req.Count, req.Concurrency = 64, 128
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := f.ForkFromStep(ctx, req)
	if err != nil || len(b.spawned) != 0 || got.Created != 0 || got.Failed != req.Count || len(got.Branches) != req.Count {
		t.Fatalf("spawned %d, created %d, failed %d: %v", len(b.spawned), got.Created, got.Failed, err)
	}
	for i, branch := range got.Branches {
		if branch.Branch != i || !errors.Is(branch.Err, context.Canceled) || branch.Identity != (SandboxIdentity{}) {
			t.Fatalf("branch %d: %v", i, branch.Err)
		}
	}
}

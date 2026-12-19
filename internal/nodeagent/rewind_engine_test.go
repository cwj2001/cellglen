package nodeagent

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type rewindTestBackend struct {
	capture func(SandboxIdentity, string) (StepArtifact, error)
	restore func(SandboxIdentity, StepArtifact) (SandboxIdentity, error)
	verify  func(SandboxIdentity) error
	remove  func(context.Context, string, StepArtifact) error
}

func (b *rewindTestBackend) CaptureStep(_ context.Context, id SandboxIdentity, step string) (StepArtifact, error) {
	if b.capture != nil {
		return b.capture(id, step)
	}
	return StepArtifact{Ref: id.SandboxID + "/" + step}, nil
}

func (b *rewindTestBackend) RestoreInPlace(_ context.Context, id SandboxIdentity, a StepArtifact) (SandboxIdentity, error) {
	if b.restore != nil {
		return b.restore(id, a)
	}
	return id, nil
}

func (b *rewindTestBackend) VerifySandboxState(_ context.Context, id SandboxIdentity) error {
	if b.verify != nil {
		return b.verify(id)
	}
	return nil
}

func (b *rewindTestBackend) DeleteStep(ctx context.Context, id string, a StepArtifact) error {
	if b.remove != nil {
		return b.remove(ctx, id, a)
	}
	return nil
}

func rewindTestIdentity(id string) SandboxIdentity {
	return SandboxIdentity{
		SandboxID: id, AccessToken: "private-" + id, EnvdPort: 49983,
		TemplateID: "base", LeaseDeadline: time.Unix(2000000000, 123).UTC(),
	}
}

func rewindTestManager(t *testing.T, b RewindBackend, cfg RewindConfig) *RewindManager {
	t.Helper()
	m, err := NewRewindManager(b, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func rewindTestCapture(t *testing.T, m *RewindManager, id SandboxIdentity, name string) StepCheckpoint {
	t.Helper()
	step, err := m.CaptureStep(t.Context(), CaptureStepRequest{Identity: id, Step: name})
	if err != nil {
		t.Fatalf("capture %q: %v", name, err)
	}
	return step
}

func rewindTestSteps(t *testing.T, m *RewindManager, id string) []StepCheckpoint {
	t.Helper()
	steps, err := m.ListSteps(id)
	if err != nil {
		t.Fatal(err)
	}
	return steps
}

func TestRewindValidation(t *testing.T) {
	if _, err := NewRewindManager(nil, RewindConfig{}); !errors.Is(err, ErrRewindBackendUnavailable) {
		t.Fatalf("nil backend: %v", err)
	}
	m := rewindTestManager(t, &rewindTestBackend{}, RewindConfig{})
	id := rewindTestIdentity("sb-1")
	for _, name := range []string{"a", "0", "A.b_3-", strings.Repeat("x", 64)} {
		rewindTestCapture(t, m, id, name)
		if _, err := m.Rewind(t.Context(), RewindRequest{Identity: id, Step: name}); err != nil {
			t.Errorf("rewind valid name %q: %v", name, err)
		}
	}
	for _, name := range []string{"", ".dot", "-dash", "_start", "a/b", "x y", "a\n", "a\x00", "café", strings.Repeat("x", 65)} {
		_, captureErr := m.CaptureStep(t.Context(), CaptureStepRequest{Identity: id, Step: name})
		_, rewindErr := m.Rewind(t.Context(), RewindRequest{Identity: id, Step: name})
		if !errors.Is(captureErr, ErrInvalidStepName) || !errors.Is(rewindErr, ErrInvalidStepName) {
			t.Errorf("name %q: capture %v, rewind %v", name, captureErr, rewindErr)
		}
	}
	for _, bad := range []string{"", "a/b", "a\x00", " b", "a\tb", "a\u2003b", strings.Repeat("x", 256)} {
		id := rewindTestIdentity(bad)
		_, captureErr := m.CaptureStep(t.Context(), CaptureStepRequest{Identity: id, Step: "a"})
		_, rewindErr := m.Rewind(t.Context(), RewindRequest{Identity: id, Step: "a"})
		_, listErr := m.ListSteps(bad)
		_, generationErr := m.Generation(bad)
		for _, err := range []error{captureErr, rewindErr, listErr, generationErr, m.PurgeSandbox(t.Context(), bad)} {
			if !errors.Is(err, ErrInvalidSandboxID) {
				t.Errorf("sandbox %q: %v", bad, err)
			}
		}
	}
}

func TestRewindCaptureAndOverwrite(t *testing.T) {
	id := rewindTestIdentity("box")
	now := time.Unix(1234, 0)
	var calls []string
	b := &rewindTestBackend{
		verify: func(got SandboxIdentity) error {
			if !got.Equal(id) {
				t.Fatal("verified the wrong identity")
			}
			calls = append(calls, "verify")
			return nil
		},
		capture: func(_ SandboxIdentity, name string) (StepArtifact, error) {
			calls = append(calls, name)
			return StepArtifact{Ref: fmt.Sprintf("%s-%d", name, len(calls))}, nil
		},
		remove: func(_ context.Context, sandbox string, a StepArtifact) error {
			calls = append(calls, "delete "+sandbox+"/"+a.Ref)
			return nil
		},
	}
	m := rewindTestManager(t, b, RewindConfig{MaxStepsPerSandbox: 2, Clock: func() time.Time { return now }})
	rewindTestCapture(t, m, id, "first")
	rewindTestCapture(t, m, id, "second")
	req := CaptureStepRequest{Identity: id, Step: "first"}
	if _, err := m.CaptureStep(t.Context(), req); !errors.Is(err, ErrStepExists) {
		t.Fatalf("duplicate: %v", err)
	}
	if !slices.Equal(calls, []string{"verify", "first", "verify", "second"}) {
		t.Fatalf("unexpected backend calls: %v", calls)
	}
	req.Overwrite = true
	step, err := m.CaptureStep(t.Context(), req)
	if err != nil || !step.Active || step.Sequence != 3 || !step.CreatedAt.Equal(now) || len(step.EvictedSteps) != 0 {
		t.Fatalf("overwrite: %+v, %v", step, err)
	}
	if !slices.Equal(calls[4:], []string{"verify", "first", "delete box/first-2"}) {
		t.Fatalf("overwrite calls: %v", calls)
	}
	steps := rewindTestSteps(t, m, id.SandboxID)
	if len(steps) != 2 || steps[0].Name != "second" || steps[0].Active || steps[1].Artifact.Ref != "first-6" || !steps[1].Active {
		t.Fatalf("replacement not newest: %+v", steps)
	}
}

func TestRewindCaptureFailure(t *testing.T) {
	id := rewindTestIdentity("box")
	b := &rewindTestBackend{}
	m := rewindTestManager(t, b, RewindConfig{MaxStepsPerSandbox: 1})
	failure := errors.New("snapshot unavailable")
	b.capture = func(SandboxIdentity, string) (StepArtifact, error) { return StepArtifact{}, failure }
	req := CaptureStepRequest{Identity: id, Step: "start"}
	if _, err := m.CaptureStep(t.Context(), req); !errors.Is(err, failure) {
		t.Fatalf("first capture error: %v", err)
	}
	if _, err := m.ListSteps(id.SandboxID); !errors.Is(err, ErrSandboxNotFound) {
		t.Fatalf("failed capture published a sandbox: %v", err)
	}
	id.AccessToken = "new-owner"
	b.capture = nil
	rewindTestCapture(t, m, id, "start")
	before := rewindTestSteps(t, m, id.SandboxID)
	b.remove = func(context.Context, string, StepArtifact) error { t.Fatal("deleted after failure"); return nil }
	b.verify = func(SandboxIdentity) error { return failure }
	req = CaptureStepRequest{Identity: id, Step: "new"}
	if _, err := m.CaptureStep(t.Context(), req); !errors.Is(err, failure) {
		t.Fatalf("pre-capture verification: %v", err)
	}
	b.verify = nil
	b.capture = func(SandboxIdentity, string) (StepArtifact, error) { return StepArtifact{}, failure }
	req.Step, req.Overwrite = "start", true
	if _, err := m.CaptureStep(t.Context(), req); !errors.Is(err, failure) {
		t.Fatalf("failed overwrite: %v", err)
	}
	if after := rewindTestSteps(t, m, id.SandboxID); !reflect.DeepEqual(before, after) {
		t.Fatalf("store changed after failure: %+v", after)
	}
}

func TestRewindArtifactIsolation(t *testing.T) {
	id := rewindTestIdentity("box")
	meta := map[string]string{"chunk": "original"}
	b := &rewindTestBackend{
		capture: func(SandboxIdentity, string) (StepArtifact, error) { return StepArtifact{Meta: meta}, nil },
		restore: func(id SandboxIdentity, a StepArtifact) (SandboxIdentity, error) {
			if a.Meta["chunk"] != "original" {
				t.Fatalf("restore received mutated metadata: %v", a.Meta)
			}
			a.Meta["chunk"] = "restore"
			return id, nil
		},
	}
	m := rewindTestManager(t, b, RewindConfig{})
	step := rewindTestCapture(t, m, id, "one")
	meta["chunk"] = "backend"
	if step.Artifact.Meta["chunk"] != "original" {
		t.Fatal("capture returned backend-owned metadata")
	}
	step.Artifact.Meta["chunk"] = "caller"
	listed := rewindTestSteps(t, m, id.SandboxID)
	listed[0].Artifact.Meta["chunk"] = "list"
	listed[0].Name = "other"
	if _, err := m.Rewind(t.Context(), RewindRequest{Identity: id, Step: "one"}); err != nil {
		t.Fatal(err)
	}
	if got := rewindTestSteps(t, m, id.SandboxID)[0].Artifact.Meta["chunk"]; got != "original" {
		t.Fatalf("stored metadata changed to %q", got)
	}
}

func TestRewindIdentity(t *testing.T) {
	id := rewindTestIdentity("box")
	b := &rewindTestBackend{}
	m := rewindTestManager(t, b, RewindConfig{})
	rewindTestCapture(t, m, id, "one")
	req := RewindRequest{Identity: id, Step: "one"}
	for _, tc := range []struct {
		field  string
		change func(*SandboxIdentity)
	}{
		{"sandbox", func(i *SandboxIdentity) { i.SandboxID = "other" }},
		{"token", func(i *SandboxIdentity) { i.AccessToken = "rotated" }},
		{"port", func(i *SandboxIdentity) { i.EnvdPort++ }},
		{"template", func(i *SandboxIdentity) { i.TemplateID = "other" }},
		{"lease", func(i *SandboxIdentity) { i.LeaseDeadline = i.LeaseDeadline.Add(time.Second) }},
	} {
		t.Run(tc.field, func(t *testing.T) {
			changed := id
			tc.change(&changed)
			b.restore = func(SandboxIdentity, StepArtifact) (SandboxIdentity, error) { return changed, nil }
			if _, err := m.Rewind(t.Context(), req); !errors.Is(err, ErrRewindIdentityMismatch) {
				t.Fatalf("changed restore identity: %v", err)
			}
			if n, err := m.Generation(id.SandboxID); err != nil || n != 0 {
				t.Fatalf("generation %d, %v", n, err)
			}
			if tc.field != "sandbox" && tc.field != "lease" {
				_, captureErr := m.CaptureStep(t.Context(), CaptureStepRequest{Identity: changed, Step: "new"})
				_, rewindErr := m.Rewind(t.Context(), RewindRequest{Identity: changed, Step: "one"})
				if !errors.Is(captureErr, ErrRewindIdentityMismatch) || !errors.Is(rewindErr, ErrRewindIdentityMismatch) {
					t.Fatalf("unpinned request: capture %v, rewind %v", captureErr, rewindErr)
				}
			}
		})
	}
	id.LeaseDeadline = id.LeaseDeadline.Add(time.Hour)
	rewindTestCapture(t, m, id, "two")
	id.LeaseDeadline = id.LeaseDeadline.Add(time.Hour)
	b.restore = func(got SandboxIdentity, _ StepArtifact) (SandboxIdentity, error) {
		if !got.Equal(id) {
			t.Fatal("restore did not use the refreshed lease")
		}
		got.LeaseDeadline = got.LeaseDeadline.In(time.FixedZone("offset", 3600))
		return got, nil
	}
	result, err := m.Rewind(t.Context(), RewindRequest{Identity: id, Step: "one"})
	if err != nil || !result.IdentityPreserved || result.Identity != id || result.Generation != 1 || result.PreviousGeneration != 0 {
		t.Fatalf("identity not preserved: %+v, %v", result, err)
	}
}

func TestRewindRetry(t *testing.T) {
	for _, stage := range []string{"restore", "verify"} {
		t.Run(stage, func(t *testing.T) {
			id := rewindTestIdentity("box")
			b := &rewindTestBackend{}
			now := time.Unix(1234, 0).UTC()
			m := rewindTestManager(t, b, RewindConfig{Clock: func() time.Time { return now }})
			rewindTestCapture(t, m, id, "one")
			rewindTestCapture(t, m, id, "two")
			if _, err := m.Rewind(t.Context(), RewindRequest{Identity: id, Step: "missing"}); !errors.Is(err, ErrStepNotFound) {
				t.Fatalf("missing step: %v", err)
			}
			before := rewindTestSteps(t, m, id.SandboxID)
			failure := errors.New("backend failure")
			var calls []string
			b.restore = func(got SandboxIdentity, a StepArtifact) (SandboxIdentity, error) {
				calls = append(calls, a.Ref)
				if stage == "restore" {
					return SandboxIdentity{}, failure
				}
				return got, nil
			}
			b.verify = func(SandboxIdentity) error { calls = append(calls, "verify"); return failure }
			req := RewindRequest{Identity: id, Step: "one"}
			if _, err := m.Rewind(t.Context(), req); !errors.Is(err, failure) {
				t.Fatalf("failure not wrapped: %v", err)
			}
			wantCalls := []string{"box/one"}
			if stage == "verify" {
				wantCalls = append(wantCalls, "verify")
			}
			if !slices.Equal(calls, wantCalls) {
				t.Fatalf("backend order: %v", calls)
			}
			if n, err := m.Generation(id.SandboxID); err != nil || n != 0 || !reflect.DeepEqual(before, rewindTestSteps(t, m, id.SandboxID)) {
				t.Fatalf("failed restore changed committed state: generation %d, %v", n, err)
			}
			b.restore, b.verify = nil, nil
			result, err := m.Rewind(t.Context(), req)
			if err != nil || !result.Identity.Equal(id) || !result.IdentityPreserved || result.Step != "one" || !result.RestoredAt.Equal(now) || result.Generation != 1 || result.PreviousGeneration != 0 {
				t.Fatalf("retry: %+v, %v", result, err)
			}
			steps := rewindTestSteps(t, m, id.SandboxID)
			if len(steps) != 2 || !steps[0].Active || steps[1].Active || steps[1].Name != "two" {
				t.Fatalf("rewind discarded or reordered steps: %+v", steps)
			}
			next, err := m.Rewind(t.Context(), RewindRequest{Identity: id, Step: "two"})
			if err != nil || next.PreviousGeneration != 1 || next.Generation != 2 {
				t.Fatalf("rewind forward: %+v, %v", next, err)
			}
		})
	}
}

func rewindTestAsync(fn func() error) <-chan error {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	return done
}

func rewindTestAwait[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case result := <-ch:
		return result
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for rewind operation")
		var zero T
		return zero
	}
}

func rewindTestBarrier(t *testing.T) (func(string), <-chan string, func()) {
	entered := make(chan string, 4)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	return func(id string) { entered <- id; <-release }, entered, unblock
}

func TestRewindMutationExclusion(t *testing.T) {
	for _, blocked := range []string{"capture", "rewind", "purge"} {
		t.Run(blocked, func(t *testing.T) {
			id := rewindTestIdentity("box")
			b := &rewindTestBackend{}
			m := rewindTestManager(t, b, RewindConfig{})
			if blocked != "capture" {
				rewindTestCapture(t, m, id, "one")
			}
			block, entered, unblock := rewindTestBarrier(t)
			switch blocked {
			case "capture":
				b.capture = func(id SandboxIdentity, _ string) (StepArtifact, error) {
					block(id.SandboxID)
					return StepArtifact{Ref: "one"}, nil
				}
			case "rewind":
				b.restore = func(id SandboxIdentity, _ StepArtifact) (SandboxIdentity, error) {
					block(id.SandboxID)
					return id, nil
				}
			case "purge":
				b.remove = func(_ context.Context, id string, _ StepArtifact) error { block(id); return nil }
			}
			ctx := t.Context()
			mutations := map[string]func() error{
				"capture": func() error {
					_, err := m.CaptureStep(ctx, CaptureStepRequest{Identity: id, Step: "one", Overwrite: true})
					return err
				},
				"rewind": func() error {
					_, err := m.Rewind(ctx, RewindRequest{Identity: id, Step: "one"})
					return err
				},
				"purge": func() error { return m.PurgeSandbox(ctx, id.SandboxID) },
			}
			first := rewindTestAsync(mutations[blocked])
			rewindTestAwait(t, entered)
			for name, mutate := range mutations {
				if err := rewindTestAwait(t, rewindTestAsync(mutate)); !errors.Is(err, ErrRewindInProgress) {
					t.Fatalf("concurrent %s: %v", name, err)
				}
			}
			steps, gen, err := m.ListStepsWithGeneration(id.SandboxID)
			if blocked == "rewind" {
				if err != nil || gen != 0 || len(steps) != 1 || !steps[0].Active {
					t.Fatalf("read during rewind: %+v, generation %d, %v", steps, gen, err)
				}
			} else if !errors.Is(err, ErrSandboxNotFound) {
				t.Fatalf("uncommitted or purged steps visible: %+v, %v", steps, err)
			}
			unblock()
			if err := rewindTestAwait(t, first); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRewindParallelSandboxes(t *testing.T) {
	block, entered, unblock := rewindTestBarrier(t)
	b := &rewindTestBackend{restore: func(id SandboxIdentity, _ StepArtifact) (SandboxIdentity, error) {
		block(id.SandboxID)
		return id, nil
	}}
	m := rewindTestManager(t, b, RewindConfig{})
	ctx := t.Context()
	var pending []<-chan error
	for _, name := range []string{"a", "b"} {
		id := rewindTestIdentity(name)
		rewindTestCapture(t, m, id, "one")
		pending = append(pending, rewindTestAsync(func() error {
			_, err := m.Rewind(ctx, RewindRequest{Identity: id, Step: "one"})
			return err
		}))
	}
	// Neither restore can return before both have entered the backend.
	got := []string{rewindTestAwait(t, entered), rewindTestAwait(t, entered)}
	slices.Sort(got)
	if !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("concurrent restores: %v", got)
	}
	unblock()
	for _, done := range pending {
		if err := rewindTestAwait(t, done); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRewindEviction(t *testing.T) {
	for _, tc := range []struct {
		name       string
		limit      int
		capacity   int
		keepOldest bool
		victim     string
	}{
		{"default", 0, 8, false, "s1"},
		{"protect active", 3, 3, true, "s2"},
		{"single slot", 1, 1, false, "s1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := rewindTestIdentity("box")
			b := &rewindTestBackend{}
			m := rewindTestManager(t, b, RewindConfig{MaxStepsPerSandbox: tc.limit, DeleteTimeout: time.Minute})
			for i := 1; i <= tc.capacity; i++ {
				step := rewindTestCapture(t, m, id, fmt.Sprintf("s%d", i))
				if len(step.EvictedSteps) != 0 {
					t.Fatalf("early eviction: %v", step.EvictedSteps)
				}
			}
			if tc.keepOldest {
				if _, err := m.Rewind(t.Context(), RewindRequest{Identity: id, Step: "s1"}); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			b.capture = func(SandboxIdentity, string) (StepArtifact, error) {
				cancel() // Client disconnected after capture, before cleanup.
				return StepArtifact{Ref: "latest"}, nil
			}
			var deleted []string
			var visible []StepCheckpoint
			b.remove = func(ctx context.Context, sandbox string, artifact StepArtifact) error {
				if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
					t.Error("cleanup needs an independent deadline")
				}
				deleted = append(deleted, artifact.Ref)
				var err error
				visible, err = m.ListSteps(sandbox) // Must not run under the manager lock.
				if err != nil {
					t.Error(err)
				}
				return errors.New("delete failed")
			}
			var result StepCheckpoint
			err := rewindTestAwait(t, rewindTestAsync(func() error {
				var err error
				result, err = m.CaptureStep(ctx, CaptureStepRequest{Identity: id, Step: "latest"})
				return err
			}))
			if err != nil || result.CleanupErrors != 1 || !slices.Equal(result.EvictedSteps, []string{tc.victim}) || !slices.Equal(deleted, []string{"box/" + tc.victim}) {
				t.Fatalf("capture %+v, deletes %v, error %v", result, deleted, err)
			}
			if len(visible) != tc.capacity || visible[len(visible)-1].Name != "latest" || (tc.keepOldest && visible[0].Name != "s1") {
				t.Fatalf("unexpected steps during deletion: %+v", visible)
			}
			for i, step := range visible {
				if step.Name == tc.victim || step.Active != (step.Name == "latest") || (i > 0 && step.Sequence <= visible[i-1].Sequence) {
					t.Fatalf("invalid retained step order or activity: %+v", visible)
				}
			}
		})
	}
}

func TestRewindPurge(t *testing.T) {
	id := rewindTestIdentity("box")
	first, last := errors.New("first delete"), errors.New("last delete")
	var deleted []string
	b := &rewindTestBackend{remove: func(_ context.Context, _ string, a StepArtifact) error {
		deleted = append(deleted, a.Ref)
		return map[string]error{"box/a": first, "box/c": last}[a.Ref]
	}}
	m := rewindTestManager(t, b, RewindConfig{})
	for _, step := range []string{"a", "b", "c"} {
		rewindTestCapture(t, m, id, step)
	}
	err := m.PurgeSandbox(t.Context(), id.SandboxID)
	if !errors.Is(err, first) || !errors.Is(err, last) {
		t.Fatalf("expected joined failures: %v", err)
	}
	_, listErr := m.ListSteps(id.SandboxID)
	_, genErr := m.Generation(id.SandboxID)
	_, rewindErr := m.Rewind(t.Context(), RewindRequest{Identity: id, Step: "a"})
	for _, err := range []error{listErr, genErr, rewindErr} {
		if !errors.Is(err, ErrSandboxNotFound) {
			t.Errorf("purged sandbox: %v", err)
		}
	}
	if err := m.PurgeSandbox(t.Context(), id.SandboxID); err != nil || !slices.Equal(deleted, []string{"box/a", "box/b", "box/c"}) {
		t.Fatalf("purge deletes %v, error %v", deleted, err)
	}
	id.AccessToken = "new-owner"
	if step := rewindTestCapture(t, m, id, "a"); step.Sequence != 1 {
		t.Fatalf("reused sandbox retained prior steps: %+v", step)
	}
}

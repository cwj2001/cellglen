//go:build linux

package nodeagent

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

const (
	MaxForkCount        = 64
	forkDestroyTimeout  = 30 * time.Second
	maxRolloutClockUnix = math.MaxInt64 / int64(time.Second)
)

var (
	ErrInvalidForkCount    = errors.New("invalid fork count")
	ErrInvalidRolloutClock = errors.New("fixedClockUnix outside supported range")
	ErrForkRolledBack      = errors.New("fork rolled back")
)

// DeterministicRolloutSpec provides a workload seed and an optional guest
// startup wall clock. It does not replace the guest's kernel entropy.
type DeterministicRolloutSpec struct {
	Seed           uint64 `json:"seed"`
	FixedClockUnix int64  `json:"fixedClockUnix"`
}

// Valid reports whether the optional clock fits the guest's nanosecond clock.
func (d *DeterministicRolloutSpec) Valid() bool {
	return d == nil || d.FixedClockUnix >= 0 && d.FixedClockUnix <= maxRolloutClockUnix
}

type ForkFromStepRequest struct {
	SourceSandboxID string
	StepName        string
	Count           int // 1..MaxForkCount.
	Concurrency     int // Defaults to 8, capped at Count.
	RollbackOnError bool
	Deterministic   *DeterministicRolloutSpec
}

// ForkBackend may be called concurrently for independent branches.
type ForkBackend interface {
	// SpawnFromStep boots an independent sandbox from the read-only step artifact.
	SpawnFromStep(ctx context.Context, spec ForkSpawnSpec) (SandboxIdentity, error)
	DestroyFork(ctx context.Context, id SandboxIdentity) error
}

type ForkSpawnSpec struct {
	Source        SandboxIdentity
	Step          string
	Artifact      StepArtifact // Shared read-only FCSDC1 artifact, private metadata.
	Cache         *worker.SharedChunkCache
	Branch        int
	SandboxID     string
	AccessToken   string `json:"-"`
	Deterministic *DeterministicRolloutSpec
}

type ForkBranchResult struct {
	Branch     int
	Identity   SandboxIdentity // Zero on spawn failure.
	Err        error
	RolledBack bool // Created and successfully destroyed by rollback.
}

type ForkFromStepResult struct {
	SourceSandboxID string
	Step            string
	Artifact        StepArtifact
	Branches        []ForkBranchResult // Indexed by branch, not completion order.
	Created         int                // Live branches, including any that failed to roll back.
	Failed          int                // Failed or skipped spawns.
}

type StepForker struct {
	steps   *RewindManager
	backend ForkBackend
	cache   *worker.SharedChunkCache
}

func NewStepForker(steps *RewindManager, backend ForkBackend, cache *worker.SharedChunkCache) (*StepForker, error) {
	if steps == nil || backend == nil {
		return nil, ErrRewindBackendUnavailable
	}
	return &StepForker{steps: steps, backend: backend, cache: cache}, nil
}

func (spec ForkSpawnSpec) forBranch(i int) (ForkSpawnSpec, error) {
	spec.Branch = i
	if tag, ok := core.ExecutionIDTag(spec.Source.SandboxID); ok {
		id, err := core.NewExecutionID(tag, false)
		if err != nil {
			return ForkSpawnSpec{}, err
		}
		spec.SandboxID = id
	} else {
		spec.SandboxID = "fork-" + rand.Text()
	}
	spec.AccessToken = randomID()
	spec.Artifact = spec.Artifact.rewindClone()
	if spec.Deterministic != nil {
		d := *spec.Deterministic
		d.Seed += uint64(i)
		spec.Deterministic = &d
	}
	return spec, nil
}

// ForkFromStep pins the checkpoint through all spawns and cleanup. Capture,
// rewind and purge of the source return ErrRewindInProgress while pinned.
func (f *StepForker) ForkFromStep(ctx context.Context, req ForkFromStepRequest) (ForkFromStepResult, error) {
	if !ValidRewindStepName(req.StepName) {
		return ForkFromStepResult{}, ErrInvalidStepName
	}
	if req.Count < 1 || req.Count > MaxForkCount {
		return ForkFromStepResult{}, ErrInvalidForkCount
	}
	if !req.Deterministic.Valid() {
		return ForkFromStepResult{}, ErrInvalidRolloutClock
	}
	s, err := f.steps.rewindBegin(req.SourceSandboxID)
	if err != nil {
		return ForkFromStepResult{}, err
	}
	defer f.steps.rewindEnd(req.SourceSandboxID)
	if s == nil {
		return ForkFromStepResult{}, ErrSandboxNotFound
	}
	artifact, err := f.steps.restoreArtifact(s, req.StepName)
	if err != nil {
		return ForkFromStepResult{}, err
	}
	result := ForkFromStepResult{
		SourceSandboxID: req.SourceSandboxID, Step: req.StepName,
		Artifact: artifact,
		Branches: make([]ForkBranchResult, req.Count),
	}
	base := ForkSpawnSpec{
		Source: s.identity, Step: result.Step, Artifact: result.Artifact,
		Cache: f.cache, Deterministic: req.Deterministic,
	}

	var cancel context.CancelFunc
	if req.RollbackOnError {
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
	}
	var mu sync.Mutex
	var rollback []error
	fail := func(b *ForkBranchResult, err error) {
		b.Err = err
		if !req.RollbackOnError {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if rollback == nil {
			rollback = []error{ErrForkRolledBack, err}
			cancel()
		}
	}
	destroy := func(id SandboxIdentity) error {
		err := f.destroyFork(ctx, id)
		if err != nil && req.RollbackOnError {
			mu.Lock()
			rollback = append(rollback, err)
			mu.Unlock()
		}
		return err
	}

	if req.Concurrency <= 0 {
		req.Concurrency = 8
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(req.Concurrency, req.Count) {
		wg.Go(func() {
			for i := range jobs {
				b := &result.Branches[i]
				b.Branch = i
				if err := ctx.Err(); err != nil {
					fail(b, err)
					continue
				}
				spec, err := base.forBranch(i)
				if err != nil {
					fail(b, err)
					continue
				}
				id, err := f.backend.SpawnFromStep(ctx, spec)
				switch {
				case err != nil:
					fail(b, err)
				case id.SandboxID != spec.SandboxID:
					fail(b, ErrRewindIdentityMismatch)
					if err := destroy(id); err != nil {
						b.Err = errors.Join(b.Err, err)
					}
				default:
					b.Identity = id
				}
			}
		})
	}
	for i := range result.Branches {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	for i := range result.Branches {
		b := &result.Branches[i]
		if b.Err != nil {
			result.Failed++
			continue
		}
		if rollback != nil {
			b.Err = destroy(b.Identity)
			b.RolledBack = b.Err == nil
		}
		if !b.RolledBack {
			result.Created++
		}
	}
	return result, errors.Join(rollback...)
}

func (f *StepForker) destroyFork(ctx context.Context, id SandboxIdentity) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), forkDestroyTimeout)
	defer cancel()
	if err := f.backend.DestroyFork(ctx, id); err != nil {
		return fmt.Errorf("destroy fork %q: %w", id.SandboxID, err)
	}
	return nil
}

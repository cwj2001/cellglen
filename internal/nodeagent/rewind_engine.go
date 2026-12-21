package nodeagent

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sync"
	"time"
)

var (
	ErrStepExists               = errors.New("step already exists")
	ErrStepNotFound             = errors.New("step not found")
	ErrInvalidStepName          = errors.New("invalid step name")
	ErrRewindInProgress         = errors.New("sandbox step mutation in progress")
	ErrSandboxNotFound          = errors.New("sandbox has no steps")
	ErrInvalidSandboxID         = errors.New("invalid sandbox ID")
	ErrRewindIdentityMismatch   = errors.New("sandbox identity mismatch")
	ErrRewindBackendUnavailable = errors.New("rewind backend unavailable")
	errRewindNetworkMismatch    = fmt.Errorf("%w: step network policy mismatch", ErrRewindIdentityMismatch)
)

var rewindStepName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

func ValidRewindStepName(name string) bool { return rewindStepName.MatchString(name) }

// ValidRewindSandboxID uses the node agent's bounded sandbox identifier grammar.
func ValidRewindSandboxID(id string) bool { return identifier.MatchString(id) }

type SandboxIdentity struct {
	SandboxID     string
	AccessToken   string `json:"-"`
	EnvdPort      int
	TemplateID    string
	LeaseDeadline time.Time
}

func (id SandboxIdentity) Equal(other SandboxIdentity) bool {
	return id.rewindSameSandbox(other) && id.LeaseDeadline.Equal(other.LeaseDeadline)
}

func (id SandboxIdentity) rewindSameSandbox(other SandboxIdentity) bool {
	return id.SandboxID == other.SandboxID && id.AccessToken == other.AccessToken &&
		id.EnvdPort == other.EnvdPort && id.TemplateID == other.TemplateID
}

// StepArtifact is opaque to the manager. A backend can reference an FCSDC1
// chunk-indexed diff and the state needed for a same-ID Firecracker restore.
// Ref is public; it must not contain credentials. Each capture must remain
// independently deletable, even when it replaces a step of the same name.
type StepArtifact struct {
	Ref       string
	Digest    string
	SizeBytes int64
	Meta      map[string]string
}

func (a StepArtifact) rewindClone() StepArtifact {
	a.Meta = maps.Clone(a.Meta)
	return a
}

// RewindBackend may be called concurrently for different sandboxes.
type RewindBackend interface {
	CaptureStep(ctx context.Context, id SandboxIdentity, step string) (StepArtifact, error)
	RestoreInPlace(ctx context.Context, id SandboxIdentity, artifact StepArtifact) (SandboxIdentity, error)
	DeleteStep(ctx context.Context, sandboxID string, artifact StepArtifact) error
	VerifySandboxState(ctx context.Context, id SandboxIdentity) error
}

type RewindConfig struct {
	MaxStepsPerSandbox int              // Defaults to 8.
	Clock              func() time.Time // Defaults to time.Now.
	DeleteTimeout      time.Duration    // Per artifact; defaults to 30 seconds.
}

type CaptureStepRequest struct {
	Identity  SandboxIdentity
	Step      string
	Overwrite bool
}

type StepCheckpoint struct {
	Name      string
	SandboxID string
	CreatedAt time.Time
	Artifact  StepArtifact
	Active    bool // Most recently captured or successfully restored step.
	Sequence  uint64

	// Only the capture result reports eviction and post-commit cleanup failures.
	EvictedSteps  []string
	CleanupErrors int
}

type RewindRequest struct {
	Identity SandboxIdentity
	Step     string
}

type RewindResult struct {
	Identity           SandboxIdentity
	Step               string
	Generation         uint64
	RestoredAt         time.Time
	PreviousGeneration uint64
	IdentityPreserved  bool
}

type rewindSandbox struct {
	identity   SandboxIdentity
	steps      []StepCheckpoint // Oldest first; Active is derived when listing.
	active     string
	sequence   uint64
	generation uint64
}

// RewindManager keeps committed steps in memory. The first capture pins all
// identity fields except the lease, which is refreshed from each successful
// request. A restore must preserve even the supplied lease exactly.
type RewindManager struct {
	backend RewindBackend
	cfg     RewindConfig

	mu        sync.Mutex
	sandboxes map[string]*rewindSandbox
	busy      map[string]bool // Also covers first capture and cleanup after removal.
}

func NewRewindManager(backend RewindBackend, cfg RewindConfig) (*RewindManager, error) {
	if backend == nil {
		return nil, ErrRewindBackendUnavailable
	}
	if cfg.MaxStepsPerSandbox <= 0 {
		cfg.MaxStepsPerSandbox = 8
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.DeleteTimeout <= 0 {
		cfg.DeleteTimeout = 30 * time.Second
	}
	return &RewindManager{
		backend:   backend,
		cfg:       cfg,
		sandboxes: make(map[string]*rewindSandbox),
		busy:      make(map[string]bool),
	}, nil
}

// The sole writer can read its sandbox without mu. Publishing changes still
// requires mu so readers always see a complete commit, never a pending one.
func (m *RewindManager) rewindBegin(id string) (*rewindSandbox, error) {
	if !ValidRewindSandboxID(id) {
		return nil, ErrInvalidSandboxID
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.busy[id] {
		return nil, ErrRewindInProgress
	}
	m.busy[id] = true
	return m.sandboxes[id], nil
}

func (m *RewindManager) rewindEnd(id string) {
	m.mu.Lock()
	delete(m.busy, id)
	m.mu.Unlock()
}

func (s *rewindSandbox) rewindIndex(name string) int {
	return slices.IndexFunc(s.steps, func(step StepCheckpoint) bool { return step.Name == name })
}

func (m *RewindManager) CaptureStep(ctx context.Context, req CaptureStepRequest) (StepCheckpoint, error) {
	if !ValidRewindStepName(req.Step) {
		return StepCheckpoint{}, ErrInvalidStepName
	}
	id := req.Identity.SandboxID
	s, err := m.rewindBegin(id)
	if err != nil {
		return StepCheckpoint{}, err
	}
	defer m.rewindEnd(id)
	if s == nil {
		s = &rewindSandbox{}
	} else if !s.identity.rewindSameSandbox(req.Identity) {
		return StepCheckpoint{}, ErrRewindIdentityMismatch
	}
	drop := s.rewindIndex(req.Step)
	if drop >= 0 && !req.Overwrite {
		return StepCheckpoint{}, ErrStepExists
	}
	if err := m.backend.VerifySandboxState(ctx, req.Identity); err != nil {
		return StepCheckpoint{}, fmt.Errorf("verify before capture: %w", err)
	}
	artifact, err := m.backend.CaptureStep(ctx, req.Identity, req.Step)
	if err != nil {
		return StepCheckpoint{}, fmt.Errorf("capture step %q: %w", req.Step, err)
	}

	// Overwrite already frees one slot. Otherwise protect the prior active
	// step when possible; with one slot the new active step supersedes it.
	if drop < 0 && len(s.steps) == m.cfg.MaxStepsPerSandbox {
		drop = 0
		if len(s.steps) > 1 && s.steps[0].Name == s.active {
			drop = 1
		}
	}
	checkpoint := StepCheckpoint{
		Name: req.Step, SandboxID: id, CreatedAt: m.cfg.Clock(),
		Artifact: artifact.rewindClone(), Sequence: s.sequence + 1,
	}
	var removed StepCheckpoint
	m.mu.Lock()
	if drop >= 0 {
		removed = s.steps[drop]
		s.steps = slices.Delete(s.steps, drop, drop+1)
	}
	s.steps = append(s.steps, checkpoint)
	s.identity = req.Identity
	s.active = req.Step
	s.sequence = checkpoint.Sequence
	m.sandboxes[id] = s
	m.mu.Unlock()

	checkpoint.Active = true
	checkpoint.Artifact = checkpoint.Artifact.rewindClone()
	if drop >= 0 {
		if removed.Name != req.Step {
			checkpoint.EvictedSteps = []string{removed.Name}
		}
		if err := m.rewindDelete(ctx, removed); err != nil {
			checkpoint.CleanupErrors++
		}
	}
	return checkpoint, nil
}

// Rewind is non-destructive: even steps captured after the target stay
// available. Only a verified, identity-preserving restore advances generation.
func (m *RewindManager) Rewind(ctx context.Context, req RewindRequest) (RewindResult, error) {
	if !ValidRewindStepName(req.Step) {
		return RewindResult{}, ErrInvalidStepName
	}
	id := req.Identity.SandboxID
	s, err := m.rewindBegin(id)
	if err != nil {
		return RewindResult{}, err
	}
	defer m.rewindEnd(id)
	if s == nil {
		return RewindResult{}, ErrSandboxNotFound
	}
	if !s.identity.rewindSameSandbox(req.Identity) {
		return RewindResult{}, ErrRewindIdentityMismatch
	}
	index := s.rewindIndex(req.Step)
	if index < 0 {
		return RewindResult{}, ErrStepNotFound
	}
	artifact := s.steps[index].Artifact.rewindClone()
	restored, err := m.backend.RestoreInPlace(ctx, req.Identity, artifact)
	if err != nil {
		return RewindResult{}, fmt.Errorf("restore step %q: %w", req.Step, err)
	}
	if !restored.Equal(req.Identity) {
		return RewindResult{}, ErrRewindIdentityMismatch
	}
	if err := m.backend.VerifySandboxState(ctx, req.Identity); err != nil {
		return RewindResult{}, fmt.Errorf("verify after restore: %w", err)
	}
	result := RewindResult{
		Identity: req.Identity, Step: req.Step, RestoredAt: m.cfg.Clock(),
		PreviousGeneration: s.generation, Generation: s.generation + 1, IdentityPreserved: true,
	}
	m.mu.Lock()
	s.identity = req.Identity
	s.generation = result.Generation
	s.active = req.Step
	m.mu.Unlock()
	return result, nil
}

func (m *RewindManager) ListSteps(sandboxID string) ([]StepCheckpoint, error) {
	steps, _, err := m.ListStepsWithGeneration(sandboxID)
	return steps, err
}

// ListStepsWithGeneration returns an oldest-first snapshot and its generation
// from the same commit, even if a rewind completes while encoding the response.
func (m *RewindManager) ListStepsWithGeneration(sandboxID string) ([]StepCheckpoint, uint64, error) {
	if !ValidRewindSandboxID(sandboxID) {
		return nil, 0, ErrInvalidSandboxID
	}
	m.mu.Lock()
	s := m.sandboxes[sandboxID]
	if s == nil {
		m.mu.Unlock()
		return nil, 0, ErrSandboxNotFound
	}
	steps := slices.Clone(s.steps)
	active, generation := s.active, s.generation
	m.mu.Unlock()
	for i := range steps {
		steps[i].Active = steps[i].Name == active
		steps[i].Artifact = steps[i].Artifact.rewindClone()
	}
	return steps, generation, nil
}

func (m *RewindManager) Generation(sandboxID string) (uint64, error) {
	if !ValidRewindSandboxID(sandboxID) {
		return 0, ErrInvalidSandboxID
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sandboxes[sandboxID]
	if s == nil {
		return 0, ErrSandboxNotFound
	}
	return s.generation, nil
}

// PurgeSandbox forgets the sandbox before cleanup. Failed deletes do not
// resurrect steps, and the same ID stays busy until all deletes finish.
func (m *RewindManager) PurgeSandbox(ctx context.Context, sandboxID string) error {
	s, err := m.rewindBegin(sandboxID)
	if err != nil {
		return err
	}
	defer m.rewindEnd(sandboxID)
	if s == nil {
		return nil
	}
	m.mu.Lock()
	delete(m.sandboxes, sandboxID)
	m.mu.Unlock()
	var failures []error
	for _, step := range s.steps {
		if err := m.rewindDelete(ctx, step); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func (m *RewindManager) rewindDelete(ctx context.Context, step StepCheckpoint) error {
	// A disconnected caller cannot undo a commit or cancel its cleanup.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), m.cfg.DeleteTimeout)
	defer cancel()
	if err := m.backend.DeleteStep(ctx, step.SandboxID, step.Artifact.rewindClone()); err != nil {
		return fmt.Errorf("delete step %q: %w", step.Name, err)
	}
	return nil
}

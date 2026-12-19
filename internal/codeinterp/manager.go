package codeinterp

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const startTimeout = 10 * time.Second

type ManagerConfig struct {
	Backend        Backend
	MaxOutputBytes int
	HardKillGrace  time.Duration
	ReapInterval   time.Duration
}

type Manager struct {
	cfg        ManagerConfig
	mu         sync.Mutex
	sandboxes  map[string]*sandboxKernels
	closed     bool
	stop, done chan struct{}
	live       sync.WaitGroup
}

type sandboxKernels struct {
	session   SandboxSession
	contexts  map[string]*kernel
	defaultID string
	starting  *kernel
}

type kernel struct {
	info        ContextInfo
	cancelStart context.CancelFunc
	ready       chan struct{} // publishes process even if the handshake failed
	process     KernelProcess
	gate        chan struct{} // a cancellable mutex guarding the command stream and count
	count       int
	stopped     chan struct{}
	stopOnce    sync.Once
	stopErr     error
}

func NewManager(cfg ManagerConfig) *Manager {
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = DefaultMaxOutputBytes
	}
	if cfg.HardKillGrace <= 0 {
		cfg.HardKillGrace = 500 * time.Millisecond
	}
	if cfg.ReapInterval <= 0 {
		cfg.ReapInterval = time.Second
	}
	m := &Manager{cfg: cfg, sandboxes: make(map[string]*sandboxKernels), stop: make(chan struct{}), done: make(chan struct{})}
	go m.reap()
	return m
}

func (m *Manager) reap() {
	defer close(m.done)
	tick := time.NewTicker(m.cfg.ReapInterval)
	defer tick.Stop()
	for {
		select {
		case <-m.stop:
			return
		case now := <-tick.C:
			var stale []*kernel
			m.mu.Lock()
			for id := range m.sandboxes {
				stale = m.pruneLocked(id, nil, now, stale)
			}
			m.mu.Unlock()
			m.stopAll(stale)
		}
	}
}

func (m *Manager) detachLocked(id string, stale []*kernel) []*kernel {
	if s := m.sandboxes[id]; s != nil {
		delete(m.sandboxes, id)
		for _, k := range s.contexts {
			stale = append(stale, k)
		}
	}
	return stale
}

func (m *Manager) removeLocked(id string, k *kernel) {
	s := m.sandboxes[id]
	if s == nil || s.contexts[k.info.ID] != k {
		return
	}
	delete(s.contexts, k.info.ID)
	if s.defaultID == k.info.ID {
		s.defaultID = ""
	}
	if len(s.contexts) == 0 {
		delete(m.sandboxes, id)
	}
}

// Only map operations happen under mu. In particular, neither a guest round
// trip nor waiting for another kernel can block work in an unrelated sandbox.
func (m *Manager) pruneLocked(id string, session *SandboxSession, now time.Time, stale []*kernel) []*kernel {
	s := m.sandboxes[id]
	if s == nil {
		return stale
	}
	if session != nil {
		if session.AccessToken != s.session.AccessToken || session.Owner != s.session.Owner {
			return m.detachLocked(id, stale)
		}
		s.session.ExpiresAt = session.ExpiresAt
	}
	if !s.session.ExpiresAt.IsZero() && now.After(s.session.ExpiresAt) {
		return m.detachLocked(id, stale)
	}
	for _, k := range s.contexts {
		if proc, ok := k.process.(interface{ Done() <-chan struct{} }); ok {
			select {
			case <-proc.Done():
				m.removeLocked(id, k)
				stale = append(stale, k)
			default:
			}
		}
	}
	return stale
}

// RefreshSandbox fences list and delete requests on the latest authenticated
// instance, even when the client never submits another execution.
func (m *Manager) RefreshSandbox(session SandboxSession) {
	m.mu.Lock()
	stale := m.pruneLocked(session.ID, &session, time.Now(), nil)
	m.mu.Unlock()
	m.stopAll(stale)
}

func (m *Manager) stopKernel(k *kernel) error {
	k.stopOnce.Do(func() {
		defer m.live.Done()
		close(k.stopped)
		k.cancelStart()
		<-k.ready
		if k.process != nil {
			ctx, cancel := context.WithTimeout(context.Background(), killTimeout)
			defer cancel()
			k.stopErr = errors.Join(k.process.Kill(ctx), k.process.Close())
		}
	})
	return k.stopErr
}

func (m *Manager) stopAll(kernels []*kernel) error {
	var err error
	for _, k := range kernels {
		if e := m.stopKernel(k); e != nil {
			err = errors.Join(err, e)
		}
	}
	return err
}

func (m *Manager) CreateContext(ctx context.Context, session SandboxSession, req CreateContextRequest) (ContextInfo, error) {
	if err := req.validate(); err != nil {
		return ContextInfo{}, err
	}
	k, err := m.get(ctx, session, "", req, true)
	if err != nil {
		return ContextInfo{}, err
	}
	return k.info, nil
}

// Serialize starts within a sandbox. This both singleflights the default and
// prevents another upload from truncating a script during Python startup.
func (m *Manager) get(ctx context.Context, session SandboxSession, id string, req CreateContextRequest, create bool) (*kernel, error) {
	var waitingOn *sandboxKernels
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		m.mu.Lock()
		// Never let a waiter on a retired instance invalidate its replacement.
		if waitingOn != nil && m.sandboxes[session.ID] != waitingOn {
			m.mu.Unlock()
			return nil, ErrKernelUnavailable
		}
		now := time.Now()
		if stale := m.pruneLocked(session.ID, &session, now, nil); len(stale) != 0 {
			m.mu.Unlock()
			m.stopAll(stale)
			continue
		}
		if m.closed || m.cfg.Backend == nil || (!session.ExpiresAt.IsZero() && now.After(session.ExpiresAt)) {
			m.mu.Unlock()
			return nil, ErrKernelUnavailable
		}
		s := m.sandboxes[session.ID]
		if !create && s != nil {
			key := id
			if key == "" {
				key = s.defaultID
			}
			if k := s.contexts[key]; k != nil && k != s.starting {
				m.mu.Unlock()
				return k, nil
			}
		}
		if id != "" {
			m.mu.Unlock()
			return nil, ErrContextNotFound
		}
		if s == nil {
			s = &sandboxKernels{session: session, contexts: make(map[string]*kernel)}
			m.sandboxes[session.ID] = s
		}
		if pending := s.starting; pending != nil {
			m.mu.Unlock()
			select {
			case <-pending.ready:
				waitingOn = s
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if len(s.contexts) >= MaxContextsPerSandbox {
			m.mu.Unlock()
			return nil, ErrTooManyContexts
		}
		startCtx, cancel := context.WithTimeout(ctx, startTimeout)
		k := &kernel{
			info:        ContextInfo{ID: rand.Text(), Language: req.Language, Cwd: req.Cwd, CreatedAt: now.UTC()},
			cancelStart: cancel, ready: make(chan struct{}), gate: make(chan struct{}, 1), stopped: make(chan struct{}),
		}
		s.starting = k
		s.contexts[k.info.ID] = k
		m.live.Add(1)
		m.mu.Unlock()

		proc, err := m.cfg.Backend.Start(startCtx, StartSpec{Sandbox: session, Language: req.Language, Cwd: req.Cwd})
		if err == nil {
			line, readErr := proc.ReadLine(startCtx)
			var ready struct {
				Type string `json:"type"`
			}
			if readErr != nil || json.Unmarshal(line, &ready) != nil || ready.Type != "ready" {
				err = ErrKernelUnavailable
			}
		}
		m.mu.Lock()
		k.process = proc
		s.starting = nil
		if err != nil || startCtx.Err() != nil || m.sandboxes[session.ID] != s {
			m.removeLocked(session.ID, k)
			err = ErrKernelUnavailable
		} else if !create {
			s.defaultID = k.info.ID
		}
		close(k.ready)
		m.mu.Unlock()
		cancel()
		if err != nil {
			m.stopKernel(k)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		return k, nil
	}
}

func (m *Manager) ListContexts(sandboxID string) []ContextInfo {
	m.mu.Lock()
	stale := m.pruneLocked(sandboxID, nil, time.Now(), nil)
	out := []ContextInfo{}
	if s := m.sandboxes[sandboxID]; s != nil {
		for _, k := range s.contexts {
			if k != s.starting {
				out = append(out, k.info)
			}
		}
	}
	m.mu.Unlock()
	m.stopAll(stale)
	slices.SortFunc(out, func(a, b ContextInfo) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

func (m *Manager) DeleteContext(ctx context.Context, sandboxID, contextID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	s := m.sandboxes[sandboxID]
	if s == nil || s.contexts[contextID] == nil || s.contexts[contextID] == s.starting {
		m.mu.Unlock()
		return ErrContextNotFound
	}
	k := s.contexts[contextID]
	m.removeLocked(sandboxID, k)
	m.mu.Unlock()
	if m.stopKernel(k) != nil {
		return ErrKernelUnavailable
	}
	return nil
}

func (m *Manager) Execute(ctx context.Context, session SandboxSession, req ExecuteRequest) (ExecuteResponse, error) {
	if err := req.validate(); err != nil {
		return ExecuteResponse{}, err
	}
	k, err := m.get(ctx, session, req.ContextID, CreateContextRequest{Language: req.Language}, false)
	if err != nil {
		return ExecuteResponse{}, err
	}
	select {
	case <-ctx.Done():
		return ExecuteResponse{}, ctx.Err()
	case <-k.stopped:
		return ExecuteResponse{}, ErrContextNotFound
	case k.gate <- struct{}{}:
		defer func() { <-k.gate }()
	}
	if err := ctx.Err(); err != nil {
		return ExecuteResponse{}, err
	}
	select {
	case <-k.stopped:
		return ExecuteResponse{}, ErrContextNotFound
	default:
	}
	k.count++
	id := strconv.Itoa(k.count)
	cmd, err := json.Marshal(map[string]any{"op": "exec", "id": id, "code": req.Code,
		"timeoutMs": req.TimeoutMs, "envVars": req.EnvVars, "maxOutputBytes": m.cfg.MaxOutputBytes})
	if err != nil {
		return ExecuteResponse{}, ErrInvalidRequest
	}
	deadline, cancel := context.WithTimeout(ctx, time.Duration(req.TimeoutMs)*time.Millisecond+m.cfg.HardKillGrace)
	defer cancel()
	var line []byte
	if err = k.process.SendLine(deadline, cmd); err == nil {
		line, err = k.process.ReadLine(deadline)
	}
	var frame struct {
		Type string `json:"type"`
		ID   string `json:"id"`
		ExecuteResponse
	}
	if err == nil && deadline.Err() == nil && json.Unmarshal(line, &frame) == nil && frame.Type == "result" && frame.ID == id {
		return k.response(frame.ExecuteResponse), nil
	}
	// No subsequent caller may consume a late response to this command.
	timeout := deadline.Err() == context.DeadlineExceeded
	m.mu.Lock()
	m.removeLocked(session.ID, k)
	m.mu.Unlock()
	m.stopKernel(k)
	if ctx.Err() != nil {
		return ExecuteResponse{}, ctx.Err()
	}
	if timeout {
		return k.response(ExecuteResponse{Error: &ExecutionError{Name: "TimeoutError", Value: fmt.Sprintf("execution timed out after %dms", req.TimeoutMs)}}), nil
	}
	return ExecuteResponse{}, ErrKernelUnavailable
}

func (k *kernel) response(res ExecuteResponse) ExecuteResponse {
	res.ContextID, res.ExecutionCount = k.info.ID, k.count
	if res.Results == nil {
		res.Results = []Result{}
	}
	if res.Logs.Stdout == nil {
		res.Logs.Stdout = []string{}
	}
	if res.Logs.Stderr == nil {
		res.Logs.Stderr = []string{}
	}
	return res
}

func (m *Manager) CleanupSandbox(id string) {
	m.mu.Lock()
	stale := m.detachLocked(id, nil)
	m.mu.Unlock()
	m.stopAll(stale)
}

func (m *Manager) Close() error {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.stop)
	}
	var stale []*kernel
	for id := range m.sandboxes {
		stale = m.detachLocked(id, stale)
	}
	m.mu.Unlock()
	err := m.stopAll(stale)
	<-m.done
	m.live.Wait()
	return err
}

// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"container/list"
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
)

const DefaultPTYRingBufferSize = 256 * 1024

var (
	ErrPTYSessionNotFound = errors.New("PTY session not found")
	ErrPTYSessionExists   = errors.New("PTY session already exists")
	ErrPTYSessionLimit    = errors.New("too many active PTY sessions")
	ErrPTYAlreadyAttached = errors.New("PTY session already attached")
	ErrPTYDetached        = errors.New("PTY attachment detached")
	ErrPTYSessionClosed   = errors.New("PTY session closed")
	ErrPTYStoreClosed     = errors.New("PTY session store closed")
)

// Stream offset i always lives at i % len(buf), until overwritten.
type ptyRingBuffer struct {
	buf          []byte
	totalWritten uint64
}

func (r *ptyRingBuffer) EarliestOffset() uint64 {
	return r.totalWritten - min(r.totalWritten, uint64(len(r.buf)))
}

func (r *ptyRingBuffer) write(p []byte) {
	r.totalWritten += uint64(len(p))
	if len(p) > len(r.buf) {
		p = p[len(p)-len(r.buf):]
	}
	start := (r.totalWritten - uint64(len(p))) % uint64(len(r.buf))
	n := copy(r.buf[start:], p)
	copy(r.buf, p[n:])
}

// offset must be in [EarliestOffset(), totalWritten].
func (r *ptyRingBuffer) read(p []byte, offset uint64) int {
	p = p[:min(len(p), int(r.totalWritten-offset))]
	start := offset % uint64(len(r.buf))
	n := copy(p, r.buf[start:])
	return n + copy(p[n:], r.buf)
}

type PTYSessionStoreConfig struct {
	MaxSessions     int // Running and starting processes; default 32.
	MaxExitedReplay int // Retained output, in exit order; default 64.
	RingBufferSize  int
	IdleTimeout     time.Duration
	SweepInterval   time.Duration
	Now             func() time.Time
}

type PTYSessionOptions struct {
	PTY     io.ReadWriteCloser
	Resize  func(cols, rows uint32) error
	OnClose func() error
}

type PTYSessionOption func(*PTYSessionOptions)

func WithPTYResize(resize func(cols, rows uint32) error) PTYSessionOption {
	return func(o *PTYSessionOptions) { o.Resize = resize }
}

func WithPTYOnClose(onClose func() error) PTYSessionOption {
	return func(o *PTYSessionOptions) { o.OnClose = onClose }
}

type PTYSessionStore struct {
	cfg       PTYSessionStoreConfig
	mu        sync.Mutex
	sessions  map[string]*PTYSession // nil after Close
	starting  map[string]bool        // reserved, not yet attachable
	exited    list.List              // *PTYSession, oldest exit first
	stop      chan struct{}
	wg        sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
}

func NewPTYSessionStore(cfg PTYSessionStoreConfig) *PTYSessionStore {
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 32
	}
	if cfg.MaxExitedReplay <= 0 {
		cfg.MaxExitedReplay = 64
	}
	if cfg.RingBufferSize <= 0 {
		cfg.RingBufferSize = DefaultPTYRingBufferSize
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	s := &PTYSessionStore{cfg: cfg, sessions: make(map[string]*PTYSession), starting: make(map[string]bool)}
	if cfg.IdleTimeout > 0 && cfg.SweepInterval > 0 {
		s.stop = make(chan struct{})
		s.wg.Go(func() {
			ticker := time.NewTicker(cfg.SweepInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					s.ExpireIdle(cfg.Now())
				case <-s.stop:
					return
				}
			}
		})
	}
	return s
}

// Reserve before opening the PTY or starting a child. A reservation is
// consumed by createReserved or released on any earlier failure.
func (s *PTYSessionStore) reserve(id string) error {
	if id == "" {
		return errors.New("shell ID is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions == nil {
		return ErrPTYStoreClosed
	}
	if s.starting[id] || s.sessions[id] != nil {
		return ErrPTYSessionExists
	}
	if len(s.starting)+len(s.sessions)-s.exited.Len() >= s.cfg.MaxSessions {
		return ErrPTYSessionLimit
	}
	s.starting[id] = true
	return nil
}

func (s *PTYSessionStore) release(id string) {
	s.mu.Lock()
	delete(s.starting, id)
	s.mu.Unlock()
}

// Create takes ownership of pty on success. Its Close must interrupt pending I/O.
func (s *PTYSessionStore) Create(shellID string, pty io.ReadWriteCloser, opts ...PTYSessionOption) (*PTYSession, error) {
	if pty == nil {
		return nil, errors.New("PTY is required")
	}
	if err := s.reserve(shellID); err != nil {
		return nil, err
	}
	return s.createReserved(shellID, pty, opts...)
}

func (s *PTYSessionStore) createReserved(shellID string, pty io.ReadWriteCloser, opts ...PTYSessionOption) (*PTYSession, error) {
	options := PTYSessionOptions{PTY: pty}
	for _, opt := range opts {
		opt(&options)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.starting, shellID)
	if s.sessions == nil {
		return nil, ErrPTYStoreClosed
	}
	p := &PTYSession{
		store: s, id: shellID, opts: options, now: s.cfg.Now, lastActiveAt: s.cfg.Now(),
		ring:    ptyRingBuffer{buf: make([]byte, s.cfg.RingBufferSize)},
		done:    make(chan struct{}),
		inputMu: newCtxLock(),
	}
	p.cond = sync.NewCond(&p.mu)
	s.sessions[shellID] = p
	s.wg.Go(p.pump)
	return p, nil
}

func (s *PTYSessionStore) Get(shellID string) (*PTYSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.sessions[shellID]
	return p, ok
}

func (s *PTYSessionStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

// Attach replaces any previous reader and resumes at the first unread byte.
func (s *PTYSessionStore) Attach(shellID string) (*PTYAttachment, error) {
	return s.attach(shellID, false, false)
}

func (s *PTYSessionStore) TryAttach(shellID string) (*PTYAttachment, error) {
	return s.attach(shellID, true, false)
}

func (s *PTYSessionStore) AttachFromScrollbackStart(shellID string) (*PTYAttachment, error) {
	return s.attach(shellID, false, true)
}

func (s *PTYSessionStore) attach(shellID string, exclusive, replay bool) (*PTYAttachment, error) {
	// Hold the store lock through the handoff so expiry cannot remove the session.
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions == nil {
		return nil, ErrPTYStoreClosed
	}
	p := s.sessions[shellID]
	if p == nil {
		return nil, ErrPTYSessionNotFound
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if exclusive && p.attached {
		return nil, ErrPTYAlreadyAttached
	}
	p.generation++
	p.attached = true
	p.cond.Broadcast()
	a := &PTYAttachment{session: p, generation: p.generation, cursor: p.consumedOffset}
	if replay {
		a.cursor = p.ring.EarliestOffset()
	} else {
		a.skipOverwritten()
	}
	return a, nil
}

// Lifecycle transitions take the store lock before the session lock. Never
// hold either while closing a descriptor, waiting for a pump or calling hooks.
func (s *PTYSessionStore) retireLocked(p *PTYSession) {
	delete(s.sessions, p.id)
	if p.replay != nil {
		s.exited.Remove(p.replay)
		p.replay = nil
	}
	p.state = ptyRetired
}

func (s *PTYSessionStore) ExpireIdle(now time.Time) int {
	if s.cfg.IdleTimeout <= 0 {
		return 0
	}
	var expired []*PTYSession
	s.mu.Lock()
	for _, p := range s.sessions {
		p.mu.Lock()
		if !p.attached && now.Sub(p.lastActiveAt) >= s.cfg.IdleTimeout {
			s.retireLocked(p)
			expired = append(expired, p)
		}
		p.mu.Unlock()
	}
	s.mu.Unlock()
	for _, p := range expired {
		_ = p.cleanup()
	}
	return len(expired)
}

func (s *PTYSessionStore) Remove(shellID string) error {
	s.mu.Lock()
	if s.sessions == nil {
		s.mu.Unlock()
		return ErrPTYStoreClosed
	}
	p := s.sessions[shellID]
	if p == nil {
		s.mu.Unlock()
		return ErrPTYSessionNotFound
	}
	p.mu.Lock()
	s.retireLocked(p)
	p.mu.Unlock()
	s.mu.Unlock()
	return p.cleanup()
}

func (s *PTYSessionStore) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		sessions := s.sessions
		s.sessions = nil
		s.starting = nil
		if s.stop != nil {
			close(s.stop)
		}
		s.mu.Unlock()
		for _, p := range sessions {
			if err := p.Close(); err != nil {
				s.closeErr = errors.Join(s.closeErr, err)
			}
		}
		// Includes pumps concurrently removed by Remove or ExpireIdle.
		s.wg.Wait()
	})
	return s.closeErr
}

type ptyState uint8

const (
	ptyRunning ptyState = iota
	ptyExitedReplay
	ptyRetired
)

type PTYSession struct {
	store *PTYSessionStore
	id    string
	opts  PTYSessionOptions
	now   func() time.Time
	done  chan struct{}

	mu             sync.Mutex
	cond           *sync.Cond
	ring           ptyRingBuffer
	consumedOffset uint64
	generation     uint64
	attached       bool
	lastActiveAt   time.Time
	readErr        error // pump stopped; retained output can still be attached and read
	state          ptyState
	replay         *list.Element // store.exited entry while in ptyExitedReplay

	inputMu    *ctxLock
	outputOnce sync.Once
	outputErr  error
	closeOnce  sync.Once
	closeErr   error
}

func (s *PTYSession) ID() string            { return s.id }
func (s *PTYSession) Done() <-chan struct{} { return s.done }

func (s *PTYSession) pump() {
	defer close(s.done)
	buf := make([]byte, 32*1024)
	for {
		n, err := s.opts.PTY.Read(buf)
		s.mu.Lock()
		if n > 0 {
			s.ring.write(buf[:n])
			s.lastActiveAt = s.now()
		}
		if err != nil {
			// Linux PTY masters report EIO when the last slave closes.
			if s.state != ptyRunning || errors.Is(err, syscall.EIO) || errors.Is(err, os.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
				err = io.EOF
			}
			s.readErr = err
		}
		s.cond.Broadcast()
		s.mu.Unlock()
		if err != nil {
			return
		}
	}
}

func (s *PTYSession) Attached() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attached
}

func (s *PTYSession) Scrollback() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	start := s.ring.EarliestOffset()
	buf := make([]byte, s.ring.totalWritten-start)
	s.ring.read(buf, start)
	return buf
}

// Check the generation after acquiring inputMu, without holding mu over PTY I/O.
func (s *PTYSession) beginInput(ctx context.Context, a *PTYAttachment) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if a != nil && !a.current() {
		return ErrPTYDetached
	}
	if s.state != ptyRunning || s.readErr != nil {
		return ErrPTYSessionClosed
	}
	s.lastActiveAt = s.now()
	return nil
}

func (s *PTYSession) Write(p []byte) (int, error) {
	return s.write(context.Background(), p, nil)
}

func (s *PTYSession) write(ctx context.Context, p []byte, a *PTYAttachment) (int, error) {
	if err := s.inputMu.Acquire(ctx); err != nil {
		return 0, err
	}
	defer s.inputMu.Release()
	if err := s.beginInput(ctx, a); err != nil {
		return 0, err
	}
	if ctx.Done() == nil {
		return s.opts.PTY.Write(p)
	}

	// processPTY wraps reads for broadcast but embeds only io.ReadWriteCloser.
	master := s.opts.PTY
	if wrapped, ok := master.(processPTY); ok {
		master = wrapped.ReadWriteCloser
	}
	d, ok := master.(interface{ SetWriteDeadline(time.Time) error })
	if !ok {
		return 0, os.ErrNoDeadline
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = d.SetWriteDeadline(time.Now())
		close(interrupted)
	})
	n, err := master.Write(p)
	if !stop() {
		// Join the callback before clearing the deadline and handing off input.
		<-interrupted
		_ = d.SetWriteDeadline(time.Time{})
		return n, ctx.Err()
	}
	return n, err
}

func (s *PTYSession) Resize(cols, rows uint32) error {
	return s.resize(context.Background(), cols, rows)
}

func (s *PTYSession) resize(ctx context.Context, cols, rows uint32) error {
	if err := s.inputMu.Acquire(ctx); err != nil {
		return err
	}
	defer s.inputMu.Release()
	if err := s.beginInput(ctx, nil); err != nil {
		return err
	}
	if s.opts.Resize == nil {
		return nil
	}
	return s.opts.Resize(cols, rows)
}

// FinishOutput releases the live slot at process exit without discarding
// scrollback. A descendant may still hold the slave, so EOF is not guaranteed.
func (p *PTYSession) FinishOutput() error {
	s := p.store
	var oldest *PTYSession
	s.mu.Lock()
	p.mu.Lock()
	if s.sessions[p.id] == p && p.state == ptyRunning {
		p.state = ptyExitedReplay
		p.lastActiveAt = p.now()
		p.replay = s.exited.PushBack(p)
		if s.exited.Len() > s.cfg.MaxExitedReplay {
			oldest = s.exited.Front().Value.(*PTYSession)
			oldest.mu.Lock()
			s.retireLocked(oldest)
			oldest.mu.Unlock()
		}
	}
	p.mu.Unlock()
	s.mu.Unlock()
	err := p.stopOutput()
	if oldest != nil {
		err = errors.Join(err, oldest.cleanup())
	}
	return err
}

func (p *PTYSession) stopOutput() error {
	p.outputOnce.Do(func() {
		// Interrupt both the pump and any writer holding inputMu before
		// joining the pump. Its final read remains available to attachments.
		p.outputErr = p.opts.PTY.Close()
		<-p.done
	})
	return p.outputErr
}

func (p *PTYSession) Close() error {
	s := p.store
	s.mu.Lock()
	p.mu.Lock()
	if p.state != ptyRetired {
		s.retireLocked(p)
	}
	p.mu.Unlock()
	s.mu.Unlock()
	return p.cleanup()
}

func (s *PTYSession) cleanup() error {
	s.closeOnce.Do(func() {
		s.closeErr = s.stopOutput()
		if s.opts.OnClose != nil {
			s.closeErr = errors.Join(s.closeErr, s.opts.OnClose())
		}
	})
	return s.closeErr
}

// PTYAttachment's cursor and generation are protected by the session mutex.
type PTYAttachment struct {
	session    *PTYSession
	generation uint64
	cursor     uint64
	dropped    uint64
}

func (a *PTYAttachment) current() bool {
	return a.session.attached && a.generation == a.session.generation
}

func (a *PTYAttachment) skipOverwritten() {
	if first := a.session.ring.EarliestOffset(); a.cursor < first {
		a.dropped += first - a.cursor
		a.cursor = first
	}
}

func (a *PTYAttachment) DroppedBytes() uint64 {
	a.session.mu.Lock()
	defer a.session.mu.Unlock()
	if a.current() {
		a.skipOverwritten()
	}
	return a.dropped
}

func (a *PTYAttachment) Read(p []byte) (int, error) {
	return a.ReadContext(context.Background(), p)
}

func (a *PTYAttachment) ReadContext(ctx context.Context, p []byte) (int, error) {
	s := a.session
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.cursor == s.ring.totalWritten && s.readErr == nil && ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() {
			s.mu.Lock()
			s.cond.Broadcast()
			s.mu.Unlock()
		})
		defer stop()
	}
	for {
		if !a.current() {
			return 0, ErrPTYDetached
		}
		if len(p) == 0 {
			return 0, nil
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if a.cursor < s.ring.totalWritten {
			a.skipOverwritten()
			n := s.ring.read(p, a.cursor)
			a.cursor += uint64(n)
			// Replaying history must not rewind the next ordinary reconnect.
			s.consumedOffset = max(s.consumedOffset, a.cursor)
			return n, nil
		}
		if s.readErr != nil {
			return 0, s.readErr
		}
		s.cond.Wait()
	}
}

func (a *PTYAttachment) Write(p []byte) (int, error) {
	return a.session.write(context.Background(), p, a)
}

func (a *PTYAttachment) Detach() {
	s := a.session
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.current() {
		s.attached = false
		s.lastActiveAt = s.now()
		s.cond.Broadcast()
	}
}

func (a *PTYAttachment) Close() error {
	a.Detach()
	return nil
}

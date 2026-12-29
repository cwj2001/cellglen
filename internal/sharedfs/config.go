// Package sharedfs serves explicit directory grants to Firecracker guests.
// The listener, not a value supplied over the wire, identifies the sandbox.
package sharedfs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

var ErrDisabled = errors.New("sharedfs disabled")

const (
	DefaultMaxBytes     = 1 << 30
	DefaultMaxInodes    = 10000
	DefaultMaxOpenFiles = 256
	MaxConnections      = 16
	maxExportInodes     = 1_000_000
)

type Config struct {
	Enabled bool           `json:"enabled"`
	Exports []ExportConfig `json:"exports"`
}

// Validate checks the operator configuration without opening any export.
func (c Config) Validate() error {
	for i, e := range c.Exports {
		if err := e.validate(); err != nil {
			return fmt.Errorf("sharedfs export %q: %w", e.Name, err)
		}
		for _, prev := range c.Exports[:i] {
			p, q := e.HostPath, prev.HostPath
			if e.Name == prev.Name || pathsOverlap(p, q) {
				return errors.New("duplicate or nested sharedfs export")
			}
		}
	}
	return nil
}

type ExportConfig struct {
	Name         string `json:"name"`
	HostPath     string `json:"hostPath"`
	ReadOnly     bool   `json:"readOnly"`
	MaxBytes     int64  `json:"maxBytes"`
	MaxInodes    int64  `json:"maxInodes"`
	MaxOpenFiles int    `json:"maxOpenFiles"`
	QuotaMode    string `json:"quotaMode,omitempty"` // "local" (default) or storage-enforced "external".
}

// DefaultExportConfig makes writes an explicit choice. A programmatic
// ExportConfig literal with ReadOnly: false requests a writable export.
func DefaultExportConfig(name, hostPath string) ExportConfig {
	return ExportConfig{Name: name, HostPath: hostPath, ReadOnly: true, MaxBytes: DefaultMaxBytes, MaxInodes: DefaultMaxInodes, MaxOpenFiles: DefaultMaxOpenFiles, QuotaMode: "local"}
}

func (c *ExportConfig) UnmarshalJSON(data []byte) error {
	type plain ExportConfig
	v := plain(DefaultExportConfig("", ""))
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		return err
	}
	*c = ExportConfig(v)
	return nil
}

func (c ExportConfig) validate() error {
	if !firecracker.ValidSharedDirName(c.Name) || !canonical(c.HostPath) {
		return errors.New("invalid sharedfs export name or host path")
	}
	switch c.QuotaMode {
	case "", "local", "external":
	default:
		return errors.New("invalid sharedfs quota mode")
	}
	if c.MaxBytes < 0 || c.MaxInodes < 0 || c.MaxInodes > maxExportInodes && c.QuotaMode != "external" || c.MaxOpenFiles < 0 {
		return errors.New("invalid sharedfs limit")
	}
	return nil
}

func (c ExportConfig) withDefaults() ExportConfig {
	if c.QuotaMode == "" {
		c.QuotaMode = "local"
	}
	if c.MaxBytes == 0 {
		c.MaxBytes = DefaultMaxBytes
	}
	if c.MaxInodes == 0 {
		c.MaxInodes = DefaultMaxInodes
	}
	if c.MaxOpenFiles == 0 {
		c.MaxOpenFiles = DefaultMaxOpenFiles
	}
	return c
}

func canonical(p string) bool {
	return filepath.IsAbs(p) && p != "/" && filepath.Clean(p) == p && !strings.ContainsAny(p, "\x00\\")
}

func pathsOverlap(p, q string) bool {
	return p == q || strings.HasPrefix(p, q+"/") || strings.HasPrefix(q, p+"/")
}

type export struct {
	cfg   ExportConfig
	root  int
	quota *QuotaTracker
	refs  int // Sandbox grants and temporary reload pins, guarded by Manager.mu.

	// Positional I/O is shared by streams but never runs under quota.mu.
	pread, pwrite func(int, []byte, int64) (int, error)
}

func (e *export) initQuota() {
	if e.quota == nil {
		e.quota = &QuotaTracker{maxBytes: e.cfg.MaxBytes, maxInodes: e.cfg.MaxInodes, external: e.cfg.QuotaMode == "external"}
	}
}

type grant struct {
	*export
	root      int // Borrowed export root or an owned, pinned subdirectory.
	depth     int
	prefix    string // Export-relative, with trailing slash; only for limit accounting under quota.mu.
	readOnly  bool
	sandboxID string // Trusted server identity, never parsed from a request.
}

// A Manager pins the operator's exports. All sandboxes granted the same
// export share its quota and namespace lock.
type Manager struct {
	reloadMu sync.Mutex // Always acquired before mu, never while holding mu.
	mu       sync.Mutex
	exports  map[string]*export       // nil when disabled
	pinned   map[ExportConfig]*export // current exports and retired ones with refs
	servers  map[string]*Server
	writeGen uint64 // Writable grant starts and finishes, guarded by mu.
	closed   bool
	once     sync.Once
	closeErr error
}

func NewManager(cfg Config) (*Manager, error) {
	m := &Manager{}
	if err := m.Reload(cfg); err != nil {
		return nil, err
	}
	return m, nil
}

// Reload replaces the host-local export policy for future sandbox grants.
// Existing grants keep their roots and policy, even across disable and
// reconnect. Identical effective configs reuse their pins and quotas. An
// overlapping replacement involving a writable export must wait for its
// conflicting grants to close, except that a new read-only view of the same
// tree can share the live writable export's accounting.
func (m *Manager) Reload(cfg Config) error {
	return m.reload(cfg, pinExport)
}

func (m *Manager) reload(cfg Config, prepare func(ExportConfig) (*export, error)) (err error) {
	m.reloadMu.Lock()
	defer m.reloadMu.Unlock()
	if err := cfg.Validate(); err != nil {
		return err
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return net.ErrClosed
	}
	if !cfg.Enabled {
		m.replaceExportsLocked(nil)
		m.mu.Unlock()
		return nil
	}
	startWriteGen := m.writeGen
	next := make(map[string]*export, len(cfg.Exports))
	var tempPinned []*export
	for _, c := range cfg.Exports {
		if e := m.pinned[c.withDefaults()]; e != nil {
			e.refs++
			tempPinned = append(tempPinned, e)
			next[c.Name] = e
		}
	}
	m.mu.Unlock()

	var staged []*export
	defer func() {
		if err != nil {
			for _, e := range staged {
				if closeErr := e.close(); closeErr != nil {
					err = errors.Join(err, closeErr)
				}
			}
		}
		if len(tempPinned) != 0 {
			m.mu.Lock()
			defer m.mu.Unlock()
			for _, e := range tempPinned {
				e.refs--
				if closeErr := m.closeUnusedLocked(e); closeErr != nil {
					m.closeErr = errors.Join(m.closeErr, closeErr)
				}
			}
		}
	}()

	needsStableScan := false
	for _, c := range cfg.Exports {
		if next[c.Name] != nil {
			continue
		}
		e, err := prepare(c.withDefaults())
		if err != nil {
			return fmt.Errorf("sharedfs export %q: %w", c.Name, err)
		}
		staged = append(staged, e)
		needsStableScan = needsStableScan || !e.cfg.ReadOnly && !e.quota.external
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return net.ErrClosed
	}
	if needsStableScan && m.writeGen != startWriteGen {
		return fmt.Errorf("sharedfs writable grants changed during reload: %w", syscall.EBUSY)
	}
	// Admission and teardown can change which old pins still have grants.
	// Host renames can make them overlap even with a reused pin.
	checkRetiringOverlaps := func(e *export) error {
		for _, other := range m.pinned {
			if other.refs != 0 && next[other.cfg.Name] != other {
				if err := e.checkOverlap(other, true); err != nil {
					return fmt.Errorf("sharedfs export %q: %w", e.cfg.Name, err)
				}
			}
		}
		return nil
	}
	for i, e := range tempPinned {
		if err := checkRetiringOverlaps(e); err != nil {
			return err
		}
		// Reused roots can also overlap each other after a host rename.
		for _, other := range tempPinned[:i] {
			if err := e.checkOverlap(other, false); err != nil {
				return fmt.Errorf("sharedfs export %q: %w", e.cfg.Name, err)
			}
		}
	}
	for _, e := range staged {
		for _, other := range next {
			if err := e.checkOverlap(other, false); err != nil {
				return fmt.Errorf("sharedfs export %q: %w", e.cfg.Name, err)
			}
		}
		if err := checkRetiringOverlaps(e); err != nil {
			return err
		}
		e.initQuota()
		next[e.cfg.Name] = e
	}
	m.replaceExportsLocked(next)
	return nil
}

func (m *Manager) replaceExportsLocked(next map[string]*export) {
	old := m.exports
	m.exports = next
	if m.pinned == nil && len(next) != 0 {
		m.pinned = make(map[ExportConfig]*export, len(next))
	}
	for _, e := range next {
		m.pinned[e.cfg] = e
	}
	for _, e := range old {
		// The swap is complete; report cleanup errors when closing the
		// manager rather than presenting the applied reload as failed.
		if err := m.closeUnusedLocked(e); err != nil {
			m.closeErr = errors.Join(m.closeErr, err)
		}
	}
}

func (m *Manager) closeUnusedLocked(e *export) error {
	if e.refs != 0 || m.exports[e.cfg.Name] == e {
		return nil
	}
	delete(m.pinned, e.cfg)
	return e.close()
}

func (m *Manager) removeServerLocked(s *Server) error {
	delete(m.servers, s.id)
	var err error
	for _, g := range s.grants {
		if closeErr := g.close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
		g.refs--
		if !g.readOnly {
			m.writeGen++
		}
		if closeErr := m.closeUnusedLocked(g.export); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}
	return err
}

// ValidateMounts checks requested grants against the pinned operator policy.
// Worker admission rejects requested writes rather than silently clamping them.
func (m *Manager) ValidateMounts(specs []firecracker.SharedDirMountSpec) error {
	if len(specs) == 0 {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.validateMountsLocked(specs, true); err != nil {
		return err
	}
	// Reject unavailable subdirectories before provisioning. Admission is
	// not authority: the server re-pins each directory for its own lifetime.
	for _, spec := range specs {
		if spec.SubPath == "" {
			continue
		}
		g, err := m.exports[spec.Name].pinGrant(spec.SubPath, spec.ReadOnly)
		if err != nil {
			return err
		}
		if err := g.close(); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) validateMountsLocked(specs []firecracker.SharedDirMountSpec, strict bool) error {
	if m.exports == nil {
		return ErrDisabled
	}
	if err := firecracker.ValidateSharedDirMounts(specs); err != nil {
		return err
	}
	for _, spec := range specs {
		e := m.exports[spec.Name]
		switch {
		case e == nil:
			if !strict {
				return syscall.EACCES
			}
			return fmt.Errorf("sharedfs export %q unavailable: %w", spec.Name, syscall.EACCES)
		case strict && !spec.ReadOnly && e.cfg.ReadOnly:
			return fmt.Errorf("sharedfs export %q is read-only: %w", spec.Name, syscall.EROFS)
		}
	}
	return nil
}

// Server is a single sandbox's capability set. Admission and shutdown share
// a lock so a newly accepted stream can never outlive its export roots.
type Server struct {
	owner  *Manager
	id     string
	grants map[string]*grant

	pauseMu       sync.Mutex
	mu            sync.Mutex
	paused        bool
	conns         map[net.Conn]struct{}
	streams       sync.WaitGroup
	acceptDone    chan struct{}
	closeListener func() error
	stopCancel    func() bool
	once          sync.Once
	closeErr      error
}

func (s *Server) admit(conn net.Conn) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns == nil || s.paused {
		return net.ErrClosed
	}
	if len(s.conns) >= MaxConnections {
		return syscall.EMFILE
	}
	s.conns[conn] = struct{}{}
	s.streams.Add(1)
	return nil
}

// ServeConn takes ownership of conn and blocks until the stream ends.
func (s *Server) ServeConn(conn net.Conn) error {
	if err := s.admit(conn); err != nil {
		conn.Close()
		return err
	}
	return s.run(conn)
}

func (s *Server) run(conn net.Conn) error {
	defer s.streams.Done()
	err := s.serve(conn)
	conn.Close()
	s.mu.Lock()
	delete(s.conns, conn)
	s.mu.Unlock()
	return err
}

func (s *Server) Close() error {
	s.once.Do(func() {
		s.mu.Lock()
		conns := s.conns
		s.conns = nil
		s.mu.Unlock()
		if s.stopCancel != nil {
			s.stopCancel()
		}
		if s.closeListener != nil {
			s.closeErr = s.closeListener()
		}
		for conn := range conns {
			conn.Close()
		}
		if s.acceptDone != nil {
			<-s.acceptDone
		}
		s.streams.Wait()
		s.owner.mu.Lock()
		s.closeErr = errors.Join(s.closeErr, s.owner.removeServerLocked(s))
		s.owner.mu.Unlock()
	})
	return s.closeErr
}

var sandboxIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// NewServer creates an isolated session for an already authenticated transport.
// For Firecracker, prefer ServeSandbox, which owns the listener as well.
func (m *Manager) NewServer(sandboxID string, specs []firecracker.SharedDirMountSpec) (*Server, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.newServerLocked(sandboxID, specs, false)
}

func (m *Manager) newServerLocked(id string, specs []firecracker.SharedDirMountSpec, strict bool) (*Server, error) {
	if !sandboxIDPattern.MatchString(id) || len(specs) == 0 {
		return nil, syscall.EINVAL
	}
	if err := m.validateMountsLocked(specs, strict); err != nil {
		return nil, err
	}
	if m.servers[id] != nil {
		return nil, syscall.EBUSY
	}
	s := &Server{owner: m, id: id, grants: make(map[string]*grant, len(specs)), conns: make(map[net.Conn]struct{})}
	for _, spec := range specs {
		e := m.exports[spec.Name]
		g, err := e.pinGrant(spec.SubPath, spec.ReadOnly)
		if err != nil {
			return nil, errors.Join(err, m.removeServerLocked(s))
		}
		g.sandboxID = s.id
		e.refs++
		if !g.readOnly {
			m.writeGen++
		}
		s.grants[spec.GrantKey()] = g
	}
	if m.servers == nil {
		m.servers = make(map[string]*Server)
	}
	m.servers[id] = s
	return s, nil
}

// SetSandboxPaused revokes all streams while a VM is suspended. The listener
// inode must stay bound because the live jail has a bind mount of that inode.
func (m *Manager) SetSandboxPaused(id string, paused bool) error {
	m.mu.Lock()
	s := m.servers[id]
	m.mu.Unlock()
	if s == nil {
		return net.ErrClosed
	}
	s.pauseMu.Lock()
	defer s.pauseMu.Unlock()
	s.mu.Lock()
	if s.conns == nil {
		s.mu.Unlock()
		return net.ErrClosed
	}
	s.paused = paused
	if paused {
		for conn := range s.conns {
			conn.Close()
		}
	}
	s.mu.Unlock()
	if paused {
		s.streams.Wait()
	}
	return nil
}

// SandboxActive reports whether the sandbox still has a live, unpaused grant.
func (m *Manager) SandboxActive(id string) bool {
	m.mu.Lock()
	s := m.servers[id]
	m.mu.Unlock()
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns != nil && !s.paused
}

// SandboxPaused reports whether a registered sandbox has a live listener
// with admission paused and all streams drained.
func (m *Manager) SandboxPaused(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.servers[id]
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.paused || s.conns == nil || len(s.conns) != 0 || s.acceptDone == nil {
		return false
	}
	select {
	case <-s.acceptDone:
		return false
	default:
		return true
	}
}

func (m *Manager) StopSandbox(id string) error {
	m.mu.Lock()
	s := m.servers[id]
	m.mu.Unlock()
	if s == nil {
		return nil
	}
	return s.Close()
}

func (m *Manager) Close() error {
	m.once.Do(func() {
		m.mu.Lock()
		servers := m.servers
		m.servers = nil
		m.closed = true
		m.replaceExportsLocked(nil)
		m.mu.Unlock()
		var closeErr error
		for _, s := range servers {
			if err := s.Close(); err != nil {
				closeErr = errors.Join(closeErr, err)
			}
		}
		// Reload can still own temporary references and uncommitted pins.
		m.reloadMu.Lock()
		m.reloadMu.Unlock()
		if closeErr != nil {
			m.closeErr = errors.Join(m.closeErr, closeErr)
		}
	})
	return m.closeErr
}

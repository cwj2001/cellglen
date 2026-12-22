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
	"sync/atomic"
	"syscall"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

var ErrDisabled = errors.New("sharedfs disabled")

const (
	DefaultMaxBytes     = 1 << 30
	DefaultMaxInodes    = 10000
	DefaultMaxOpenFiles = 256
	MaxConnections      = 16
)

type Config struct {
	Enabled bool           `json:"enabled"`
	Exports []ExportConfig `json:"exports"`
}

type ExportConfig struct {
	Name         string `json:"name"`
	HostPath     string `json:"hostPath"`
	ReadOnly     bool   `json:"readOnly"`
	MaxBytes     int64  `json:"maxBytes"`
	MaxInodes    int64  `json:"maxInodes"`
	MaxOpenFiles int    `json:"maxOpenFiles"`
}

// DefaultExportConfig makes writes an explicit choice. A programmatic
// ExportConfig literal with ReadOnly: false requests a writable export.
func DefaultExportConfig(name, hostPath string) ExportConfig {
	return ExportConfig{Name: name, HostPath: hostPath, ReadOnly: true, MaxBytes: DefaultMaxBytes, MaxInodes: DefaultMaxInodes, MaxOpenFiles: DefaultMaxOpenFiles}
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

func (c *ExportConfig) normalize() error {
	if !firecracker.ValidSharedDirName(c.Name) || !canonical(c.HostPath) {
		return errors.New("invalid sharedfs export name or host path")
	}
	if c.MaxBytes < 0 || c.MaxInodes < 0 || c.MaxOpenFiles < 0 {
		return errors.New("invalid sharedfs limit")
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
	return nil
}

func canonical(p string) bool {
	return filepath.IsAbs(p) && p != "/" && filepath.Clean(p) == p && !strings.ContainsAny(p, "\x00\\")
}

type export struct {
	cfg   ExportConfig
	root  int
	quota QuotaTracker
}

type grant struct {
	*export
	readOnly bool
}

// A Manager pins each export once. All sandboxes using it share the same
// quota and namespace lock, including during an initial or repeated Hello.
type Manager struct {
	mu       sync.Mutex
	exports  map[string]*export
	servers  map[string]*Server
	once     sync.Once
	closeErr error
}

func NewManager(cfg Config) (*Manager, error) {
	m := &Manager{}
	if !cfg.Enabled {
		return m, nil
	}
	m.exports = make(map[string]*export, len(cfg.Exports))
	m.servers = make(map[string]*Server)
	for _, c := range cfg.Exports {
		if err := m.addExport(c); err != nil {
			m.Close()
			return nil, fmt.Errorf("sharedfs export %q: %w", c.Name, err)
		}
	}
	return m, nil
}

func (m *Manager) addExport(c ExportConfig) error {
	if err := c.normalize(); err != nil {
		return err
	}
	for _, other := range m.exports {
		p := other.cfg.HostPath
		if c.Name == other.cfg.Name || p == c.HostPath || strings.HasPrefix(p, c.HostPath+"/") || strings.HasPrefix(c.HostPath, p+"/") {
			return errors.New("duplicate or nested sharedfs export")
		}
	}
	e, err := pinExport(c)
	if err != nil {
		return err
	}
	m.exports[c.Name] = e
	return nil
}

// Server is a single sandbox's capability set. Admission and shutdown share
// a lock so a newly accepted stream can never outlive its export roots.
type Server struct {
	owner    *Manager
	id       string
	grants   map[string]grant
	maxFiles int
	files    atomic.Int64

	mu            sync.Mutex
	conns         map[net.Conn]struct{}
	wg            sync.WaitGroup
	closeListener func() error
	stopCancel    func() bool
	once          sync.Once
	closeErr      error
}

func (s *Server) admit(conn net.Conn) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns == nil {
		return net.ErrClosed
	}
	if len(s.conns) >= MaxConnections {
		return syscall.EMFILE
	}
	s.conns[conn] = struct{}{}
	s.wg.Add(1)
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
	defer s.wg.Done()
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
		s.wg.Wait()
		s.owner.mu.Lock()
		delete(s.owner.servers, s.id)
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
	return m.newServerLocked(sandboxID, specs)
}

func (m *Manager) newServerLocked(id string, specs []firecracker.SharedDirMountSpec) (*Server, error) {
	if m.servers == nil {
		return nil, ErrDisabled
	}
	if !sandboxIDPattern.MatchString(id) || len(specs) == 0 {
		return nil, syscall.EINVAL
	}
	if err := firecracker.ValidateSharedDirMounts(specs); err != nil {
		return nil, err
	}
	if m.servers[id] != nil {
		return nil, syscall.EBUSY
	}
	s := &Server{owner: m, id: id, grants: make(map[string]grant, len(specs)), conns: make(map[net.Conn]struct{})}
	for _, spec := range specs {
		e := m.exports[spec.Name]
		if e == nil {
			return nil, syscall.EACCES
		}
		s.grants[spec.Name] = grant{e, spec.ReadOnly || e.cfg.ReadOnly}
		if s.maxFiles == 0 || e.cfg.MaxOpenFiles < s.maxFiles {
			s.maxFiles = e.cfg.MaxOpenFiles
		}
	}
	m.servers[id] = s
	return s, nil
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
		m.mu.Unlock()
		for _, s := range servers {
			m.closeErr = errors.Join(m.closeErr, s.Close())
		}
		for _, e := range m.exports {
			m.closeErr = errors.Join(m.closeErr, e.close())
		}
	})
	return m.closeErr
}

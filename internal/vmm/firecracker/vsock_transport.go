package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/cwj2001/cellglen/internal/egress"
	"golang.org/x/sys/unix"
)

const (
	VsockHostCID         uint32 = 2
	VsockMinGuestCID     uint32 = 3
	VsockAnyCID          uint32 = 0xffffffff
	VsockPortAny         uint32 = 0xffffffff
	DefaultEnvdVsockPort uint32 = 49983

	VsockSocketName              = "vsock.sock"
	JailVsockDir                 = "/vsock"
	JailVsockSock                = JailVsockDir + "/" + VsockSocketName
	DefaultVsockHandshakeTimeout = 5 * time.Second
)

func SlotGuestCID(slot int) (uint32, error) {
	if slot < 1 || slot > 32767 {
		return 0, fmt.Errorf("invalid Firecracker slot %d", slot)
	}
	return uint32(slot) + VsockHostCID, nil
}

type VsockConfig struct {
	GuestCID uint32 `json:"guest_cid"`
	UDSPath  string `json:"uds_path"`
	VsockID  string `json:"vsock_id,omitempty"`
}

func validVsockPath(path string) bool {
	return filepath.IsAbs(path) && path != "/" && filepath.Clean(path) == path && !strings.ContainsRune(path, 0)
}

func (c VsockConfig) Validate() error {
	if c.GuestCID < VsockMinGuestCID || c.GuestCID == VsockAnyCID {
		return fmt.Errorf("invalid vsock guest CID %d", c.GuestCID)
	}
	if !validVsockPath(c.UDSPath) {
		return errors.New("invalid vsock socket path")
	}
	for _, r := range c.VsockID {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return errors.New("invalid vsock ID")
		}
	}
	return nil
}

func ResolveJailVsockPath(jailRootDir, jailUDSPath string) (string, error) {
	// IsLocal confines Join to the jail even before the socket exists.
	name := strings.TrimPrefix(jailUDSPath, "/")
	if !validVsockPath(jailRootDir) || !filepath.IsLocal(name) || name == "." || filepath.Clean(name) != name || strings.ContainsRune(name, 0) {
		return "", errors.New("invalid jailed vsock path")
	}
	return filepath.Join(jailRootDir, name), nil
}

func HostVsockUDSPath(stateDir, vmID string) (string, error) {
	if !validVsockPath(stateDir) || !validID.MatchString(vmID) {
		return "", errors.New("invalid vsock state directory or VM ID")
	}
	return filepath.Join(stateDir, "vms", vmID, "root", JailVsockSock), nil
}

func (d *Driver) ConfigureVsock(ctx context.Context, id string, guestCID uint32) error {
	cfg := VsockConfig{GuestCID: guestCID, UDSPath: JailVsockSock}
	if err := cfg.Validate(); err != nil {
		return err
	}
	return d.api(ctx, id, http.MethodPut, "/vsock", cfg)
}

func PutVsock(ctx context.Context, apiSocketPath string, cfg VsockConfig) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if !validVsockPath(apiSocketPath) {
		return errors.New("invalid Firecracker API socket path")
	}
	body, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://firecracker/vsock", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialVsockUDS(ctx, apiSocketPath)
	}}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		out, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
		return fmt.Errorf("Firecracker PUT /vsock: %s: %s", resp.Status, out)
	}
	return nil
}

type AirGappedSpec struct {
	Policy                egress.Captured
	HostStoragePorts      []uint16
	CredentialBrokerPorts []uint16
	PublicAppPorts        []int
	TCPPorts              []uint16
	GuestPorts            []int
	DNSNeeded             bool
}

func AirGappedEligibility(spec AirGappedSpec) bool {
	eligible, _ := ClassifyAirGapped(spec)
	return eligible
}

// ClassifyAirGapped requires both deny intent and a verified empty grant.
// Storage, broker and published ports need a network even with deny egress.
func ClassifyAirGapped(spec AirGappedSpec) (eligible bool, reason string) {
	p := &spec.Policy
	r := &p.Request
	switch {
	case egress.ValidateCaptured(*p) != nil:
		return false, "invalid captured egress policy"
	case len(p.Effective) != 0 || (r.Native != nil && r.Native.Mode != egress.Deny) || (r.Internet != nil && *r.Internet) ||
		len(r.AllowOut) != 0 || len(r.DenyOut) != 0 || r.NetworkPresent:
		return false, "egress is not pure deny"
	case p.HasDomains() || len(p.DNS) != 0 || spec.DNSNeeded:
		return false, "domain policy or DNS required"
	case p.HasBroker() || p.HasCredentialRoutes() || len(spec.CredentialBrokerPorts) != 0:
		return false, "credential broker required"
	case len(p.Infrastructure) != 0 || len(r.Infrastructure) != 0 || len(spec.HostStoragePorts) != 0:
		return false, "networked infrastructure required"
	case p.IPv6:
		return false, "IPv6 enabled"
	case len(spec.PublicAppPorts) != 0 || len(spec.TCPPorts) != 0:
		return false, "published ports required"
	}
	for _, port := range spec.GuestPorts {
		if port != int(DefaultEnvdVsockPort) {
			return false, "non-envd guest port required"
		}
	}
	return true, ""
}

// Pin the parent during dial or bind so a long VM home never enters sun_path.
func openVsockDir(path string) (int, string, error) {
	fd, err := unix.Open(filepath.Dir(path), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, "", err
	}
	return fd, fmt.Sprintf("/proc/self/fd/%d/%s", fd, filepath.Base(path)), nil
}

func dialVsockUDS(ctx context.Context, path string) (net.Conn, error) {
	fd, short, err := openVsockDir(path)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	return (&net.Dialer{}).DialContext(ctx, "unix", short)
}

type VsockAddr struct {
	CID  uint32
	Port uint32
}

func (VsockAddr) Network() string  { return "vsock" }
func (a VsockAddr) String() string { return fmt.Sprintf("%d:%d", a.CID, a.Port) }

// VsockConn retains Unix stream half-close semantics in both directions.
type VsockConn struct {
	*net.UnixConn
	hostPort uint32
	guest    VsockAddr
	mux      *VsockMux
	once     sync.Once
	closeErr error
}

func (c *VsockConn) HostPort() uint32     { return c.hostPort }
func (c *VsockConn) GuestPort() uint32    { return c.guest.Port }
func (c *VsockConn) LocalAddr() net.Addr  { return VsockAddr{VsockHostCID, c.hostPort} }
func (c *VsockConn) RemoteAddr() net.Addr { return c.guest }

func (c *VsockConn) Close() error {
	c.once.Do(func() {
		c.closeErr = c.UnixConn.Close()
		if m := c.mux; m != nil {
			m.mu.Lock()
			delete(m.conns, c)
			m.mu.Unlock()
		}
	})
	return c.closeErr
}

func DialVsockContext(ctx context.Context, udsPath string, port uint32, handshakeTimeout time.Duration) (*VsockConn, error) {
	if !validVsockPath(udsPath) || port == 0 || port == VsockPortAny {
		return nil, errors.New("invalid vsock endpoint")
	}
	conn, err := dialVsockUDS(ctx, udsPath)
	if err != nil {
		return nil, err
	}
	raw := conn.(*net.UnixConn)
	hostPort, err := vsockHandshake(ctx, raw, port, handshakeTimeout)
	if err != nil {
		raw.Close()
		return nil, err
	}
	return &VsockConn{UnixConn: raw, hostPort: hostPort, guest: VsockAddr{VsockAnyCID, port}}, nil
}

func vsockHandshake(ctx context.Context, raw *net.UnixConn, port uint32, timeout time.Duration) (uint32, error) {
	if timeout <= 0 {
		timeout = DefaultVsockHandshakeTimeout
	}
	deadline := time.Now().Add(timeout)
	until, ok := ctx.Deadline()
	limitedByContext := ok && !until.After(deadline)
	if limitedByContext {
		deadline = until
	}
	if err := raw.SetDeadline(deadline); err != nil {
		return 0, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Unix(1, 0)) })
	hostPort, err := connectVsock(raw, port)
	if !stop() || ctx.Err() != nil {
		return 0, ctx.Err()
	}
	// The poller may observe the deadline before the context timer fires.
	if limitedByContext && errors.Is(err, os.ErrDeadlineExceeded) {
		return 0, context.DeadlineExceeded
	}
	if err != nil {
		return 0, err
	}
	return hostPort, raw.SetDeadline(time.Time{})
}

func connectVsock(raw *net.UnixConn, port uint32) (uint32, error) {
	var buf [32]byte
	line := strconv.AppendUint(append(buf[:0], "CONNECT "...), uint64(port), 10)
	if _, err := raw.Write(append(line, '\n')); err != nil {
		return 0, err
	}
	// Firecracker may pipeline guest data in the same write as the banner.
	for i := range buf {
		if _, err := raw.Read(buf[i : i+1]); err != nil {
			return 0, err
		}
		if buf[i] != '\n' {
			continue
		}
		if i >= 4 && string(buf[:3]) == "OK " && buf[3] >= '1' && buf[3] <= '9' {
			n, err := strconv.ParseUint(string(buf[3:i]), 10, 32)
			if err == nil && uint32(n) != VsockPortAny {
				return uint32(n), nil
			}
		}
		break
	}
	return 0, errors.New("invalid Firecracker vsock banner")
}

// VsockMux owns all streams and listeners for one VM, including HTTP pools.
type VsockMux struct {
	path     string
	guestCID uint32
	timeout  time.Duration

	mu         sync.Mutex
	lifetime   context.Context
	cancel     context.CancelFunc
	dials      sync.WaitGroup
	conns      map[*VsockConn]struct{}
	listeners  map[*vsockListener]struct{}
	transports []*http.Transport
	once       sync.Once
	closeErr   error
}

type VsockOption func(*VsockMux)

func WithVsockHandshakeTimeout(timeout time.Duration) VsockOption {
	return func(m *VsockMux) { m.timeout = timeout }
}

func NewVsockMux(udsPath string, guestCID uint32, opts ...VsockOption) (*VsockMux, error) {
	if err := (VsockConfig{GuestCID: guestCID, UDSPath: udsPath}).Validate(); err != nil {
		return nil, err
	}
	m := &VsockMux{path: udsPath, guestCID: guestCID, conns: make(map[*VsockConn]struct{}), listeners: make(map[*vsockListener]struct{})}
	m.lifetime, m.cancel = context.WithCancel(context.Background())
	for _, opt := range opts {
		opt(m)
	}
	return m, nil
}

func (m *VsockMux) DialContext(ctx context.Context, port uint32) (net.Conn, error) {
	m.mu.Lock()
	if m.lifetime.Err() != nil {
		m.mu.Unlock()
		return nil, net.ErrClosed
	}
	m.dials.Add(1)
	m.mu.Unlock()
	defer m.dials.Done()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(m.lifetime, cancel)
	defer stop()
	c, err := DialVsockContext(ctx, m.path, port, m.timeout)
	if err != nil {
		if m.lifetime.Err() != nil {
			return nil, net.ErrClosed
		}
		return nil, err
	}
	return m.track(c)
}

func (m *VsockMux) track(c *VsockConn) (net.Conn, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lifetime.Err() != nil {
		c.Close()
		return nil, net.ErrClosed
	}
	c.mux = m
	c.guest.CID = m.guestCID
	m.conns[c] = struct{}{}
	return c, nil
}

func VsockEnvdURL(port uint32) string {
	if port == 0 {
		port = DefaultEnvdVsockPort
	}
	return fmt.Sprintf("http://vsock:%d", port)
}

func (m *VsockMux) NewHTTPTransport() *http.Transport {
	return m.newHTTPTransport(nil)
}

func (m *VsockMux) NewH2CTransport() *http.Transport {
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	return m.newHTTPTransport(p)
}

func (m *VsockMux) newHTTPTransport(protocols *http.Protocols) *http.Transport {
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			n, err := strconv.ParseUint(port, 10, 32)
			if err != nil {
				return nil, err
			}
			return m.DialContext(ctx, uint32(n))
		},
		Protocols:           protocols,
		ForceAttemptHTTP2:   true,
		DisableCompression:  true,
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     30 * time.Second,
	}
	m.mu.Lock()
	if m.lifetime.Err() == nil {
		m.transports = append(m.transports, tr)
	}
	m.mu.Unlock()
	return tr
}

func GuestHostListenerPath(udsPath string, hostPort uint32) (string, error) {
	if !validVsockPath(udsPath) || hostPort == 0 || hostPort == VsockPortAny {
		return "", errors.New("invalid vsock host endpoint")
	}
	return fmt.Sprintf("%s_%d", udsPath, hostPort), nil
}

type vsockListener struct {
	ln       *net.UnixListener
	mux      *VsockMux
	port     uint32
	path     string
	socket   os.FileInfo
	once     sync.Once
	closeErr error
}

func (m *VsockMux) ListenHostPort(hostPort uint32) (net.Listener, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lifetime.Err() != nil {
		return nil, net.ErrClosed
	}
	path, err := GuestHostListenerPath(m.path, hostPort)
	if err != nil {
		return nil, err
	}
	fd, short, err := openVsockDir(path)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: short, Net: "unix"})
	if err != nil {
		return nil, err
	}
	// The proc path will stop naming this directory once fd is closed.
	ln.SetUnlinkOnClose(false)
	st, err := os.Lstat(short)
	if err != nil {
		ln.Close()
		return nil, err
	}
	l := &vsockListener{ln: ln, mux: m, port: hostPort, path: path, socket: st}
	if err := os.Chmod(short, 0600); err != nil {
		return nil, errors.Join(err, l.cleanup())
	}
	m.listeners[l] = struct{}{}
	return l, nil
}

func (l *vsockListener) Addr() net.Addr { return VsockAddr{VsockHostCID, l.port} }

func (l *vsockListener) Accept() (net.Conn, error) {
	c, err := l.ln.AcceptUnix()
	if err != nil {
		return nil, err
	}
	// Guest-initiated streams have no CONNECT banner or source port.
	return l.mux.track(&VsockConn{UnixConn: c, hostPort: l.port, guest: VsockAddr{Port: VsockPortAny}})
}

func (l *vsockListener) cleanup() error {
	err := l.ln.Close()
	st, e := os.Lstat(l.path)
	if e == nil && os.SameFile(st, l.socket) {
		e = unix.Unlink(l.path)
	}
	if errors.Is(e, os.ErrNotExist) {
		return err
	}
	return errors.Join(err, e)
}

func (l *vsockListener) Close() error {
	l.once.Do(func() {
		l.closeErr = l.cleanup()
		l.mux.mu.Lock()
		delete(l.mux.listeners, l)
		l.mux.mu.Unlock()
	})
	return l.closeErr
}

func (m *VsockMux) Close() error {
	m.once.Do(func() {
		// Detach under the lock. Transport and stream Close call back into m.
		m.mu.Lock()
		m.cancel()
		transports, listeners, conns := m.transports, m.listeners, m.conns
		m.transports, m.listeners, m.conns = nil, nil, nil
		m.mu.Unlock()
		for _, tr := range transports {
			tr.CloseIdleConnections()
		}
		for l := range listeners {
			m.closeErr = errors.Join(m.closeErr, l.Close())
		}
		for c := range conns {
			m.closeErr = errors.Join(m.closeErr, c.Close())
		}
		m.dials.Wait()
	})
	return m.closeErr
}

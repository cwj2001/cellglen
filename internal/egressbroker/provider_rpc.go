package egressbroker

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/sync/singleflight"
)

const (
	credentialResolvePath      = "/v1/credentials/resolve"
	maxCredentialResponseBytes = 16 << 10
)

var (
	// ErrCredentialProviderConfigInvalid indicates an invalid transport or bound.
	ErrCredentialProviderConfigInvalid = errors.New("credential_provider_config_invalid")
	// ErrCredentialRequestInvalid indicates a missing or invalid request field.
	ErrCredentialRequestInvalid = errors.New("credential_request_invalid")
	// ErrCredentialProviderUnavailable covers transport, timeout and non-200 failures.
	ErrCredentialProviderUnavailable = errors.New("credential_provider_unavailable")
	// ErrCredentialProviderResponseInvalid indicates an unusable credential response.
	ErrCredentialProviderResponseInvalid = errors.New("credential_provider_response_invalid")
	// ErrCredentialProviderClosed indicates that the provider has been closed.
	ErrCredentialProviderClosed = errors.New("credential_provider_closed")
)

// CredentialRequest identifies the sandbox and the exact upstream operation.
type CredentialRequest struct {
	SandboxID string `json:"sandboxID"`
	Route     string `json:"route"`
	Host      string `json:"host"`
	Method    string `json:"method"`
}

// Credential is a short-lived injection header. The caller owns HeaderValue
// and MUST clear() it as soon as it is no longer needed.
type Credential struct {
	HeaderName  string
	HeaderValue []byte
	ExpiresAt   time.Time
}

// CredentialProvider resolves one credential for an upstream operation.
type CredentialProvider interface {
	// Resolve returns a private copy of the credential on success.
	Resolve(ctx context.Context, req CredentialRequest) (Credential, error)
}

// RemoteCredentialProviderConfig selects exactly one local socket or mTLS endpoint.
type RemoteCredentialProviderConfig struct {
	SocketPath      string           `json:"socketPath,omitempty"`      // Canonical absolute Unix socket path.
	Endpoint        string           `json:"endpoint,omitempty"`        // HTTPS base URL, optionally including a path prefix.
	TLSConfig       *tls.Config      `json:"-"`                         // Required for HTTPS; must supply a client certificate.
	Timeout         time.Duration    `json:"timeout,omitempty"`         // Per RPC; defaults to 5s, maximum 30s.
	RefreshMargin   time.Duration    `json:"refreshMargin,omitempty"`   // Stop reusing credentials this early; defaults to 30s.
	MaxCacheEntries int              `json:"maxCacheEntries,omitempty"` // Defaults to 4096.
	Now             func() time.Time `json:"-"`

	transport http.RoundTripper `json:"-"` // Test-only transport override.
}

// RemoteCredentialProvider resolves and caches credentials concurrently. Close
// it when the broker shuts down to wipe cached secrets and release connections.
type RemoteCredentialProvider struct {
	client          http.Client
	endpoint        string
	timeout         time.Duration
	refreshMargin   time.Duration
	maxCacheEntries int
	now             func() time.Time
	lifetime        context.Context
	cancel          context.CancelFunc

	mu      sync.Mutex
	cache   map[CredentialRequest]Credential
	flights singleflight.Group
}

// NewRemoteCredentialProvider validates cfg without dialing the provider.
func NewRemoteCredentialProvider(cfg RemoteCredentialProviderConfig) (*RemoteCredentialProvider, error) {
	if (cfg.SocketPath == "") == (cfg.Endpoint == "") || cfg.Timeout < 0 || cfg.Timeout > 30*time.Second ||
		cfg.RefreshMargin < 0 || cfg.MaxCacheEntries < 0 {
		return nil, ErrCredentialProviderConfigInvalid
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.RefreshMargin == 0 {
		cfg.RefreshMargin = 30 * time.Second
	}
	if cfg.MaxCacheEntries == 0 {
		cfg.MaxCacheEntries = 4096
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	dialer := &net.Dialer{Timeout: cfg.Timeout}
	tr := &http.Transport{DialContext: dialer.DialContext, TLSHandshakeTimeout: cfg.Timeout}
	endpoint := "http://unix" + credentialResolvePath
	if path := cfg.SocketPath; path != "" {
		if !isCanonicalAbsPath(path) || hasASCIIControl(path) || cfg.TLSConfig != nil {
			return nil, ErrCredentialProviderConfigInvalid
		}
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", path)
		}
	} else {
		u, err := url.Parse(cfg.Endpoint)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
			strings.ContainsAny(cfg.Endpoint, "?#") || strings.HasSuffix(u.Host, ":") {
			return nil, ErrCredentialProviderConfigInvalid
		}
		if port := u.Port(); port != "" {
			if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
				return nil, ErrCredentialProviderConfigInvalid
			}
		}
		tc := cfg.TLSConfig.Clone()
		if tc == nil || tc.InsecureSkipVerify || (len(tc.Certificates) == 0 && tc.GetClientCertificate == nil) {
			return nil, ErrCredentialProviderConfigInvalid
		}
		for _, cert := range tc.Certificates {
			if len(cert.Certificate) == 0 || cert.PrivateKey == nil {
				return nil, ErrCredentialProviderConfigInvalid
			}
		}
		if tc.MinVersion == 0 {
			tc.MinVersion = tls.VersionTLS12
		}
		if tc.MinVersion < tls.VersionTLS12 || (tc.MaxVersion != 0 && tc.MaxVersion < tc.MinVersion) {
			return nil, ErrCredentialProviderConfigInvalid
		}
		tr.TLSClientConfig = tc
		endpoint = u.JoinPath(credentialResolvePath).String()
	}
	if cfg.transport == nil {
		cfg.transport = tr
	}
	lifetime, cancel := context.WithCancel(context.Background())
	return &RemoteCredentialProvider{
		client: http.Client{
			Transport: cfg.transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		endpoint:        endpoint,
		timeout:         cfg.Timeout,
		refreshMargin:   cfg.RefreshMargin,
		maxCacheEntries: cfg.MaxCacheEntries,
		now:             cfg.Now,
		lifetime:        lifetime,
		cancel:          cancel,
		cache:           make(map[CredentialRequest]Credential),
	}, nil
}

// Resolve returns a private credential. Canceling ctx stops this caller's wait
// without canceling an RPC shared with other callers.
func (p *RemoteCredentialProvider) Resolve(ctx context.Context, req CredentialRequest) (Credential, error) {
	if p.lifetime.Err() != nil {
		return Credential{}, ErrCredentialProviderClosed
	}
	for _, field := range [...]string{req.SandboxID, req.Route, req.Host, req.Method} {
		if field == "" || hasASCIIControl(field) || !utf8.ValidString(field) {
			return Credential{}, ErrCredentialRequestInvalid
		}
	}
	if ctx.Err() != nil {
		return Credential{}, ErrCredentialProviderUnavailable
	}

	p.mu.Lock()
	if c, ok := p.cache[req]; ok {
		if p.now().Add(p.refreshMargin).Before(c.ExpiresAt) {
			c.HeaderValue = bytes.Clone(c.HeaderValue)
			p.mu.Unlock()
			return c, nil
		}
		clear(c.HeaderValue)
		delete(p.cache, req)
	}
	// Register the miss before unlocking so a concurrent fill cannot slip
	// between lookup and registration. Validation excludes NUL in all fields.
	key := req.SandboxID + "\x00" + req.Route + "\x00" + req.Host + "\x00" + req.Method
	done := p.flights.DoChan(key, func() (any, error) { return p.load(req) })
	p.mu.Unlock()

	select {
	case <-p.lifetime.Done():
		return Credential{}, ErrCredentialProviderClosed
	case <-ctx.Done():
		return Credential{}, ErrCredentialProviderUnavailable
	case result := <-done:
		if result.Err != nil {
			return Credential{}, result.Err
		}
		c := result.Val.(Credential)
		if result.Shared {
			c.HeaderValue = bytes.Clone(c.HeaderValue)
		}
		return c, nil
	}
}

func (p *RemoteCredentialProvider) load(req CredentialRequest) (Credential, error) {
	ctx, cancel := context.WithTimeout(p.lifetime, p.timeout)
	defer cancel()
	c, err := p.resolveRPC(ctx, req)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lifetime.Err() != nil {
		clear(c.HeaderValue)
		return Credential{}, ErrCredentialProviderClosed
	}
	if err != nil {
		return Credential{}, err
	}
	now := p.now()
	if !now.Before(c.ExpiresAt) {
		clear(c.HeaderValue)
		return Credential{}, ErrCredentialProviderResponseInvalid
	}
	if now.Add(p.refreshMargin).Before(c.ExpiresAt) {
		if len(p.cache) >= p.maxCacheEntries {
			for key, old := range p.cache {
				clear(old.HeaderValue)
				delete(p.cache, key)
				break
			}
		}
		// The flight's result must survive eviction until every waiter has read it.
		cached := c
		cached.HeaderValue = bytes.Clone(c.HeaderValue)
		p.cache[req] = cached
	}
	return c, nil
}

// Decode JSON text directly into wipeable bytes, not a base64 []byte field
// or a long-lived immutable string.
type rpcHeaderValue struct{ value []byte }

func (v *rpcHeaderValue) UnmarshalText(text []byte) error {
	if v.value != nil || len(text) == 0 || len(text) > MaxSecretBytes || hasASCIIControl(string(text)) {
		return ErrCredentialProviderResponseInvalid
	}
	v.value = bytes.Clone(text)
	return nil
}

func (p *RemoteCredentialProvider) resolveRPC(ctx context.Context, req CredentialRequest) (Credential, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return Credential{}, ErrCredentialRequestInvalid
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(payload))
	if err != nil {
		return Credential{}, ErrCredentialProviderUnavailable
	}
	r.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(r)
	if err != nil {
		return Credential{}, ErrCredentialProviderUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Credential{}, ErrCredentialProviderUnavailable
	}

	// Leave room for ReadFrom's final EOF probe so the buffer never grows
	// and leaves secret-bearing backing arrays behind.
	var raw bytes.Buffer
	raw.Grow(maxCredentialResponseBytes + 1 + bytes.MinRead)
	n, err := raw.ReadFrom(io.LimitReader(resp.Body, maxCredentialResponseBytes+1))
	defer clear(raw.Bytes())
	if n > maxCredentialResponseBytes {
		return Credential{}, ErrCredentialProviderResponseInvalid
	}
	if err != nil {
		return Credential{}, ErrCredentialProviderUnavailable
	}
	var reply struct {
		HeaderName  string         `json:"headerName"`
		HeaderValue rpcHeaderValue `json:"headerValue"`
		ExpiresAt   time.Time      `json:"expiresAt"`
	}
	if json.Unmarshal(raw.Bytes(), &reply) != nil || !validHeaderToken(reply.HeaderName) || reply.HeaderValue.value == nil {
		clear(reply.HeaderValue.value)
		return Credential{}, ErrCredentialProviderResponseInvalid
	}
	return Credential{HeaderName: reply.HeaderName, HeaderValue: reply.HeaderValue.value, ExpiresAt: reply.ExpiresAt}, nil
}

// Close cancels outstanding RPCs, wipes all cached values and closes idle
// connections. It is safe to call repeatedly.
func (p *RemoteCredentialProvider) Close() error {
	p.mu.Lock()
	p.cancel()
	for _, c := range p.cache {
		clear(c.HeaderValue)
	}
	p.cache = nil
	p.mu.Unlock()
	p.client.CloseIdleConnections()
	return nil
}

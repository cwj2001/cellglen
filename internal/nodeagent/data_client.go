package nodeagent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
)

// DataClientConfig grants only execution data transport, never node management.
// Every remote owner field is pinned; route tags are not authorization.
type DataClientConfig struct {
	NodeID, Incarnation, ClusterID, NodeIdentity, GatewayIdentity, URL string
	Generation                                                         uint64
	TLS                                                                TLSFiles
}

type DataClient struct {
	cfg              DataClientConfig
	base             url.URL
	transport        *http.Transport
	upgradeTransport *http.Transport
	tcpRoute         context.Context
	revokeTCP        context.CancelFunc
}

// TLS must negotiate HTTP/1.1 for an RFC 6455 upgrade, without disabling
// multiplexing for unrelated requests or changing the pinned peer identity.
func newUpgradeTransport(files TLSFiles, t *http.Transport) *http.Transport {
	u := t.Clone()
	u.ForceAttemptHTTP2 = false
	u.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	u.TLSClientConfig.NextProtos = []string{"http/1.1"}
	configureLiveTransport(files, u)
	return u
}

func NewDataClient(c DataClientConfig) (*DataClient, error) {
	return NewDataClientWithPeerPolicy(c, nil)
}

// NewDataClientWithPeerPolicy also checks the node leaf against an immutable
// directory revision. The check can only narrow the existing exact-CN pin.
func NewDataClientWithPeerPolicy(c DataClientConfig, allowed func(*x509.Certificate) bool) (*DataClient, error) {
	if !identifier.MatchString(c.NodeID) || c.Incarnation == "" || c.ClusterID == "" || c.NodeIdentity == "" || c.GatewayIdentity == "" || c.NodeIdentity == c.GatewayIdentity || c.Generation == 0 {
		return nil, errors.New("invalid execution data identity")
	}
	u, err := endpoint(c.URL)
	if err != nil {
		return nil, err
	}
	pin := exactTLSRole(c.NodeIdentity)
	if allowed != nil {
		pin = func(cert *x509.Certificate) bool {
			return cert.Subject.CommonName == c.NodeIdentity && allowed(cert)
		}
	}
	t, err := ControllerTransport(c.TLS, c.GatewayIdentity, pin)
	if err != nil {
		return nil, err
	}
	t.DialContext = guestproxy.StreamDialContext(t.DialContext)
	route, revoke := context.WithCancel(context.Background())
	return &DataClient{cfg: c, base: *u, transport: t, upgradeTransport: newUpgradeTransport(c.TLS, t), tcpRoute: route, revokeTCP: revoke}, nil
}

// Directory replacement revokes tunnels without interrupting HTTP downloads.
func (c *DataClient) TCPRouteContext() context.Context { return c.tcpRoute }

func (c *DataClient) Close() error {
	c.revokeTCP()
	c.transport.CloseIdleConnections()
	c.upgradeTransport.CloseIdleConnections()
	return nil
}

func (c *DataClient) DataTarget(ctx context.Context, id, token string, guestPort int) (url.URL, http.RoundTripper, error) {
	return dataTarget(ctx, c.base, c.transport, c.upgradeTransport, c.cfg.NodeID, c.cfg.Incarnation, c.cfg.ClusterID, c.cfg.Generation, id, token, guestPort)
}

func dataTarget(ctx context.Context, base url.URL, transport, upgradeTransport *http.Transport, node, inc, cluster string, generation uint64, id, token string, guestPort int) (url.URL, http.RoundTripper, error) {
	if inc == "" || generation == 0 || !identifier.MatchString(id) || guestPort < 1 || guestPort > 65535 {
		return url.URL{}, nil, &Error{Code: "access_denied", Cleaned: true}
	}
	base.Path = "/v1/executions/" + id
	selected := guestproxy.TargetSelection(ctx, id, token, guestPort)
	trafficToken := selected.TrafficToken
	if trafficToken != "" && (len(trafficToken) < 32 || guestPort == core.EnvdPort || selected.IsTCPTunnel() ||
		selected.BootstrapPortCookie || selected.CookieToken) {
		return url.URL{}, nil, &Error{Code: "access_denied", Cleaned: true}
	}
	if auth, signed := guestproxy.TCPSNIAuthFromContext(ctx); signed {
		if token != "" || id != auth.SandboxID || guestPort != int(auth.Port) || guestPort == core.EnvdPort || time.Now().Unix() >= auth.ExpUnix {
			return url.URL{}, nil, &Error{Code: "access_denied", Cleaned: true}
		}
		return base, &tcpSNIRelay{base: base, auth: auth, transport: upgradeTransport, node: node, inc: inc, cluster: cluster, generation: generation}, nil
	}
	alternate := trafficToken != "" || selected.SignedFile != nil && guestPort == core.EnvdPort || selected.PublicApp && guestPort != core.EnvdPort
	if len(token) < 32 && (token != "" || !alternate) {
		return url.URL{}, nil, &Error{Code: "access_denied", Cleaned: true}
	}
	return base, &dataTransport{
		base: base, transport: transport, upgradeTransport: upgradeTransport,
		node: node, inc: inc, cluster: cluster, generation: generation,
		id: id, token: token, trafficToken: trafficToken, guestPort: guestPort, prefix: base.Path,
		signedFile: selected.SignedFile, publicApp: selected.PublicApp, portTokenAuth: portTokenAuthMode(selected),
	}, nil
}

func portTokenAuthMode(selected guestproxy.Request) string {
	switch {
	case selected.BootstrapPortCookie:
		return portTokenAuthBootstrap
	case selected.CookieToken:
		return portTokenAuthCookie
	default:
		return ""
	}
}

// Unlike an HTTP proxy, the signed transport can send only a bodyless upgrade
// to the pinned owner. Never copy application headers or an incoming Host.
type tcpSNIRelay struct {
	base               url.URL
	auth               guestproxy.TCPSNIAuth
	transport          *http.Transport
	node, inc, cluster string
	generation         uint64
}

func validSNIUpgrade(r *http.Request, base url.URL, pinned guestproxy.TCPSNIAuth) bool {
	auth, ok := guestproxy.TCPSNIAuthFromContext(r.Context())
	base.Path += "/"
	return ok && auth == pinned && time.Now().Unix() < auth.ExpUnix && *r.URL == base &&
		r.Method == http.MethodGet && (r.Body == nil || r.Body == http.NoBody) && guestproxy.IsTCPTunnelUpgrade(r)
}

func (t *tcpSNIRelay) RoundTrip(r *http.Request) (*http.Response, error) {
	if !validSNIUpgrade(r, t.base, t.auth) {
		return nil, &Error{Code: "access_denied", Cleaned: true}
	}
	out, err := http.NewRequestWithContext(r.Context(), http.MethodGet, r.URL.String(), nil)
	if err != nil {
		return nil, err
	}
	headers(out, t.node, t.inc, t.cluster, t.generation)
	out.Header.Set("Connection", "Upgrade")
	out.Header.Set("Upgrade", guestproxy.TCPTunnelUpgradeProtocol)
	out.Header.Set(guestproxy.HeaderTCPTunnelVersion, guestproxy.TCPTunnelProtocolVersion)
	out.Header.Set("E2b-Sandbox-Id", t.auth.SandboxID)
	out.Header.Set("E2b-Sandbox-Port", strconv.Itoa(int(t.auth.Port)))
	out.Header.Set(guestproxy.HeaderTCPSNIExp, strconv.FormatInt(t.auth.ExpUnix, 10))
	out.Header.Set(guestproxy.HeaderTCPSNISig, hex.EncodeToString(t.auth.Signature[:]))
	return t.transport.RoundTrip(out)
}

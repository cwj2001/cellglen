package nodeagent

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/url"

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
}

// TLS must negotiate HTTP/1.1 for an RFC 6455 upgrade, without disabling
// multiplexing for unrelated requests or changing the pinned peer identity.
func newUpgradeTransport(t *http.Transport) *http.Transport {
	u := t.Clone()
	u.ForceAttemptHTTP2 = false
	u.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	u.TLSClientConfig.NextProtos = []string{"http/1.1"}
	return u
}

func NewDataClient(c DataClientConfig) (*DataClient, error) {
	if !identifier.MatchString(c.NodeID) || c.Incarnation == "" || c.ClusterID == "" || c.NodeIdentity == "" || c.GatewayIdentity == "" || c.NodeIdentity == c.GatewayIdentity || c.Generation == 0 {
		return nil, errors.New("invalid execution data identity")
	}
	u, err := endpoint(c.URL)
	if err != nil {
		return nil, err
	}
	t, err := transport(c.TLS, c.GatewayIdentity, c.NodeIdentity)
	if err != nil {
		return nil, err
	}
	t.DialContext = guestproxy.StreamDialContext(t.DialContext)
	return &DataClient{cfg: c, base: *u, transport: t, upgradeTransport: newUpgradeTransport(t)}, nil
}

func (c *DataClient) Close() error {
	c.transport.CloseIdleConnections()
	c.upgradeTransport.CloseIdleConnections()
	return nil
}

func (c *DataClient) DataTarget(ctx context.Context, id, token string, guestPort int) (url.URL, http.RoundTripper, error) {
	return dataTarget(ctx, c.base, c.transport, c.upgradeTransport, c.cfg.NodeID, c.cfg.Incarnation, c.cfg.ClusterID, c.cfg.Generation, id, token, guestPort)
}

func dataTarget(ctx context.Context, base url.URL, transport, upgradeTransport *http.Transport, node, inc, cluster string, generation uint64, id, token string, guestPort int) (url.URL, http.RoundTripper, error) {
	selected := guestproxy.TargetSelection(ctx, id, token, guestPort)
	alternate := selected.SignedFile != nil && guestPort == core.EnvdPort || selected.PublicApp && guestPort != core.EnvdPort
	if inc == "" || generation == 0 || !identifier.MatchString(id) || len(token) < 32 && !alternate || guestPort < 1 || guestPort > 65535 {
		return url.URL{}, nil, &Error{Code: "access_denied", Cleaned: true}
	}
	base.Path = "/v1/executions/" + id
	return base, &dataTransport{
		base: base, transport: transport, upgradeTransport: upgradeTransport,
		node: node, inc: inc, cluster: cluster, generation: generation,
		id: id, token: token, guestPort: guestPort, prefix: base.Path,
		signedFile: selected.SignedFile, publicApp: selected.PublicApp,
	}, nil
}

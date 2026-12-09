package nodeagent

import (
	"context"
	"errors"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"net/http"
	"net/url"
)

// DataClientConfig grants only execution data transport, never node management.
// Every remote owner field is pinned; route tags are not authorization.
type DataClientConfig struct {
	NodeID, Incarnation, ClusterID, NodeIdentity, GatewayIdentity, URL string
	Generation                                                         uint64
	TLS                                                                TLSFiles
}

type DataClient struct {
	cfg       DataClientConfig
	base      url.URL
	transport *http.Transport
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
	return &DataClient{cfg: c, base: *u, transport: t}, nil
}

func (c *DataClient) Close() error { c.transport.CloseIdleConnections(); return nil }

func (c *DataClient) DataTarget(ctx context.Context, id, token string, guestPort int) (url.URL, http.RoundTripper, error) {
	return dataTarget(c.base, c.transport, c.cfg.NodeID, c.cfg.Incarnation, c.cfg.ClusterID, c.cfg.Generation, id, token, guestPort)
}

func dataTarget(base url.URL, transport *http.Transport, node, inc, cluster string, generation uint64, id, token string, guestPort int) (url.URL, http.RoundTripper, error) {
	if inc == "" || generation == 0 || !identifier.MatchString(id) || len(token) < 32 || guestPort < 1 || guestPort > 65535 {
		return url.URL{}, nil, &Error{Code: "access_denied", Cleaned: true}
	}
	base.Path = "/v1/executions/" + id
	return base, &dataTransport{base: base, transport: transport, node: node, inc: inc, cluster: cluster, generation: generation, id: id, token: token, guestPort: guestPort, prefix: base.Path}, nil
}

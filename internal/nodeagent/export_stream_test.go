package nodeagent

import (
	"context"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"testing"
)

// StreamHTTPFixtureTest bridges existing modeled fixtures to external route tests.
// It is compiled only into the test variant of this package.
type StreamHTTPFixtureTest struct {
	Agent                                   *Agent
	Service                                 Service
	Instance                                core.Instance
	NodeID, Incarnation, ClusterID, NodeURL string
	GatewayTLS                              TLSFiles
}

func NewStreamHTTPFixtureTest(t *testing.T, guestURL, mode string, h2 bool) StreamHTTPFixtureTest {
	t.Helper()
	return NewStreamHTTPFixtureWithTimeoutTest(t, guestURL, mode, h2, 1)
}

func NewStreamHTTPFixtureWithTimeoutTest(t *testing.T, guestURL, mode string, h2 bool, timeoutSeconds int) StreamHTTPFixtureTest {
	t.Helper()
	u, err := url.Parse(guestURL)
	mustOK(t, err)
	port, err := strconv.Atoi(u.Port())
	mustOK(t, err)
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })
	h := newHarnessConfig(t, resources, port, port)
	h.cfg.DataGatewayIdentities = []string{"stream-gateway"}
	var service Service
	if mode == "local" {
		service, err = NewLocal(h.cfg, h.engine, resources)
		mustOK(t, err)
		h.agent = service.(*Agent)
	} else {
		h.agent, err = New(h.cfg, h.engine, resources)
		mustOK(t, err)
		tc, tlsErr := tlsMaterial(h.cfg.TLS, h.cfg.ID)
		mustOK(t, tlsErr)
		h.server = httptest.NewUnstartedServer(h.agent.Handler())
		h.server.EnableHTTP2 = h2
		h.server.TLS = tc
		h.server.StartTLS()
		h.client, err = NewClient(ClientConfig{Address: h.server.URL, TLS: h.controller, NodeID: h.cfg.ID, Incarnation: h.agent.Incarnation(), ControllerIdentity: h.cfg.ControllerIdentity, ClusterID: h.cfg.ClusterID, Worker: h.cfg.Worker})
		mustOK(t, err)
		service = h.client
	}
	request := h.request()
	request.TimeoutSeconds = timeoutSeconds
	instance, err := service.Create(context.Background(), request)
	mustOK(t, err)
	gatewayTLS := h.ca.identity(t, "stream-gateway")
	endpoint := ""
	if h.server != nil {
		endpoint = h.server.URL
	}
	return StreamHTTPFixtureTest{Agent: h.agent, Service: service, Instance: instance, NodeID: h.cfg.ID, Incarnation: h.agent.Incarnation(), ClusterID: h.cfg.ClusterID, NodeURL: endpoint, GatewayTLS: gatewayTLS}
}

func OutstandingDataStreamsTest(a *Agent) int64 { return a.guestTransport.active.Load() }

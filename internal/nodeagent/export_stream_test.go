package nodeagent

import (
	"context"
	"database/sql"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/worker"
	"net/http"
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
	return newStreamFixture(t, mode, h2, timeoutSeconds, port, port, nil)
}

// NewAppStreamFixtureTest uses a real application socket independent of the
// engine: removing the sandbox cannot itself shut the listener down.
func NewAppStreamFixtureTest(t *testing.T, guest http.Handler, mode string, timeoutSeconds int) StreamHTTPFixtureTest {
	t.Helper()
	base, listeners := listenApplicationPorts(t)
	f := newStreamFixture(t, mode, true, timeoutSeconds, base, base+2, func(c *Config) {
		c.HTTPPorts, c.PublicAppPorts = []int{8080, 8081}, []int{8080}
	})
	port, ok := f.Instance.HostPort(8080)
	if !ok || listeners[port] == nil {
		t.Fatal("missing application mapping")
	}
	server := httptest.NewUnstartedServer(guest)
	server.Listener.Close()
	server.Listener = listeners[port]
	server.Start()
	t.Cleanup(server.Close)
	return f
}

func newStreamFixture(t *testing.T, mode string, h2 bool, timeoutSeconds, minPort, maxPort int, configure func(*Config)) StreamHTTPFixtureTest {
	t.Helper()
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })
	h := newHarnessConfig(t, resources, minPort, maxPort)
	h.cfg.DataGatewayIdentities = []string{"stream-gateway"}
	if configure != nil {
		configure(&h.cfg)
	}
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

// NewTCPStreamTest exposes the actual single-connection journal writer for
// exercising admission stalls through the public gateway and local relay.
func NewTCPStreamTest(t *testing.T, hostPort int) (*Agent, core.Instance, *sql.DB) {
	t.Helper()
	j := newCacheJournal(t)
	i := insertCacheBinding(t, j, "sandbox")
	i.Metadata = map[string]string{guestproxy.TCPPortsMetadata: i.ID + `:[8080]`}
	i.Ports = []core.PortMapping{{GuestPort: 8080, HostPort: hostPort}, i.Ports[0]}
	_, err := j.db.Exec("UPDATE bindings SET payload=? WHERE id=?", fixtureJSON(t, instanceWire(i)), i.ID)
	mustOK(t, err)
	return &Agent{cfg: Config{ID: i.Owner.NodeID}, journal: j, lifeCtx: t.Context()}, i, j.db
}

func LockAdmissionTest(a *Agent) func() {
	a.mu.Lock()
	return a.mu.Unlock
}

func OutstandingDataStreamsTest(a *Agent) int64 { return a.guestTransport.active.Load() }

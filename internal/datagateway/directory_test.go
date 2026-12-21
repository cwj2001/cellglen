package datagateway

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func nodeSandboxID(t *testing.T, cluster string, n Node) string {
	t.Helper()
	id, err := core.NewExecutionID(core.ExecutionRouteTag(n.ID, n.Incarnation, cluster), false)
	must(t, err)
	return id
}

func TestSetNodesRouteRefresh(t *testing.T) {
	cfg, ca, nodeFiles := gatewayConfig(t)
	node := cfg.Nodes[0]
	cfg.Nodes[0].ID, cfg.Nodes[0].Identity = "other-node", "other-cert"
	id := nodeSandboxID(t, cfg.ClusterID, node)
	finish := make(chan struct{})
	relay := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.PeerCertificates[0].Subject.CommonName != cfg.GatewayIdentity || r.Header.Get(nodeagent.HeaderNodeID) != node.ID || r.Header.Get(nodeagent.HeaderIncarnation) != node.Incarnation || r.Header.Get(nodeagent.HeaderGeneration) != "1" || r.Header.Get(nodeagent.HeaderClusterID) != cfg.ClusterID {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/v1/executions/" + id + "/health":
			w.WriteHeader(http.StatusNoContent)
		case "/v1/executions/" + id + "/files":
			io.WriteString(w, "first")
			w.(http.Flusher).Flush()
			select {
			case <-finish:
				io.WriteString(w, "last")
			case <-r.Context().Done():
			}
		default:
			http.NotFound(w, r)
		}
	}))
	closed := make(chan struct{})
	markClosed := sync.OnceFunc(func() { close(closed) })
	relay.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			markClosed()
		}
	}
	var err error
	relay.TLS, err = nodeagent.ServerTLS(nodeFiles)
	must(t, err)
	relay.TLS.ClientAuth = tls.RequireAndVerifyClientCert
	relay.StartTLS()
	t.Cleanup(relay.Close)
	node.URL = relay.URL
	g, err := New(cfg)
	must(t, err)
	client, base := serveGateway(t, g, ca)
	get := func(path string, want int) *http.Response {
		t.Helper()
		resp, err := client.Do(dataRequest(t, t.Context(), http.MethodGet, base+path, id))
		must(t, err)
		if resp.StatusCode != want {
			resp.Body.Close()
			t.Fatalf("GET %s: got %d, want %d", path, resp.StatusCode, want)
		}
		return resp
	}

	get("/health", http.StatusUnauthorized).Body.Close()
	must(t, g.SetNodes([]Node{node, cfg.Nodes[0]}))
	get("/health", http.StatusNoContent).Body.Close()
	// A different URL pin, even for the same origin, retires the idle transport.
	node.URL += "/"
	must(t, g.SetNodes([]Node{node, cfg.Nodes[0]}))
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("changed node retained its idle connection")
	}
	stream := get("/files", http.StatusOK)
	defer stream.Body.Close()
	must(t, g.SetNodes(cfg.Nodes))
	get("/health", http.StatusUnauthorized).Body.Close()
	close(finish)
	body, err := io.ReadAll(stream.Body)
	if err != nil || string(body) != "firstlast" {
		t.Fatalf("removal interrupted active stream: %q, %v", body, err)
	}
}

func TestSetNodesRejectsWholeUpdate(t *testing.T) {
	cfg, _, _ := gatewayConfig(t)
	g, err := New(cfg)
	must(t, err)
	defer g.Close()
	id := nodeSandboxID(t, cfg.ClusterID, cfg.Nodes[0])
	original, err := g.resolve(id)
	must(t, err)
	added := Node{ID: "node-b", Incarnation: "inc-b", Identity: "cert-b", URL: "https://node-b.example"}
	addedID := nodeSandboxID(t, cfg.ClusterID, added)
	checkRejected := func(t *testing.T, nodes []Node) {
		t.Helper()
		if err := g.SetNodes(nodes); err == nil {
			t.Fatal("accepted invalid directory")
		}
		if got, err := g.resolve(id); err != nil || got != original {
			t.Fatal("failed update displaced the previous client")
		}
		if _, err := g.resolve(addedID); err != nodeagent.ErrNotFound {
			t.Fatal("failed update published a partial directory")
		}
	}
	for name, change := range map[string]func(*Node){
		"incarnation":        func(n *Node) { n.Incarnation = "" },
		"gateway identity":   func(n *Node) { n.Identity = cfg.GatewayIdentity },
		"non-HTTPS":          func(n *Node) { n.URL = "http://node-c.example" },
		"non-origin":         func(n *Node) { n.URL += "/private" },
		"duplicate ID":       func(n *Node) { n.ID = added.ID },
		"duplicate owner":    func(n *Node) { n.ID, n.Incarnation = added.ID, added.Incarnation },
		"duplicate identity": func(n *Node) { n.Identity = added.Identity },
		"duplicate origin":   func(n *Node) { n.URL = "https://NODE-B.example:443/" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := Node{ID: "node-c", Incarnation: "inc-c", Identity: "cert-c", URL: "https://node-c.example"}
			change(&bad)
			checkRejected(t, []Node{added, bad})
		})
	}
	// Reuse needs no TLS reload, but constructing a new client must still fail closed.
	must(t, os.Remove(cfg.TLS.CertFile))
	must(t, g.SetNodes(cfg.Nodes))
	checkRejected(t, []Node{cfg.Nodes[0], added})
}

func TestSetNodesClientPinsAndEmptyDirectory(t *testing.T) {
	cfg, _, _ := gatewayConfig(t)
	g, err := New(cfg)
	must(t, err)
	defer g.Close()
	nodes := []Node{cfg.Nodes[0]}
	id := nodeSandboxID(t, cfg.ClusterID, nodes[0])
	original, err := g.resolve(id)
	must(t, err)
	must(t, g.SetNodes(nodes))
	nodes[0].Identity = "new-cert"
	if got, err := g.resolve(id); err != nil || got != original {
		t.Fatal("unchanged node lost its client")
	}
	must(t, g.SetNodes(nodes))
	changed, err := g.resolve(id)
	if err != nil || changed == original {
		t.Fatal("new peer identity did not replace the pinned client")
	}
	nodes[0].Incarnation = "next"
	must(t, g.SetNodes(nodes))
	if _, err := g.resolve(id); err != nodeagent.ErrNotFound {
		t.Fatal("previous incarnation still routable")
	}
	id = nodeSandboxID(t, cfg.ClusterID, nodes[0])
	if got, err := g.resolve(id); err != nil || got == changed {
		t.Fatal("new incarnation did not get its own client")
	}
	must(t, g.SetNodes(nil))
	if _, err := g.resolve(id); err != nodeagent.ErrNotFound {
		t.Fatal("empty directory retained a route")
	}
	must(t, g.SetNodes(cfg.Nodes))
	must(t, g.Close())
	if err := g.SetNodes(cfg.Nodes); err == nil {
		t.Fatal("refresh reopened a closed gateway")
	}
}

func TestSetNodesConcurrentResolve(t *testing.T) {
	cfg, _, _ := gatewayConfig(t)
	g, err := New(cfg)
	must(t, err)
	defer g.Close()
	id := nodeSandboxID(t, cfg.ClusterID, cfg.Nodes[0])
	original, err := g.resolve(id)
	must(t, err)
	both := []Node{{ID: "node-b", Incarnation: "inc-b", Identity: "cert-b", URL: "https://node-b.example"}, cfg.Nodes[0]}
	other := nodeSandboxID(t, cfg.ClusterID, both[0])
	var group sync.WaitGroup
	start := make(chan struct{})
	for range 4 {
		group.Go(func() {
			<-start
			for range 500 {
				if got, err := g.resolve(id); err != nil || got != original {
					t.Error("stable owner disappeared or changed during refresh")
					return
				}
				if got, err := g.resolve(other); !(got == nil && err == nodeagent.ErrNotFound || got != nil && err == nil && got != original) {
					t.Error("transient owner resolved to an invalid target")
					return
				}
			}
		})
	}
	for range 2 {
		group.Go(func() {
			<-start
			for range 10 {
				for _, nodes := range [][]Node{both, cfg.Nodes} {
					if err := g.SetNodes(nodes); err != nil {
						t.Error(err)
						return
					}
				}
			}
		})
	}
	close(start)
	group.Wait()
}

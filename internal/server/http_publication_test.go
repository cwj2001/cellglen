package server

import (
	"io"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/cwj2001/cellglen/internal/nodeagent"
)

// This exercises public TLS, real PG policy, node mTLS/journal and real HTTP.
// The existing in-process engine is not native VM or physical-resource proof.
func TestControllerApplicationPathsCannotEnterManagement(t *testing.T) {
	var effects atomic.Int64
	appHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, key := range []string{"E2b-Sandbox-Id", "E2b-Sandbox-Port", "X-Access-Token", "X-API-KEY", nodeagent.HeaderNodeID, nodeagent.HeaderIncarnation, nodeagent.HeaderGeneration, nodeagent.HeaderClusterID} {
			if len(r.Header.Values(key)) != 0 {
				t.Error("platform credential reached the application")
				http.Error(w, "credential isolation failed", http.StatusBadRequest)
				return
			}
		}
		if r.Header.Get("Authorization") != "Bearer application-owned" {
			t.Error("application authorization was altered")
			http.Error(w, "application authorization failed", http.StatusUnauthorized)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1024))
		if err != nil {
			t.Error("application request body unavailable")
			return
		}
		effects.Add(1)
		proof := fmtHash(r.Method + "|" + r.URL.EscapedPath() + "|" + r.URL.RawQuery + "|" + string(body))
		writeJSON(w, http.StatusOK, map[string]string{"proof": proof})
	})
	portMin, portMax := listenApplicationPair(t, appHandler)
	fixture := newControllerHTTPFixtureWithNodeConfiguration(t, nil, 1, 1, nil, func(_ int, cfg *nodeagent.Config) {
		cfg.HTTPPorts = []int{8080}
		cfg.PortMin, cfg.PortMax = portMin, portMax
	})
	created := fixture.create(http.StatusCreated)
	id, token := created["sandboxID"].(string), created["envdAccessToken"].(string)
	headers := map[string]string{"E2b-Sandbox-Id": id, "E2b-Sandbox-Port": "8080", "X-Access-Token": token, "Authorization": "Bearer application-owned"}
	for _, route := range []struct{ method, path string }{{http.MethodGet, "/healthz"}, {http.MethodPost, "/v2/sandboxes"}, {http.MethodGet, "/internal/nodes"}} {
		body := "application-computation"
		result := fixture.request(fixture.public, route.method, route.path+"?encoded=%2F&space=one+two", body, headers, http.StatusOK)
		want := fmtHash(route.method + "|" + route.path + "|encoded=%2F&space=one+two|" + body)
		if result["proof"] != want {
			t.Fatal("application path/query/body was changed or entered management")
		}
	}
	if effects.Load() != 3 {
		t.Fatal("application requests were lost or repeated")
	}
	headers["X-Access-Token"] = "wrong-token"
	fixture.request(fixture.public, http.MethodPost, "/v2/sandboxes", "unauthorized", headers, http.StatusUnauthorized)
	headers["X-Access-Token"] = token
	headers["E2b-Sandbox-Port"] = "8081"
	fixture.request(fixture.public, http.MethodPost, "/v2/sandboxes", "undeclared", headers, http.StatusForbidden)
	if effects.Load() != 3 {
		t.Fatal("rejected application request reached a backend")
	}
	fixture.request(fixture.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
	headers["E2b-Sandbox-Port"] = "8080"
	fixture.request(fixture.public, http.MethodGet, "/healthz", "removed", headers, http.StatusUnauthorized)
	if effects.Load() != 3 {
		t.Fatal("removed sandbox retained positive application authorization")
	}
}

// Both possible allocations serve the same app: the assertion does not pin an
// allocator's incidental choice of ascending versus descending host ports.
func listenApplicationPair(t *testing.T, handler http.Handler) (int, int) {
	t.Helper()
	for attempt := 0; attempt < 32; attempt++ {
		first, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := first.Addr().(*net.TCPAddr).Port
		if port <= 1024 {
			first.Close()
			continue
		}
		second, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port-1)))
		if err != nil {
			first.Close()
			continue
		}
		server := &http.Server{Handler: handler}
		t.Cleanup(func() { server.Close(); first.Close(); second.Close() })
		go server.Serve(first)
		go server.Serve(second)
		return port - 1, port
	}
	t.Fatal("cannot prepare an owned adjacent HTTP listener pair")
	return 0, 0
}

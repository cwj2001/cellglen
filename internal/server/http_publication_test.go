package server

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/guestproxy"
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
	routes := []struct{ method, path string }{
		{http.MethodGet, "/healthz"}, {http.MethodGet, "/livez"}, {http.MethodGet, "/readyz"},
		{http.MethodPost, "/v2/sandboxes"}, {http.MethodGet, "/internal/nodes"},
		{http.MethodGet, "/v2/cluster/events"}, {http.MethodPost, "/v2/nodes/node-a/drain"},
	}
	for _, route := range routes {
		body := "application-computation"
		result := fixture.request(fixture.public, route.method, route.path+"?encoded=%2F&space=one+two", body, headers, http.StatusOK)
		want := fmtHash(route.method + "|" + route.path + "|encoded=%2F&space=one+two|" + body)
		if result["proof"] != want {
			t.Fatal("application path/query/body was changed or entered management")
		}
	}
	if effects.Load() != int64(len(routes)) {
		t.Fatal("application requests were lost or repeated")
	}
	headers["X-Access-Token"] = "wrong-token"
	fixture.request(fixture.public, http.MethodPost, "/v2/sandboxes", "unauthorized", headers, http.StatusUnauthorized)
	headers["X-Access-Token"] = token
	headers["E2b-Sandbox-Port"] = "8081"
	fixture.request(fixture.public, http.MethodPost, "/v2/sandboxes", "undeclared", headers, http.StatusForbidden)
	if effects.Load() != int64(len(routes)) {
		t.Fatal("rejected application request reached a backend")
	}
	fixture.request(fixture.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
	headers["E2b-Sandbox-Port"] = "8080"
	fixture.request(fixture.public, http.MethodGet, "/healthz", "removed", headers, http.StatusGone)
	if effects.Load() != int64(len(routes)) {
		t.Fatal("removed sandbox retained positive application authorization")
	}
}

func TestSandboxHTTPPortsAndScopedToken(t *testing.T) {
	for _, remote := range []bool{false, true} {
		t.Run(map[bool]string{false: "local", true: "relay"}[remote], func(t *testing.T) {
			cfg, engine := newJournalHTTPNode(t, "base", 5)
			cfg.HTTPPorts = []int{8080, 8081}
			cfg.PortMin, cfg.PortMax = listenApplicationPair(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Access-Token") != "" {
					t.Error("scoped credential reached application")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			cfg.PortMax++ // Reserve the third mapping for envd.
			f := newJournalHTTPFixture(t, cfg, engine, remote, httptest.NewServer)
			for _, body := range []string{`{"httpPorts":[49983]}`, `{"httpPorts":null}`, `{"httpPorts":[8080],"metadata":{"cellglen.httpPorts":"[]"}}`} {
				f.request(f.public, "POST", "/sandboxes", body, nil, 400)
			}
			created := f.request(f.public, "POST", "/v2/sandboxes", `{"httpPorts":[8080,8080],"metadata":{"project":"demo"}}`, nil, 201)
			id, token := created["sandboxID"].(string), created["envdAccessToken"].(string)
			scoped, err := guestproxy.MintScopedPortToken(token, id, 8080, time.Now().Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			hostRequest(t, f, "GET", "http://8080-"+id+".apps.example/livez", "", scoped, "", 204)
			hostRequest(t, f, "GET", "http://8081-"+id+".apps.example/", "", scoped, "", 401)
			hostRequest(t, f, "GET", "http://8081-"+id+".apps.example/", "", token, "", 403)
			f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
			created = f.request(f.public, "POST", "/sandboxes", `{"httpPorts":[]}`, nil, 201)
			id, token = created["sandboxID"].(string), created["envdAccessToken"].(string)
			hostRequest(t, f, "GET", "http://8080-"+id+".apps.example/", "", token, "", 403)
			f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
		})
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

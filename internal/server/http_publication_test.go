package server

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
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
			created := f.request(f.public, "POST", "/v2/sandboxes", `{"httpPorts":[8080,8080],"tcpPorts":[8080,8081],"metadata":{"project":"demo"}}`, nil, 201)
			id, token := created["sandboxID"].(string), created["envdAccessToken"].(string)
			ports := "/v2/sandboxes/" + id + "/ports/"
			endpoint := ports + "8080/token"
			f.request(f.public, "POST", endpoint, "", map[string]string{"X-API-KEY": "wrong"}, 401)
			f.request(f.public, "POST", "/v2/sandboxes/missing/ports/8080/token", "", nil, 404)
			for _, port := range []string{"0", "-1", "+8080", "08080", "8080a", "49983", "65536"} {
				f.request(f.public, "POST", ports+port+"/token", "", nil, 400)
			}
			for _, body := range []string{`{"ttlSeconds":9}`, `{"ttlSeconds":3601}`, `{"ttlSeconds":1.5}`, `{"ttlSeconds":null}`, `null`, `{"ttlSeconds":`, `{} {}`, `{"port":8080}`} {
				f.request(f.public, "POST", endpoint, body, nil, 400)
			}
			f.request(f.public, "POST", ports+"8081/token", "", nil, 403) // TCP only.
			f.request(f.public, "POST", ports+"8082/token", "", nil, 403)

			mint := func(body io.Reader, ttl int) string {
				t.Helper()
				before := time.Now().Truncate(time.Second)
				r, err := http.NewRequest("POST", f.server.URL+endpoint, body)
				if err != nil {
					t.Fatal(err)
				}
				r.Header.Set("X-API-KEY", f.key)
				res, err := f.public.Do(r)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				var result struct {
					Token     string    `json:"token"`
					Port      int       `json:"port"`
					ExpiresAt time.Time `json:"expiresAt"`
				}
				validJSON := json.NewDecoder(res.Body).Decode(&result) == nil
				if res.StatusCode != 200 || res.Header.Get("Cache-Control") != "no-store" || !validJSON ||
					result.Port != 8080 || result.Token == token {
					t.Fatalf("invalid preview token response: status=%d port=%d", res.StatusCode, result.Port)
				}
				duration := time.Duration(ttl) * time.Second
				if result.ExpiresAt.Before(before.Add(duration)) || result.ExpiresAt.After(time.Now().Truncate(time.Second).Add(duration)) ||
					guestproxy.VerifyScopedPortToken(token, result.Token, id, 8080, result.ExpiresAt.Add(-time.Second)) != nil ||
					guestproxy.VerifyScopedPortToken(token, result.Token, id, 8080, result.ExpiresAt) != guestproxy.ErrExpiredScopedPortToken {
					t.Fatal("preview token has incorrect scope or expiration")
				}
				return result.Token
			}
			scoped := mint(nil, 300)
			mint(io.NopCloser(strings.NewReader("")), 300) // Empty, unknown-length HTTP/1 body.
			mint(strings.NewReader(`{}`), 300)
			mint(strings.NewReader(`{"ttlSeconds":10}`), 10)
			mint(strings.NewReader(`{"ttlSeconds":3600}`), 3600)
			hostRequest(t, f, "GET", "http://8080-"+id+".apps.example/livez", "", scoped, "", 204)
			hostRequest(t, f, "GET", "http://8081-"+id+".apps.example/", "", scoped, "", 401)
			hostRequest(t, f, "GET", "http://8081-"+id+".apps.example/", "", token, "", 403)
			hostRequest(t, f, "GET", "http://49983-"+id+".apps.example/health", "", scoped, "", 401)
			if _, _, err := dialTCPTunnel(f, remote, id, 8080, scoped, 401); err != nil {
				t.Fatal(err)
			}
			f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
			f.request(f.public, "POST", endpoint, "", nil, 404)
			created = f.request(f.public, "POST", "/sandboxes", `{"httpPorts":[]}`, nil, 201)
			otherID, otherKey := created["sandboxID"].(string), created["envdAccessToken"].(string)
			if guestproxy.VerifyScopedPortToken(token, scoped, otherID, 8080, time.Now()) != guestproxy.ErrInvalidScopedPortToken {
				t.Fatal("preview token was not bound to its sandbox ID")
			}
			hostRequest(t, f, "GET", "http://8080-"+otherID+".apps.example/", "", scoped, "", 401)
			hostRequest(t, f, "GET", "http://8080-"+otherID+".apps.example/", "", otherKey, "", 403)
			f.request(f.public, "DELETE", "/sandboxes/"+otherID, "", nil, 204)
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

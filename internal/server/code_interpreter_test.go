package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/codeinterp"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/envd"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

// Run the same contract on every workstation, and through New's production
// dispatcher and TLS listener when the repository's PostgreSQL fixture is set.
func TestCodeInterpreterHTTP(t *testing.T) {
	const key = "interpreter-key"
	app := &Server{sandboxGateway: &sandboxGateway{
		cfg: Config{ClusterID: "ci-test", ManagementBodyTimeoutSeconds: 5}, router: newExecutionRouter(time.Minute),
		apiKeyHash: sha256.Sum256([]byte(key)), prevAPIKeyHash: sha256.Sum256([]byte("previous-key")), hasPrevAPIKey: true,
	}}
	app.handler = app.routes()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)
	exerciseCodeInterpreter(t, app, srv.Client(), srv.URL, key)
}

func TestCodeInterpreterServerNew(t *testing.T) {
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(cfg *Config) {
		cfg.PreviousAPIKeySHA256 = fmtHash("previous-key")
	})
	exerciseCodeInterpreter(t, f.app, f.public, f.server.URL, f.key)
}

func TestCodeInterpreterAutoPause(t *testing.T) {
	for _, remote := range []bool{false, true} {
		t.Run(fmt.Sprintf("remote=%t", remote), func(t *testing.T) {
			t.Parallel()
			guest := http.NewServeMux()
			f, engine := autoPauseHTTPFixtureWithApp(t, remote, guest)
			created := f.request(f.public, "POST", "/v2/sandboxes", `{"autoPause":true,"timeout":2}`, nil, 201)
			id, token := created["sandboxID"].(string), created["envdAccessToken"].(string)
			guest.Handle("/", interpreterGuest(t, token).Config.Handler)
			t.Cleanup(f.app.closeCodeInterpreter)
			path := "/v1/sandboxes/" + id
			contexts, execute := path+"/code/contexts", path+"/code/execute"
			const cell = `{"code":"6 * 7"}`

			// Listing contexts does not start a guest process, but still needs
			// the same authenticated wake as a new kernel.
			f.request(f.public, "POST", path+"/suspend", `{"level":"hibernate","operationID":"list"}`, nil, 200)
			f.request(f.public, "GET", contexts, "", nil, 200)
			if engine.restores.Load() != 1 {
				t.Fatal("API-key context lookup did not wake the sandbox")
			}
			waitHTTPAutoPause(t, f, id, "hibernated")
			hostRequest(t, f, "POST", execute, cell, "", "", 401)
			hostRequest(t, f, "POST", execute, cell, "wrong", "", 401)
			f.request(f.public, "POST", execute, cell, map[string]string{"X-Access-Token": "wrong"}, 401)
			f.request(f.public, "POST", contexts, `{}`, map[string]string{"X-API-KEY": "wrong", "X-Access-Token": token}, 401)
			// A guest selector must not turn an unexposed envd path into an API call.
			host, err := SandboxHost(core.EnvdPort, id, created["domain"].(string))
			if err != nil {
				t.Fatal(err)
			}
			hostRequest(t, f, "GET", "http://"+host+contexts, "", token, "", 403)
			hostRequest(t, f, "GET", contexts, "", token, id, 403)
			if info := f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 200); info["state"] != "hibernated" || engine.restores.Load() != 1 {
				t.Fatal("rejected request woke the sandbox")
			}

			t.Run("concurrent execute", func(t *testing.T) {
				for n := range 4 {
					t.Run(fmt.Sprint(n), func(t *testing.T) {
						t.Parallel()
						body := hostRequest(t, f, "POST", execute, cell, token, "", 200)
						var res codeinterp.ExecuteResponse
						if err := json.Unmarshal([]byte(body), &res); err != nil || res.Error != nil || len(res.Results) != 1 || res.Results[0].Text != "42" {
							t.Fatalf("execution after wake: %s (%v)", body, err)
						}
					})
				}
			})
			if engine.restores.Load() != 2 {
				t.Fatalf("concurrent requests caused %d additional restores, want one", engine.restores.Load()-1)
			}
			f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
		})
	}
}

func interpreterGuest(t *testing.T, token string) *httptest.Server {
	t.Helper()
	dir := t.TempDir()
	write := func(name, contents string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(contents), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	passwd := write("passwd", fmt.Sprintf("user:x:%d:%d::%s:/bin/sh\n", os.Getuid(), os.Getgid(), dir), 0600)
	group := write("group", fmt.Sprintf("user:x:%d:user\n", os.Getgid()), 0600)
	write("kernel.py", codeinterp.KernelScript, 0600)
	entry := write("entry", "#!/bin/sh\nexec python3 -u \"$HOME/kernel.py\" \"$@\"\n", 0700)
	guest := envd.NewServer(envd.Config{IsNotFC: true, PasswdPath: passwd, GroupPath: group})
	handler := guest.Handler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only remap the absolute guest entrypoint; never install into host /usr.
		if r.URL.Path == "/filesystem.Filesystem/Stat" || r.URL.Path == "/process.Process/Start" {
			body, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Contains(body, []byte(codeinterp.PreinstalledEntrypoint)) {
				http.Error(w, "missing guest path", 400)
				return
			}
			body = bytes.Replace(body, []byte(codeinterp.PreinstalledEntrypoint), []byte(entry), 1)
			if r.URL.Path == "/process.Process/Start" {
				binary.BigEndian.PutUint32(body[1:5], uint32(len(body)-5))
			}
			r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(guest.Close)
	resp, err := srv.Client().Post(srv.URL+"/init", "application/json", strings.NewReader(fmt.Sprintf(`{"accessToken":%q}`, token)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("envd init: %s", resp.Status)
	}
	return srv
}

func exerciseCodeInterpreter(t *testing.T, app *Server, client *http.Client, origin, key string) {
	t.Helper()
	svc := newE2BCompatMockService(t, "interpreter-node", app.cfg.ClusterID)
	info, err := svc.Info(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	create := func() core.Instance {
		id, err := core.NewExecutionID(info.RouteTag, false)
		if err != nil {
			t.Fatal(err)
		}
		i, err := svc.Create(t.Context(), nodeagent.CreateRequest{ID: id, TemplateID: "base", TimeoutSeconds: 300})
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	a, b := create(), create()
	svc.envdSrv = interpreterGuest(t, a.AccessToken)
	t.Cleanup(app.closeCodeInterpreter)
	node := &executionNode{config: core.NodeConfig{ID: info.Owner.NodeID, TemplateID: "base"}, service: svc, info: info}
	if err := app.router.install(node); err != nil {
		t.Fatal(err)
	}
	base := "/v1/sandboxes/" + a.ID + "/code/"
	contexts := base + "contexts"
	api := http.Header{"X-API-KEY": {key}}
	token := http.Header{"X-Access-Token": {a.AccessToken}}
	call := func(method, path, body string, headers http.Header, want int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, origin+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for name, values := range headers {
			for _, value := range values {
				req.Header.Add(name, value)
			}
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s %s: status %d want %d, error=%v, body=%s", method, path, resp.StatusCode, want, err, data)
		}
		return data
	}
	for _, tc := range []struct {
		name    string
		headers http.Header
		message string
	}{
		{"missing", nil, "invalid credentials"},
		{"bad key", http.Header{"X-API-KEY": {"wrong"}}, "invalid API key"},
		{"bad key good token", http.Header{"X-API-KEY": {"wrong"}, "X-Access-Token": {a.AccessToken}}, "invalid API key"},
		{"empty key", http.Header{"X-API-KEY": {""}, "X-Access-Token": {a.AccessToken}}, "invalid API key"},
		{"two keys", http.Header{"X-API-KEY": {key, key}}, "invalid API key"},
		{"bad token good key", http.Header{"X-API-KEY": {key}, "X-Access-Token": {"wrong"}}, "invalid sandbox credentials"},
		{"bad token", http.Header{"X-Access-Token": {"wrong"}}, "invalid sandbox credentials"},
		{"empty token", http.Header{"X-API-KEY": {key}, "X-Access-Token": {""}}, "invalid sandbox credentials"},
		{"two tokens", http.Header{"X-Access-Token": {a.AccessToken, a.AccessToken}}, "invalid sandbox credentials"},
		{"cross sandbox", http.Header{"X-Access-Token": {b.AccessToken}}, "invalid sandbox credentials"},
	} {
		data := call("POST", base+"execute", `{"code":"1"}`, tc.headers, 401)
		if !bytes.Contains(data, []byte(tc.message)) {
			t.Errorf("%s: %s", tc.name, data)
		}
	}
	for _, h := range []http.Header{api, token, {"X-API-KEY": {"previous-key"}}, {"X-API-KEY": {key}, "X-Access-Token": {a.AccessToken}}} {
		if data := call("GET", contexts, "", h, 200); strings.TrimSpace(string(data)) != "[]" {
			t.Fatalf("initial contexts: %s", data)
		}
	}
	for _, body := range []string{`{"language":"ruby"}`, `{"cwd":"bad\npath"}`, `{"unknown":true}`} {
		call("POST", contexts, body, api, 400)
	}
	call("POST", contexts, `{"cwd":"/nonexistent/cellglen-test-directory"}`, api, 502)
	for _, body := range []string{`{"code":"1","timeoutMs":49}`, `{"code":"1","envVars":{"1key":"v"}}`, `{"code":"1","language":"node"}`, `{"code":"` + strings.Repeat("#", maxCodeBodyBytes) + `"}`} {
		call("POST", base+"execute", body, api, 400)
	}
	var explicit codeinterp.ContextInfo
	if err := json.Unmarshal(call("POST", contexts, `{"language":"PYTHON"}`, token, 201), &explicit); err != nil || explicit.ID == "" || explicit.Language != "python" || explicit.CreatedAt.IsZero() {
		t.Fatalf("created: %+v, %v", explicit, err)
	}
	execCell := func(request codeinterp.ExecuteRequest, h http.Header) codeinterp.ExecuteResponse {
		t.Helper()
		body, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		var res codeinterp.ExecuteResponse
		if err := json.Unmarshal(call("POST", base+"execute", string(body), h, 200), &res); err != nil || res.ContextID == "" || res.Results == nil || res.Logs.Stdout == nil || res.Logs.Stderr == nil {
			t.Fatalf("execute response: %+v, %v", res, err)
		}
		return res
	}
	first := execCell(codeinterp.ExecuteRequest{Code: "x = 41\n#" + strings.Repeat("a", 70<<10)}, api)
	second := execCell(codeinterp.ExecuteRequest{Code: "x + 1"}, token)
	if first.Error != nil || first.ContextID == explicit.ID || second.ContextID != first.ContextID || second.ExecutionCount != 2 || len(second.Results) != 1 || second.Results[0].Text != "42" {
		t.Fatalf("persistence: %+v, %+v", first, second)
	}
	var list []codeinterp.ContextInfo
	if err := json.Unmarshal(call("GET", contexts, "", token, 200), &list); err != nil || len(list) != 2 || list[0].ID != explicit.ID || list[1].ID != first.ContextID {
		t.Fatalf("contexts: %+v, %v", list, err)
	}
	isolated := execCell(codeinterp.ExecuteRequest{ContextID: explicit.ID, Code: "x"}, api)
	if isolated.Error == nil || isolated.Error.Name != "NameError" {
		t.Fatalf("context isolation: %+v", isolated)
	}
	rich := execCell(codeinterp.ExecuteRequest{ContextID: explicit.ID, Code: `import sys
print("out")
print("err", file=sys.stderr)
class R:
    def _repr_html_(self): return "<b>ok</b>"
display(R())
{"answer": 42}`}, token)
	if rich.Error != nil || !slices.Equal(rich.Logs.Stdout, []string{"out"}) || !slices.Equal(rich.Logs.Stderr, []string{"err"}) || len(rich.Results) != 2 || rich.Results[0].HTML != "<b>ok</b>" || !rich.Results[1].IsMainResult || rich.Results[1].JSON == nil {
		t.Fatalf("display: %+v", rich)
	}
	for _, tc := range []struct{ code, name string }{{"1 / 0", "ZeroDivisionError"}, {"while True: pass", "TimeoutError"}} {
		res := execCell(codeinterp.ExecuteRequest{Code: tc.code, TimeoutMs: 100}, api)
		if res.Error == nil || res.Error.Name != tc.name || res.Error.Traceback == "" || res.Error.Value == "" {
			t.Fatalf("%s: %+v", tc.name, res.Error)
		}
	}
	call("DELETE", contexts+"/"+explicit.ID, "", token, 204)
	call("DELETE", contexts+"/"+explicit.ID, "", api, 404)
	call("POST", base+"execute", fmt.Sprintf(`{"contextID":%q,"code":"1"}`, explicit.ID), api, 404)
	var emptyBodyContext codeinterp.ContextInfo
	if err := json.Unmarshal(call("POST", contexts, "", api, 201), &emptyBodyContext); err != nil || emptyBodyContext.Language != "python" {
		t.Fatalf("context from empty body: %+v, %v", emptyBodyContext, err)
	}
	if _, err := svc.Suspend(t.Context(), a.ID, "pause", ""); err != nil {
		t.Fatal(err)
	}
	call("GET", contexts, "", token, 409)
	if len(app.codeInterpreter().ListContexts(a.ID)) != 0 {
		t.Fatal("paused sandbox kept a kernel")
	}
	if _, err := svc.Resume(t.Context(), a.ID, ""); err != nil {
		t.Fatal(err)
	}
	for range codeinterp.MaxContextsPerSandbox {
		call("POST", contexts, `{}`, api, 201)
	}
	call("POST", contexts, `{}`, api, 429)
	call("DELETE", "/sandboxes/"+a.ID, "", api, 204)
	if len(app.codeInterpreter().ListContexts(a.ID)) != 0 {
		t.Fatal("removed sandbox kept a kernel")
	}
	call("GET", contexts, "", api, 404)
	if data := call("GET", contexts, "", token, 401); !bytes.Contains(data, []byte("invalid sandbox credentials")) {
		t.Fatalf("token-only existence leak: %s", data)
	}
}

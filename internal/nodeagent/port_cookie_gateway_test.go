package nodeagent_test

import (
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func TestScopedPortCookieOriginBeforeRelay(t *testing.T) {
	const domain = "apps.example.com"
	var calls atomic.Int32
	fixture := nodeagent.NewAppStreamFixtureTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}), "controller-relay", 60)
	i := fixture.Instance
	token, err := guestproxy.MintScopedPortToken(i.AccessToken, i.ID, 8080, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	ingress := datagateway.NewHandlerWithOptions(func(string) (datagateway.DataTarget, error) {
		return fixture.Service, nil
	}, datagateway.HandlerOptions{SandboxDomain: domain, AllowScopedPortCookie: true})
	public := httptest.NewTLSServer(ingress)
	defer public.Close()
	client := public.Client()
	client.Timeout = 5 * time.Second
	host := "8080-" + i.ID + "." + domain
	for _, tc := range []struct {
		method, origin string
		status         int
	}{
		{"POST", "https://8080-sibling." + domain, 403},
		{"POST", "https://" + host, 204},
		{"GET", "", 204},
	} {
		req, err := http.NewRequestWithContext(t.Context(), tc.method, public.URL+"/preview", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		req.AddCookie((guestproxy.InspectOptions{}).NewScopedPortCookie(token))
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Fatalf("%s Origin %q: HTTP %d, want %d", tc.method, tc.origin, resp.StatusCode, tc.status)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("guest received %d requests", calls.Load())
	}
}

func TestScopedPortCookieThroughExecutionNode(t *testing.T) {
	const domain, port = "apps.example.com", 8080
	const secureName, insecureName = "__Host-cellglen_port_token", "cellglen_port_token"
	for _, mode := range []string{"local", "controller-relay", "gateway"} {
		t.Run(mode, func(t *testing.T) {
			var guestCalls atomic.Int32
			fixture := nodeagent.NewAppStreamFixtureTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				guestCalls.Add(1)
				if len(r.Header.Values("X-Access-Token")) != 0 || len(r.Header.Values(nodeagent.HeaderPortTokenAuth)) != 0 {
					t.Error("platform credential or relay authentication mode reached the guest")
				}
				fmt.Fprintf(w, "%s|%s", r.URL.EscapedPath(), strings.Join(r.Header.Values("Cookie"), "; "))
			}), mode, 60)
			instance := fixture.Instance
			mint := func(id string, p int, until time.Time) string {
				t.Helper()
				token, err := guestproxy.MintScopedPortToken(instance.AccessToken, id, p, until)
				if err != nil {
					t.Fatal(err)
				}
				return token
			}
			now := time.Now()
			token := mint(instance.ID, port, now.Add(time.Minute))
			resolve := func(string) (datagateway.DataTarget, error) { return fixture.Service, nil }
			opts := datagateway.HandlerOptions{SandboxDomain: domain, AllowScopedPortCookie: true, PublicAppPorts: []int{port}}
			var ingress http.Handler
			wantSite := http.SameSiteLaxMode
			if mode == "gateway" {
				gateway, err := datagateway.New(datagateway.Config{
					Listen: ":0", ClusterID: fixture.ClusterID, GatewayIdentity: "stream-gateway", TLS: fixture.GatewayTLS,
					PublicTLS:     datagateway.PublicTLS{CertFile: fixture.GatewayTLS.CertFile, KeyFile: fixture.GatewayTLS.KeyFile},
					Nodes:         []datagateway.Node{{ID: fixture.NodeID, Incarnation: fixture.Incarnation, Identity: fixture.NodeID, URL: fixture.NodeURL}},
					SandboxDomain: domain, PublicAppPorts: []int{port}, AllowScopedPortCookie: true, ScopedPortCookieSameSite: "none",
				})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { gateway.Close() })
				ingress = gateway
				wantSite = http.SameSiteNoneMode
			} else {
				ingress = datagateway.NewHandlerWithOptions(resolve, opts)
			}
			public := httptest.NewTLSServer(ingress)
			t.Cleanup(public.Close)
			client := public.Client()
			client.Timeout = 5 * time.Second
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			do := func(method, path string, p int, headers http.Header, body string, status int) (*http.Response, string) {
				t.Helper()
				r, err := http.NewRequestWithContext(t.Context(), method, public.URL+path, strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				r.Host = strconv.Itoa(p) + "-" + instance.ID + "." + domain
				if headers != nil {
					r.Header = headers
				}
				res, err := client.Do(r)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				data, err := io.ReadAll(res.Body)
				if err != nil || status != 0 && res.StatusCode != status || status == 0 && res.StatusCode < 400 {
					t.Fatalf("status = %d, want %d (body %q; read error %v)", res.StatusCode, status, data, err)
				}
				return res, string(data)
			}
			checkBootstrap := func(res *http.Response, wantLocation string, success bool) {
				t.Helper()
				if res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Referrer-Policy") != "no-referrer" || res.Header.Get("Location") != wantLocation {
					t.Fatal("incorrect bootstrap cache, referrer, or redirect policy")
				}
				cookies := res.Cookies()
				if !success {
					if len(cookies) != 0 {
						t.Fatal("refused bootstrap issued a cookie")
					}
					return
				}
				if len(cookies) != 1 || cookies[0].Name != secureName || cookies[0].Value != token || cookies[0].Domain != "" ||
					cookies[0].Path != "/" || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != wantSite {
					t.Fatal("incorrect browser credential attributes")
				}
			}
			auth := guestproxy.PortCookieBootstrapPath
			query := func(token, next string) string {
				return auth + "?" + (url.Values{"token": {token}, "next": {next}}).Encode()
			}
			headerToken := func(token string) http.Header { return http.Header{"X-Access-Token": {token}} }
			res, _ := do(http.MethodGet, query(token, "/preview?tab=one#note"), port, nil, "", 303)
			checkBootstrap(res, "/preview?tab=one#note", true)
			res, _ = do(http.MethodGet, auth, port, headerToken(token), "", 303)
			checkBootstrap(res, "/", true)
			res, _ = do(http.MethodPost, auth, port, http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, "token="+url.QueryEscape(token), 204)
			checkBootstrap(res, "", true)
			var form strings.Builder
			multipartForm := multipart.NewWriter(&form)
			if err := multipartForm.WriteField("token", token); err != nil {
				t.Fatal(err)
			}
			if err := multipartForm.Close(); err != nil {
				t.Fatal(err)
			}
			res, _ = do(http.MethodPost, auth, port, http.Header{"Content-Type": {multipartForm.FormDataContentType()}}, form.String(), 204)
			checkBootstrap(res, "", true)
			res, _ = do(http.MethodPost, auth, port, headerToken(token), "not relayed", 204)
			checkBootstrap(res, "", true)
			for _, next := range []string{"https://elsewhere.example.com/", "//elsewhere.example.com/", `/\elsewhere.example.com`, "/%2felsewhere.example.com", "/%5Celsewhere.example.com", "/leading\tspace", "/note%0d%0a"} {
				res, _ := do(http.MethodGet, query(token, next), port, nil, "", 400)
				checkBootstrap(res, "", false)
			}
			for _, bad := range []string{instance.AccessToken, mint(instance.ID, port, now.Add(-time.Minute)), mint("other-sandbox", port, now.Add(time.Minute)), mint(instance.ID, port+1, now.Add(time.Minute))} {
				res, _ := do(http.MethodGet, query(bad, "/"), port, nil, "", 401)
				checkBootstrap(res, "", false)
			}
			res, _ = do(http.MethodGet, query(token, "/"), port, headerToken(instance.AccessToken), "", 401)
			checkBootstrap(res, "", false)
			res, _ = do(http.MethodPost, query(token, "/"), port, nil, "", 401)
			checkBootstrap(res, "", false)
			res, _ = do(http.MethodPost, auth, port, http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, "token="+strings.Repeat("x", 4096), 400)
			checkBootstrap(res, "", false)
			res, _ = do(http.MethodGet, query(token, "/")+"&next=%2Fother", port, nil, "", 400)
			checkBootstrap(res, "", false)
			res, _ = do(http.MethodPut, auth, port, headerToken(token), "", 405)
			checkBootstrap(res, "", false)
			res, _ = do(http.MethodGet, query(mint(instance.ID, port+2, now.Add(time.Minute)), "/"), port+2, nil, "", 403)
			checkBootstrap(res, "", false)
			do(http.MethodGet, query(token, "/"), core.EnvdPort, nil, "", 401)
			if n := guestCalls.Load(); n != 0 {
				t.Fatalf("bootstrap or its refusal contacted the guest %d times", n)
			}

			cookies := http.Header{"Cookie": {"theme=light; " + secureName + "=" + token + `; session="alpha beta"`, insecureName + "=sentinel; theme=dark"}}
			cookies.Set(nodeagent.HeaderPortTokenAuth, "bootstrap") // Cannot change the pinned cookie lane.
			_, body := do(http.MethodGet, "/preview", port, cookies, "", 200)
			if body != `/preview|theme=light; session="alpha beta"; theme=dark` {
				t.Fatalf("application cookies changed or credentials leaked: %q", body)
			}
			for _, bad := range []string{instance.AccessToken, mint(instance.ID, port+1, now.Add(time.Minute))} {
				do(http.MethodGet, "/preview", port, http.Header{"Cookie": {secureName + "=" + bad}}, "", 401)
			}
			do(http.MethodGet, "/preview", port, http.Header{"Cookie": {secureName + "=" + token}, "X-Access-Token": {""}}, "", 401)
			hdrs := headerToken(instance.AccessToken)
			hdrs.Set("Cookie", secureName+"="+instance.AccessToken)
			hdrs.Add(nodeagent.HeaderPortTokenAuth, "bootstrap")
			hdrs.Add(nodeagent.HeaderPortTokenAuth, "cookie")
			_, body = do(http.MethodGet, "/preview", port, hdrs, "", 200)
			if body != "/preview|" || guestCalls.Load() != 2 {
				t.Fatalf("header precedence, forged relay mode, or credential stripping failed: %q", body)
			}
			disabled := httptest.NewServer(datagateway.NewHandlerWithOptions(resolve, datagateway.HandlerOptions{SandboxDomain: domain}))
			t.Cleanup(disabled.Close)
			r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, disabled.URL+auth, nil)
			if err != nil {
				t.Fatal(err)
			}
			r.Host = "8080-" + instance.ID + "." + domain
			r.Header.Set(nodeagent.HeaderPortTokenAuth, "bootstrap")
			r.Header.Set("X-Access-Token", token)
			res, err = client.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			appBody, err := io.ReadAll(res.Body)
			res.Body.Close()
			if err != nil || res.StatusCode != 200 || string(appBody) != auth+"|" || len(res.Cookies()) != 0 {
				t.Fatal("opted-out bootstrap path was not served as ordinary application traffic")
			}
			if mode == "local" {
				insecure := datagateway.NewHandlerWithOptions(resolve, datagateway.HandlerOptions{
					SandboxDomain: domain, AllowScopedPortCookie: true, ScopedPortCookieInsecure: true,
				})
				r := httptest.NewRequest(http.MethodPost, "http://8080-"+instance.ID+"."+domain+auth, nil)
				r.Header.Set("X-Access-Token", token)
				w := httptest.NewRecorder()
				insecure.ServeHTTP(w, r)
				cookies := w.Result().Cookies()
				if w.Code != 204 || len(cookies) != 1 || cookies[0].Name != insecureName || cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
					t.Fatal("test-only HTTP bootstrap used the wrong cookie policy")
				}
			}
			if err := fixture.Service.Remove(t.Context(), instance.ID); err != nil {
				t.Fatal(err)
			}
			res, _ = do(http.MethodGet, query(token, "/"), port, nil, "", 0)
			checkBootstrap(res, "", false)
			if guestCalls.Load() != 3 {
				t.Fatal("removed binding contacted the guest")
			}
		})
	}
}

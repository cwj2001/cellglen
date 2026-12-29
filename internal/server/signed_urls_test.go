package server

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/envd"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/worker"
	"golang.org/x/net/websocket"
)

func signedFileTestURL(host, token, path, op, username string, hmac bool, expires time.Time) string {
	q := url.Values{"path": {path}}
	if username != "" {
		q.Set("username", username)
	}
	var expiration string
	if !expires.IsZero() {
		expiration = strconv.FormatInt(expires.Unix(), 10)
		q.Set("signature_expiration", expiration)
	}
	sign := guestproxy.SignFileV1
	if hmac {
		sign = guestproxy.SignFileHMAC
	}
	q.Set("signature", sign(token, path, op, username, expiration))
	return (&url.URL{Scheme: "https", Host: host, Path: "/files", RawQuery: q.Encode()}).String()
}

func TestLocalPublicPortConfig(t *testing.T) {
	base := Config{Listen: "127.0.0.1:0", ManagementBodyTimeoutSeconds: 2, TemplateID: "test", DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 60, MaxInstances: 1, PortMin: 40000, PortMax: 40099, Worker: worker.Config{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: 2}, APIKeySHA256: strings.Repeat("a", 64), SandboxDomain: "Apps.Example", HTTPPorts: []int{8081, 8080}, PublicAppPorts: []int{8081, 8080}}
	base.AllowedWebSocketOrigins = []string{"http://localhost:3000", "https://client.example"}
	got, err := NormalizeConfigFields(base)
	if err != nil || got.SandboxDomain != "apps.example" || !slices.Equal(got.PublicAppPorts, []int{8080, 8081}) {
		t.Fatalf("normalized: %q %v %v", got.SandboxDomain, got.PublicAppPorts, err)
	}
	for _, origin := range []string{"", "ws://client.example", "https://client.example/path", "https://client.example?", "https://client.example#"} {
		base.AllowedWebSocketOrigins = []string{origin}
		if _, err := NormalizeConfigFields(base); err == nil {
			t.Errorf("accepted WebSocket origin %q", origin)
		}
	}
	base.AllowedWebSocketOrigins = nil
	for _, bad := range [][]int{{8082}, {8080, 8080}, {core.EnvdPort}} {
		base.PublicAppPorts = bad
		if _, err := NormalizeConfigFields(base); err == nil {
			t.Errorf("accepted public ports %v", bad)
		}
	}
	base.PublicAppPorts, base.SandboxDomain = nil, "*.example"
	if _, err := NormalizeConfigFields(base); err == nil {
		t.Fatal("accepted wildcard domain")
	}
}

func TestSandboxDescriptorOmitsUnconfiguredDomain(t *testing.T) {
	f := newHostController(t, nil, false)
	created := f.create(201)
	id := created["sandboxID"].(string)
	details := f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 200)
	for _, desc := range []map[string]any{created, details} {
		if _, ok := desc["domain"]; ok {
			t.Fatal("unexpected SDK domain override")
		}
	}
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
}

func newHostController(t *testing.T, app http.Handler, public bool) *controllerHTTPFixture {
	t.Helper()
	cfg, engine := newJournalHTTPNode(t, "test", 5)
	if app == nil {
		app = http.HandlerFunc(engine.guest)
	} else {
		cfg.HTTPPorts = []int{8080}
		if public {
			cfg.PublicAppPorts = []int{8080}
		}
	}
	cfg.PortMin, cfg.PortMax = listenApplicationPair(t, app)
	return newJournalHTTPFixture(t, cfg, engine, false, httptest.NewTLSServer)
}

func hostRequest(t *testing.T, f *controllerHTTPFixture, method, raw, body, token, headerID string, want int) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	r, err := http.NewRequest(method, f.server.URL+u.RequestURI(), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Host = u.Host
	if token != "" {
		r.Header.Set("X-Access-Token", token)
	}
	if headerID != "" {
		r.Header.Set("E2b-Sandbox-Id", headerID)
		r.Header.Set("E2b-Sandbox-Port", "49983")
	}
	res, err := f.public.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != want {
		t.Fatalf("%s %s%s: got %d, want %d (%v): %s", method, u.Host, u.Path, res.StatusCode, want, err, data)
	}
	return string(data)
}

func TestServerGetHostHTTPAndWebSocket(t *testing.T) {
	for _, public := range []bool{false, true} {
		t.Run(map[bool]string{false: "private", true: "public"}[public], func(t *testing.T) {
			app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Values("X-Access-Token") != nil || r.Header.Values(nodeagent.HeaderPublicApp) != nil {
					t.Error("app received private credentials")
				}
				if r.URL.Path == "/echo" {
					websocket.Handler(func(ws *websocket.Conn) { _, _ = io.Copy(ws, ws) }).ServeHTTP(w, r)
					return
				}
				io.WriteString(w, "app: "+r.RequestURI)
			})
			f := newHostController(t, app, public)
			created := f.create(201)
			id, token := created["sandboxID"].(string), created["envdAccessToken"].(string)
			details := f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 200)
			if created["domain"] != "apps.example" || details["domain"] != "apps.example" {
				t.Fatal("SDK descriptor missing normalized domain")
			}
			host := "8080-" + id + ".apps.example"
			endpoint := "https://" + host + "/healthz?x=a%2Fb"
			if got := hostRequest(t, f, "GET", endpoint, "", token, "", 200); got != "app: /healthz?x=a%2Fb" {
				t.Fatalf("wrong app dispatch: %s", got)
			}
			if public {
				hostRequest(t, f, "GET", endpoint, "", "", "", 200)
				hostRequest(t, f, "GET", endpoint, "", strings.Repeat("x", 48), "", 401)
			} else {
				hostRequest(t, f, "GET", endpoint, "", "", "", 401)
			}
			hostRequest(t, f, "GET", "https://8081-"+id+".apps.example/", "", token, "", 403)
			tlsConfig := f.public.Transport.(*http.Transport).TLSClientConfig.Clone()
			tlsConfig.NextProtos = []string{"http/1.1"}
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", f.server.Listener.Addr().String(), tlsConfig)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			cfg, err := websocket.NewConfig("wss://"+host+"/echo", "https://"+host)
			if err != nil {
				t.Fatal(err)
			}
			if !public {
				cfg.Header.Set("X-Access-Token", token)
			}
			ws, err := websocket.NewClient(cfg, conn)
			if err != nil {
				t.Fatal(err)
			}
			defer ws.Close()
			if err := websocket.Message.Send(ws, "hello"); err != nil {
				t.Fatal(err)
			}
			var reply string
			if err := websocket.Message.Receive(ws, &reply); err != nil || reply != "hello" {
				t.Fatalf("echo=%q, %v", reply, err)
			}
			f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			err = websocket.Message.Receive(ws, &reply)
			var netErr net.Error
			if err == nil || errors.As(err, &netErr) && netErr.Timeout() {
				t.Fatalf("WebSocket survived sandbox deletion: %v", err)
			}
		})
	}
}

func TestServerSignedFileRoundTrips(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	guest := envd.NewServer(envd.Config{IsNotFC: true})
	t.Cleanup(guest.Close)
	files := guest.Handler()
	var calls atomic.Int32
	var liveToken atomic.Value
	f := newHostController(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("X-Access-Token") != liveToken.Load() {
			t.Error("envd hop missing live access token")
		}
		files.ServeHTTP(w, r)
	}), false)
	created := f.create(201)
	id, token := created["sandboxID"].(string), created["envdAccessToken"].(string)
	liveToken.Store(token)
	payload, err := json.Marshal(map[string]string{"accessToken": token, "defaultUser": me.Username, "defaultWorkdir": dir})
	if err != nil {
		t.Fatal(err)
	}
	init := httptest.NewRecorder()
	files.ServeHTTP(init, httptest.NewRequest("POST", "/init", bytes.NewReader(payload)))
	if init.Code != 204 {
		t.Fatalf("envd init: %d", init.Code)
	}
	host := strconv.Itoa(core.EnvdPort) + "-" + id + ".apps.example"
	path := filepath.Join(dir, "file + tests.txt")
	expires := time.Now().Add(time.Minute)
	for _, hmac := range []bool{false, true} {
		for _, username := range []string{"", me.Username} {
			var expiration time.Time
			if hmac || username != "" {
				expiration = expires
			}
			for _, header := range []bool{false, true} {
				authority, headerID := host, ""
				if header {
					authority, headerID = "api.example", id
				}
				upload := signedFileTestURL(authority, token, path, "write", username, hmac, expiration)
				download := signedFileTestURL(authority, token, path, "read", username, hmac, expiration)
				body := "uploaded: " + username + strings.Repeat("!", int(calls.Load()))
				hostRequest(t, f, "POST", upload, body, "", headerID, 200)
				if got := hostRequest(t, f, "GET", download, "", "", headerID, 200); got != body {
					t.Fatalf("downloaded %q, want %q", got, body)
				}
			}
		}
	}
	before := calls.Load()
	download := signedFileTestURL(host, token, path, "read", me.Username, true, expires)
	upload := signedFileTestURL(host, token, path, "write", me.Username, true, expires)
	hostRequest(t, f, "POST", download, "wrong-op", "", "", 401)
	hostRequest(t, f, "GET", upload, "", "", "", 401)
	hostRequest(t, f, "GET", download, "", strings.Repeat("x", 48), "", 401)
	hostRequest(t, f, "GET", download+"&path=x", "", "", "", 401)
	for _, tc := range []struct {
		key, value string
		status     int
	}{
		{"path", path + ".other", 401}, {"path", "../other", 400}, {"path", "bad\x00file", 400},
		{"username", "other", 401}, {"username", "", 401}, {"signature", "v2_tampered", 401}, {"signature_expiration", "1", 401},
	} {
		u, err := url.Parse(download)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		if tc.value == "" {
			q.Del(tc.key)
		} else {
			q.Set(tc.key, tc.value)
		}
		u.RawQuery = q.Encode()
		hostRequest(t, f, "GET", u.String(), "", "", "", tc.status)
	}
	hostRequest(t, f, "GET", signedFileTestURL(host, token, path, "read", "", true, expires)+"&username=other", "", "", "", 401)
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	hostRequest(t, f, "GET", download, "", "", "", 502)
	if before != 16 || calls.Load() != before {
		t.Fatalf("guest calls before/after refusals: %d/%d", before, calls.Load())
	}
}

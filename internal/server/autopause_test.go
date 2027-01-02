package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/worker"
	"golang.org/x/net/websocket"
)

type autoPauseHTTPEngine struct {
	*controllerStateEngine
	restores atomic.Int32
}

func (e *autoPauseHTTPEngine) RestoreSuspended(ctx context.Context, i core.Instance, storage core.Storage, snap core.Snapshot, intent worker.SuspensionIntent) error {
	e.restores.Add(1)
	return e.controllerStateEngine.RestoreSuspended(ctx, i, storage, snap, intent)
}

func autoPauseHTTPFixture(t *testing.T, remote bool) (*controllerHTTPFixture, *autoPauseHTTPEngine) {
	t.Helper()
	return autoPauseHTTPFixtureWithApp(t, remote, nil)
}

func newJournalHTTPNode(t *testing.T, templateID string, operationTimeoutSeconds int) (nodeagent.Config, *controllerStateEngine) {
	t.Helper()
	profile := worker.Config{Home: t.TempDir(), CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: operationTimeoutSeconds}
	if err := os.Chmod(profile.Home, 0700); err != nil {
		t.Fatal(err)
	}
	engine := &controllerStateEngine{
		cfg: profile, version: "0.11.7-fixture.node", allowEmptyEnv: true,
		live: make(map[string]core.Instance), snapshots: make(map[string]core.Instance), files: map[string]string{"seed": "retained"},
	}
	cfg := nodeagent.Config{ID: "node-a", ClusterID: "test", TemplateID: templateID, StateDir: filepath.Join(t.TempDir(), "journal"), Worker: profile, MaxInstances: 1, MaxSnapshots: 4, ManagementBodyTimeoutSeconds: 2}
	return cfg, engine
}

func autoPauseHTTPFixtureWithApp(t *testing.T, remote bool, app http.Handler) (*controllerHTTPFixture, *autoPauseHTTPEngine) {
	t.Helper()
	cfg, state := newJournalHTTPNode(t, "base", 5)
	// Admit all 16 concurrent wake requests even on nodes with a 1/8 sandbox share.
	cfg.MaxConcurrentGuestRequests = 128
	engine := &autoPauseHTTPEngine{controllerStateEngine: state}
	if app == nil {
		guest := httptest.NewServer(http.HandlerFunc(engine.guest))
		t.Cleanup(guest.Close)
		cfg.PortMin = guest.Listener.Addr().(*net.TCPAddr).Port
		cfg.PortMax = cfg.PortMin
	} else {
		mux := http.NewServeMux()
		mux.HandleFunc("/files", engine.guest)
		mux.Handle("/", app)
		cfg.PortMin, cfg.PortMax = listenApplicationPair(t, mux)
		cfg.HTTPPorts, cfg.PublicAppPorts = []int{8080}, []int{8080}
	}
	return newJournalHTTPFixture(t, cfg, engine, remote, httptest.NewServer), engine
}

// Use the production route table, one pinned node and its real SQLite journal.
// These routes don't need the controller's administrative PostgreSQL policy.
func newJournalHTTPFixture(t *testing.T, cfg nodeagent.Config, engine worker.Engine, remote bool, serve func(http.Handler) *httptest.Server) *controllerHTTPFixture {
	t.Helper()
	return newJournalHTTPFixtureWithPool(t, cfg, engine, remote, serve, filepath.Join(t.TempDir(), "pool"))
}

func newJournalHTTPFixtureWithPool(t *testing.T, cfg nodeagent.Config, engine worker.Engine, remote bool, serve func(http.Handler) *httptest.Server, poolDir string) *controllerHTTPFixture {
	t.Helper()
	ctx, profile := t.Context(), cfg.Worker
	resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{StateDir: poolDir, MemoryPoolBytes: 1 << 30}, newControllerResourceObservations())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resources.Close() })
	var svc nodeagent.Service
	if remote {
		ca := newControllerCA(t)
		cfg.Listen, cfg.ControlPlaneURL, cfg.ControllerIdentity = "127.0.0.1:0", "https://127.0.0.1:1", "controller"
		cfg.TLS = ca.identity(t, cfg.ID)
		agent, err := nodeagent.New(cfg, engine, resources)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { agent.Close() })
		node := httptest.NewUnstartedServer(agent.Handler())
		node.TLS, err = nodeagent.ServerTLS(cfg.TLS)
		if err != nil {
			t.Fatal(err)
		}
		node.StartTLS()
		t.Cleanup(node.Close)
		svc, err = nodeagent.NewClient(nodeagent.ClientConfig{Address: node.URL, TLS: ca.identity(t, cfg.ControllerIdentity), NodeID: cfg.ID, Incarnation: agent.Incarnation(), ControllerIdentity: cfg.ControllerIdentity, ClusterID: cfg.ClusterID, Worker: profile})
		if err != nil {
			t.Fatal(err)
		}
	} else {
		svc, err = nodeagent.NewLocal(cfg, engine, resources)
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { svc.Close() })
	if err := svc.ApplyPolicy(ctx, nodeagent.NodePolicy{Version: 1, MaxInstances: cfg.MaxInstances, MaxSnapshots: cfg.MaxSnapshots}); err != nil {
		t.Fatal(err)
	}
	requireControllerResourceReady(t, resources, profile)
	info, err := svc.Info(ctx)
	if err != nil || !info.Heartbeat.Accepting {
		t.Fatalf("execution fixture unavailable: %v", err)
	}
	f := &controllerHTTPFixture{t: t, key: "test-api-key", resources: resources}
	f.app = &Server{sandboxGateway: &sandboxGateway{
		cfg:    Config{ClusterID: cfg.ClusterID, TemplateID: cfg.TemplateID, Worker: profile, DefaultStorageMode: "none", ManagementBodyTimeoutSeconds: 2, DefaultTimeoutSeconds: 300, MaxTimeoutSeconds: 600},
		router: newExecutionRouter(time.Minute), apiKeyHash: sha256.Sum256([]byte(f.key)), wakeBaseCtx: ctx,
	}}
	if len(cfg.HTTPPorts) != 0 {
		f.app.cfg.SandboxDomain, err = guestproxy.NormalizeSandboxDomain("Apps.Example")
		if err != nil {
			t.Fatal(err)
		}
		f.app.cfg.PublicAppPorts = cfg.PublicAppPorts
		f.app.initDataHandler()
	}
	nodeConfig := core.NodeConfig{ID: cfg.ID, TemplateID: cfg.TemplateID, CPUCount: profile.CPUCount, MemoryMB: profile.MemoryMB, DiskSizeMB: profile.DiskSizeMB, PortMin: cfg.PortMin, PortMax: cfg.PortMax, MaxInstances: cfg.MaxInstances}
	if err := f.app.router.install(&executionNode{config: nodeConfig, info: info, service: svc, heartbeat: info.Heartbeat, seen: time.Now(), policyVersion: 1, maxSnapshots: cfg.MaxSnapshots, capabilityObserved: true}); err != nil {
		t.Fatal(err)
	}
	f.app.handler = f.app.routes()
	f.server = serve(f.app)
	t.Cleanup(f.server.Close)
	f.public = f.server.Client()
	f.public.Timeout = 8 * time.Second
	return f
}

func autoPauseHTTPData(f *controllerHTTPFixture, id, token, method, path, body string) (int, string, error) {
	req, err := http.NewRequest(method, f.server.URL+"/files?path="+path, strings.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("E2b-Sandbox-Id", id)
	req.Header.Set("E2b-Sandbox-Port", strconv.Itoa(core.EnvdPort))
	if token != "" {
		req.Header.Set("X-Access-Token", token)
	}
	resp, err := f.public.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data), err
}

func waitHTTPAutoPause(t *testing.T, f *controllerHTTPFixture, id, want string) {
	t.Helper()
	until := time.Now().Add(8 * time.Second)
	for {
		i, err := f.app.owned(t.Context(), id)
		if want == "removed" && errors.Is(err, nodeagent.ErrNotFound) || err == nil && i.State == want {
			return
		}
		if time.Now().After(until) || want != "removed" && errors.Is(err, nodeagent.ErrNotFound) {
			t.Fatalf("waiting for %s: state=%q err=%v", want, i.State, err)
		}
		time.Sleep(40 * time.Millisecond)
	}
}

type reaperGateEngine struct {
	*autoPauseHTTPEngine
	blockerID     string
	reaperBlocked chan struct{}
	releaseReaper chan struct{}
	reaperDone    chan error
	pauses        atomic.Int32
}

func (e *reaperGateEngine) Provision(ctx context.Context, i core.Instance, storage core.Storage) (core.LifecycleResult, error) {
	// Register the only non-autoPause sandbox before its lease starts, even
	// if the client is descheduled while waiting for the create response.
	if !i.AutoPause {
		e.blockerID = i.ID
	}
	return e.autoPauseHTTPEngine.Provision(ctx, i, storage)
}

func (e *reaperGateEngine) Remove(ctx context.Context, i core.Instance) error {
	if i.ID == e.blockerID {
		close(e.reaperBlocked)
		select {
		case <-e.releaseReaper:
		case <-ctx.Done():
		}
		e.reaperDone <- ctx.Err()
	}
	return e.autoPauseHTTPEngine.Remove(ctx, i)
}

func (e *reaperGateEngine) PauseResident(ctx context.Context, i core.Instance, intent worker.SuspensionIntent) error {
	e.pauses.Add(1)
	return e.autoPauseHTTPEngine.PauseResident(ctx, i, intent)
}

func TestAutoPauseTrafficBeforeReaper(t *testing.T) {
	t.Run("data", func(t *testing.T) {
		t.Parallel()
		cfg, state := newJournalHTTPNode(t, "base", 10)
		cfg.MaxInstances = 2
		engine := &reaperGateEngine{
			autoPauseHTTPEngine: &autoPauseHTTPEngine{controllerStateEngine: state},
			reaperBlocked:       make(chan struct{}),
			releaseReaper:       make(chan struct{}),
			reaperDone:          make(chan error, 1),
		}
		cfg.PortMin, cfg.PortMax = listenApplicationPair(t, http.HandlerFunc(engine.guest))
		f := newJournalHTTPFixture(t, cfg, engine, false, httptest.NewServer)
		release := sync.OnceFunc(func() { close(engine.releaseReaper) })
		t.Cleanup(release)
		blocker := f.request(f.public, "POST", "/v2/sandboxes", `{"timeout":1}`, nil, 201)
		blockerID := blocker["sandboxID"].(string)
		select {
		case <-engine.reaperBlocked:
			if engine.blockerID != blockerID {
				t.Fatalf("reaper blocked on %s, want %s", engine.blockerID, blockerID)
			}
		case <-time.After(8 * time.Second):
			t.Fatal("reaper did not start removing the blocker")
		}

		// The reaper waits for all removals before its next scan, so the
		// target cannot be in a reaper batch until we release the blocker.
		created := f.request(f.public, "POST", "/v2/sandboxes", `{"autoPause":true,"timeout":1}`, nil, 201)
		id, token := created["sandboxID"].(string), created["envdAccessToken"].(string)
		i, err := f.app.owned(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		requireNoTransitions := func() {
			t.Helper()
			if pauses, restores := engine.pauses.Load(), engine.restores.Load(); pauses != 0 || restores != 0 {
				t.Fatalf("pre-reaper wake paused %d times, restored %d times", pauses, restores)
			}
		}
		time.Sleep(time.Until(i.ExpiresAt) + 5*time.Millisecond)
		var expired *nodeagent.Error
		if _, err := f.app.owned(t.Context(), id); !errors.As(err, &expired) || expired.Code != "expired" {
			t.Fatalf("expected pre-reaper expiry, got %v", err)
		}
		requireNoTransitions()
		if status, _, err := autoPauseHTTPData(f, id, "wrong", "GET", "seed", ""); err != nil || status != 401 {
			t.Fatalf("bad credentials: status=%d err=%v", status, err)
		}
		requireNoTransitions()
		status, body, err := autoPauseHTTPData(f, id, token, "GET", "seed", "")
		if err != nil || status != 200 || body != "retained" {
			t.Fatalf("data after expiry: %d %q %v", status, body, err)
		}
		awake, err := f.app.owned(t.Context(), id)
		if err != nil || awake.State != "running" || !awake.ExpiresAt.After(i.ExpiresAt) {
			t.Fatalf("expected fresh running lease: state=%s end=%s err=%v", awake.State, awake.ExpiresAt, err)
		}
		requireNoTransitions()
		select {
		case err := <-engine.reaperDone:
			t.Fatalf("reaper left the blocker before traffic woke the target: %v", err)
		default:
		}
		release()
		select {
		case err := <-engine.reaperDone:
			if err != nil {
				t.Fatalf("reaper timed out while blocked: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("reaper did not resume after release")
		}
		waitHTTPAutoPause(t, f, blockerID, "removed")
	})
}

func requireHTTPWakeLease(t *testing.T, f *controllerHTTPFixture, id string, before time.Time, want time.Duration) time.Time {
	t.Helper()
	running := f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 200)
	if running["state"] != "running" || running["autoPause"] != true {
		t.Fatalf("unexpected wake state=%v autoPause=%v", running["state"], running["autoPause"])
	}
	end, err := time.Parse(time.RFC3339Nano, running["endAt"].(string))
	earliest, latest := before.Add(want), time.Now().Add(want)
	if err != nil || end.Before(earliest) || end.After(latest) {
		t.Fatalf("wake endAt=%v, want a fresh %s lease in [%s, %s]: %v", running["endAt"], want, earliest, latest, err)
	}
	return end
}

func TestAutoPauseHTTPExpiryAndConcurrentTraffic(t *testing.T) {
	for _, route := range []string{"/v2/sandboxes", "/sandboxes"} {
		t.Run(route, func(t *testing.T) {
			t.Parallel()
			f, e := autoPauseHTTPFixture(t, route == "/sandboxes")
			resume := `{"enabled":true}`
			if route == "/sandboxes" {
				resume = "true"
			}
			created := f.request(f.public, "POST", route, `{"templateID":"base","autoPause":true,"autoResume":`+resume+`,"timeout":2}`, nil, 201)
			id, token := created["sandboxID"].(string), created["envdAccessToken"].(string)
			path := "/sandboxes/" + id
			initial := f.request(f.public, "GET", path, "", nil, 200)
			listed := suspensionList(t, f, "")
			lifecycle, _ := initial["lifecycle"].(map[string]any)
			if initial["autoPause"] != true || initial["state"] != "running" || lifecycle["onTimeout"] != "pause" || lifecycle["autoResume"] != true ||
				len(listed) != 1 || listed[0]["sandboxID"] != id || listed[0]["autoPause"] != true || !reflect.DeepEqual(listed[0]["lifecycle"], lifecycle) {
				t.Fatal("autoPause not exposed by info and list")
			}
			waitHTTPAutoPause(t, f, id, "hibernated")
			for _, bad := range []string{"", strings.Repeat("z", len(token))} {
				status, _, err := autoPauseHTTPData(f, id, bad, "GET", "seed", "")
				if err != nil || status != 401 {
					t.Fatalf("bad credentials: status=%d err=%v", status, err)
				}
			}
			hib := f.request(f.public, "GET", path, "", nil, 200)
			if hib["state"] != "paused" || hib["cellglenState"] != "hibernated" || hib["autoPause"] != true || e.restores.Load() != 0 {
				t.Fatal("unauthorized request woke the retained sandbox")
			}
			start := make(chan struct{})
			var wg sync.WaitGroup
			for n := range 16 {
				wg.Go(func() {
					<-start
					method, key, body, want, reply := "GET", "seed", "", 200, "retained"
					if n%2 == 1 {
						method, key, body, want, reply = "POST", strconv.Itoa(n), fmt.Sprintf("payload-%d", n), 204, ""
					}
					status, data, err := autoPauseHTTPData(f, id, token, method, key, body)
					if err != nil || status != want || data != reply {
						t.Errorf("%s status=%d body=%q err=%v", method, status, data, err)
					}
				})
			}
			before := time.Now()
			close(start)
			wg.Wait()
			end := requireHTTPWakeLease(t, f, id, before, 2*time.Second)
			if !end.Before(before.Add(time.Duration(f.app.cfg.DefaultTimeoutSeconds) * time.Second)) {
				t.Fatal("wake used the 300s default instead of the requested 2s timeout")
			}
			if restores := e.restores.Load(); restores != 1 {
				t.Fatalf("concurrent traffic caused %d restores, want 1", restores)
			}
			e.mu.Lock()
			for n := 1; n < 16; n += 2 {
				if e.files[strconv.Itoa(n)] != fmt.Sprintf("payload-%d", n) {
					t.Errorf("lost POST body %d", n)
				}
			}
			e.mu.Unlock()
			f.request(f.public, "DELETE", path, "", nil, 204)
			f.request(f.public, "GET", path, "", nil, 404)
		})
	}
}

func TestAutoPauseGetHostWebSocketAndSignedFiles(t *testing.T) {
	for _, remote := range []bool{false, true} {
		t.Run(fmt.Sprintf("remote=%t", remote), func(t *testing.T) {
			t.Parallel()
			app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Access-Token") != "" || r.Header.Get(nodeagent.HeaderPublicApp) != "" {
					t.Error("application received private credentials")
				}
				if r.URL.Path == "/echo" {
					websocket.Handler(func(ws *websocket.Conn) { _, _ = io.Copy(ws, ws) }).ServeHTTP(w, r)
					return
				}
				io.WriteString(w, "app: "+r.RequestURI)
			})
			f, engine := autoPauseHTTPFixtureWithApp(t, remote, app)
			created := f.request(f.public, "POST", "/v2/sandboxes", `{"autoPause":true}`, nil, 201)
			id, token := created["sandboxID"].(string), created["envdAccessToken"].(string)
			domain := created["domain"].(string)
			host := "8080-" + id + "." + domain
			filesHost := strconv.Itoa(core.EnvdPort) + "-" + id + "." + domain
			expires := time.Now().Add(time.Minute)
			upload := signedFileTestURL(filesHost, token, "seed", "write", "", true, expires)
			download := signedFileTestURL(filesHost, token, "seed", "read", "", false, expires)
			suspend := func(op string) {
				t.Helper()
				paused := f.request(f.public, "POST", "/v1/sandboxes/"+id+"/suspend", `{"level":"hibernate","operationID":"`+op+`"}`, nil, 200)
				if paused["state"] != "hibernated" || paused["cellglenState"] != nil {
					t.Fatal("native suspend did not preserve authoritative hibernation state")
				}
				info := f.request(f.public, "GET", "/v2/sandboxes/"+id, "", nil, 200)
				if info["state"] != "paused" || info["cellglenState"] != "hibernated" || info["domain"] != domain || info["autoPause"] != true {
					t.Fatal("hibernated SDK descriptor lost routing or wake policy")
				}
			}
			suspend("upload")
			endpoint := "http://" + host + "/healthz"
			hostRequest(t, f, "POST", download, "wrong-op", "", "", 401)
			hostRequest(t, f, "GET", strings.Replace(download, "path=seed", "path=other", 1), "", "", "", 401)
			hostRequest(t, f, "GET", endpoint, "", strings.Repeat("z", len(token)), "", 401)
			hostRequest(t, f, "GET", "http://8081-"+id+"."+domain+"/", "", token, "", 403)
			if engine.restores.Load() != 0 {
				t.Fatal("invalid credentials or unexposed port woke the sandbox")
			}
			// Creation omitted timeout. Even a manual suspension must renew
			// the full default window from wake, not keep the original endAt.
			before := time.Now()
			hostRequest(t, f, "POST", upload, "after wake", "", "", 204)
			requireHTTPWakeLease(t, f, id, before, 300*time.Second)
			suspend("download")
			if got := hostRequest(t, f, "GET", download, "", "", "", 200); got != "after wake" {
				t.Fatalf("signed file body after wake = %q", got)
			}
			suspend("http")
			if got := hostRequest(t, f, "GET", endpoint, "", "", "", 200); got != "app: /healthz" {
				t.Fatalf("public getHost dispatched to %q", got)
			}
			suspend("websocket")
			conn, err := net.DialTimeout("tcp", f.server.Listener.Addr().String(), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			cfg, err := websocket.NewConfig("ws://"+host+"/echo", "http://"+host)
			if err != nil {
				t.Fatal(err)
			}
			ws, err := websocket.NewClient(cfg, conn)
			if err != nil {
				t.Fatal(err)
			}
			defer ws.Close()
			if err := websocket.Message.Send(ws, "awake"); err != nil {
				t.Fatal(err)
			}
			var reply string
			if err := websocket.Message.Receive(ws, &reply); err != nil || reply != "awake" || engine.restores.Load() != 4 {
				t.Fatalf("echo=%q restores=%d err=%v", reply, engine.restores.Load(), err)
			}
			f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
		})
	}
}

func TestIdleRemoteWebSocketTermination(t *testing.T) {
	for _, action := range []string{"delete", "suspend", "expiry", "client-fin"} {
		t.Run(action, func(t *testing.T) {
			t.Parallel()
			disconnected := make(chan struct{})
			f, _ := autoPauseHTTPFixtureWithApp(t, true, websocket.Handler(func(ws *websocket.Conn) {
				defer close(disconnected)
				_, _ = io.Copy(io.Discard, ws)
			}))
			body := `{"autoPause":true}`
			if action == "expiry" {
				body = `{"autoPause":true,"timeout":2}`
			}
			created := f.request(f.public, "POST", "/v2/sandboxes", body, nil, 201)
			id := created["sandboxID"].(string)
			done := make(chan struct{})
			gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				f.app.ServeHTTP(w, r)
			}))
			defer gateway.Close()
			conn, err := net.DialTimeout("tcp", gateway.Listener.Addr().String(), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			host := "8080-" + id + ".apps.example"
			cfg, err := websocket.NewConfig("ws://"+host+"/echo", "http://"+host)
			if err != nil {
				t.Fatal(err)
			}
			ws, err := websocket.NewClient(cfg, conn)
			if err != nil {
				t.Fatal(err)
			}
			defer ws.Close()
			switch action {
			case "delete":
				f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
			case "suspend":
				f.request(f.public, "POST", "/v1/sandboxes/"+id+"/suspend", `{"level":"resident","operationID":"idle"}`, nil, 200)
			case "client-fin":
				if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
			// Do not read the FIN or close the client to help the proxy return.
			// Receiving EOF alone would also pass on a leaked half-open tunnel.
			until := time.Now().Add(2 * time.Second)
			if action == "expiry" {
				until = until.Add(2 * time.Second)
			}
			for side, settled := range map[string]<-chan struct{}{"gateway": done, "guest": disconnected} {
				select {
				case <-settled:
				case <-time.After(time.Until(until)):
					t.Fatalf("%s handler still blocked after %s", side, action)
				}
			}
			conn.SetReadDeadline(until)
			var netErr net.Error
			if n, err := conn.Read(make([]byte, 1)); n != 0 || err == nil || errors.As(err, &netErr) && netErr.Timeout() {
				t.Fatalf("downstream socket still open: n=%d err=%v", n, err)
			}
		})
	}
}

func TestAutoPauseEnvdTraffic(t *testing.T) {
	for _, remote := range []bool{false, true} {
		t.Run(fmt.Sprintf("remote=%t", remote), func(t *testing.T) {
			f, _ := autoPauseHTTPFixture(t, remote)
			created := f.request(f.public, "POST", "/sandboxes", `{"autoPause":true}`, nil, 201)
			id, token := created["sandboxID"].(string), created["envdAccessToken"].(string)
			path := "/sandboxes/" + id
			headers := map[string]string{"E2b-Sandbox-Id": id, "E2b-Sandbox-Port": strconv.Itoa(core.EnvdPort), "X-Access-Token": token}
			f.request(f.public, "POST", "/v1"+path+"/suspend", `{"level":"resident","operationID":"files"}`, nil, 200)
			f.request(f.public, "GET", "/files?path=seed", "", headers, 200)
			f.request(f.public, "POST", "/v1"+path+"/suspend", `{"level":"resident","operationID":"commands"}`, nil, 200)
			f.request(f.public, "POST", "/process.Process/Start", "run", headers, 204)
			f.request(f.public, "DELETE", path, "", nil, 204)
			status, body, err := autoPauseHTTPData(f, id, token, "GET", "seed", "")
			if err != nil || status != 502 || !strings.Contains(body, "sandbox was not found") {
				t.Fatalf("deleted sandbox: status=%d body=%q err=%v", status, body, err)
			}
		})
	}
}

func TestAutoPauseHTTPDisabledExpiryAndManualPause(t *testing.T) {
	for _, option := range []string{"", `,"autoPause":false`} {
		t.Run(option, func(t *testing.T) {
			t.Parallel()
			f, e := autoPauseHTTPFixture(t, option != "")
			created := f.request(f.public, "POST", "/sandboxes", `{"timeout":2`+option+`}`, nil, 201)
			id := created["sandboxID"].(string)
			path := "/sandboxes/" + id
			paused := f.request(f.public, "POST", "/v1"+path+"/suspend", `{"level":"resident","operationID":"manual"}`, nil, 200)
			status, body, err := autoPauseHTTPData(f, id, created["envdAccessToken"].(string), "GET", "seed", "")
			info := f.request(f.public, "GET", path, "", nil, 200)
			lifecycle, _ := info["lifecycle"].(map[string]any)
			if err != nil || status != 502 || !strings.Contains(body, "sandbox was not found") || paused["autoPause"] != false || info["autoPause"] != false || info["state"] != "paused" ||
				lifecycle["onTimeout"] != "kill" || lifecycle["autoResume"] != false {
				t.Fatalf("disabled sandbox woke on traffic: status=%d err=%v", status, err)
			}
			resumed := f.request(f.public, "POST", "/v1"+path+"/resume", `{"operationID":"explicit"}`, nil, 200)
			if resumed["autoPause"] != false || resumed["endAt"] != paused["endAt"] {
				t.Fatal("manual resume changed the legacy lifetime")
			}
			waitHTTPAutoPause(t, f, id, "removed")
			f.request(f.public, "GET", path, "", nil, 404)
			e.mu.Lock()
			defer e.mu.Unlock()
			if len(e.live) != 0 || len(e.snapshots) != 0 {
				t.Fatal("disabled auto-pause retained an expired native execution")
			}
		})
	}
}

func TestAutoPauseHTTPRestoreAndDeleteHibernation(t *testing.T) {
	f, engine := autoPauseHTTPFixture(t, false)
	created := f.request(f.public, "POST", "/sandboxes", `{"templateID":"base"}`, nil, 201)
	path := "/sandboxes/" + created["sandboxID"].(string)
	snap := f.request(f.public, "POST", "/v1"+path+"/snapshots", `{}`, nil, 201)
	f.request(f.public, "DELETE", path, "", nil, 204)
	id := snap["id"].(string)
	for _, template := range []string{"base", id} {
		for _, route := range []string{"/sandboxes", "/v2/sandboxes"} {
			for _, value := range []string{"true", "false", "null"} {
				body := `{"templateID":"` + template + `","secure":true,"iam":null,"mcp":null,"autoPauseMemory":` + value + `}`
				result := f.request(f.public, "POST", route, body, nil, 201)
				f.request(f.public, "DELETE", "/sandboxes/"+result["sandboxID"].(string), "", nil, 204)
			}
			for _, param := range []string{`"autoResume":{"enabled":true,"other":1}`, `"autoPauseMemory":"true"`, `"autoPauseMemory":1`, `"iam":{}`, `"mcp":{}`} {
				f.request(f.public, "POST", route, `{"templateID":"`+template+`","autoPause":true,`+param+`}`, nil, 400)
			}
		}
	}
	wakeEnabled := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"`+id+`","autoPause":true,"autoResume":{"enabled":true}}`, nil, 201)
	wakePath := "/sandboxes/" + wakeEnabled["sandboxID"].(string)
	wakeInfo := f.request(f.public, "GET", wakePath, "", nil, 200)
	wakeLifecycle, _ := wakeInfo["lifecycle"].(map[string]any)
	if wakeLifecycle["autoResume"] != true {
		t.Fatal("snapshot restore did not accept explicit auto-resume")
	}
	f.request(f.public, "DELETE", wakePath, "", nil, 204)
	restored := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"`+id+`","autoPause":true,"autoResume":{"enabled":false}}`, nil, 201)
	path = "/sandboxes/" + restored["sandboxID"].(string)
	f.request(f.public, "DELETE", "/v1/snapshots/"+id, "", nil, 204)
	native := f.request(f.public, "POST", "/v1"+path+"/suspend", `{"level":"hibernate","operationID":"explicit"}`, nil, 200)
	hib := f.request(f.public, "GET", path, "", nil, 200)
	lifecycle, _ := hib["lifecycle"].(map[string]any)
	if native["state"] != "hibernated" || hib["autoPause"] != true || hib["state"] != "paused" || hib["cellglenState"] != "hibernated" ||
		lifecycle["onTimeout"] != "pause" || lifecycle["autoResume"] != false {
		t.Fatal("restored instance lost its lifecycle or hibernation state")
	}
	f.request(f.public, "DELETE", path, "", nil, 204)
	f.request(f.public, "GET", path, "", nil, 404)
	engine.mu.Lock()
	defer engine.mu.Unlock()
	if len(engine.snapshots) != 0 || len(engine.live) != 0 {
		t.Fatal("DELETE did not retire the suspended execution and its artifact")
	}
}

// Deliberately return 409 even for a wrong token. The controller must establish
// credentials independently before it joins or starts a privileged operation.
type wakeProbeService struct {
	nodeagent.Service
	nodeagent.SuspensionService
	mu                         sync.Mutex
	instance                   core.Instance
	reads, resumes, extensions int
	extensionSeconds           int
	started, release           chan struct{}
	waiters                    chan struct{}
	status                     int
	errorCode                  string
	relay                      func(*http.Request) (*http.Response, error)
}

func (p *wakeProbeService) RoundTrip(r *http.Request) (*http.Response, error) {
	return p.relay(r)
}

func (p *wakeProbeService) DataTarget(context.Context, string, string, int) (url.URL, http.RoundTripper, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.relay != nil {
		return url.URL{Scheme: "https", Host: "node", Path: "/v1/executions/" + p.instance.ID}, p, nil
	}
	if p.instance.State == "running" {
		return url.URL{Scheme: "http", Host: "guest"}, http.DefaultTransport, nil
	}
	return url.URL{}, nil, &guestproxy.Error{Status: p.status, ErrorCode: p.errorCode}
}

func (p *wakeProbeService) Instance(context.Context, string) (core.Instance, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reads++
	if p.waiters != nil {
		p.waiters <- struct{}{}
	}
	return p.instance, nil
}

func (p *wakeProbeService) Resume(ctx context.Context, id, op string) (core.Instance, error) {
	p.mu.Lock()
	p.resumes++
	if p.resumes == 1 {
		close(p.started)
	}
	p.mu.Unlock()
	select {
	case <-ctx.Done():
		return core.Instance{}, ctx.Err()
	case <-p.release:
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.instance.State = "running"
	return p.instance, nil
}

func (p *wakeProbeService) SetTimeout(_ context.Context, q nodeagent.TimeoutRequest) (core.Instance, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.extensions++
	p.extensionSeconds = q.TimeoutSeconds
	p.instance.ExpiresAt = time.Now().Add(time.Duration(q.TimeoutSeconds) * time.Second)
	return p.instance, nil
}

func boundTCPWakeRequest() (*http.Request, func()) {
	r := httptest.NewRequest("GET", "/v1/executions/sandbox/", nil)
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", guestproxy.TCPTunnelUpgradeProtocol)
	r.Header.Set(guestproxy.HeaderTCPTunnelVersion, guestproxy.TCPTunnelProtocolVersion)
	return guestproxy.BindStreamIO(httptest.NewRecorder(), r)
}

func TestRemoteAutoPauseUsesObservedPortPolicy(t *testing.T) {
	owner := core.ExecutionOwner{NodeID: "node", Incarnation: "birth", Generation: 1}
	const id, token = "sandbox", "valid-private-traffic-token"
	for _, tc := range []struct {
		name   string
		policy nodeagent.HTTPPortPolicy
		tcp    bool
	}{
		{"dynamic HTTP", nodeagent.HTTPPortPolicy{Mode: "any_app"}, false},
		{"allowed range", nodeagent.HTTPPortPolicy{Mode: "allowlist", Ranges: []nodeagent.PortRange{{Min: 2999, Max: 3000}}}, false},
		{"revoked TCP", nodeagent.HTTPPortPolicy{Mode: "allowlist", Ports: []int{3000}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := core.Instance{ID: id, Owner: owner, AccessToken: token, AutoPause: true, AutoPauseTimeoutSeconds: 30, State: "remote-hibernated",
				Ports: []core.PortMapping{{GuestPort: 8080}, {GuestPort: core.EnvdPort}}, Metadata: tcpMetadata(nil, id, []uint16{8080})}
			p := &wakeProbeService{instance: i, status: http.StatusGone, started: make(chan struct{}), release: make(chan struct{})}
			close(p.release)
			n := &executionNode{service: p, info: nodeagent.NodeInfo{Owner: owner, RouteTag: core.ExecutionRouteTag(owner.NodeID, owner.Incarnation, "cluster"),
				HTTPPorts: []int{8080}, DynamicHTTPPorts: true, HTTPPortPolicy: &tc.policy}}
			w := (&sandboxGateway{router: newExecutionRouter(time.Minute), wakeBaseCtx: t.Context()}).wakeableDataTarget(n)
			if tc.tcp {
				req, finish := boundTCPWakeRequest()
				defer finish()
				_, _, err := w.DataTarget(req.Context(), id, token, 8080)
				var problem *guestproxy.Error
				if !errors.As(err, &problem) || problem.Status != http.StatusForbidden || p.resumes != 0 || guestproxy.HasTCPGrant(req.Context()) {
					t.Fatalf("revoked TCP grant initiated wake: %v, resumes=%d", err, p.resumes)
				}
				return
			}
			target, _, err := w.DataTarget(t.Context(), id, token, 3000)
			if err != nil || target.Host != "guest" || p.resumes != 1 {
				t.Fatalf("dynamic port did not wake guest: %v, resumes=%d", err, p.resumes)
			}
		})
	}
}

func TestAutoPauseAppGoneRefusalOnlyWakesSuspendedSandbox(t *testing.T) {
	owner := core.ExecutionOwner{NodeID: "node", Incarnation: "birth", Generation: 1}
	for _, code := range []string{"sandbox_oom_killed", "sandbox_failed", ""} {
		name := code
		if name == "" {
			name = "suspended"
		}
		t.Run(name, func(t *testing.T) {
			i := core.Instance{ID: "sandbox", AccessToken: "valid-private-traffic-token", Owner: owner,
				State: "paused", AutoPause: true, AutoPauseTimeoutSeconds: 30, Ports: []core.PortMapping{{GuestPort: 8080, HostPort: 20101}}}
			p := &wakeProbeService{instance: i, status: http.StatusGone, errorCode: code, started: make(chan struct{}), release: make(chan struct{})}
			close(p.release)
			node := &executionNode{service: p, info: nodeagent.NodeInfo{Owner: owner, RouteTag: core.ExecutionRouteTag(owner.NodeID, owner.Incarnation, "cluster")}}
			target := (&sandboxGateway{wakeBaseCtx: t.Context()}).wakeableDataTarget(node)
			u, _, err := target.DataTarget(t.Context(), i.ID, i.AccessToken, 8080)
			if code == "" {
				if err != nil || u.Host != "guest" || p.resumes != 1 {
					t.Fatalf("suspension refusal did not wake: target = %v, resumes = %d, err = %v", u, p.resumes, err)
				}
				return
			}
			var problem *guestproxy.Error
			if !errors.As(err, &problem) || problem.Status != http.StatusGone || problem.ErrorCode != code || p.reads != 0 || p.resumes != 0 {
				t.Fatalf("terminal refusal entered wake path: reads = %d, resumes = %d, err = %#v", p.reads, p.resumes, err)
			}
		})
	}
}

func TestAutoPauseTCPRelay(t *testing.T) {
	owner := core.ExecutionOwner{NodeID: "node", Incarnation: "birth", Generation: 1}
	const id, token = "sandbox", "valid-private-traffic-token"
	for _, tc := range []struct {
		name                   string
		status, retry, wantErr int
	}{
		{"gone", 410, 101, 0},
		{"terminal failure", 410, 0, 0},
		{"conflict", 409, 101, 0},
		{"still suspended", 410, 409, 0},
		{"disabled", 410, 0, 0},
		{"wrong token", 409, 0, 401},
		{"ungranted port", 410, 0, 403},
		{"streaming body", 410, 0, 0},
		{"ordinary HTTP", 409, 0, 0},
		{"forbidden", 403, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, finish := boundTCPWakeRequest()
			defer finish()
			i := core.Instance{
				ID: id, Owner: owner, AccessToken: token, State: "remote-hibernated", AutoPause: true, AutoPauseTimeoutSeconds: 30,
				Ports: []core.PortMapping{{GuestPort: 8080}}, Metadata: tcpMetadata(nil, id, []uint16{8080}),
			}
			switch tc.name {
			case "conflict":
				req.Body = nil
			case "disabled":
				i.AutoPause = false
			case "wrong token":
				i.AccessToken = "different"
			case "ungranted port":
				i.Metadata = nil
			case "streaming body":
				req.Body = io.NopCloser(strings.NewReader("not replayable"))
			case "ordinary HTTP":
				req = httptest.NewRequest("GET", "/", nil).WithContext(req.Context())
			}
			p := &wakeProbeService{instance: i, started: make(chan struct{}), release: make(chan struct{})}
			close(p.release)
			message := "sandbox suspended\n"
			if tc.name == "terminal failure" {
				message = "{\"code\":410,\"error_code\":\"sandbox_oom_killed\",\"message\":\"sandbox failed\"}\n"
			}
			refusal := &http.Response{StatusCode: tc.status, Header: http.Header{"X-Relay": {"node"}}, Body: io.NopCloser(strings.NewReader(message))}
			calls := 0
			p.relay = func(r *http.Request) (*http.Response, error) {
				calls++
				if calls == 1 {
					return refusal, nil
				}
				if calls != 2 || r == req || r.Context() != req.Context() || !guestproxy.IsTCPTunnelUpgrade(r) {
					return nil, errors.New("unexpected relay retry")
				}
				return &http.Response{StatusCode: tc.retry, Body: http.NoBody}, nil
			}
			node := &executionNode{service: p, info: nodeagent.NodeInfo{Owner: owner, HTTPPorts: []int{8080}, RouteTag: core.ExecutionRouteTag(owner.NodeID, owner.Incarnation, "cluster")}}
			w := (&sandboxGateway{router: newExecutionRouter(time.Minute), wakeBaseCtx: t.Context()}).wakeableDataTarget(node)
			_, transport, err := w.DataTarget(req.Context(), id, token, 8080)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := transport.RoundTrip(req)
			if tc.wantErr != 0 {
				var problem *guestproxy.Error
				if resp != nil || !errors.As(err, &problem) || problem.Status != tc.wantErr || calls != 1 || p.resumes != 0 {
					t.Fatalf("credential fence: err=%v calls=%d resumes=%d", err, calls, p.resumes)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if tc.retry != 0 {
				if resp.StatusCode != tc.retry || calls != 2 || p.resumes != 1 || !guestproxy.HasTCPGrant(req.Context()) {
					t.Fatalf("retry: status=%d calls=%d resumes=%d grant=%t", resp.StatusCode, calls, p.resumes, guestproxy.HasTCPGrant(req.Context()))
				}
				return
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != tc.status || resp.Header.Get("X-Relay") != "node" || string(body) != message || calls != 1 || p.resumes != 0 {
				t.Fatalf("refusal: status=%d body=%q calls=%d resumes=%d err=%v", resp.StatusCode, body, calls, p.resumes, err)
			}
			if tc.name == "disabled" {
				if resp == refusal || !guestproxy.HasTCPGrant(req.Context()) {
					t.Fatal("disabled relay did not return the original refusal after authenticating")
				}
			} else if p.reads != 0 {
				t.Fatal("non-retryable request contacted management")
			}
		})
	}
}

func TestAutoPauseControllerSingleflightAndCredentialFence(t *testing.T) {
	owner := core.ExecutionOwner{NodeID: "node", Incarnation: "birth", Generation: 1}
	const id, token = "sandbox", "valid-private-traffic-token"
	ports := []core.PortMapping{{GuestPort: 8080}, {GuestPort: core.EnvdPort}}
	p := &wakeProbeService{instance: core.Instance{ID: id, Owner: owner, AccessToken: token, Ports: ports, AutoPause: true, State: "remote-hibernated"}, status: 409, started: make(chan struct{}), release: make(chan struct{})}
	p.instance.Metadata = tcpMetadata(nil, id, []uint16{8080})
	node := &executionNode{service: p, info: nodeagent.NodeInfo{Owner: owner, HTTPPorts: []int{8080}, RouteTag: core.ExecutionRouteTag(owner.NodeID, owner.Incarnation, "cluster")}}
	gateway := &sandboxGateway{router: newExecutionRouter(time.Minute), cfg: Config{DefaultTimeoutSeconds: 300, PublicAppPorts: []int{8080}}, wakeBaseCtx: t.Context()}
	w := gateway.wakeableDataTarget(node)
	denied := func(token string, want int) {
		t.Helper()
		_, _, err := w.DataTarget(t.Context(), id, token, core.EnvdPort)
		var problem *guestproxy.Error
		if !errors.As(err, &problem) || problem.Status != want {
			t.Fatalf("expected %d, got %v", want, err)
		}
	}
	for _, status := range []int{401, 403} {
		p.status = status
		denied(token, status)
	}
	p.status = 502
	_, _, err := w.DataTarget(t.Context(), id, token, 8080)
	var problem *guestproxy.Error
	if !errors.As(err, &problem) || problem.Status != 502 {
		t.Fatalf("application 502 initiated wake: %v", err)
	}
	if p.reads != 0 {
		t.Fatal("attempted a management lookup for a non-wakeable refusal")
	}
	p.status = 409
	denied("wrong", 401)
	p.instance.Owner.Generation++
	denied(token, 401)
	p.instance.Owner = owner
	p.instance.ID = "replacement"
	denied(token, 401)
	p.instance.ID, p.instance.AutoPause = id, false
	denied(token, 409)
	if p.resumes != 0 {
		t.Fatal("unauthorized or disabled request invoked Resume")
	}
	p.instance.AutoPause = true
	// An ordinary envd request starts the flight, then disconnects while the
	// operation is blocked. Other requests must still share its outcome.
	p.status = 502
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first := make(chan error, 1)
	go func() {
		_, _, err := w.DataTarget(ctx, id, token, core.EnvdPort)
		first <- err
	}()
	select {
	case <-p.started:
	case <-time.After(3 * time.Second):
		t.Fatal("envd request did not start a wake")
	}
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("caller cancellation lost: %v", err)
	}
	p.mu.Lock()
	p.status = 409
	p.mu.Unlock()
	denied("wrong", 401)
	waiters := make(chan struct{}, 16)
	p.mu.Lock()
	p.waiters = waiters
	p.mu.Unlock()
	claim := guestproxy.SignedFileAuth{Path: "seed", Operation: "read", Signature: guestproxy.SignFileV1(token, "seed", "read", "", "")}
	var wg sync.WaitGroup
	for n := range 16 {
		wg.Go(func() {
			ctx, credential, port := t.Context(), token, core.EnvdPort
			switch n % 4 {
			case 1:
				ctx, credential = guestproxy.WithSignedFileAuth(ctx, claim), ""
			case 2:
				ctx, credential, port = guestproxy.WithPublicAppAccess(ctx), "", 8080
			case 3:
				req, finish := boundTCPWakeRequest()
				defer finish()
				ctx, port = req.Context(), 8080
			}
			target, transport, err := w.DataTarget(ctx, id, credential, port)
			if n%4 == 3 && !guestproxy.HasTCPGrant(ctx) {
				t.Error("TCP waiter joined without authorizing its own grant")
			}
			if err != nil || target.Host != "guest" || transport == nil {
				t.Errorf("coalesced request did not reach the guest target: %v", err)
			}
		})
	}
	for range 16 {
		select {
		case <-waiters:
		case <-time.After(3 * time.Second):
			close(p.release)
			t.Fatal("not all authenticated waiters joined the blocked wake")
		}
	}
	p.mu.Lock()
	p.waiters = nil
	p.mu.Unlock()
	close(p.release)
	wg.Wait()
	p.mu.Lock()
	reads, resumes, extensions, seconds := p.reads, p.resumes, p.extensions, p.extensionSeconds
	p.mu.Unlock()
	if resumes != 1 || extensions != 1 || seconds != gateway.cfg.DefaultTimeoutSeconds {
		t.Fatalf("legacy wake: resumes=%d extensions=%d timeout=%ds, want one resume and one %ds extension", resumes, extensions, seconds, gateway.cfg.DefaultTimeoutSeconds)
	}
	if _, _, err := w.DataTarget(t.Context(), id, token, core.EnvdPort); err != nil || p.reads != reads {
		t.Fatal("running fast path contacted management")
	}
}

type settlingWakeService struct {
	*wakeProbeService
	observations atomic.Int32
	settledAt    time.Time
}

func (p *settlingWakeService) Instance(ctx context.Context, id string) (core.Instance, error) {
	i, err := p.wakeProbeService.Instance(ctx, id)
	switch p.observations.Add(1) {
	case 1:
		return core.Instance{}, &nodeagent.Error{Code: "expired"}
	case 2:
		i.State = "unknown"
		return i, &nodeagent.Error{Code: "operation_pending", Pending: true}
	case 3:
		return core.Instance{}, nodeagent.ErrConflict
	default:
		if time.Now().Before(p.settledAt) {
			i.State = "suspension-pending"
		}
	}
	return i, err
}

func TestAutoPauseControllerWaitsForSuspension(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		owner := core.ExecutionOwner{NodeID: "node", Incarnation: "birth", Generation: 1}
		i := core.Instance{ID: "sandbox", Owner: owner, AccessToken: "valid", Ports: []core.PortMapping{{GuestPort: core.EnvdPort}}, State: "paused", AutoPause: true, AutoPauseTimeoutSeconds: 30}
		p := &settlingWakeService{
			wakeProbeService: &wakeProbeService{instance: i, status: 409, started: make(chan struct{}), release: make(chan struct{})},
			settledAt:        time.Now().Add(2200 * time.Millisecond),
		}
		close(p.release)
		node := &executionNode{service: p, info: nodeagent.NodeInfo{Owner: owner, RouteTag: core.ExecutionRouteTag(owner.NodeID, owner.Incarnation, "cluster")}}
		target := (&sandboxGateway{cfg: Config{Worker: worker.Config{OperationTimeoutSeconds: 3}}}).wakeableDataTarget(node)
		_, _, err := target.DataTarget(t.Context(), i.ID, i.AccessToken, core.EnvdPort)
		if err != nil || time.Now().Before(p.settledAt) || p.resumes != 1 || p.extensions != 0 {
			t.Fatalf("pending suspension did not settle into one wake: %v", err)
		}
	})
}

func TestAutoPauseRetentionControllerConfig(t *testing.T) {
	for _, cfg := range []Config{
		{ManagementBodyTimeoutSeconds: 2, AutoPauseRetentionSeconds: -1},
		{ManagementBodyTimeoutSeconds: 2, AutoPauseRetentionSeconds: 1, Nodes: []core.NodeConfig{{ID: "remote"}}},
	} {
		if _, err := NormalizeConfigFields(cfg); err == nil || !strings.Contains(err.Error(), "autoPauseRetentionSeconds") {
			t.Fatalf("invalid controller retention not rejected: %v", err)
		}
	}
}

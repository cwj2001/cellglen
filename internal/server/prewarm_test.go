package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/worker"
)

const prewarmAPIKey = "prewarm-api-key"

// prewarmProbe is a remote-style suspension service whose Resume blocks until
// released or cancelled. It can also report an autoPause lease past its
// deadline, which nodes send as an expired error with an observation.
type prewarmProbe struct {
	*wakeProbeService
	expired       atomic.Bool
	resumeReturns chan error
}

func (p *prewarmProbe) Close() error { return nil }

func (p *prewarmProbe) Instance(ctx context.Context, id string) (core.Instance, error) {
	i, err := p.wakeProbeService.Instance(ctx, id)
	if p.expired.Load() {
		if !i.AutoPause {
			return core.Instance{}, &nodeagent.Error{Code: "expired"}
		}
		i.State = "unknown"
		return i, &nodeagent.Error{Code: "expired"}
	}
	if err == nil && i.State == "failed" {
		return i, &nodeagent.Error{Code: i.ErrorCode}
	}
	return i, err
}

func (p *prewarmProbe) Resume(ctx context.Context, id, op string) (core.Instance, error) {
	i, err := p.wakeProbeService.Resume(ctx, id, op)
	p.resumeReturns <- err
	return i, err
}

func (p *prewarmProbe) resumeCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.wakeProbeService.resumes
}

func (p *prewarmProbe) set(update func(*core.Instance)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	update(&p.instance)
}

type prewarmFixture struct {
	t        *testing.T
	app      *Server
	probe    *prewarmProbe
	node     *executionNode
	id       string
	token    string
	cancel   context.CancelFunc
	released sync.Once
}

func newPrewarmFixture(t *testing.T, state string, autoPause bool) *prewarmFixture {
	t.Helper()
	owner := core.ExecutionOwner{NodeID: "node", Incarnation: "birth", Generation: 1}
	tag := core.ExecutionRouteTag(owner.NodeID, owner.Incarnation, "cluster")
	id, err := core.NewExecutionID(tag, false)
	if err != nil {
		t.Fatal(err)
	}
	const token = "prewarm-private-traffic-token"
	probe := &prewarmProbe{
		wakeProbeService: &wakeProbeService{
			instance: core.Instance{
				ID: id, Owner: owner, AccessToken: token, State: state, AutoPause: autoPause,
				AutoPauseTimeoutSeconds: 30, ExpiresAt: time.Now().Add(time.Hour),
				Ports: []core.PortMapping{{GuestPort: core.EnvdPort}},
			},
			status: http.StatusConflict, started: make(chan struct{}), release: make(chan struct{}),
		},
		resumeReturns: make(chan error, 64),
	}
	node := &executionNode{config: core.NodeConfig{ID: owner.NodeID}, service: probe, info: nodeagent.NodeInfo{Owner: owner, RouteTag: tag}}
	router := newExecutionRouter(time.Minute)
	if err := router.install(node); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	app := &Server{
		sandboxGateway: &sandboxGateway{
			cfg:    Config{DefaultTimeoutSeconds: 300, ManagementBodyTimeoutSeconds: 2, Worker: worker.Config{OperationTimeoutSeconds: 5}},
			router: router, apiKeyHash: sha256.Sum256([]byte(prewarmAPIKey)), wakeBaseCtx: ctx,
		},
		cancel: cancel,
	}
	app.handler = app.routes()
	f := &prewarmFixture{t: t, app: app, probe: probe, node: node, id: id, token: token, cancel: cancel}
	t.Cleanup(func() {
		f.releaseOnce()
		cancel()
		app.prewarms.close()
	})
	return f
}

func (f *prewarmFixture) releaseOnce() {
	f.released.Do(func() { close(f.probe.release) })
}

func (f *prewarmFixture) call(id string, headers map[string]string) (int, map[string]any) {
	f.t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v2/sandboxes/"+id+"/prewarm", nil)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	f.app.ServeHTTP(rec, req)
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body
}

func (f *prewarmFixture) tokenHeader() map[string]string {
	return map[string]string{"X-Access-Token": f.token}
}

func (f *prewarmFixture) inflight() int {
	f.app.prewarms.mu.Lock()
	defer f.app.prewarms.mu.Unlock()
	return len(f.app.prewarms.inflight)
}

func (f *prewarmFixture) waitDrained() {
	f.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for f.inflight() != 0 {
		if time.Now().After(deadline) {
			f.t.Fatal("background prewarm did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (f *prewarmFixture) waitStarted() {
	f.t.Helper()
	select {
	case <-f.probe.started:
	case <-time.After(3 * time.Second):
		f.t.Fatal("prewarm did not start the shared wake")
	}
}

func expectPrewarm(t *testing.T, status int, body map[string]any, want int, wantStatus string) {
	t.Helper()
	if status != want {
		t.Fatalf("status=%d want=%d body=%v", status, want, body)
	}
	if wantStatus != "" && body["status"] != wantStatus {
		t.Fatalf("status field=%v want=%q", body["status"], wantStatus)
	}
}

func TestPrewarmRunningIsNoop(t *testing.T) {
	f := newPrewarmFixture(t, "running", true)
	for _, headers := range []map[string]string{{"X-API-KEY": prewarmAPIKey}, f.tokenHeader()} {
		status, body := f.call(f.id, headers)
		expectPrewarm(t, status, body, http.StatusOK, "running")
		if body["sandboxID"] != f.id {
			t.Fatalf("unexpected body %v", body)
		}
	}
	if f.inflight() != 0 || f.probe.resumeCount() != 0 {
		t.Fatal("running prewarm dispatched a wake")
	}
}

func TestPrewarmCoalescesWithTraffic(t *testing.T) {
	f := newPrewarmFixture(t, "hibernated", true)
	// Every prewarm must answer while Resume is still blocked.
	var calls sync.WaitGroup
	for n := range 10 {
		calls.Go(func() {
			headers := f.tokenHeader()
			if n%2 == 1 {
				headers = map[string]string{"X-API-KEY": prewarmAPIKey}
			}
			status, body := f.call(f.id, headers)
			if status != http.StatusAccepted || body["status"] != "waking" || body["sandboxID"] != f.id {
				t.Errorf("prewarm %d: status=%d body=%v", n, status, body)
			}
		})
	}
	answered := make(chan struct{})
	go func() { calls.Wait(); close(answered) }()
	select {
	case <-answered:
	case <-time.After(3 * time.Second):
		t.Fatal("prewarm waited for the restore")
	}
	f.waitStarted()
	if n := f.inflight(); n != 1 {
		t.Fatalf("duplicate prewarms admitted %d background wakes", n)
	}

	// Foreground traffic joins the same blocked flight.
	waiters := make(chan struct{}, 32)
	f.probe.mu.Lock()
	f.probe.waiters = waiters
	f.probe.mu.Unlock()
	target := f.app.wakeableDataTarget(f.node)
	var traffic sync.WaitGroup
	for range 10 {
		traffic.Go(func() {
			got, transport, err := target.DataTarget(t.Context(), f.id, f.token, core.EnvdPort)
			if err != nil || got.Host != "guest" || transport == nil {
				t.Errorf("traffic did not reach the woken guest: %v", err)
			}
		})
	}
	for range 10 {
		select {
		case <-waiters:
		case <-time.After(3 * time.Second):
			t.Fatal("traffic did not join the blocked wake")
		}
	}
	f.probe.mu.Lock()
	f.probe.waiters = nil
	f.probe.mu.Unlock()
	f.releaseOnce()
	traffic.Wait()
	f.waitDrained()
	if n := f.probe.resumeCount(); n != 1 {
		t.Fatalf("expected one coalesced resume, got %d", n)
	}
	status, body := f.call(f.id, f.tokenHeader())
	expectPrewarm(t, status, body, http.StatusOK, "running")
	if n := f.probe.resumeCount(); n != 1 {
		t.Fatalf("prewarm of a running sandbox resumed again: %d", n)
	}
}

func TestPrewarmRejectsBadCredentials(t *testing.T) {
	f := newPrewarmFixture(t, "hibernated", true)
	wrong := strings.Repeat("z", len(f.token))
	for name, headers := range map[string]map[string]string{
		"none":          nil,
		"empty token":   {"X-Access-Token": ""},
		"wrong token":   {"X-Access-Token": wrong},
		"short token":   {"X-Access-Token": "z"},
		"wrong api key": {"X-API-KEY": "not-the-key"},
		"wrong both":    {"X-API-KEY": "not-the-key", "X-Access-Token": wrong},
	} {
		status, body := f.call(f.id, headers)
		if status != http.StatusUnauthorized {
			t.Fatalf("%s: status=%d body=%v", name, status, body)
		}
	}
	// Authentication precedes any lookup of an unknown sandbox.
	if status, _ := f.call("missing", nil); status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated unknown sandbox: %d", status)
	}
	// A token for a replaced owner generation is not this sandbox's token.
	f.probe.set(func(i *core.Instance) { i.Owner.Generation++ })
	if status, _ := f.call(f.id, f.tokenHeader()); status != http.StatusUnauthorized {
		t.Fatalf("stale owner: %d", status)
	}
	f.probe.set(func(i *core.Instance) { i.Owner.Generation-- })
	// A token rotated since the caller learned it no longer authorizes a wake.
	f.probe.set(func(i *core.Instance) { i.AccessToken = "rotated-private-traffic-token" })
	if status, _ := f.call(f.id, f.tokenHeader()); status != http.StatusUnauthorized {
		t.Fatalf("rotated token: %d", status)
	}
	time.Sleep(50 * time.Millisecond)
	if f.inflight() != 0 || f.probe.resumeCount() != 0 {
		t.Fatal("unauthorized prewarm dispatched a wake")
	}
}

func TestPrewarmFailedSandboxRequiresAPIKey(t *testing.T) {
	f := newPrewarmFixture(t, "failed", true)
	f.probe.set(func(i *core.Instance) {
		i.ErrorCode = "oom_killed"
		i.AccessToken = ""
	})
	for _, headers := range []map[string]string{
		nil, f.tokenHeader(), {"X-Access-Token": "unrelated", "X-API-KEY": "not-the-key"},
	} {
		status, problem := f.call(f.id, headers)
		if status != http.StatusUnauthorized || problem["error_code"] != "unauthorized" ||
			problem["message"] != "invalid API key or sandbox credentials" {
			t.Fatalf("token-only prewarm disclosed the failure: %d %v", status, problem)
		}
	}
	status, problem := f.call(f.id, map[string]string{"X-API-KEY": prewarmAPIKey})
	if status != http.StatusGone || problem["error_code"] != "sandbox_oom_killed" || problem["hint"] == "" || problem["hint"] == nil {
		t.Fatalf("authenticated prewarm lost the failure: %d %v", status, problem)
	}
	if f.inflight() != 0 || f.probe.resumeCount() != 0 {
		t.Fatal("failed sandbox was admitted for prewarm")
	}
}

func TestPrewarmAutoPauseDisabled(t *testing.T) {
	f := newPrewarmFixture(t, "paused", false)
	for _, headers := range []map[string]string{{"X-API-KEY": prewarmAPIKey}, f.tokenHeader()} {
		status, body := f.call(f.id, headers)
		expectPrewarm(t, status, body, http.StatusConflict, "")
	}
	time.Sleep(50 * time.Millisecond)
	if f.inflight() != 0 || f.probe.resumeCount() != 0 {
		t.Fatal("prewarm woke a sandbox without autoPause")
	}
}

func TestPrewarmMissingAndExpired(t *testing.T) {
	f := newPrewarmFixture(t, "hibernated", false)
	other, err := core.NewExecutionID(core.ExecutionRouteTag("elsewhere", "birth", "cluster"), false)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"missing", other} {
		status, body := f.call(id, map[string]string{"X-API-KEY": prewarmAPIKey})
		expectPrewarm(t, status, body, http.StatusNotFound, "")
	}
	// A lease that expired without autoPause is not revivable.
	f.probe.expired.Store(true)
	status, body := f.call(f.id, f.tokenHeader())
	expectPrewarm(t, status, body, http.StatusNotFound, "")
	if f.probe.resumeCount() != 0 {
		t.Fatal("expired sandbox was resumed")
	}
}

func TestPrewarmExpiredAutoPauseWindow(t *testing.T) {
	f := newPrewarmFixture(t, "running", true)
	// The lease passed its deadline before the reaper admitted suspension.
	f.probe.expired.Store(true)
	if status, _ := f.call(f.id, map[string]string{"X-Access-Token": "wrong"}); status != http.StatusUnauthorized {
		t.Fatalf("wrong token in wake window: %d", status)
	}
	status, body := f.call(f.id, f.tokenHeader())
	expectPrewarm(t, status, body, http.StatusAccepted, "waking")
	// The suspension settles and the prewarm's flight resumes it.
	f.probe.set(func(i *core.Instance) { i.State = "hibernated" })
	f.probe.expired.Store(false)
	f.waitStarted()
	f.releaseOnce()
	f.waitDrained()
	if n := f.probe.resumeCount(); n != 1 {
		t.Fatalf("expected one resume, got %d", n)
	}
}

func TestPrewarmSaturation(t *testing.T) {
	f := newPrewarmFixture(t, "hibernated", true)
	f.app.prewarms.mu.Lock()
	f.app.prewarms.inflight = make(map[string]struct{}, maxConcurrentPrewarms)
	for n := range maxConcurrentPrewarms {
		f.app.prewarms.inflight[strings.Repeat("x", n+1)] = struct{}{}
	}
	f.app.prewarms.mu.Unlock()
	req := httptest.NewRequest(http.MethodPost, "/v2/sandboxes/"+f.id+"/prewarm", nil)
	req.Header.Set("X-Access-Token", f.token)
	rec := httptest.NewRecorder()
	f.app.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("saturated prewarm: status=%d headers=%v", rec.Code, rec.Header())
	}
	f.app.prewarms.mu.Lock()
	clear(f.app.prewarms.inflight)
	f.app.prewarms.mu.Unlock()
	if f.probe.resumeCount() != 0 {
		t.Fatal("saturated prewarm dispatched a wake")
	}
}

func TestPrewarmStaysOnControlPlane(t *testing.T) {
	f := newPrewarmFixture(t, "running", true)
	prewarm := httptest.NewRequest(http.MethodPost, "/v2/sandboxes/"+f.id+"/prewarm", nil)
	prewarm.Header.Set("X-Access-Token", f.token)
	if !f.app.isPrewarmRequest(prewarm) {
		t.Fatal("token-authenticated prewarm was routed as data traffic")
	}
	for _, header := range []string{"E2b-Sandbox-Id", "E2b-Sandbox-Port"} {
		data := prewarm.Clone(t.Context())
		data.Header.Set(header, "x")
		if f.app.isPrewarmRequest(data) {
			t.Fatalf("guest request with %s was captured by prewarm", header)
		}
	}
	for _, path := range []string{"/v2/sandboxes//prewarm", "/v2/sandboxes/a/b/prewarm", "/v2/sandboxes/a/prewarm/x"} {
		if f.app.isPrewarmRequest(httptest.NewRequest(http.MethodPost, path, nil)) {
			t.Fatalf("%s was captured by prewarm", path)
		}
	}
}

func TestPrewarmTracksCancelledWakeUntilResumeReturns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newPrewarmFixture(t, "hibernated", true)
		// Hold Resume after it observes cancellation but before it returns.
		f.probe.resumeReturns = make(chan error)
		status, body := f.call(f.id, f.tokenHeader())
		expectPrewarm(t, status, body, http.StatusAccepted, "waking")
		f.waitStarted()
		f.cancel()
		drained := make(chan struct{})
		go func() {
			f.app.prewarms.close()
			close(drained)
		}()
		synctest.Wait()
		if f.inflight() != 1 {
			t.Error("cancellation released the prewarm slot before Resume returned")
		}
		select {
		case <-drained:
			t.Error("prewarm drain finished before Resume returned")
		default:
		}
		if err := <-f.probe.resumeReturns; !errors.Is(err, context.Canceled) {
			t.Errorf("Resume returned %v, want cancellation", err)
		}
		<-drained
		if f.inflight() != 0 {
			t.Fatal("completed wake retained its prewarm slot")
		}
	})
}

func TestPrewarmCloseDrains(t *testing.T) {
	f := newPrewarmFixture(t, "hibernated", true)
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg, err := NormalizeConfigFields(Config{
		Listen: "127.0.0.1:8443", DataDir: dir, TemplateID: "base", ManagementBodyTimeoutSeconds: 10,
		DefaultTimeoutSeconds: 300, MaxTimeoutSeconds: 3600, MaxInstances: 4, MaxSnapshots: 16,
		PortMin: 40000, PortMax: 40099, ClusterID: "local", APIKeySHA256: strings.Repeat("a", 64),
		Worker: worker.Config{CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024, OperationTimeoutSeconds: 60},
	})
	if err != nil {
		t.Fatal(err)
	}
	if f.app.policy, err = openClusterPolicy(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	f.app.observeDone = make(chan struct{})
	close(f.app.observeDone)
	// Resume never completes on its own: only Close can end the wake.
	f.app.cfg.Worker.OperationTimeoutSeconds = 3600

	runtime.GC()
	baseline := runtime.NumGoroutine()
	status, body := f.call(f.id, f.tokenHeader())
	expectPrewarm(t, status, body, http.StatusAccepted, "waking")
	f.waitStarted()

	closed := make(chan error, 1)
	go func() { closed <- f.app.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not drain the in-flight prewarm")
	}
	if f.inflight() != 0 {
		t.Fatal("Close returned with an admitted prewarm")
	}
	select {
	case err := <-f.probe.resumeReturns:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Close did not cancel the restore: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("restore outlived Close")
	}
	status, body = f.call(f.id, f.tokenHeader())
	expectPrewarm(t, status, body, http.StatusServiceUnavailable, "")
	if n := f.probe.resumeCount(); n != 1 {
		t.Fatalf("expected the single cancelled resume, got %d", n)
	}
	deadline := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > baseline {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			t.Fatalf("goroutines leaked: %d > %d\n%s", runtime.NumGoroutine(), baseline, buf[:runtime.Stack(buf, true)])
		}
		time.Sleep(10 * time.Millisecond)
	}
}

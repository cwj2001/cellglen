package nodeagent

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/worker"
)

func asyncHarness(t *testing.T, low, high int, ports ...int) *harness {
	t.Helper()
	r, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 1 << 30,
		StartupOverflow: &worker.StartupOverflowConfig{Mode: "queue", MaxQueued: 8, MaxWaitSeconds: 10},
	}, overflowObservation{})
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })
	h := newHarnessConfig(t, r, low, high)
	h.cfg.HTTPPorts = ports
	h.cfg.Worker.OperationTimeoutSeconds = 5
	h.engine.cfg = h.cfg.Worker
	h.engine.version = "0.11.7"
	h.engine.release = make(chan struct{})
	h.engine.entered = make(chan struct{}, 8)
	h.start()
	deadline := time.Now().Add(3 * time.Second)
	for !r.Admission(r.StartupCPUDemand(1), 64<<20).Accepting {
		if time.Now().After(deadline) {
			t.Fatalf("startup frame unavailable: %+v", r.Status())
		}
		time.Sleep(time.Millisecond)
	}
	return h
}

func waitAsyncParked(t *testing.T, a *Agent, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		a.mu.Lock()
		count := a.starts.waiters
		a.mu.Unlock()
		if count == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("parked requests = %d, want %d", count, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func awaitAsyncStart(t *testing.T, h *harness) {
	t.Helper()
	select {
	case <-h.engine.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("native start did not arrive")
	}
}

type asyncDataResult struct {
	status      int
	retry, body string
	err         error
}

func asyncData(ctx context.Context, s Service, i core.Instance, port int, path string) <-chan asyncDataResult {
	result := make(chan asyncDataResult, 1)
	go func() {
		base, rt, err := s.DataTarget(ctx, i.ID, i.AccessToken, port)
		if err == nil {
			base.Path += path
			var req *http.Request
			req, err = http.NewRequestWithContext(ctx, http.MethodGet, base.String(), nil)
			if err == nil {
				req.SetBasicAuth("user", "")
				var res *http.Response
				res, err = rt.RoundTrip(req)
				if err == nil {
					defer res.Body.Close()
					body, readErr := io.ReadAll(res.Body)
					result <- asyncDataResult{status: res.StatusCode, retry: res.Header.Get("Retry-After"), body: string(body), err: readErr}
					return
				}
			}
		}
		var problem *guestproxy.Error
		if errors.As(err, &problem) {
			result <- asyncDataResult{status: problem.Status, body: problem.Message}
		} else {
			result <- asyncDataResult{err: err}
		}
	}()
	return result
}

func expectAsyncData(t *testing.T, done <-chan asyncDataResult, status int) asyncDataResult {
	t.Helper()
	select {
	case got := <-done:
		if got.err != nil || got.status != status {
			t.Fatalf("want %d, got %+v", status, got)
		}
		return got
	case <-time.After(2 * time.Second):
		t.Fatalf("data request did not unblock (want %d)", status)
		return asyncDataResult{}
	}
}

func TestAsyncLocalAndRelayWaitForReady(t *testing.T) {
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/files" || r.Header.Get("X-Access-Token") == "" || r.Header.Get(HeaderNodeID) != "" {
			http.Error(w, "invalid forwarding", 400)
			return
		}
		io.WriteString(w, "booted")
	}))
	t.Cleanup(guest.Close)
	port := guest.Listener.Addr().(*net.TCPAddr).Port
	h := asyncHarness(t, port, port)
	ctx := t.Context()
	release, err := h.resources.AcquireStartupSlot(ctx, 100000)
	mustOK(t, err)
	defer release()
	q := createIntentRequest(h)
	q.Async = true
	i, err := h.client.Create(ctx, q)
	mustOK(t, err)
	lookupCreateResult(t, h.agent, q, true, "accepted", "pending")
	local := asyncData(ctx, h.agent, i, core.EnvdPort, "/files")
	remote := asyncData(ctx, h.client, i, core.EnvdPort, "/files")
	waitAsyncParked(t, h.agent, 2)
	for _, service := range []Service{h.agent, h.client} {
		forged := i
		forged.AccessToken = strings.Repeat("w", 48)
		expectAsyncData(t, asyncData(ctx, service, forged, core.EnvdPort, "/files"), 401)
		expectAsyncData(t, asyncData(guestproxy.WithEnvdHealthProbe(ctx), service, i, core.EnvdPort, "/health"), 502)
	}
	release()
	awaitAsyncStart(t, h)
	q.EnvVars["PRIVATE_VALUE"] = "changed by caller"
	waitAsyncParked(t, h.agent, 2)
	third := asyncData(ctx, h.client, i, core.EnvdPort, "/files")
	waitAsyncParked(t, h.agent, 3)
	close(h.engine.release)
	for _, done := range []<-chan asyncDataResult{local, remote, third} {
		if got := expectAsyncData(t, done, 200); got.body != "booted" {
			t.Fatalf("guest response %q", got.body)
		}
	}
	waitAsyncParked(t, h.agent, 0)
	lookupCreateResult(t, h.client, q, false, "accepted", "ready")
	h.agent.mu.Lock()
	defer h.agent.mu.Unlock()
	if len(h.agent.starts.byID) != 0 {
		t.Fatal("ready sandbox still owns a broadcast")
	}
}

func TestAsyncQueuedDeleteReleasesCapacityAndWaiters(t *testing.T) {
	h := asyncHarness(t, 41100, 41103, 8080)
	ctx := t.Context()
	first := h.request()
	first.Async = true
	busy, err := h.agent.Create(ctx, first)
	mustOK(t, err)
	awaitAsyncStart(t, h)
	q := createIntentRequest(h)
	q.Async = true
	i, err := h.client.Create(ctx, q)
	mustOK(t, err)
	replay, err := h.agent.Create(ctx, q)
	mustOK(t, err)
	if replay.ID != i.ID || replay.AccessToken != i.AccessToken || replay.State != "queued" {
		t.Fatal("replay lost queued identity")
	}
	local := asyncData(ctx, h.agent, i, core.EnvdPort, "/files")
	remote := asyncData(ctx, h.client, i, core.EnvdPort, "/files")
	app := asyncData(ctx, h.agent, i, 8080, "/")
	waitAsyncParked(t, h.agent, 3)
	mustOK(t, h.client.Remove(ctx, i.ID))
	expectAsyncData(t, local, 502)
	expectAsyncData(t, remote, 502)
	expectAsyncData(t, app, 410)
	waitAsyncParked(t, h.agent, 0)
	lookupCreateResult(t, h.client, q, true, "accepted", "gone")
	waitIdlePhase(t, h.agent, i.ID, "cancelled", time.Now().Add(time.Second))
	replacement := h.request()
	replacement.Async = true
	newInstance, err := h.agent.Create(ctx, replacement)
	mustOK(t, err)
	if testEnvdPort(newInstance) != testEnvdPort(i) {
		t.Fatal("queued removal did not free ports")
	}
	mustOK(t, h.agent.Remove(ctx, newInstance.ID))
	starting := asyncData(ctx, h.agent, busy, core.EnvdPort, "/files")
	waitAsyncParked(t, h.agent, 1)
	mustOK(t, h.client.Remove(ctx, busy.ID))
	expectAsyncData(t, starting, 502)
	waitIdlePhase(t, h.agent, busy.ID, "removed", time.Now().Add(3*time.Second))
	h.engine.mu.Lock()
	defer h.engine.mu.Unlock()
	if h.engine.starts != 1 || len(h.engine.live) != 0 {
		t.Fatalf("cancelled work started or survived: starts=%d live=%d", h.engine.starts, len(h.engine.live))
	}
}

func TestAsyncFailedBootAndWaitLimits(t *testing.T) {
	h := asyncHarness(t, 41310, 41311)
	ctx := t.Context()
	release, err := h.resources.AcquireStartupSlot(ctx, 100000)
	mustOK(t, err)
	defer release()
	h.agent.mu.Lock()
	h.agent.starts.maxWaiters = 1
	h.agent.engine = &startupProbe{Engine: h.engine, err: startupDisposition{clean: true, started: true, stage: "envd initialization"}}
	h.agent.mu.Unlock()
	q := createIntentRequest(h)
	q.Async = true
	i, err := h.agent.Create(ctx, q)
	mustOK(t, err)
	call, cancel := context.WithCancel(ctx)
	parked := asyncData(call, h.agent, i, core.EnvdPort, "/files")
	waitAsyncParked(t, h.agent, 1)
	if got := expectAsyncData(t, asyncData(ctx, h.client, i, core.EnvdPort, "/files"), 503); got.retry != "1" {
		t.Fatal("missing wait overload retry delay")
	}
	cancel()
	expectAsyncData(t, parked, 503)
	waitAsyncParked(t, h.agent, 0)
	h.agent.mu.Lock()
	h.agent.starts.waitTimeout = 15 * time.Millisecond
	h.agent.mu.Unlock()
	expectAsyncData(t, asyncData(ctx, h.agent, i, core.EnvdPort, "/files"), 503)
	h.agent.mu.Lock()
	h.agent.starts.waitTimeout = 5 * time.Second
	h.agent.starts.maxWaiters = 2
	h.agent.mu.Unlock()
	short, stop := context.WithTimeout(ctx, 10*time.Millisecond)
	defer stop()
	expectAsyncData(t, asyncData(short, h.agent, i, core.EnvdPort, "/files"), 503)
	local := asyncData(ctx, h.agent, i, core.EnvdPort, "/files")
	remote := asyncData(ctx, h.client, i, core.EnvdPort, "/files")
	waitAsyncParked(t, h.agent, 2)
	release()
	expectAsyncData(t, local, 502)
	expectAsyncData(t, remote, 502)
	waitAsyncParked(t, h.agent, 0)
	if result := lookupCreateResult(t, h.client, q, true, "accepted", "failed"); result.Code != "execution_failed" {
		t.Fatalf("failure code: %s", result.Code)
	}
}

func TestAsyncQueuedExpirationUnblocksTraffic(t *testing.T) {
	h := asyncHarness(t, 41120, 41121, 8080)
	release, err := h.resources.AcquireStartupSlot(t.Context(), 100000)
	mustOK(t, err)
	defer release()
	q := h.request()
	q.Async, q.TimeoutSeconds = true, 1
	i, err := h.agent.Create(t.Context(), q)
	mustOK(t, err)
	envd := asyncData(t.Context(), h.client, i, core.EnvdPort, "/files")
	app := asyncData(t.Context(), h.agent, i, 8080, "/")
	waitAsyncParked(t, h.agent, 2)
	expectAsyncData(t, envd, 502)
	expectAsyncData(t, app, 410)
	waitAsyncParked(t, h.agent, 0)
	waitIdlePhase(t, h.agent, i.ID, "cancelled", time.Now().Add(2*time.Second))
	if len(h.engine.entered) != 0 {
		t.Fatal("expired queue entry started")
	}
}

func TestAsyncRestartNeverReplaysQueuedCreate(t *testing.T) {
	h := asyncHarness(t, 41111, 41111)
	ctx := t.Context()
	release, err := h.resources.AcquireStartupSlot(ctx, 100000)
	mustOK(t, err)
	defer release()
	q := createIntentRequest(h)
	q.Async = true
	i, err := h.client.Create(ctx, q)
	mustOK(t, err)
	var phase, op string
	mustOK(t, h.agent.journal.db.QueryRow("SELECT b.phase,o.phase FROM bindings b JOIN operations o ON o.sid=b.id WHERE b.id=?", i.ID).Scan(&phase, &op))
	if phase != "queued" || op != "queued" {
		t.Fatalf("durable admission: %s/%s", phase, op)
	}
	parked := asyncData(ctx, h.agent, i, core.EnvdPort, "/files")
	waitAsyncParked(t, h.agent, 1)
	old := h.agent
	h.stop() // discard process-local jobs while the durable admission remains
	expectAsyncData(t, parked, 503)
	waitAsyncParked(t, old, 0)
	if len(old.starts.byID) != 0 || old.starts.workers != 0 || old.starts.queued != 0 {
		t.Fatal("shutdown retained startup work")
	}
	release()
	h.start()
	waitIdlePhase(t, h.agent, i.ID, "cancelled", time.Now().Add(time.Second))
	lookupCreateResult(t, h.client, q, true, "accepted", "gone")
	if _, err := h.agent.Reconcile(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := h.client.Create(ctx, q); err == nil {
		t.Fatal("replayed a cancelled intent")
	}
	h.engine.mu.Lock()
	if h.engine.starts != 0 || len(h.engine.live) != 0 {
		t.Error("recovery started a queued guest")
	}
	h.engine.mu.Unlock()
	close(h.engine.release)
	if _, err := h.client.Create(ctx, h.request()); err != nil {
		t.Fatalf("restart leaked capacity: %v", err)
	}
}

func TestAsyncAdmissionRefusesBeforeJournal(t *testing.T) {
	h := asyncHarness(t, 41100, 41104, 8080)
	for _, change := range []func(*CreateRequest){
		func(q *CreateRequest) { q.TemplateID = "missing" },
		func(q *CreateRequest) { q.TemplateManifestSHA256 = strings.Repeat("d", 64) },
		func(q *CreateRequest) { q.StorageBindingID = "missing" },
		func(q *CreateRequest) { q.TimeoutSeconds = 0 },
		func(q *CreateRequest) { q.TimeoutSeconds = 86401 },
		func(q *CreateRequest) { q.Egress.Internet = new(true) },
		func(q *CreateRequest) { q.Metadata[guestproxy.HTTPPortsMetadata] = `[8080,9000]` },
		func(q *CreateRequest) { q.Metadata[guestproxy.TCPPortsMetadata] = q.ID + `:[9000]` },
		func(q *CreateRequest) { q.Volumes = []VolumeAttachmentRequest{{VolumeID: "unknown"}} },
	} {
		q := h.request()
		q.Async = true
		change(&q)
		if _, err := h.client.Create(t.Context(), q); !NotAccepted(err) {
			t.Fatalf("expected clean refusal, got %v", err)
		}
	}
	var total int
	mustOK(t, h.agent.journal.db.QueryRow("SELECT (SELECT count(*) FROM bindings)+(SELECT count(*) FROM operations)+(SELECT count(*) FROM intents)").Scan(&total))
	if total != 0 {
		t.Fatalf("refused admissions left %d journal rows", total)
	}
}

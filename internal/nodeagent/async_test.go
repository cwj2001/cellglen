package nodeagent

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/worker"
)

func asyncHarness(t *testing.T, low, high int, ports ...int) *harness {
	t.Helper()
	return asyncHarnessCPU(t, 1000, low, high, ports...)
}

func asyncHarnessCPU(t *testing.T, cpu int64, low, high int, ports ...int) *harness {
	t.Helper()
	r, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 1 << 30, StartupCPUMilliPerVCPU: cpu,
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
		count := int(a.starts.waiters.Load())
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
	status            int
	retry, body, code string
	err               error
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
			result <- asyncDataResult{status: problem.Status, body: problem.Message, code: problem.ErrorCode}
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

func partialRelayUpload(t *testing.T, h *harness, i core.Instance, port int) *tls.Conn {
	t.Helper()
	tc := h.client.transport.TLSClientConfig.Clone()
	tc.NextProtos = []string{"http/1.1"}
	conn, err := tls.Dial("tcp", h.server.Listener.Addr().String(), tc)
	mustOK(t, err)
	t.Cleanup(func() { conn.Close() })
	mustOK(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	_, err = fmt.Fprintf(conn, "POST /v1/executions/%s/files HTTP/1.1\r\nHost: test\r\nContent-Length: 64\r\n%s: %s\r\n%s: %s\r\n%s: %s\r\n%s: 1\r\nE2b-Sandbox-Id: %s\r\nE2b-Sandbox-Port: %d\r\nX-Access-Token: %s\r\n\r\nprefix",
		i.ID, HeaderNodeID, h.cfg.ID, HeaderIncarnation, h.agent.Incarnation(), HeaderClusterID, h.cfg.ClusterID, HeaderGeneration, i.ID, port, i.AccessToken)
	mustOK(t, err)
	return conn
}

func readRelayUploadResponse(t *testing.T, conn *tls.Conn, status int) string {
	t.Helper()
	r, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
	mustOK(t, err)
	defer r.Body.Close()
	data, err := io.ReadAll(r.Body)
	mustOK(t, err)
	if r.StatusCode != status || status != 200 && !r.Close || status == 503 && r.Header.Get("Retry-After") != "1" {
		t.Fatalf("upload response: status=%d close=%v headers=%v body=%s", r.StatusCode, r.Close, r.Header, data)
	}
	return string(data)
}

func TestAsyncHTTP1UploadDisconnectAndRefusals(t *testing.T) {
	h := asyncHarness(t, 41170, 41171, 8080)
	release, err := h.resources.AcquireStartupSlot(t.Context(), 100000)
	mustOK(t, err)
	defer release()
	h.agent.mu.Lock()
	h.agent.starts.maxWaiters = 2
	h.agent.engine = &startupProbe{Engine: h.engine, err: startupDisposition{clean: true, started: true}}
	h.agent.mu.Unlock()
	q := h.request()
	q.Async = true
	i, err := h.client.Create(t.Context(), q)
	mustOK(t, err)
	dropped := partialRelayUpload(t, h, i, core.EnvdPort)
	waitAsyncParked(t, h.agent, 1)
	mustOK(t, dropped.NetConn().Close()) // No TLS close_notify or request EOF.
	waitAsyncParked(t, h.agent, 0)

	envd := partialRelayUpload(t, h, i, core.EnvdPort)
	app := partialRelayUpload(t, h, i, 8080)
	waitAsyncParked(t, h.agent, 2)
	readRelayUploadResponse(t, partialRelayUpload(t, h, i, core.EnvdPort), 503)
	release()
	readRelayUploadResponse(t, envd, 502)
	readRelayUploadResponse(t, app, 410)
	waitAsyncParked(t, h.agent, 0)
}

func TestAsyncHTTP1QueuedUploadPreservesPayload(t *testing.T) {
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(w, r.Body)
	}))
	defer guest.Close()
	port := guest.Listener.Addr().(*net.TCPAddr).Port
	h := asyncHarness(t, port, port)
	release, err := h.resources.AcquireStartupSlot(t.Context(), 100000)
	mustOK(t, err)
	defer release()
	q := h.request()
	q.Async = true
	i, err := h.client.Create(t.Context(), q)
	mustOK(t, err)
	conn := partialRelayUpload(t, h, i, core.EnvdPort)
	waitAsyncParked(t, h.agent, 1)
	release()
	awaitAsyncStart(t, h)
	close(h.engine.release)
	waitAsyncParked(t, h.agent, 0)
	tail := strings.Repeat("z", 64-len("prefix"))
	_, err = io.WriteString(conn, tail)
	mustOK(t, err)
	if got := readRelayUploadResponse(t, conn, 200); got != "prefix"+tail {
		t.Fatalf("queued upload corrupted: %q", got)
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
	if _, err := h.client.Instance(ctx, busy.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted startup is still visible: %v", err)
	}
	h.engine.mu.Lock()
	defer h.engine.mu.Unlock()
	if h.engine.starts != 1 || len(h.engine.live) != 0 {
		t.Fatalf("cancelled work started or survived: starts=%d live=%d", h.engine.starts, len(h.engine.live))
	}
}

type cancellingVolumeEngine struct {
	*stateEngine
	cancelled chan struct{}
	teardown  chan struct{}
	clean     bool
}

func (*cancellingVolumeEngine) SupportsVolumeDrives(string, int, bool) bool { return true }

func (e *cancellingVolumeEngine) Provision(ctx context.Context, i core.Instance, storage core.Storage) (core.LifecycleResult, error) {
	if len(worker.VolumeDrivesFromContext(ctx)) != 1 {
		return core.LifecycleResult{}, errors.New("missing volume")
	}
	if e.cancelled != nil {
		e.entered <- struct{}{}
		<-ctx.Done()
		close(e.cancelled)
		<-e.teardown
		return core.LifecycleResult{}, startupDisposition{clean: e.clean, started: true}
	}
	return e.stateEngine.Provision(ctx, i, storage)
}

func TestAsyncStartingDeleteWaitsForTeardown(t *testing.T) {
	for _, clean := range []bool{false, true} {
		name := "native-remove"
		if clean {
			name = "engine-cleaned"
		}
		t.Run(name, func(t *testing.T) {
			h := asyncHarness(t, 41140, 41140)
			e := &cancellingVolumeEngine{stateEngine: h.engine, cancelled: make(chan struct{}), teardown: make(chan struct{}), clean: clean}
			unblock := sync.OnceFunc(func() { close(e.teardown) })
			defer unblock()
			h.agent.mu.Lock()
			h.agent.engine = e
			h.agent.mu.Unlock()
			store := installTestVolumes(t, h.agent, "work")
			ctx := t.Context()
			q := createIntentRequest(h)
			q.Async, q.Volumes = true, []VolumeAttachmentRequest{{VolumeID: "work"}}
			i, err := h.client.Create(ctx, q)
			mustOK(t, err)
			awaitAsyncStart(t, h)
			removing := make(chan error, 1)
			go func() { removing <- h.client.Remove(ctx, i.ID) }()
			select {
			case <-e.cancelled:
			case <-time.After(2 * time.Second):
				t.Fatal("DELETE did not cancel provision")
			}
			// A second caller may give up without acknowledging, interrupting,
			// or releasing resources from the first caller's teardown.
			short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
			defer cancel()
			if err := h.agent.Remove(short, i.ID); err == nil || short.Err() != context.DeadlineExceeded {
				t.Fatalf("DELETE acknowledged unsettled work: %v (%v)", err, short.Err())
			}
			select {
			case err := <-removing:
				t.Fatalf("DELETE returned before cleanup: %v", err)
			default:
			}
			h.agent.mu.Lock()
			reserved := h.agent.starts.volumesReserved(q.Volumes)
			h.agent.mu.Unlock()
			if !reserved {
				t.Fatal("volume reservation released during native teardown")
			}
			unblock()
			mustOK(t, <-removing)
			if _, err := h.agent.WaitReady(ctx, i.ID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("deleted startup still connectable: %v", err)
			}
			if got := lookupCreateResult(t, h.client, q, true, "accepted", "gone"); got.Code != "instance_cancelled" {
				t.Fatalf("cancellation reported as %q", got.Code)
			}
			leases, err := store.ListAttachments(ctx, "work")
			mustOK(t, err)
			if len(leases) != 0 {
				t.Fatal("DELETE returned with volume lease held")
			}
			e.cancelled = nil
			close(h.engine.release)
			replacement := h.request()
			replacement.Volumes = q.Volumes
			next, err := h.agent.Create(ctx, replacement)
			mustOK(t, err)
			if testEnvdPort(next) != testEnvdPort(i) {
				t.Fatal("replacement did not reuse the released port")
			}
			mustOK(t, h.agent.Remove(ctx, next.ID))
		})
	}
}

func TestQueuedVolumeReservationRejectsSyncCreate(t *testing.T) {
	h := asyncHarness(t, 41150, 41152)
	h.agent.mu.Lock()
	h.agent.engine = &cancellingVolumeEngine{stateEngine: h.engine}
	h.agent.mu.Unlock()
	installTestVolumes(t, h.agent, "work")
	ctx := t.Context()
	release, err := h.resources.AcquireStartupSlot(ctx, 100000)
	mustOK(t, err)
	defer release()
	queued := h.request()
	queued.Async, queued.Volumes = true, []VolumeAttachmentRequest{{VolumeID: "work"}}
	i, err := h.client.Create(ctx, queued)
	mustOK(t, err)
	other := h.request()
	other.Volumes = queued.Volumes
	short, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	_, err = h.agent.Create(short, other)
	var nodeErr *Error
	if !NotAccepted(err) || !errors.As(err, &nodeErr) || nodeErr.Code != "volumes_unavailable" {
		t.Fatalf("sync create competed for reserved volume: %v", err)
	}
	close(h.engine.release)
	release()
	if got, err := h.agent.WaitReady(ctx, i.ID); err != nil || got.State != "running" {
		t.Fatalf("reservation owner could not boot: %q %v", got.State, err)
	}
	mustOK(t, h.agent.Remove(ctx, i.ID))
}

func TestAsyncOverflowUsesProjectedWaitingNotFreeCPU(t *testing.T) {
	for _, mode := range []string{"queue", "reject"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			r, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
				StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 1 << 30,
				StartupOverflow: &worker.StartupOverflowConfig{Mode: mode, MaxQueued: 2, MaxWaitSeconds: 10},
			}, overflowObservation{})
			mustOK(t, err)
			t.Cleanup(func() { r.Close() })
			h := newHarnessPorts(t, r, 41153, 41157)
			claim, err := r.Acquire(ctx, "busy", "/owned/home", 1000, 1<<20)
			mustOK(t, err)
			defer claim.Finish(false, false)
			if mode == "queue" {
				release, err := r.AcquireStartupSlot(ctx, 1000)
				mustOK(t, err)
				defer release()
			}
			for n := 0; n <= 2; n++ {
				info, err := h.client.Info(ctx)
				mustOK(t, err)
				want := mode == "queue" && n < 2
				v := info.Placement.Capacity.Values
				if info.Heartbeat.Accepting != want || *v.Waiting != int64(n) || *v.AvailableCPUMilli != 0 {
					t.Fatalf("depth=%d: accepting=%t waiting=%d available=%d", n, info.Heartbeat.Accepting, *v.Waiting, *v.AvailableCPUMilli)
				}
				q := h.request()
				q.Async = true
				_, err = h.agent.Create(ctx, q)
				if !want {
					if !NotAccepted(err) {
						t.Fatalf("exhausted %s policy admitted the request: %v", mode, err)
					}
					break
				}
				mustOK(t, err)
				defer func() { mustOK(t, h.agent.Remove(ctx, q.ID)) }()
			}
		})
	}
}

func TestAsyncFullPlanningFIFORefusesBeforeAdmission(t *testing.T) {
	h := asyncHarness(t, 41160, 41160)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	release, err := h.resources.AcquireStartupSlot(ctx, 100000)
	mustOK(t, err)
	defer release()
	depth := h.resources.StartupOverflow().MaxQueued
	done := make(chan error, depth)
	for range depth {
		go func() {
			release, err := h.resources.AcquireStartupSlot(ctx, 100000)
			if release != nil {
				release()
			}
			done <- err
		}()
	}
	for h.resources.ObservePlacementCapacity(ctx).Capacity.Waiting != depth {
		select {
		case <-ctx.Done():
			t.Fatal("planning FIFO did not fill")
		case <-time.After(time.Millisecond):
		}
	}
	q := createIntentRequest(h)
	q.Async = true
	_, err = h.client.Create(ctx, q)
	var nodeErr *Error
	if !NotAccepted(err) || !errors.As(err, &nodeErr) || nodeErr.Code != "node_capacity" {
		t.Fatalf("accepted work into a full planning FIFO: %v", err)
	}
	lookupCreateResult(t, h.agent, q, true, "unaccepted", "not_accepted")
	release()
	for range depth {
		mustOK(t, <-done)
	}
	close(h.engine.release)
	_, err = h.client.Create(ctx, q)
	mustOK(t, err)
	if got, err := h.agent.WaitReady(ctx, q.ID); err != nil || got.State != "running" {
		t.Fatalf("retry after pressure: %q %v", got.State, err)
	}
}

func TestAsyncFailureWakesReadinessBeforeRemovalCompletes(t *testing.T) {
	h := asyncHarness(t, 41305, 41306)
	a := h.agent
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	release, err := h.resources.AcquireStartupSlot(ctx, 100000)
	mustOK(t, err)
	defer release()
	cleanup := newStampedeStage()
	defer close(cleanup.resume)
	a.mu.Lock()
	a.engine = &startupProbe{Engine: &gatedRemovalEngine{h.engine, cleanup}, err: startupDisposition{started: true}}
	a.mu.Unlock()
	q := h.request()
	q.Async = true
	i, err := a.Create(ctx, q)
	mustOK(t, err)
	// Park both consumers before the failed start commits. DELETE and fencing
	// must still wait for cleanup even after readiness can report the failure.
	type lookup struct {
		instance core.Instance
		err      error
	}
	ready := make(chan lookup, 1)
	go func() {
		got, err := h.client.WaitReady(ctx, i.ID)
		ready <- lookup{got, err}
	}()
	native := guestproxy.WithNativeEnvdRoute(ctx)
	exec := asyncData(native, a, i, core.EnvdPort, "/exec")
	waitAsyncParked(t, a, 2)
	release()
	waitExitSQL(t, cleanup.entered)
	if got := expectAsyncData(t, exec, http.StatusGone); got.code != "sandbox_failed" {
		t.Fatalf("parked exec returned %q", got.code)
	}
	select {
	case got := <-ready:
		var failure *Error
		if !errors.As(got.err, &failure) || failure.Code != "execution_failed" ||
			got.instance.State != "failed" || got.instance.ErrorCode != failure.Code || got.instance.AccessToken != "" {
			t.Fatalf("parked connect lookup: state=%q err=%v", got.instance.State, got.err)
		}
	case <-ctx.Done():
		t.Fatal("readiness waited for native cleanup")
	}
	// A new waiter must read the already committed failure without parking,
	// even if the readiness wait budget is exhausted.
	a.mu.Lock()
	a.starts.maxWaiters = 0
	start := a.starts.byID[i.ID]
	a.mu.Unlock()
	if start == nil {
		t.Fatal("cleanup did not retain the startup reservation")
	}
	select {
	case <-start.readyCh:
		t.Fatal("teardown was acknowledged before removal completed")
	default:
	}
	got, err := a.WaitReady(ctx, i.ID)
	var failure *Error
	if !errors.As(err, &failure) || failure.Code != "execution_failed" || got.State != "failed" || got.AccessToken != "" {
		t.Fatalf("new connect lookup: state=%q err=%v", got.State, err)
	}
	_, _, err = a.DataTarget(native, i.ID, i.AccessToken, core.EnvdPort)
	var problem *guestproxy.Error
	if !errors.As(err, &problem) || problem.Status != http.StatusGone || problem.ErrorCode != "sandbox_failed" {
		t.Fatalf("new exec lookup: %v", err)
	}
}

func TestAsyncFailureWinsStartupWaitExpiration(t *testing.T) {
	for _, phase := range []string{"cancelling", "removing"} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newTerminalTrafficFixture(t)
				a, i, ctx := f.a, f.i, t.Context()
				a.serviceMethods.invoke = a.invoke
				a.starts.init(a.cfg)
				a.starts.waitTimeout = 2 * time.Second
				start := &sandboxStartup{readyCh: make(chan struct{}), expiresAt: i.ExpiresAt}
				if phase == "cancelling" {
					start.expiresAt = f.now.Add(time.Second) // lease, rather than wait budget, elapses first
				}
				a.starts.byID[i.ID] = start
				i.State = "queued"
				catalogExec(t, a.journal.db, `UPDATE bindings SET phase='starting',payload=? WHERE id=?`, fixtureJSON(t, instanceWire(i)), i.ID)
				ready := make(chan core.Instance, 1)
				go func() {
					got, _ := a.WaitReady(ctx, i.ID)
					ready <- got
				}()
				exec := asyncData(guestproxy.WithNativeEnvdRoute(ctx), a, i, core.EnvdPort, "/exec")
				synctest.Wait()
				if a.starts.waiters.Load() != 2 {
					t.Fatal("expected connect and exec to be parked")
				}
				// Commit the journal before the worker can publish a wake-up.
				mustOK(t, f.terminalize(ctx, phase, "execution_failed", i.AccessToken))
				time.Sleep(2 * time.Second)
				if got := <-ready; got.State != "failed" || got.ErrorCode != "execution_failed" {
					t.Fatalf("lost startup failure at deadline: %q/%q", got.State, got.ErrorCode)
				}
				got := expectAsyncData(t, exec, http.StatusGone)
				if got.code != "sandbox_failed" {
					t.Fatalf("generic expiry masked the failure: %s", got.body)
				}
			})
		})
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

func TestQueuedPlacementCountsWorkerWaitOnce(t *testing.T) {
	h := asyncHarness(t, 41320, 41323)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	release, err := h.resources.AcquireStartupSlot(ctx, 100000)
	mustOK(t, err)
	defer release()
	q := h.request()
	q.Async = true
	i, err := h.client.Create(ctx, q)
	mustOK(t, err)
	for h.resources.ObservePlacementCapacity(ctx).Capacity.Waiting != 1 {
		if ctx.Err() != nil {
			t.Fatal("worker did not reach the planning FIFO")
		}
		time.Sleep(time.Millisecond)
	}
	info, err := h.client.Info(ctx)
	mustOK(t, err)
	v := info.Placement.Capacity.Values
	if *v.Waiting != 1 || *v.AvailableCPUMilli != 0 || *v.PendingMemoryBytes != 64<<20 {
		t.Fatalf("overlapping startup queues: waiting=%d cpu=%d memory=%d", *v.Waiting, *v.AvailableCPUMilli, *v.PendingMemoryBytes)
	}
	mustOK(t, h.client.Remove(ctx, i.ID))
}

func TestAsyncStartupSlotRefusesImpossibleCPU(t *testing.T) {
	h := asyncHarness(t, 41326, 41327)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	hold, err := h.resources.AcquireStartupSlot(ctx, 1000)
	mustOK(t, err)
	defer hold()

	// A one-vCPU node can queue behind this start, but two vCPUs cannot
	// fit even after the planning slot is released.
	release, err := h.agent.asyncStartupSlot(ctx, 2000, h.agent.wallTime().Add(5*time.Second))
	if release != nil {
		release()
		t.Fatal("granted a start above the CPU ceiling")
	}
	if !errors.Is(err, worker.ErrStartupCPUCapacity) || !errors.Is(err, worker.ErrResourceUnavailable) {
		t.Fatalf("impossible CPU demand was not refused before the queue deadline: %v", err)
	}
}

func TestFenceDropsAsyncStartupSlotWaiter(t *testing.T) {
	h := asyncHarness(t, 41324, 41325)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	release, err := h.resources.AcquireStartupSlot(ctx, 100000)
	mustOK(t, err)
	defer release()
	q := createIntentRequest(h)
	q.Async = true
	a := h.agent
	_, err = a.Create(ctx, q)
	mustOK(t, err)
	for h.resources.ObservePlacementCapacity(ctx).Capacity.Waiting != 1 {
		if ctx.Err() != nil {
			t.Fatal("worker did not reach the planning FIFO")
		}
		time.Sleep(time.Millisecond)
	}
	a.mu.Lock()
	job := a.starts.byID[q.ID].job
	a.mu.Unlock()
	a.selfFence()
	lookupCreateResult(t, a, q, true, "accepted", "gone")
	a.mu.Lock()
	defer a.mu.Unlock()
	if job.waitingSlot || a.starts.slotWaiters != 0 || a.starts.queued != 0 {
		t.Fatalf("cancelled startup still waiting=%t, waiters=%d queued=%d", job.waitingSlot, a.starts.slotWaiters, a.starts.queued)
	}
}

func TestQueuedJournalTransitionsReleaseAgentLock(t *testing.T) {
	for _, path := range []string{"claim/delete", "cancel/claim", "claim/close", "claim/failure", "cancel/failure"} {
		t.Run(path, func(t *testing.T) {
			h := asyncHarness(t, 41330, 41331)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			a := h.agent
			release, err := h.resources.AcquireStartupSlot(ctx, 100000)
			mustOK(t, err)
			defer release()
			q := createIntentRequest(h)
			q.Async = true
			i, err := a.Create(ctx, q)
			mustOK(t, err)
			if strings.HasSuffix(path, "failure") {
				phase := "starting"
				if path == "cancel/failure" {
					phase = "cancelled"
				}
				_, err := a.journal.db.Exec(`CREATE TRIGGER fail_transition BEFORE UPDATE ON bindings WHEN NEW.phase='` + phase + `' BEGIN SELECT RAISE(FAIL,'transition failed'); END`)
				mustOK(t, err)
			}
			// Lease the sole writer. The transition must block in the batcher
			// while WAL readers and unrelated agent operations can still run.
			writer, err := a.journal.db.Conn(ctx)
			mustOK(t, err)
			defer writer.Close()
			waits := a.journal.db.Stats().WaitCount
			removed := make(chan error, 1)
			remove := func() { removed <- a.Remove(ctx, i.ID) }
			if strings.HasPrefix(path, "cancel/") {
				go remove()
			} else {
				release()
			}
			for a.journal.db.Stats().WaitCount == waits {
				if ctx.Err() != nil {
					t.Fatal("queued transition never reached writer")
				}
				time.Sleep(time.Millisecond)
			}
			read := make(chan error, 1)
			go func() {
				got, err := a.Instance(ctx, i.ID)
				if err == nil && got.State != "queued" {
					err = fmt.Errorf("uncommitted handoff exposed %q", got.State)
				}
				read <- err
			}()
			select {
			case err := <-read:
				mustOK(t, err)
			case <-time.After(time.Second):
				t.Fatal("agent lock held while waiting for SQLite")
			}
			switch path {
			case "claim/delete":
				short, stop := context.WithTimeout(ctx, 30*time.Millisecond)
				err := a.Remove(short, i.ID)
				stop()
				if err == nil || short.Err() != context.DeadlineExceeded {
					t.Fatalf("DELETE did not wait for the claim: %v", err)
				}
				go remove()
			case "claim/close":
				go func() { removed <- a.Close() }()
				for {
					a.mu.Lock()
					closing := a.closed
					a.mu.Unlock()
					if closing {
						break
					}
					if ctx.Err() != nil {
						t.Fatal("Close blocked before fencing admission")
					}
					time.Sleep(time.Millisecond)
				}
			case "cancel/claim", "cancel/failure":
				release()
			}
			mustOK(t, writer.Close())
			if path == "claim/failure" {
				waitIdlePhase(t, a, i.ID, "removed", time.Now().Add(time.Second))
				if result := lookupCreateResult(t, a, q, true, "accepted", "failed"); result.Code != "execution_failed" {
					t.Fatalf("failed claim: %v", result)
				}
			} else {
				select {
				case err := <-removed:
					if path == "cancel/failure" {
						requirePending(t, err)
						awaitAsyncStart(t, h)
						close(h.engine.release)
						waitIdlePhase(t, a, i.ID, "ready", time.Now().Add(2*time.Second))
						mustOK(t, a.Remove(ctx, i.ID))
					} else {
						mustOK(t, err)
					}
				case <-ctx.Done():
					t.Fatal("transition waiter stranded")
				}
			}
			a.mu.Lock()
			reserved := a.starts.queuedResources
			a.mu.Unlock()
			if reserved != (queuedResources{}) {
				t.Fatalf("unbalanced transition: %+v", reserved)
			}
			h.engine.mu.Lock()
			defer h.engine.mu.Unlock()
			if len(h.engine.live) != 0 || (path != "claim/delete" && path != "cancel/failure" && h.engine.starts != 0) {
				t.Fatalf("unexpected native effects: starts=%d live=%d", h.engine.starts, len(h.engine.live))
			}
		})
	}
}

func TestAsyncExpiryBehindJournalWriter(t *testing.T) {
	for _, afterCommit := range []bool{false, true} {
		t.Run(fmt.Sprintf("afterCommit=%t", afterCommit), func(t *testing.T) {
			checkAsyncClaimExpiry(t, afterCommit)
		})
	}
}

func checkAsyncClaimExpiry(t *testing.T, afterCommit bool) {
	t.Helper()
	h := asyncHarness(t, 41118, 41118)
	a := h.agent
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	release, err := h.resources.AcquireStartupSlot(ctx, 100000)
	mustOK(t, err)
	defer release()
	q := createIntentRequest(h)
	q.Async = true
	i, err := a.Create(ctx, q)
	mustOK(t, err)
	writer, err := a.journal.db.Conn(ctx)
	mustOK(t, err)
	defer writer.Close()
	waits := a.journal.db.Stats().WaitCount
	release()
	for a.journal.db.Stats().WaitCount == waits {
		if ctx.Err() != nil {
			t.Fatal("claim did not wait for SQLite")
		}
		time.Sleep(time.Millisecond)
	}
	if afterCommit {
		// The claim commits on the writer, then blocks reacquiring mu.
		// Cross the deadline after the transaction's own check succeeded.
		a.mu.Lock()
		err = writer.Close()
		for err == nil {
			var phase string
			err = a.journal.reader().QueryRowContext(ctx, "SELECT phase FROM bindings WHERE id=?", i.ID).Scan(&phase)
			if phase == "starting" {
				break
			}
			time.Sleep(time.Millisecond)
		}
		setWallTime(a, i.ExpiresAt)
		a.mu.Unlock()
		mustOK(t, err)
	} else {
		setWallTime(a, i.ExpiresAt)
		mustOK(t, writer.Close())
	}
	waitIdlePhase(t, a, i.ID, "removed", time.Now().Add(time.Second))
	result := lookupCreateResult(t, h.client, q, true, "accepted", "failed")
	if result.Code != "expired" || len(h.engine.entered) != 0 {
		t.Fatalf("expired claim: %+v, starts=%d", result, len(h.engine.entered))
	}
	info, err := a.Info(ctx)
	mustOK(t, err)
	if info.Heartbeat.ActiveInstances != 0 || *info.Placement.Capacity.Values.PendingMemoryBytes != 0 {
		t.Fatal("expired claim retained its reservation")
	}
}

func TestCreateResultWaitsForQueuedSettlement(t *testing.T) {
	h := asyncHarness(t, 41119, 41119)
	ctx := t.Context()
	release, err := h.resources.AcquireStartupSlot(ctx, 100000)
	mustOK(t, err)
	defer release()
	q := createIntentRequest(h)
	q.Async = true
	a := h.agent
	i, err := a.Create(ctx, q)
	mustOK(t, err)
	// Hold the actual post-COMMIT cut until the lookup has had a chance
	// to see the durable failure with the old in-memory reservations.
	a.mu.Lock()
	start := a.starts.byID[i.ID]
	done := make(chan struct{})
	a.journal.admittingIDs[i.ID] = done
	tx, err := a.journal.db.Begin()
	mustOK(t, err)
	mustOK(t, settleQueued(tx, i, "expired"))
	mustOK(t, tx.Commit())
	a.mu.Unlock()
	finish := sync.OnceFunc(func() {
		a.mu.Lock()
		delete(a.journal.admittingIDs, i.ID)
		close(done)
		a.dropQueuedLocked(start.job)
		a.releaseAdmission(i.ID, "instance")
		a.mu.Unlock()
	})
	defer finish()
	short, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	lookup := CreateResultRequest{ID: i.ID, OperationID: q.OperationID}
	if got, err := a.CreateResult(short, lookup); err == nil || short.Err() != context.DeadlineExceeded {
		t.Fatalf("lookup crossed an unsettled commit: %+v %v", got, err)
	}
	finish()
	if got := lookupCreateResult(t, h.client, q, true, "accepted", "failed"); got.Code != "expired" {
		t.Fatalf("settled failure: %+v", got)
	}
}

func TestAsyncQueuedExpirationUnblocksTraffic(t *testing.T) {
	h := asyncHarness(t, 41120, 41121, 8080)
	release, err := h.resources.AcquireStartupSlot(t.Context(), 100000)
	mustOK(t, err)
	defer release()
	q := createIntentRequest(h)
	q.Async, q.TimeoutSeconds = true, 1
	i, err := h.agent.Create(t.Context(), q)
	mustOK(t, err)
	envd := asyncData(t.Context(), h.client, i, core.EnvdPort, "/files")
	app := asyncData(t.Context(), h.agent, i, 8080, "/")
	waitAsyncParked(t, h.agent, 2)
	expectAsyncData(t, envd, 502)
	expectAsyncData(t, app, 410)
	waitAsyncParked(t, h.agent, 0)
	waitIdlePhase(t, h.agent, i.ID, "removed", time.Now().Add(2*time.Second))
	if result := lookupCreateResult(t, h.client, q, true, "accepted", "failed"); result.Code != "expired" {
		t.Fatalf("queue deadline reported as %q", result.Code)
	}
	if len(h.engine.entered) != 0 {
		t.Fatal("expired queue entry started")
	}
}

func TestAsyncTerminalReplaySurvivesControllerWindow(t *testing.T) {
	h := asyncHarness(t, 41122, 41122)
	ctx := t.Context()
	q := h.request()
	q.Async, q.OperationID = true, "async-"+strings.Repeat("a", 64)
	close(h.engine.release)
	i, err := h.agent.Create(ctx, q)
	mustOK(t, err)
	_, err = h.agent.WaitReady(ctx, i.ID)
	mustOK(t, err)
	mustOK(t, h.agent.Remove(ctx, i.ID))
	now := time.Now()
	setWallTime(h.agent, now)
	h.agent.pruneTerminalEntities()
	setWallTime(h.agent, now.Add(10*time.Minute))
	h.agent.pruneTerminalEntities()
	if _, err := h.client.Create(ctx, q); !errors.Is(err, ErrNotFound) {
		t.Fatalf("retired operation admitted again during controller replay: %v", err)
	}
	setWallTime(h.agent, now.Add(h.agent.terminalRetentionWindow()+time.Minute))
	h.agent.pruneTerminalEntities()
	var count int
	mustOK(t, h.agent.journal.db.QueryRow("SELECT count(*) FROM operations WHERE sid=?", i.ID).Scan(&count))
	if count != 0 {
		t.Fatal("terminal operation not reclaimed after retention")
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
	if len(old.starts.byID) != 0 || old.starts.workers != 0 || old.starts.queuedResources != (queuedResources{}) {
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

func TestQueuedDirectPeerRevalidatesOnlyExplicitGrants(t *testing.T) {
	h := asyncHarnessCPU(t, 500, 41100, 41109, 8080, 9000) // Two queued guests share one CPU.
	h.stop()
	a := openPeerAgent(t, h)
	ctx := t.Context()
	release, err := h.resources.AcquireStartupSlot(ctx, 100000)
	mustOK(t, err)
	defer release()
	q := h.request()
	q.Async = true
	q.Metadata[guestproxy.HTTPPortsMetadata] = `[8080]`
	allowed, err := a.Create(ctx, q)
	mustOK(t, err)
	if !allowed.HasGuestPort(9000) {
		t.Fatal("expected an inherited compatibility mapping")
	}
	q = h.request()
	q.Async = true
	q.Metadata[guestproxy.TCPPortsMetadata] = q.ID + `:[9000]`
	revoked, err := a.Create(ctx, q)
	mustOK(t, err)
	mustOK(t, a.ApplyPolicy(ctx, portPolicy(1, &HTTPPortPolicy{Mode: "allowlist", Ports: []int{8080}})))
	release()
	waitIdlePhase(t, a, allowed.ID, "ready", time.Now().Add(3*time.Second))
	waitIdlePhase(t, a, revoked.ID, "cancelled", time.Now().Add(3*time.Second))
	if _, _, err := a.DataTarget(ctx, allowed.ID, allowed.AccessToken, 8080); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyCreatePortCap(t *testing.T) {
	ports := make([]int, PlacementMaxHTTPPorts+1)
	for n := range ports {
		ports[n] = 8000 + n
	}
	h := asyncHarness(t, 41100, 41299, ports...)
	close(h.engine.release)
	for _, async := range []bool{false, true} {
		q := h.request()
		q.Async = async
		raw, _ := json.Marshal(ports)
		q.Metadata[guestproxy.HTTPPortsMetadata] = string(raw)
		if _, err := h.agent.Create(t.Context(), q); !NotAccepted(err) {
			t.Fatalf("async=%v: accepted 17 explicit ports: %v", async, err)
		}
		raw, _ = json.Marshal(ports[:PlacementMaxHTTPPorts])
		q.Metadata[guestproxy.HTTPPortsMetadata] = string(raw)
		i, err := h.agent.Create(t.Context(), q)
		mustOK(t, err)
		waitIdlePhase(t, h.agent, i.ID, "ready", time.Now().Add(3*time.Second))
		mustOK(t, h.agent.Remove(t.Context(), i.ID))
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

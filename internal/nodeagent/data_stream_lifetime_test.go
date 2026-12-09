package nodeagent

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

type streamLifecycleFixture struct {
	harness *harness
	engine  *suspensionStateEngine
	service Service
}

// The modeled engine supplies journal-backed lifecycle authority; the guest is
// an independent HTTP server which model Remove/Suspend cannot stop. This tests
// node stream-authorization binding, not Firecracker VM qualification.
func newStreamLifecycleFixture(t *testing.T, guestURL string, limit int) *streamLifecycleFixture {
	t.Helper()
	u, err := url.Parse(guestURL)
	mustOK(t, err)
	port, err := strconv.Atoi(u.Port())
	mustOK(t, err)
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })
	h := newHarnessConfig(t, resources, port, port)
	h.cfg.MaxConcurrentGuestRequests = limit
	h.engine.cfg = h.cfg.Worker
	engine := &suspensionStateEngine{
		stateEngine: h.engine,
		paused:      map[string]bool{},
		freeze:      map[string]string{},
		pauseACK:    map[string]bool{},
		completed:   map[string]worker.SuspensionIntent{},
	}
	service := startSuspensionHarness(t, h, engine, false)
	t.Cleanup(h.stop)
	return &streamLifecycleFixture{harness: h, engine: engine, service: service}
}

func (f *streamLifecycleFixture) create(t *testing.T, timeoutSeconds int) core.Instance {
	t.Helper()
	request := f.harness.request()
	request.TimeoutSeconds = timeoutSeconds
	instance, err := f.service.Create(context.Background(), request)
	mustOK(t, err)
	return instance
}

type lifetimeStreamGuest struct {
	server   *httptest.Server
	chunks   chan string
	canceled chan struct{}
	original atomic.Int32
	fresh    atomic.Int32
}

func newLifetimeStreamGuest(t *testing.T) *lifetimeStreamGuest {
	t.Helper()
	g := &lifetimeStreamGuest{chunks: make(chan string, 4), canceled: make(chan struct{}, 4)}
	g.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() == "/files?fresh=1" {
			if r.Method != http.MethodGet {
				t.Error("new application request method changed")
				return
			}
			g.fresh.Add(1)
			io.WriteString(w, "new stream\n")
			return
		}
		g.original.Add(1)
		body, err := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.URL.RequestURI() != "/files?raw=a%2Fb" || err != nil || string(body) != "original application body" {
			t.Error("original application method, URI, or body changed")
			return
		}
		io.WriteString(w, "prefix\n")
		w.(http.Flusher).Flush()
		for {
			select {
			case chunk := <-g.chunks:
				io.WriteString(w, chunk)
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				select {
				case g.canceled <- struct{}{}:
				default:
				}
				return
			}
		}
	}))
	t.Cleanup(func() { g.server.CloseClientConnections(); g.server.Close() })
	return g
}

func openLifetimeStream(t *testing.T, ctx context.Context, a *Agent, instance core.Instance) *http.Response {
	t.Helper()
	target, transport, err := a.DataTarget(ctx, instance.ID, instance.AccessToken, core.EnvdPort)
	mustOK(t, err)
	target.Path = "/files"
	target.RawQuery = "raw=a%2Fb"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), strings.NewReader("original application body"))
	mustOK(t, err)
	response, err := transport.RoundTrip(request)
	mustOK(t, err)
	t.Cleanup(func() { response.Body.Close() })
	if response.StatusCode != http.StatusOK {
		t.Fatalf("original stream status = %d, want 200", response.StatusCode)
	}
	prefix := make([]byte, len("prefix\n"))
	_, err = io.ReadFull(response.Body, prefix)
	mustOK(t, err)
	if string(prefix) != "prefix\n" || a.guestTransport.active.Load() != 1 {
		t.Fatal("original response did not deliver its prefix and retain one permit")
	}
	return response
}

func requestFreshLifetimeStream(t *testing.T, ctx context.Context, a *Agent, instance core.Instance) (*http.Response, error) {
	t.Helper()
	target, transport, err := a.DataTarget(ctx, instance.ID, instance.AccessToken, core.EnvdPort)
	if err != nil {
		return nil, err
	}
	target.Path = "/files"
	target.RawQuery = "fresh=1"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	mustOK(t, err)
	return transport.RoundTrip(request)
}

func TestDataStreamLifetimeExtendRearmsActiveStreamAndSharesNewStream(t *testing.T) {
	guest := newLifetimeStreamGuest(t)
	f := newStreamLifecycleFixture(t, guest.server.URL, 2)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	instance := f.create(t, 2)
	original := openLifetimeStream(t, ctx, f.harness.agent, instance)
	if !time.Now().Before(instance.ExpiresAt) {
		t.Fatal("fixture did not open original stream before initial expiry")
	}

	extended, err := f.service.SetTimeout(ctx, TimeoutRequest{
		ID:             instance.ID,
		OperationID:    "extend-active-stream",
		TimeoutSeconds: 4,
	})
	mustOK(t, err)
	if !extended.ExpiresAt.After(instance.ExpiresAt.Add(time.Second)) {
		t.Fatalf("extended deadline %v did not advance past initial deadline %v", extended.ExpiresAt, instance.ExpiresAt)
	}

	// Wait past the original T1 deadline; the re-armed stream must remain live.
	if wait := time.Until(instance.ExpiresAt) + 200*time.Millisecond; wait > 0 {
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			t.Fatal("watchdog expired waiting past initial deadline")
		}
	}
	guest.chunks <- "after-t1\n"
	chunk := make([]byte, len("after-t1\n"))
	_, err = io.ReadFull(original.Body, chunk)
	mustOK(t, err)
	if string(chunk) != "after-t1\n" {
		t.Fatalf("post-T1 chunk = %q, want %q", chunk, "after-t1\n")
	}

	// Admitting a new stream under the extended grant must share the re-armed
	// group without disrupting the existing active stream.
	fresh, err := requestFreshLifetimeStream(t, ctx, f.harness.agent, extended)
	mustOK(t, err)
	freshBody, err := io.ReadAll(fresh.Body)
	mustOK(t, fresh.Body.Close())
	mustOK(t, err)
	if string(freshBody) != "new stream\n" {
		t.Fatalf("fresh stream = %q, want %q", freshBody, "new stream\n")
	}

	// Active stream must still terminate deterministically at the new T2 deadline.
	type bodyResult struct {
		data []byte
		err  error
	}
	terminated := make(chan bodyResult, 1)
	go func() {
		data, err := io.ReadAll(original.Body)
		terminated <- bodyResult{data, err}
	}()
	select {
	case result := <-terminated:
		if ctx.Err() != nil {
			t.Fatal("extended stream settled only at the test watchdog")
		}
		if time.Now().Before(extended.ExpiresAt) {
			t.Fatalf("extended stream terminated before extended deadline %v: %v", extended.ExpiresAt, result.err)
		}
		if len(result.data) != 0 {
			t.Fatalf("extended expiry appended bytes: %q (%v)", result.data, result.err)
		}
	case <-ctx.Done():
		t.Fatal("extended stream survived past extended deadline until watchdog")
	}
	select {
	case <-guest.canceled:
	case <-ctx.Done():
		t.Fatal("extended expiry did not cancel guest request")
	}
	if cause := context.Cause(original.Request.Context()); cause != errDataStreamExpired {
		t.Fatalf("extended expiry cause = %v, want %v", cause, errDataStreamExpired)
	}
	budgetIdle(t, f.harness.agent)
	one := make([]byte, 1)
	if n, err := original.Body.Read(one); n != 0 || err == nil {
		t.Fatalf("expired stream revived: n=%d err=%v", n, err)
	}
	if guest.original.Load() != 1 || guest.fresh.Load() != 1 {
		t.Fatalf("unexpected guest dispatches: original=%d fresh=%d", guest.original.Load(), guest.fresh.Load())
	}
}

func TestDataStreamLifetimeNoOpAndPreacceptRefusalPreserveOriginal(t *testing.T) {
	for _, kind := range []string{"shorter-noop", "exact-replay", "malformed", "stale-owner", "operation-conflict", "precommit-abort"} {
		t.Run(kind, func(t *testing.T) {
			guest := newLifetimeStreamGuest(t)
			f := newStreamLifecycleFixture(t, guest.server.URL, 1)
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			instance := f.create(t, 60)
			accepted := TimeoutRequest{ID: instance.ID, OperationID: "already-accepted", TimeoutSeconds: 120}
			instance, err := f.service.SetTimeout(ctx, accepted)
			mustOK(t, err)
			original := openLifetimeStream(t, ctx, f.harness.agent, instance)

			q := TimeoutRequest{ID: instance.ID, OperationID: "test-" + kind, TimeoutSeconds: 180}
			switch kind {
			case "shorter-noop":
				q.TimeoutSeconds = 10
				got, callErr := f.service.SetTimeout(ctx, q)
				mustOK(t, callErr)
				if !got.ExpiresAt.Equal(instance.ExpiresAt) {
					t.Fatal("shorter extend-only request changed deadline")
				}
			case "exact-replay":
				got, callErr := f.service.SetTimeout(ctx, accepted)
				mustOK(t, callErr)
				if !got.ExpiresAt.Equal(instance.ExpiresAt) {
					t.Fatal("exact replay changed deadline")
				}
			case "malformed":
				q.TimeoutSeconds = 0
				_, callErr := f.service.SetTimeout(ctx, q)
				var typed *Error
				if !errors.As(callErr, &typed) || typed.Code != "invalid_request" || typed.Pending {
					t.Fatalf("malformed timeout was not definitely refused: %v", callErr)
				}
			case "stale-owner":
				cfg := f.harness.client.cfg
				cfg.Generation = instance.Owner.Generation + 1
				stale, clientErr := NewClient(cfg)
				mustOK(t, clientErr)
				defer stale.Close()
				_, callErr := stale.SetTimeout(ctx, q)
				var typed *Error
				if !errors.As(callErr, &typed) || typed.Code != "owner_mismatch" || typed.Pending {
					t.Fatalf("stale owner generation was not definitely refused: %v", callErr)
				}
			case "operation-conflict":
				q.OperationID = accepted.OperationID
				_, callErr := f.service.SetTimeout(ctx, q)
				var typed *Error
				if !errors.As(callErr, &typed) || typed.Code != "operation_conflict" || typed.Pending {
					t.Fatalf("conflicting operation was not definitely refused: %v", callErr)
				}
			case "precommit-abort":
				_, dbErr := f.harness.agent.journal.db.Exec("CREATE TRIGGER reject_stream_lease BEFORE INSERT ON operations WHEN NEW.key GLOB 'lifetimeSet:*' BEGIN SELECT RAISE(ABORT,'precommit abort'); END")
				mustOK(t, dbErr)
				_, callErr := f.service.SetTimeout(ctx, q)
				requirePending(t, callErr)
				_, dbErr = f.harness.agent.journal.db.Exec("DROP TRIGGER reject_stream_lease")
				mustOK(t, dbErr)
				current, lookupErr := f.service.Instance(ctx, instance.ID)
				mustOK(t, lookupErr)
				if !current.ExpiresAt.Equal(instance.ExpiresAt) {
					t.Fatal("rolled-back precommit abort mutated deadline")
				}
			}

			guest.chunks <- "still usable\n"
			chunk := make([]byte, len("still usable\n"))
			_, err = io.ReadFull(original.Body, chunk)
			mustOK(t, err)
			if string(chunk) != "still usable\n" || ctx.Err() != nil || f.harness.agent.guestTransport.active.Load() != 1 {
				t.Fatal("no-op or preaccept refusal damaged original stream or permit")
			}
			select {
			case <-guest.canceled:
				t.Fatal("no-op or preaccept refusal canceled guest request")
			default:
			}
			if guest.original.Load() != 1 || guest.fresh.Load() != 0 {
				t.Fatal("no-op or preaccept refusal replayed application work")
			}
			mustOK(t, original.Body.Close())
			budgetIdle(t, f.harness.agent)
		})
	}
}

func TestDataStreamLifetimeAmbiguousCommitNeverExtendsAndRevokesOriginal(t *testing.T) {
	for _, mode := range []string{"commit-lost-ack", "commit-failed"} {
		t.Run(mode, func(t *testing.T) {
			guest := newLifetimeStreamGuest(t)
			f := newStreamLifecycleFixture(t, guest.server.URL, 1)
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			instance := f.create(t, 60)
			original := openLifetimeStream(t, ctx, f.harness.agent, instance)
			type bodyResult struct {
				data []byte
				err  error
			}
			terminated := make(chan bodyResult, 1)
			go func() {
				data, err := io.ReadAll(original.Body)
				terminated <- bodyResult{data, err}
			}()

			f.harness.agent.mu.Lock()
			f.harness.agent.journal.commitAdmission = func(tx *sql.Tx) error {
				if mode == "commit-lost-ack" {
					if err := tx.Commit(); err != nil {
						return err
					}
				} else {
					_ = tx.Rollback()
				}
				return errors.New("simulated ambiguous commit")
			}
			f.harness.agent.mu.Unlock()

			q := TimeoutRequest{ID: instance.ID, OperationID: "ambiguous-" + mode, TimeoutSeconds: 180}
			_, err := f.service.SetTimeout(ctx, q)
			requirePending(t, err)

			f.harness.agent.mu.Lock()
			f.harness.agent.journal.commitAdmission = nil
			f.harness.agent.mu.Unlock()

			select {
			case result := <-terminated:
				if ctx.Err() != nil {
					t.Fatal("ambiguous commit settled only at the test watchdog")
				}
				if len(result.data) != 0 {
					t.Fatalf("ambiguous commit appended bytes: %q (%v)", result.data, result.err)
				}
			case <-ctx.Done():
				t.Fatal("ambiguous lease commit left original stream live")
			}
			select {
			case <-guest.canceled:
			case <-ctx.Done():
				t.Fatal("ambiguous lease commit did not cancel guest request")
			}
			if !time.Now().Before(instance.ExpiresAt) {
				t.Fatal("stream terminated by expiry rather than ambiguous commit revocation")
			}
			if cause := context.Cause(original.Request.Context()); cause != errDataStreamRevoked {
				t.Fatalf("ambiguous commit cause = %v, want %v", cause, errDataStreamRevoked)
			}
			budgetIdle(t, f.harness.agent)

			// Replaying the same operation ID resolves the authoritative deadline
			// and admits NEW streams without reviving the revoked stream.
			resolved, err := f.service.SetTimeout(ctx, q)
			mustOK(t, err)
			if !resolved.ExpiresAt.After(instance.ExpiresAt) {
				t.Fatal("resolved replay did not expose extended deadline")
			}
			fresh, err := requestFreshLifetimeStream(t, ctx, f.harness.agent, resolved)
			mustOK(t, err)
			data, err := io.ReadAll(fresh.Body)
			mustOK(t, fresh.Body.Close())
			mustOK(t, err)
			if string(data) != "new stream\n" {
				t.Fatalf("new stream after resolution = %q", data)
			}
			budgetIdle(t, f.harness.agent)
			one := make([]byte, 1)
			if n, err := original.Body.Read(one); n != 0 || err == nil {
				t.Fatalf("revoked stream revived after resolution: n=%d err=%v", n, err)
			}
			if guest.original.Load() != 1 || guest.fresh.Load() != 1 {
				t.Fatalf("unexpected guest dispatches: original=%d fresh=%d", guest.original.Load(), guest.fresh.Load())
			}
		})
	}
}

func TestDataStreamLifecycleTransitionsRevokeActiveStream(t *testing.T) {
	for _, action := range []string{"remove", "capture", "refresh", "suspend-resident", "suspend-hibernate", "agent-close"} {
		t.Run(action, func(t *testing.T) {
			guest := newLifetimeStreamGuest(t)
			f := newStreamLifecycleFixture(t, guest.server.URL, 1)
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			instance := f.create(t, 60)
			original := openLifetimeStream(t, ctx, f.harness.agent, instance)
			type bodyResult struct {
				data []byte
				err  error
			}
			terminated := make(chan bodyResult, 1)
			go func() {
				data, err := io.ReadAll(original.Body)
				terminated <- bodyResult{data, err}
			}()

			var closeDone chan error
			switch action {
			case "remove":
				mustOK(t, f.service.Remove(ctx, instance.ID))
			case "capture":
				_, err := f.service.Capture(ctx, instance.ID, "cap-stream-revoke")
				mustOK(t, err)
			case "refresh":
				_, err := f.service.RefreshStorage(ctx, instance.ID, "refresh-stream-revoke")
				mustOK(t, err)
			case "suspend-resident":
				susp := f.service.(SuspensionService)
				_, err := susp.Suspend(ctx, instance.ID, "resident", "pause-stream-revoke")
				mustOK(t, err)
			case "suspend-hibernate":
				susp := f.service.(SuspensionService)
				_, err := susp.Suspend(ctx, instance.ID, "hibernate", "hibernate-stream-revoke")
				mustOK(t, err)
			case "agent-close":
				// Run Close asynchronously so test assertions observe immediate
				// revocation and confirm Agent.Close joins and finishes cleanly.
				closeDone = make(chan error, 1)
				go func() { closeDone <- f.harness.agent.Close() }()
			}

			select {
			case result := <-terminated:
				if ctx.Err() != nil {
					t.Fatalf("%s settled only at the test watchdog", action)
				}
				if len(result.data) != 0 {
					t.Fatalf("%s appended bytes to revoked response: %q (%v)", action, result.data, result.err)
				}
			case <-ctx.Done():
				t.Fatalf("%s left original stream live", action)
			}
			select {
			case <-guest.canceled:
			case <-ctx.Done():
				t.Fatalf("%s did not cancel guest request", action)
			}
			if !time.Now().Before(instance.ExpiresAt) {
				t.Fatalf("%s waited for lease expiry instead of revoking immediately", action)
			}
			if cause := context.Cause(original.Request.Context()); cause != errDataStreamRevoked {
				t.Fatalf("%s termination cause = %v, want %v", action, cause, errDataStreamRevoked)
			}
			if closeDone != nil {
				select {
				case err := <-closeDone:
					mustOK(t, err)
				case <-ctx.Done():
					t.Fatal("Agent.Close did not finish after revoking active stream")
				}
			}
			budgetIdle(t, f.harness.agent)

			if action == "suspend-resident" || action == "suspend-hibernate" {
				susp := f.service.(SuspensionService)
				resumed, err := susp.Resume(ctx, instance.ID, "resume-after-"+action)
				mustOK(t, err)
				fresh, err := requestFreshLifetimeStream(t, ctx, f.harness.agent, resumed)
				mustOK(t, err)
				data, err := io.ReadAll(fresh.Body)
				mustOK(t, fresh.Body.Close())
				mustOK(t, err)
				if string(data) != "new stream\n" {
					t.Fatalf("new stream after resume = %q", data)
				}
				budgetIdle(t, f.harness.agent)
			}

			one := make([]byte, 1)
			if n, err := original.Body.Read(one); n != 0 || err == nil {
				t.Fatalf("%s stream revived: n=%d err=%v", action, n, err)
			}
			wantFresh := int32(0)
			if action == "suspend-resident" || action == "suspend-hibernate" {
				wantFresh = 1
			}
			if guest.original.Load() != 1 || guest.fresh.Load() != wantFresh {
				t.Fatalf("%s unexpected guest dispatches: original=%d fresh=%d", action, guest.original.Load(), guest.fresh.Load())
			}
		})
	}
}

func TestDataStreamLifetimeRearmFailureFailsClosed(t *testing.T) {
	for _, fault := range []string{"closed-timer", "invalid-deadline", "token-mismatch"} {
		t.Run(fault, func(t *testing.T) {
			guest := newLifetimeStreamGuest(t)
			f := newStreamLifecycleFixture(t, guest.server.URL, 1)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			instance := f.create(t, 60)
			original := openLifetimeStream(t, ctx, f.harness.agent, instance)
			updated := instance
			updated.ExpiresAt = instance.ExpiresAt.Add(time.Minute)
			var wantCause error = errDataStreamClock
			f.harness.agent.mu.Lock()
			switch fault {
			case "closed-timer":
				mustOK(t, f.harness.agent.dataStreams[instance.ID].timer.Close())
			case "invalid-deadline":
				updated.ExpiresAt = time.Time{}
			case "token-mismatch":
				updated.AccessToken = strings.Repeat("z", len(instance.AccessToken))
				wantCause = errDataStreamRevoked
			}
			f.harness.agent.extendDataStreamsLocked(instance.ID, updated)
			f.harness.agent.mu.Unlock()

			data, _ := io.ReadAll(original.Body)
			if len(data) != 0 {
				t.Fatalf("%s appended bytes: %q", fault, data)
			}
			select {
			case <-guest.canceled:
			case <-ctx.Done():
				t.Fatalf("%s did not cancel guest stream", fault)
			}
			if cause := context.Cause(original.Request.Context()); cause != wantCause {
				t.Fatalf("%s cause = %v, want %v", fault, cause, wantCause)
			}
			budgetIdle(t, f.harness.agent)
		})
	}
}

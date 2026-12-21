package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

type keyedCreateNode struct {
	*e2bCompatMockService
	calls, canceled atomic.Int32
	full            atomic.Bool
	gate            chan struct{}
}

func (n *keyedCreateNode) Create(ctx context.Context, req nodeagent.CreateRequest) (core.Instance, error) {
	n.calls.Add(1)
	if n.gate != nil {
		select {
		case <-n.gate:
		case <-ctx.Done():
			n.canceled.Add(1)
			return core.Instance{}, &nodeagent.Error{Code: "not_accepted", Cleaned: true}
		}
	}
	if n.full.Swap(false) {
		return core.Instance{}, &nodeagent.Error{Code: "capacity", Cleaned: true}
	}
	return n.e2bCompatMockService.Create(ctx, req)
}

func keyedCreateServer(t *testing.T) (*Server, *keyedCreateNode) {
	t.Helper()
	router, nodes := capacityTestRouter(t, 1)
	n := &keyedCreateNode{e2bCompatMockService: &e2bCompatMockService{owner: nodes[0].info.Owner, instances: make(map[string]core.Instance)}}
	nodes[0].service = n
	s := &Server{sandboxGateway: &sandboxGateway{router: router, apiKeyHash: sha256.Sum256([]byte("test-key")), wakeBaseCtx: t.Context(),
		cfg: Config{TemplateID: "test", DefaultStorageMode: "none", DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 60, ManagementBodyTimeoutSeconds: 2}}}
	s.handler = s.routes()
	return s, n
}

func keyedCreate(ctx context.Context, s *Server, path, key, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, "POST", path, strings.NewReader(body))
	r.Header.Set("X-API-KEY", "test-key")
	r.Header.Set("Idempotency-Key", key)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func requireKeyedCreate(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var result struct{ SandboxID string }
	if w.Code != 201 || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(w.Body.Bytes(), &result) != nil || result.SandboxID == "" {
		t.Fatalf("creation response: %d %v %s", w.Code, w.Header(), w.Body)
	}
	return result.SandboxID
}

func TestIdempotencyReplay(t *testing.T) {
	check := func(t *testing.T, a, b *Server, apiKey string) {
		post := func(s *Server, path, body string, trace bool) *httptest.ResponseRecorder {
			r := httptest.NewRequestWithContext(t.Context(), "POST", path, strings.NewReader(body))
			r.Header.Set("X-API-KEY", apiKey)
			r.Header.Set("Idempotency-Key", "retry")
			if trace {
				r.Header.Set(phaseTraceHeader, "1")
			}
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			return w
		}
		if w := post(b, "/sandboxes", `{"unknown":1}`, false); w.Code != 400 {
			t.Fatalf("invalid create: %d", w.Code)
		}
		const body = `{"envVars":{"PRIVATE":"retained"}}`
		first := post(a, "/v2/sandboxes", body, true)
		requireKeyedCreate(t, first)
		if a != b {
			if err := a.Close(); err != nil {
				t.Fatal(err)
			}
			if a.idempotency.pg.PingContext(t.Context()) == nil {
				t.Fatal("controller left its PostgreSQL pool open")
			}
		}
		for _, trace := range []bool{true, false} {
			replay := post(b, "/sandboxes", body, trace)
			requireKeyedCreate(t, replay)
			want := first.Header().Get(phaseTraceHeader)
			if want == "" || replay.Body.String() != first.Body.String() {
				t.Fatal("missing original trace or changed creation response")
			}
			if !trace {
				want = ""
			}
			if replay.Header().Get(phaseTraceHeader) != want {
				t.Fatalf("incorrect replay trace (requested=%v)", trace)
			}
		}
		if w := post(b, "/sandboxes", body+" ", false); w.Code != 409 {
			t.Fatalf("different body: %d", w.Code)
		}
	}
	t.Run("memory", func(t *testing.T) {
		s, _ := keyedCreateServer(t)
		s.cfg.PhaseTrace = true
		check(t, s, s, "test-key")
	})
	t.Run("postgres", func(t *testing.T) {
		f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(c *Config) { c.PhaseTrace = true })
		peer, err := New(t.Context(), privatePublicationConfig(t, f.app.cfg))
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		check(t, f.app, peer, f.key)
	})
}

func TestIdempotencyPostgresPending(t *testing.T) {
	f := newControllerHTTPFixture(t)
	c := &f.app.idempotency
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	e := createEntry{key: "pending", fingerprint: sha256.Sum256([]byte(`{}`))}
	claim := func(token string, ttl time.Duration) {
		t.Helper()
		if claimed, err := c.claimPostgres(ctx, &e, token, ttl); err != nil || !claimed {
			t.Fatalf("claim %s: claimed=%v err=%v", token, claimed, err)
		}
	}
	claim("expired", 75*time.Millisecond)
	claim("current", time.Minute)
	e.status = 201
	if err := c.finishPostgres(ctx, &e, "expired"); err == nil {
		t.Fatal("stale owner completed a replacement claim")
	}
	e.status = 400
	if err := c.finishPostgres(ctx, &e, "expired"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.claimPostgres(ctx, &createEntry{key: e.key}, "different", time.Minute); err != errIdempotencyConflict {
		t.Fatalf("pending fingerprint mismatch: %v", err)
	}
	waiter := createEntry{key: e.key, fingerprint: e.fingerprint}
	wait, stop := context.WithTimeout(ctx, 75*time.Millisecond)
	defer stop()
	if _, err := c.claimPostgres(wait, &waiter, "waiter", time.Minute); err == nil || wait.Err() != context.DeadlineExceeded {
		t.Fatalf("pending waiter did not honor deadline: %v", err)
	}
	// Even after the owner's request is canceled, a failure must release the key.
	released := make(chan error, 1)
	time.AfterFunc(75*time.Millisecond, func() { released <- c.finishPostgres(wait, &e, "current") })
	claimed, err := c.claimPostgres(ctx, &waiter, "retry", time.Minute)
	if releaseErr := <-released; releaseErr != nil || err != nil || !claimed {
		t.Fatalf("waiting retry: claimed=%v err=%v release=%v", claimed, err, releaseErr)
	}
	waiter.status, waiter.body, waiter.trace = 201, []byte(`{"sandboxID":"new"}`), ""
	time.AfterFunc(75*time.Millisecond, func() { released <- c.finishPostgres(ctx, &waiter, "retry") })
	claimed, err = c.claimPostgres(ctx, &e, "duplicate", time.Minute)
	if finishErr := <-released; finishErr != nil || err != nil || claimed || e.status != 201 || string(e.body) != string(waiter.body) {
		t.Fatalf("waiting replay: claimed=%v status=%d err=%v finish=%v", claimed, e.status, err, finishErr)
	}
}

func TestIdempotencyPostgresFinishError(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"created", `{"envVars":{"PRIVATE":"retained"}}`, 201},
		{"rejected", `{"unknown":1}`, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newControllerHTTPFixtureWithCapacity(t, nil, 1, 1).app
			var logs strings.Builder
			defer slog.SetDefault(slog.Default())
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))

			r := httptest.NewRequestWithContext(t.Context(), "POST", "/sandboxes", strings.NewReader(tc.body))
			r.Header.Set("Idempotency-Key", "finish")
			w := httptest.NewRecorder()
			g := newTestAIMDWriteGuard(t, AIMDWriteGuardConfig{TargetRTT: time.Hour})
			handler := s.withCreateIdempotency(func(w http.ResponseWriter, r *http.Request) {
				s.create(w, r)
				if err := s.idempotency.pg.Close(); err != nil {
					t.Fatal(err)
				}
			})
			s.managementInput(g.WrapWriteHandler(handler))(w, r)
			if g.Snapshot().Decreases != 1 {
				t.Fatal("store failure hidden by the public create status")
			}
			if w.Code != tc.want {
				t.Fatalf("finish failure: status=%d want=%d", w.Code, tc.want)
			}
			if tc.want == 503 {
				if !strings.Contains(w.Body.String(), "creation result unavailable") {
					t.Fatalf("unexpected error: %s", w.Body)
				}
				return
			}
			id := requireKeyedCreate(t, w)
			if _, err := s.owned(t.Context(), id); err != nil {
				t.Fatalf("returned sandbox is not live: %v", err)
			}
			if log := logs.String(); !strings.Contains(log, "failed to persist completed create idempotency record") ||
				!strings.Contains(log, "level=ERROR") || !strings.Contains(log, "key=finish") || !strings.Contains(log, "error=") || strings.Contains(log, id) {
				t.Fatal("expected a finalize error with the key but no sandbox descriptor")
			}
		})
	}
}

func TestCreateIdempotencyHeaders(t *testing.T) {
	s, n := keyedCreateServer(t)
	for _, values := range [][]string{{""}, {"   "}, {strings.Repeat("a", 129)}, {"a\nb"}, {"a\x00"}, {"\x7f"}, {"café"}, {"same", "same"}} {
		r := httptest.NewRequest("POST", "/sandboxes", strings.NewReader(`{}`))
		r.Header.Set("X-API-KEY", "test-key")
		r.Header["Idempotency-Key"] = values
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 400 || !strings.Contains(w.Body.String(), "invalid Idempotency-Key header") {
			t.Errorf("header %q: %d %s", values, w.Code, w.Body)
		}
	}
	r := httptest.NewRequest("POST", "/v2/sandboxes", strings.NewReader(`{}`))
	r.Header.Set("X-API-KEY", "bad")
	r.Header.Set("Idempotency-Key", "")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 401 || n.calls.Load() != 0 {
		t.Fatalf("unauthenticated create: status=%d creates=%d", w.Code, n.calls.Load())
	}
	requireKeyedCreate(t, keyedCreate(t.Context(), s, "/sandboxes", " ~"+strings.Repeat("a", 126), `{}`))
}

func TestCreateIdempotencyHTTP(t *testing.T) {
	s, n := keyedCreateServer(t)
	srv := httptest.NewServer(s)
	defer srv.Close()
	post := func(key, body string, status int) string {
		t.Helper()
		r, err := http.NewRequest("POST", srv.URL+"/v2/sandboxes", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("X-API-KEY", "test-key")
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		resp, err := srv.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != status || status == 400 && !resp.Close {
			t.Fatalf("POST: %d close=%v body=%s err=%v", resp.StatusCode, resp.Close, data, err)
		}
		return string(data)
	}
	if post("", `{}`, 201) == post("", `{}`, 201) {
		t.Fatal("unkeyed requests were coalesced")
	}
	limit := `{}` + strings.Repeat(" ", (64<<10)-2)
	first := post("k", limit, 201)
	if got := post("k", limit+" ", 400); !strings.Contains(got, "invalid creation request") {
		t.Fatalf("oversized body hit cache: %s", got)
	}
	if post("k", limit, 201) != first || n.calls.Load() != 3 {
		t.Fatal("exact-limit request not replayed")
	}
	for _, proto := range []int{1, 2} {
		r := httptest.NewRequest("POST", "/sandboxes", iotest.ErrReader(io.ErrUnexpectedEOF))
		r.ProtoMajor = proto
		r.Header.Set("X-API-KEY", "test-key")
		r.Header.Set("Idempotency-Key", "k")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 400 || (w.Header().Get("Connection") == "close") != (proto == 1) {
			t.Errorf("HTTP/%d read failure: %d %v", proto, w.Code, w.Header())
		}
	}
}

type createDeadlineWriter struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *createDeadlineWriter) SetReadDeadline(d time.Time) error {
	w.deadlines = append(w.deadlines, d)
	return nil
}

func TestCreateIdempotencyBodyDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, n := keyedCreateServer(t)
		for _, slow := range []bool{true, false} {
			start := time.Now()
			rd, wr := io.Pipe()
			go func() {
				io.WriteString(wr, `{}`)
				if slow {
					time.Sleep(3 * time.Second) // The final framing is late.
				}
				wr.Close()
			}()
			r := httptest.NewRequest("POST", "/sandboxes", rd)
			r.Header.Set("X-API-KEY", "test-key")
			r.Header.Set("Idempotency-Key", "deadline")
			w := &createDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
			s.ServeHTTP(w, r)
			if len(w.deadlines) != 2 || !w.deadlines[0].Equal(start.Add(2*time.Second)) || w.deadlines[1].IsZero() == slow {
				t.Fatalf("slow=%v read deadlines=%v", slow, w.deadlines)
			}
			if slow {
				if w.Code != 400 || n.calls.Load() != 0 || w.Header().Get("Connection") != "close" {
					t.Fatalf("late body accepted: %d %v", w.Code, w.Header())
				}
			} else {
				requireKeyedCreate(t, w.ResponseRecorder)
			}
		}
	})
}

func TestCreateIdempotencyConcurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, n := keyedCreateServer(t)
		n.gate = make(chan struct{})
		const count = 16
		done := make(chan *httptest.ResponseRecorder, count)
		for i := range count {
			go func() {
				done <- keyedCreate(t.Context(), s, []string{"/sandboxes", "/v2/sandboxes"}[i%2], "shared", `{}`)
			}()
		}
		synctest.Wait()
		if n.calls.Load() != 1 || len(done) != 0 {
			t.Fatalf("blocked creates=%d early replies=%d", n.calls.Load(), len(done))
		}
		conflict := func() {
			t.Helper()
			w := keyedCreate(t.Context(), s, "/sandboxes", "shared", `{ }`)
			if w.Code != 409 || !strings.Contains(w.Body.String(), "Idempotency-Key already used with a different request body") {
				t.Fatalf("raw body mismatch: %d %s", w.Code, w.Body)
			}
		}
		conflict()
		close(n.gate)
		var first string
		for range count {
			w := <-done
			requireKeyedCreate(t, w)
			if first == "" {
				first = w.Body.String()
			} else if first != w.Body.String() {
				t.Fatal("duplicate did not receive the exact creation response")
			}
		}
		conflict()
		if n.calls.Load() != 1 {
			t.Fatalf("created %d sandboxes", n.calls.Load())
		}
	})
}

func TestCreateIdempotencyCallerCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, n := keyedCreateServer(t)
		n.gate = make(chan struct{})
		ctx, cancel := context.WithCancel(t.Context())
		first, second := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)
		go func() { first <- keyedCreate(ctx, s, "/sandboxes", "key", `{}`) }()
		synctest.Wait()
		go func() { second <- keyedCreate(t.Context(), s, "/v2/sandboxes", "key", `{}`) }()
		synctest.Wait()
		cancel()
		<-first
		synctest.Wait()
		if n.canceled.Load() != 0 || len(second) != 0 {
			t.Fatal("first disconnect canceled shared work")
		}
		close(n.gate)
		created := <-second
		requireKeyedCreate(t, created)
		replay := keyedCreate(t.Context(), s, "/sandboxes", "key", `{}`)
		requireKeyedCreate(t, replay)
		if n.calls.Load() != 1 || replay.Body.String() != created.Body.String() {
			t.Fatal("surviving caller's create was not replayed")
		}
	})
}

func TestCreateIdempotencyLastWaiterCancelsAfterCreate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, n := keyedCreateServer(t)
		finish := make(chan struct{})
		s.handler = s.writeAPI(s.withCreateIdempotency(func(w http.ResponseWriter, r *http.Request) {
			s.create(w, r)
			<-finish // The sandbox is live, but the worker has not published its result.
		}))
		done := make(chan *httptest.ResponseRecorder, 1)
		cancelWaiter := func(body string) {
			t.Helper()
			ctx, cancel := context.WithCancel(t.Context())
			go func() { done <- keyedCreate(ctx, s, "/sandboxes", "key", body) }()
			synctest.Wait()
			cancel()
			if w := <-done; w.Body.Len() != 0 {
				t.Fatalf("canceled waiter received a response: %d", w.Code)
			}
		}
		cancelWaiter(`{}`)
		cancelWaiter(`{ }`) // A retry can disconnect while waiting for the original outcome.
		go func() { done <- keyedCreate(t.Context(), s, "/sandboxes", "key", `{}`) }()
		synctest.Wait()
		if n.calls.Load() != 1 || len(done) != 0 {
			t.Fatalf("before completion: creates=%d replies=%d", n.calls.Load(), len(done))
		}
		close(finish)
		created := <-done
		id := requireKeyedCreate(t, created)
		if _, err := n.Instance(t.Context(), id); err != nil {
			t.Fatalf("retry did not receive the live sandbox: %v", err)
		}
		replay := keyedCreate(t.Context(), s, "/sandboxes", "key", `{}`)
		requireKeyedCreate(t, replay)
		if n.calls.Load() != 1 || replay.Body.String() != created.Body.String() {
			t.Fatalf("expected exact replay of one create, got %d creates", n.calls.Load())
		}
	})
}

func TestCreateIdempotencyAbandonedOrShutdown(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			s, n := keyedCreateServer(t)
			n.gate = make(chan struct{})
			ctx, cancel := context.WithCancel(t.Context())
			if shutdown {
				s.wakeBaseCtx, ctx = ctx, t.Context()
			}
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- keyedCreate(ctx, s, "/sandboxes", "key", `{}`) }()
			synctest.Wait()
			cancel()
			w := <-done
			synctest.Wait()
			if n.canceled.Load() != 1 || shutdown && w.Code != 503 {
				t.Fatalf("shutdown=%v cancellations=%d status=%d", shutdown, n.canceled.Load(), w.Code)
			}
			if !shutdown {
				close(n.gate)
				requireKeyedCreate(t, keyedCreate(t.Context(), s, "/sandboxes", "key", `{ }`))
			}
		})
	}
}

func TestCreateIdempotencyInFlightCapacityAndFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, n := keyedCreateServer(t)
		s.idempotency.maxEntries = 1
		n.gate = make(chan struct{})
		n.full.Store(true)
		done := make(chan *httptest.ResponseRecorder, 2)
		for range 2 {
			go func() { done <- keyedCreate(t.Context(), s, "/sandboxes", "busy", `{}`) }()
		}
		synctest.Wait()
		w := keyedCreate(t.Context(), s, "/sandboxes", "other", `{}`)
		if w.Code != 503 || n.calls.Load() != 1 {
			t.Fatalf("active key evicted: status=%d creates=%d", w.Code, n.calls.Load())
		}
		close(n.gate)
		a, b := <-done, <-done
		if a.Code != 503 || b.Code != 503 || a.Body.String() != b.Body.String() {
			t.Fatalf("node refusal not shared: %d %s; %d %s", a.Code, a.Body, b.Code, b.Body)
		}
		requireKeyedCreate(t, keyedCreate(t.Context(), s, "/sandboxes", "busy", `{}`))
	})
}

func TestCreateIdempotencyTTLAndFailures(t *testing.T) {
	s, n := keyedCreateServer(t)
	now := time.Unix(1700000000, 0)
	s.idempotency.now = func() time.Time { return now }
	post := func(body string) *httptest.ResponseRecorder {
		return keyedCreate(t.Context(), s, "/sandboxes", "k", body)
	}
	if w := post(`{"unknown":1}`); w.Code != 400 {
		t.Fatalf("unknown create field: %d", w.Code)
	}
	first := requireKeyedCreate(t, post(`{}`))
	now = now.Add(10*time.Minute - time.Nanosecond)
	if replay := requireKeyedCreate(t, post(`{}`)); replay != first {
		t.Fatal("cached create expired early")
	}
	now = now.Add(2 * time.Nanosecond)
	if next := requireKeyedCreate(t, post(`{}`)); next == first || n.calls.Load() != 2 {
		t.Fatal("replay extended the creation TTL")
	}
}

func TestCreateIdempotencyCapacity(t *testing.T) {
	s, _ := keyedCreateServer(t)
	s.idempotency.maxEntries = 2
	create := func(key string) string {
		t.Helper()
		return requireKeyedCreate(t, keyedCreate(t.Context(), s, "/sandboxes", key, `{}`))
	}
	a, b := create("a"), create("b")
	if create("a") != a {
		t.Fatal("replay at capacity evicted its own key")
	}
	create("c")
	if create("b") != b || create("a") == a {
		t.Fatal("capacity did not evict the oldest completed create")
	}
}

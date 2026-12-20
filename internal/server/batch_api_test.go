//go:build linux

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/cwj2001/cellglen/internal/nodeagent"
)

const batchTestPath = "/v2/sandboxes/batch"

const batchMixedBody = `{
	"deterministic":{"seed":1,"fixedClockUnix":1700000000},
	"items":[
		{"op":"create","templateID":"base","timeoutSeconds":300,"metadata":{"k":"v"}},
		{"op":"rewind","sandboxID":"sb1","step":"s1"},
		{"op":"delete","sandboxID":"sb2","timeoutSeconds":0}
	]}`

type batchFake struct {
	mu                              sync.Mutex
	creates                         []BatchCreateSpec
	authorized                      []string
	rewinds                         []nodeagent.RewindRequest
	deletes                         []nodeagent.SandboxIdentity
	inFlight, maxInFlight           int
	block                           <-chan struct{}
	authorize                       func(string) (nodeagent.SandboxIdentity, error)
	createErr, deleteErr, rewindErr error
}

func (f *batchFake) CreateSandbox(_ *http.Request, spec BatchCreateSpec) (nodeagent.SandboxIdentity, error) {
	f.mu.Lock()
	f.creates = append(f.creates, spec)
	n := len(f.creates)
	f.inFlight++
	f.maxInFlight = max(f.maxInFlight, f.inFlight)
	f.mu.Unlock()
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	f.inFlight--
	f.mu.Unlock()
	return nodeagent.SandboxIdentity{
		SandboxID: fmt.Sprintf("new-%d", n), AccessToken: "new-token", EnvdPort: 49983, TemplateID: spec.TemplateID,
	}, f.createErr
}

func (f *batchFake) AuthorizeSandbox(_ *http.Request, id string) (nodeagent.SandboxIdentity, error) {
	f.mu.Lock()
	f.authorized = append(f.authorized, id)
	f.mu.Unlock()
	if f.authorize != nil {
		return f.authorize(id)
	}
	return nodeagent.SandboxIdentity{SandboxID: id, AccessToken: "private-" + id}, nil
}

func (f *batchFake) DeleteSandbox(_ *http.Request, id nodeagent.SandboxIdentity) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletes = append(f.deletes, id)
	return f.deleteErr
}

func (f *batchFake) Rewind(_ context.Context, req nodeagent.RewindRequest) (nodeagent.RewindResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rewinds = append(f.rewinds, req)
	return nodeagent.RewindResult{Identity: req.Identity, IdentityPreserved: true, Step: req.Step, Generation: 3}, f.rewindErr
}

func (*batchFake) CaptureStep(context.Context, nodeagent.CaptureStepRequest) (nodeagent.StepCheckpoint, error) {
	panic("unexpected capture")
}

func (*batchFake) ListStepsWithGeneration(string) ([]nodeagent.StepCheckpoint, uint64, error) {
	panic("unexpected list")
}

func (f *batchFake) mux() *http.ServeMux {
	mux := http.NewServeMux()
	NewBatchHandler(f, f, f).Register(mux)
	return mux
}

func batchPost(body string) *http.Request {
	r := httptest.NewRequest("POST", batchTestPath, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	return r
}

func batchBody(t *testing.T, w *httptest.ResponseRecorder, want int) string {
	t.Helper()
	h := w.Result().Header
	if w.Code != want || h.Get("Content-Type") != "application/json" || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("want %d JSON with no-store, got %d %v: %s", want, w.Code, h, w.Body)
	}
	return w.Body.String()
}

func batchHTTP(t *testing.T, h http.Handler, r *http.Request, want int) string {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return batchBody(t, w, want)
}

// Keep creates blocked until all other runnable work in the batch has finished.
func (f *batchFake) blockedBatch(t *testing.T, body string, wantInFlight int) string {
	t.Helper()
	release := make(chan struct{})
	f.block = release
	w := httptest.NewRecorder()
	go f.mux().ServeHTTP(w, batchPost(body))
	synctest.Wait()
	if f.inFlight != wantInFlight {
		t.Errorf("blocked creates = %d, want %d", f.inFlight, wantInFlight)
	}
	close(release)
	synctest.Wait()
	if f.maxInFlight != wantInFlight || f.inFlight != 0 {
		t.Fatalf("peak %d, still in flight %d, want peak %d and all complete", f.maxInFlight, f.inFlight, wantInFlight)
	}
	return batchBody(t, w, 200)
}

func TestBatchMixed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &batchFake{}
		got := f.blockedBatch(t, batchMixedBody, 1) // The first item completes last.
		rewindAPITestJSON(t, got, `{"results":[
			{"index":0,"op":"create","status":201,"sandboxID":"new-1","envdPort":49983,"templateID":"base","accessToken":"new-token"},
			{"index":1,"op":"rewind","status":200,"sandboxID":"sb1","step":"s1","generation":3},
			{"index":2,"op":"delete","status":204,"sandboxID":"sb2"}
		],"succeeded":3,"failed":0}`)
		want := BatchCreateSpec{
			TemplateID: "base", TimeoutSeconds: 300, Metadata: map[string]string{"k": "v"},
			Deterministic: &nodeagent.DeterministicRolloutSpec{Seed: 1, FixedClockUnix: 1700000000},
		}
		if !reflect.DeepEqual(f.creates, []BatchCreateSpec{want}) {
			t.Fatalf("create specs: %+v", f.creates)
		}
		slices.Sort(f.authorized)
		if !slices.Equal(f.authorized, []string{"sb1", "sb2"}) {
			t.Fatalf("authorized %v", f.authorized)
		}
		rw := nodeagent.RewindRequest{Identity: nodeagent.SandboxIdentity{SandboxID: "sb1", AccessToken: "private-sb1"}, Step: "s1"}
		del := nodeagent.SandboxIdentity{SandboxID: "sb2", AccessToken: "private-sb2"}
		if !slices.Equal(f.rewinds, []nodeagent.RewindRequest{rw}) || !slices.Equal(f.deletes, []nodeagent.SandboxIdentity{del}) {
			t.Fatal("operations did not use the authorized identities and requested step")
		}
	})
}

func TestBatchPartialFailure(t *testing.T) {
	f := &batchFake{rewindErr: fmt.Errorf("private context: %w", nodeagent.ErrStepNotFound)}
	got := batchHTTP(t, f.mux(), batchPost(batchMixedBody), 200)
	rewindAPITestJSON(t, got, `{"results":[
		{"index":0,"op":"create","status":201,"sandboxID":"new-1","envdPort":49983,"templateID":"base","accessToken":"new-token"},
		{"index":1,"op":"rewind","status":404,"error":"step or sandbox not found"},
		{"index":2,"op":"delete","status":204,"sandboxID":"sb2"}
	],"succeeded":2,"failed":1}`)
}

func TestBatchAuthorization(t *testing.T) {
	f := &batchFake{authorize: func(id string) (nodeagent.SandboxIdentity, error) {
		if id == "sb1" {
			return nodeagent.SandboxIdentity{}, fmt.Errorf("private context: %w", ErrRewindUnauthorized)
		}
		return nodeagent.SandboxIdentity{SandboxID: "other", AccessToken: "private-token"}, nil
	}}
	got := batchHTTP(t, f.mux(), batchPost(`{"items":[
		{"op":"rewind","sandboxID":"sb1","step":"s1"},{"op":"delete","sandboxID":"sb2"}
	]}`), 200)
	rewindAPITestJSON(t, got, `{"results":[
		{"index":0,"op":"rewind","status":401,"error":"authorization required"},
		{"index":1,"op":"delete","status":404,"error":"step or sandbox not found"}
	],"succeeded":0,"failed":2}`)
	if len(f.authorized) != 2 || len(f.rewinds)+len(f.deletes) != 0 {
		t.Fatal("authorization did not prevent unauthorized operations")
	}
}

func TestBatchErrors(t *testing.T) {
	for _, tc := range []struct {
		err     error
		status  int
		message string
	}{
		{nodeagent.ErrInvalidStepName, 400, "invalid step or sandbox ID"},
		{nodeagent.ErrInvalidSandboxID, 400, "invalid step or sandbox ID"},
		{nodeagent.ErrSandboxNotFound, 404, "step or sandbox not found"},
		{nodeagent.ErrStepExists, 409, "step already exists or sandbox is busy"},
		{nodeagent.ErrRewindInProgress, 409, "step already exists or sandbox is busy"},
		{context.DeadlineExceeded, 503, "sandbox operation unavailable"},
	} {
		t.Run(tc.err.Error(), func(t *testing.T) {
			f := &batchFake{rewindErr: fmt.Errorf("private context: %w", tc.err)}
			got := batchHTTP(t, f.mux(), batchPost(`{"items":[{"op":"rewind","sandboxID":"sb1","step":"s1"}]}`), 200)
			rewindAPITestJSON(t, got, fmt.Sprintf(`{"results":[{"index":0,"op":"rewind","status":%d,"error":%q}],"succeeded":0,"failed":1}`, tc.status, tc.message))
		})
	}
}

const batchAllUnavailable = `{"results":[
	{"index":0,"op":"create","status":503,"error":"sandbox operation unavailable"},
	{"index":1,"op":"rewind","status":503,"error":"sandbox operation unavailable"},
	{"index":2,"op":"delete","status":503,"error":"sandbox operation unavailable"}
],"succeeded":0,"failed":3}`

func TestBatchUnavailable(t *testing.T) {
	f := &batchFake{createErr: errors.New("private create failure"), deleteErr: errors.New("private delete failure")}
	got := batchHTTP(t, NewBatchHandler(f, f, nil), batchPost(batchMixedBody), 200)
	rewindAPITestJSON(t, got, batchAllUnavailable)
	got = batchHTTP(t, NewBatchHandler(nil, f, f), batchPost(batchMixedBody), 200)
	rewindAPITestJSON(t, got, `{"results":[
		{"index":0,"op":"create","status":503,"error":"sandbox operation unavailable"},
		{"index":1,"op":"rewind","status":200,"sandboxID":"sb1","step":"s1","generation":3},
		{"index":2,"op":"delete","status":503,"error":"sandbox operation unavailable"}
	],"succeeded":1,"failed":2}`)
	got = batchHTTP(t, NewBatchHandler(&batchFake{}, nil, f), batchPost(batchMixedBody), 200)
	rewindAPITestJSON(t, got, `{"results":[
		{"index":0,"op":"create","status":201,"sandboxID":"new-1","envdPort":49983,"templateID":"base","accessToken":"new-token"},
		{"index":1,"op":"rewind","status":503,"error":"sandbox operation unavailable"},
		{"index":2,"op":"delete","status":503,"error":"sandbox operation unavailable"}
	],"succeeded":1,"failed":2}`)
}

func TestBatchCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f := &batchFake{}
	got := batchHTTP(t, f.mux(), batchPost(batchMixedBody).WithContext(ctx), 200)
	rewindAPITestJSON(t, got, batchAllUnavailable)
	if len(f.creates)+len(f.authorized)+len(f.rewinds)+len(f.deletes) != 0 {
		t.Fatal("dispatched a canceled request")
	}
}

func batchCreates(n int) string {
	const item = `{"op":"create","templateID":"base"}`
	return `{"items":[` + strings.Repeat(item+",", n-1) + item + `]}`
}

func TestBatchValidation(t *testing.T) {
	invalid := func(t *testing.T, r *http.Request) {
		t.Helper()
		f := &batchFake{}
		got := batchHTTP(t, f.mux(), r, 400)
		rewindAPITestJSON(t, got, `{"code":400,"message":"invalid batch request"}`)
		if len(f.creates)+len(f.authorized)+len(f.rewinds)+len(f.deletes) != 0 {
			t.Fatal("dispatched an invalid batch")
		}
	}
	valid := batchCreates(1)
	for _, tc := range []struct{ name, body string }{
		{"malformed", `{"items":`},
		{"empty", `{"items":[]}`},
		{"too many items", batchCreates(65)},
		{"over byte limit", valid + strings.Repeat(" ", (256<<10)+1-len(valid))},
		{"unknown field", `{"other":1,"items":[{"op":"create","templateID":"base"}]}`},
		{"unknown item field", `{"items":[{"op":"create","templateID":"base","other":1}]}`},
		{"unknown deterministic field", `{"deterministic":{"other":1},"items":[{"op":"delete","sandboxID":"sb"}]}`},
		{"unknown op", `{"items":[{"op":"pause","sandboxID":"sb"}]}`},
		{"valid then invalid", `{"items":[{"op":"create","templateID":"base"},{"op":"delete"}]}`},
		{"duplicate sandbox", `{"items":[{"op":"delete","sandboxID":"sb"},{"op":"rewind","sandboxID":"sb","step":"s"}]}`},
		{"trailing JSON", valid + `{}`},
		{"trailing garbage", valid + `junk`},
		{"missing template", `{"items":[{"op":"create"}]}`},
		{"create sandbox", `{"items":[{"op":"create","templateID":"base","sandboxID":"sb"}]}`},
		{"create step", `{"items":[{"op":"create","templateID":"base","step":"s"}]}`},
		{"negative timeout", `{"items":[{"op":"create","templateID":"base","timeoutSeconds":-1}]}`},
		{"missing step", `{"items":[{"op":"rewind","sandboxID":"sb"}]}`},
		{"invalid step", `{"items":[{"op":"rewind","sandboxID":"sb","step":".bad"}]}`},
		{"invalid rewind ID", `{"items":[{"op":"rewind","sandboxID":"a/b","step":"s"}]}`},
		{"rewind template", `{"items":[{"op":"rewind","sandboxID":"sb","step":"s","templateID":"base"}]}`},
		{"rewind metadata", `{"items":[{"op":"rewind","sandboxID":"sb","step":"s","metadata":{}}]}`},
		{"rewind timeout", `{"items":[{"op":"rewind","sandboxID":"sb","step":"s","timeoutSeconds":1}]}`},
		{"invalid delete ID", `{"items":[{"op":"delete","sandboxID":"a/b"}]}`},
		{"delete step", `{"items":[{"op":"delete","sandboxID":"sb","step":"s"}]}`},
		{"delete template", `{"items":[{"op":"delete","sandboxID":"sb","templateID":""}]}`},
		{"delete metadata", `{"items":[{"op":"delete","sandboxID":"sb","metadata":{"k":"v"}}]}`},
		{"delete null metadata", `{"items":[{"op":"delete","sandboxID":"sb","metadata":null}]}`},
		{"delete timeout", `{"items":[{"op":"delete","sandboxID":"sb","timeoutSeconds":1}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) { invalid(t, batchPost(tc.body)) })
	}
	for _, contentType := range []string{"", "text/plain", "application/json; invalid"} {
		r := batchPost(valid)
		r.Header.Set("Content-Type", contentType)
		invalid(t, r)
	}
	f := &batchFake{}
	batchHTTP(t, f.mux(), batchPost(valid+strings.Repeat(" ", (256<<10)-len(valid))), 200)
}

func TestBatchConcurrency(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &batchFake{}
		got := f.blockedBatch(t, batchCreates(64), 16)
		var response batchResponse
		if err := json.Unmarshal([]byte(got), &response); err != nil {
			t.Fatal(err)
		}
		if len(f.creates) != 64 || len(response.Results) != 64 || response.Succeeded != 64 || response.Failed != 0 {
			t.Fatalf("%d creates, %d results, %d succeeded, %d failed", len(f.creates), len(response.Results), response.Succeeded, response.Failed)
		}
		for i, result := range response.Results {
			if result.Index != i || result.Op != "create" || result.Status != 201 {
				t.Fatalf("unexpected result at index %d: %+v", i, result)
			}
		}
	})
}

func TestBatchRegister(t *testing.T) {
	f := &batchFake{}
	w := httptest.NewRecorder()
	f.mux().ServeHTTP(w, httptest.NewRequest("GET", batchTestPath, nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: got %d, want 405", w.Code)
	}
}

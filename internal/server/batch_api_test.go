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
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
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

func (f *batchFake) CreateSandbox(_ *http.Request, spec BatchCreateSpec) (nodeagent.SandboxIdentity, string, error) {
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
	}, "running", f.createErr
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
		{"negative rollout clock before deleting", `{"deterministic":{"fixedClockUnix":-1},"items":[{"op":"delete","sandboxID":"sb"},{"op":"create","templateID":"base"}]}`},
		{"overflowing rollout clock before deleting", `{"deterministic":{"fixedClockUnix":9223372037},"items":[{"op":"delete","sandboxID":"sb"},{"op":"create","templateID":"base"}]}`},
		{"retired lifecycle metadata before deleting", `{"items":[{"op":"delete","sandboxID":"sb"},{"op":"create","templateID":"base","metadata":{"cellglen.lifecycleHooks":""}}]}`},
		{"invalid clock metadata before deleting", `{"items":[{"op":"delete","sandboxID":"sb"},{"op":"create","templateID":"base","metadata":{"cellglen.io/fixed-clock-unix":"9223372037"}}]}`},
		{"unknown op", `{"items":[{"op":"pause","sandboxID":"sb"}]}`},
		{"valid then invalid", `{"items":[{"op":"create","templateID":"base"},{"op":"delete"}]}`},
		{"duplicate sandbox", `{"items":[{"op":"delete","sandboxID":"sb"},{"op":"rewind","sandboxID":"sb","step":"s"}]}`},
		{"trailing JSON", valid + `{}`},
		{"trailing garbage", valid + `junk`},
		{"missing template", `{"items":[{"op":"create"}]}`},
		{"create sandbox", `{"items":[{"op":"create","templateID":"base","sandboxID":"sb"}]}`},
		{"create step", `{"items":[{"op":"create","templateID":"base","step":"s"}]}`},
		{"negative timeout", `{"items":[{"op":"create","templateID":"base","timeoutSeconds":-1}]}`},
		{"null timeout", `{"items":[{"op":"create","templateID":"base","timeoutSeconds":null}]}`},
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
		{"conflicting internet aliases", `{"items":[{"op":"create","templateID":"base","allowInternetAccess":false,"allow_internet_access":true}]}`},
		{"null internet access", `{"items":[{"op":"create","templateID":"base","allowInternetAccess":null}]}`},
		{"invalid env var", `{"items":[{"op":"create","templateID":"base","envVars":{"bad-key":"v"}}]}`},
		{"invalid network", `{"items":[{"op":"create","templateID":"base","network":{"allowOut":["*.com"]}}]}`},
		{"invalid egress", `{"items":[{"op":"create","templateID":"base","egress":{"mode":"unknown"}}]}`},
		{"invalid volume mount", `{"items":[{"op":"create","templateID":"base","volumes":[{"volumeId":"work","mountPath":"/"}]}]}`},
		{"invalid shared mount", `{"items":[{"op":"create","templateID":"base","sharedDirs":[{"name":"data","guestPath":"/proc"}]}]}`},
		{"null HTTP ports", `{"items":[{"op":"create","templateID":"base","httpPorts":null}]}`},
		{"invalid TCP port", `{"items":[{"op":"create","templateID":"base","tcpPorts":[0]}]}`},
		{"unknown selector field", `{"items":[{"op":"create","templateID":"base","nodeSelector":{"require":{"arch":"arm"}}}]}`},
		{"invalid toleration", `{"items":[{"op":"create","templateID":"base","tolerations":[{"key":"zone","operator":"Exists","value":"east"}]}]}`},
		{"invalid autoPause", `{"items":[{"op":"create","templateID":"base","autoPause":"true"}]}`},
		{"delete create options", `{"items":[{"op":"create","templateID":"base"},{"op":"delete","sandboxID":"sb","autoPause":false}]}`},
		{"rewind create options", `{"items":[{"op":"rewind","sandboxID":"sb","step":"a","sharedDirs":null}]}`},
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

func TestBatchCreateSchedulingAndMountOptions(t *testing.T) {
	for _, internetSpelling := range []string{"allowInternetAccess", "allow_internet_access"} {
		f := &batchFake{}
		body := `{"items":[{"op":"create","templateID":"base","` + internetSpelling + `":false,
			"network":{"allowOut":["198.51.100.1"]},
			"volumes":[{"volumeId":"work","mountPath":"/mnt/work","readOnly":true}],
			"sharedDirs":[{"name":"data","guestPath":"/mnt/share","readOnly":true}],
			"httpPorts":[],"tcpPorts":[9000],
			"nodeSelector":{"matchLabels":{"zone":"east"}},
			"tolerations":[{"key":"zone","value":"east"}],"autoPause":true}]}`
		batchHTTP(t, f.mux(), batchPost(body), http.StatusOK)
		if len(f.creates) != 1 {
			t.Fatalf("valid options with %s did not create a sandbox", internetSpelling)
		}
		spec := f.creates[0]
		if spec.AllowInternetAccess == nil || *spec.AllowInternetAccess || string(spec.Network) != `{"allowOut":["198.51.100.1"]}` ||
			spec.AutoPause == nil || !*spec.AutoPause || spec.HTTPPorts == nil || len(spec.HTTPPorts) != 0 || !slices.Equal(spec.TCPPorts, []uint16{9000}) ||
			spec.NodeSelector == nil || spec.NodeSelector.MatchLabels["zone"] != "east" ||
			len(spec.Tolerations) != 1 || spec.Tolerations[0].Key != "zone" || spec.Tolerations[0].Value != "east" ||
			len(spec.Volumes) != 1 || spec.Volumes[0] != (nodeagent.VolumeAttachmentRequest{VolumeID: "work", MountPath: "/mnt/work", ReadOnly: true}) ||
			len(spec.SharedDirs) != 1 || spec.SharedDirs[0].Name != "data" || spec.SharedDirs[0].GuestPath != "/mnt/share" || !spec.SharedDirs[0].ReadOnly {
			t.Fatalf("create operation lost validated options for %s: %+v", internetSpelling, spec)
		}
	}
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

func TestBatchRoute(t *testing.T) {
	cfg, engine := newJournalHTTPNode(t, "base", 5)
	cfg.MaxInstances, cfg.PortMin, cfg.PortMax = 3, 14000, 14003
	f := newJournalHTTPFixture(t, cfg, engine, false, httptest.NewServer)
	post := func(key, body string, want int) string {
		t.Helper()
		resp, data := doE2BReq(t, f.server, key, "POST", batchTestPath, body)
		if resp.StatusCode != want || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("batch: %d, want %d and no-store: %s", resp.StatusCode, want, data)
		}
		return string(data)
	}
	post("", batchCreates(1), 401)
	post("wrong", batchCreates(1), 401)
	post(f.key, batchCreates(65), 400)
	post(f.key, `{"items":[{"op":"create","templateID":"base","unknown":true}]}`, 400)

	create := func() string {
		return f.request(f.public, "POST", "/v2/sandboxes", `{}`, nil, 201)["sandboxID"].(string)
	}
	source, remove := create(), create()
	path := "/v2/sandboxes/" + source + "/checkpoints/"
	f.request(f.public, "POST", path+"step", `{"step":"s1"}`, nil, 201)
	got := post(f.key, fmt.Sprintf(`{"items":[
		{"op":"create","templateID":"base","timeoutSeconds":47,"metadata":{"run":"a"},"envVars":{"TEST_BATCH":"retained"},"egress":{"mode":"deny"},"httpPorts":[]},
		{"op":"rewind","sandboxID":%q,"step":"s1"},
		{"op":"delete","sandboxID":%q}
	]}`, source, remove), 200)
	var response batchResponse
	if json.Unmarshal([]byte(got), &response) != nil || response.Succeeded != 3 || len(response.Results) != 3 {
		t.Fatalf("batch failed: %s", got)
	}
	created, err := f.app.owned(t.Context(), response.Results[0].SandboxID)
	if err != nil || created.Metadata["run"] != "a" || created.EnvVars["TEST_BATCH"] != "retained" ||
		created.Metadata[guestproxy.HTTPPortsMetadata] != "[]" || len(created.Egress.Effective) != 0 ||
		created.ExpiresAt.Sub(created.CreatedAt) != 47*time.Second || created.AccessToken == "" {
		t.Fatalf("batch creation lost its options or identity: %v", err)
	}
	rewindAPITestJSON(t, got, fmt.Sprintf(`{"results":[
		{"index":0,"op":"create","status":201,"sandboxID":%q,"envdPort":%d,"templateID":"base","accessToken":%q},
		{"index":1,"op":"rewind","status":200,"sandboxID":%q,"step":"s1","generation":1},
		{"index":2,"op":"delete","status":204,"sandboxID":%q}
	],"succeeded":3,"failed":0}`, created.ID, core.EnvdPort, created.AccessToken, source, remove))
	f.request(f.public, "GET", "/sandboxes/"+remove, "", nil, 404)
	if list := f.request(f.public, "GET", path+"steps", "", nil, 200); list["generation"] != float64(1) {
		t.Fatalf("batch rewind not reflected in single-item API: %v", list)
	}

	got = post(f.key, fmt.Sprintf(`{"items":[
		{"op":"create","templateID":"base","timeoutSeconds":601},
		{"op":"rewind","sandboxID":%q,"step":"missing"},
		{"op":"delete","sandboxID":%q},
		{"op":"delete","sandboxID":%q}
	]}`, source, remove, created.ID), 200)
	rewindAPITestJSON(t, got, fmt.Sprintf(`{"results":[
		{"index":0,"op":"create","status":400,"error":"timeout outside configured limits"},
		{"index":1,"op":"rewind","status":404,"error":"step or sandbox not found"},
		{"index":2,"op":"delete","status":404,"error":"step or sandbox not found"},
		{"index":3,"op":"delete","status":204,"sandboxID":%q}
	],"succeeded":1,"failed":3}`, created.ID))
}

func TestBatchDeleteWithOptionalRouteContext(t *testing.T) {
	s, service := keyedCreateServer(t)
	id := requireKeyedCreate(t, keyedCreate(t.Context(), s, "/v2/sandboxes", "delete-active", `{}`))
	node, err := s.router.resolve(id)
	if err != nil {
		t.Fatal(err)
	}
	route := node.routeCtx
	node.routeCtx = nil
	r := batchPost(fmt.Sprintf(`{"items":[{"op":"delete","sandboxID":%q}]}`, id))
	r.Header.Set("X-API-KEY", "test-key")
	w := &createDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	s.ServeHTTP(w, r)
	got := batchBody(t, w.ResponseRecorder, http.StatusOK)
	rewindAPITestJSON(t, got, fmt.Sprintf(`{"results":[
		{"index":0,"op":"delete","status":204,"sandboxID":%q}
	],"succeeded":1,"failed":0}`, id))
	if _, err := service.Instance(t.Context(), id); !errors.Is(err, nodeagent.ErrNotFound) {
		t.Fatalf("batch did not remove sandbox through route without context: %v", err)
	}

	node.routeCtx = route
	id = requireKeyedCreate(t, keyedCreate(t.Context(), s, "/v2/sandboxes", "delete-revoked", `{}`))
	r = batchPost(fmt.Sprintf(`{"items":[{"op":"delete","sandboxID":%q}]}`, id))
	batch := &batchSandboxService{rewindProxy: rewindProxy{gateway: s.sandboxGateway}, op: "delete"}
	authorized, err := batch.AuthorizeSandbox(r, id)
	if err != nil {
		t.Fatal(err)
	}
	// Authorization pins the old route. Revocation must fence the later delete.
	node.revokeRoute()
	if err := batch.DeleteSandbox(r, authorized); !errors.Is(err, ErrRewindSandboxNotFound) {
		t.Fatalf("batch delete on revoked route: %v", err)
	}
	if _, err := service.Instance(t.Context(), id); err != nil {
		t.Fatalf("revoked route removed sandbox: %v", err)
	}
}

func TestDeterministicCreateAndBatch(t *testing.T) {
	cfg, engine := newJournalHTTPNode(t, "base", 5)
	cfg.MaxInstances, cfg.PortMin, cfg.PortMax = 2, 14000, 14003
	f := newJournalHTTPFixture(t, cfg, engine, false, httptest.NewServer)
	const options = `"deterministic":{"seed":18446744073709551615,"fixedClockUnix":%s}`
	const create = "/v2/sandboxes"
	f.request(f.public, "POST", create, `{"deterministic":{"sead":1}}`, nil, 400)
	f.request(f.public, "POST", create, `{"deterministic":{"seed":-1}}`, nil, 400)
	single := f.request(f.public, "POST", create, fmt.Sprintf(`{`+options+`}`, "0"), nil, 201)
	batch := f.request(f.public, "POST", batchTestPath, fmt.Sprintf(`{`+options+`,"items":[{"op":"create","templateID":"base"}]}`, "9223372036"), map[string]string{"Content-Type": "application/json"}, 200)
	if batch["succeeded"] != float64(1) {
		t.Fatalf("batch create failed: %v", batch["results"])
	}
	for _, item := range []struct {
		result map[string]any
		clock  string
	}{{single, "0"}, {batch["results"].([]any)[0].(map[string]any), "9223372036"}} {
		i, err := f.app.owned(t.Context(), item.result["sandboxID"].(string))
		if err != nil || i.Metadata["cellglen.io/rollout-seed"] != "18446744073709551615" || i.Metadata["cellglen.io/fixed-clock-unix"] != item.clock {
			t.Fatalf("rollout settings did not reach the journal: %v", err)
		}
	}
}

func TestBatchCreateReservesInteractiveSlot(t *testing.T) {
	s, _ := keyedCreateServer(t)
	g := newTestAIMDWriteGuard(t, AIMDWriteGuardConfig{MinLimit: 2, MaxLimit: 2})
	s.writeGuard = aimdAdmission{g}
	s.handler = s.routes()
	release := acquireAIMDWrite(t, g)
	defer release(0, nil)
	req := batchPost(`{"items":[{"op":"create","templateID":"test"}]}`)
	req.Header.Set("X-API-KEY", "test-key")
	w := &createDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	s.ServeHTTP(w, req)
	var batch batchResponse
	if json.Unmarshal([]byte(batchBody(t, w.ResponseRecorder, 200)), &batch) != nil || len(batch.Results) != 1 || batch.Results[0].Status != 503 || g.Snapshot().ShedBatch != 1 {
		t.Fatalf("batch consumed interactive reserve: %s", w.Body)
	}
	requireKeyedCreate(t, keyedCreate(t.Context(), s, "/sandboxes", "interactive", `{}`))
}

func TestBatchRouteCreatePolicy(t *testing.T) {
	check := func(t *testing.T, s *Server, apiKey string) {
		post := func(key, body string) batchResponse {
			t.Helper()
			r := batchPost(body)
			r.Header.Set("X-API-KEY", apiKey)
			r.Header.Set("Idempotency-Key", key)
			w := &createDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
			s.ServeHTTP(w, r)
			var response batchResponse
			if err := json.Unmarshal([]byte(batchBody(t, w.ResponseRecorder, 200)), &response); err != nil || len(response.Results) != 2 {
				t.Fatalf("batch: %v %s", err, w.Body)
			}
			return response
		}
		const two = `{"items":[{"op":"create","templateID":"test"},{"op":"create","templateID":"test"}]}`
		if bad := post(strings.Repeat("a", 129), two); bad.Results[0].Status != 400 || bad.Results[1].Status != 400 {
			t.Fatal("invalid idempotency key accepted")
		}
		key := strings.Repeat("k", 128)
		first := post(key, two)
		if first.Succeeded != 2 || first.Results[0].SandboxID == first.Results[1].SandboxID || !reflect.DeepEqual(first, post(key, two)) {
			t.Fatal("identical items must create separately and replay by index")
		}
		changed := post(key, strings.Replace(two, `"test"`, `"test","timeoutSeconds":45`, 1))
		if changed.Results[0].Status != 409 || changed.Results[1] != first.Results[1] {
			t.Fatal("a changed create must conflict without affecting the other replay")
		}

		for range 2 {
			release, err := s.writeGuard.Acquire(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer release(-1, nil)
		}
		blocked := post("limited", fmt.Sprintf(`{"items":[{"op":"create","templateID":"test"},{"op":"delete","sandboxID":%q}]}`, first.Results[0].SandboxID))
		if blocked.Results[0].Status != 503 || blocked.Results[0].Error != "controller write concurrency limit reached" || blocked.Results[1].Status != 204 {
			t.Fatal("batch did not apply single-item write admission")
		}
	}
	guard := WriteGuardConfig{MaxConcurrentWrites: 2}
	t.Run("memory", func(t *testing.T) {
		s, _ := keyedCreateServer(t)
		s.writeGuard = staticAdmission{newTestWriteGuard(t, guard)}
		s.handler = s.routes()
		check(t, s, "test-key")
	})
	t.Run("postgres", func(t *testing.T) {
		f := newControllerHTTPFixtureConfigured(t, nil, 1, 3, func(c *Config) { c.WriteGuard = &guard })
		f.engines[0].mu.Lock()
		f.engines[0].allowEmptyEnv = true
		f.engines[0].mu.Unlock()
		check(t, f.app, f.key)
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

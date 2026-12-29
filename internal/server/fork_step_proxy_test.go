//go:build linux

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
)

const stepForkBody = `{"step":"s1","count":4,"concurrency":2,"rollbackOnError":true,"deterministic":{"seed":1,"fixedClockUnix":0}}`
const stepForkResult = `{"sourceSandboxID":%q,"step":"s1","artifactRef":"ref-3","created":0,"failed":2,"branches":[
	{"branch":0,"rolledBack":true},
	{"branch":1,"error":"capacity"},
	{"branch":2,"rolledBack":true},
	{"branch":3,"error":"cancelled"}
]}`

// Run inside TestRewindProxy's pinned HTTP/2 node, sharing its connection and
// its checks for the controller identity, owner headers and source credentials.
func serveTestStepFork(t *testing.T, w http.ResponseWriter, id, sourceToken string, data []byte) {
	var req map[string]any
	if err := json.Unmarshal(data, &req); err != nil {
		t.Error(err)
		return
	}
	switch req["step"] {
	case "s1":
		var want map[string]any
		if json.Unmarshal([]byte(stepForkBody), &want) != nil || !reflect.DeepEqual(req, want) {
			t.Errorf("fork request: %s", data)
		}
		fmt.Fprintf(w, stepForkResult, id)
	case "build":
		if len(req) != 2 || req["count"] != float64(1) {
			t.Errorf("unexpected fork body: %s", data)
		}
		// Older agents may omit zero counts and branch numbers.
		fmt.Fprintf(w, `{"sourceSandboxID":%q,"step":"build","artifactRef":"ref-3","created":1,"branches":[{"sandboxID":"fork-a","accessToken":"branch-token","rolledBack":false,"meta":"private"}]}`, id)
	case "rollback":
		w.WriteHeader(409)
		io.WriteString(w, `{"error":"fork_rolled_back"}`)
	case "partial":
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintf(w, `{"sourceSandboxID":%q,"step":"partial","artifactRef":"ref-3","created":1,"failed":1,"branches":[
			{"branch":0,"sandboxID":"fork-survivor","accessToken":"survivor-token","error":"rollback_failed","meta":"private"},
			{"branch":1,"sandboxID":"fork-destroyed","accessToken":"private-destroyed-token","rolledBack":true},
			{"branch":2,"error":"spawn_failed"}
		]}`, id)
	case "partial-wrong-source", "partial-wrong-step", "partial-wrong-count", "partial-no-created", "partial-no-survivor", "partial-source-token", "partial-trailing":
		w.WriteHeader(http.StatusInternalServerError)
		source, step, created := id, req["step"].(string), 1
		branches := `[{"sandboxID":"unrelated-fork","accessToken":"private-token"}]`
		switch step {
		case "partial-wrong-source":
			source = "other"
		case "partial-wrong-step":
			step = "other"
		case "partial-wrong-count":
			branches = `[]`
		case "partial-no-created":
			created = 0
		case "partial-no-survivor":
			branches = `[{"error":"private-error"}]`
		case "partial-source-token":
			branches = fmt.Sprintf(`[{"sandboxID":"unrelated-fork","accessToken":%q}]`, sourceToken)
		}
		fmt.Fprintf(w, `{"sourceSandboxID":%q,"step":%q,"created":%d,"branches":%s}`, source, step, created, branches)
		if step == "partial-trailing" {
			io.WriteString(w, `{"error":"private"}`)
		}
	case "partial-unrelated":
		w.WriteHeader(http.StatusInternalServerError)
		io.WriteString(w, `{"error":"private","accessToken":"private-token"}`)
	case "negative-created", "negative-failed":
		fmt.Fprintf(w, `{"sourceSandboxID":%q,"step":%q,"%s":-1,"branches":[{}]}`, id, req["step"], strings.TrimPrefix(req["step"].(string), "negative-"))
	case "bad":
		http.Error(w, "private", 400)
	case "missing":
		http.Error(w, "private", 404)
	case "volumes":
		w.WriteHeader(409)
		io.WriteString(w, `{"error":"rewind_volumes_attached"}`)
	case "busy":
		if len(req) != 2 || req["count"] != float64(64) {
			t.Errorf("expected max count and omitted optional fields: %s", data)
		}
		http.Error(w, "private", 409)
	case "outage":
		http.Error(w, "private", 500)
	case "changed":
		io.WriteString(w, `{"sourceSandboxID":"other","step":"changed","created":1,"failed":0,"branches":[{"branch":0,"accessToken":"private"}]}`)
	default:
		t.Errorf("invalid fork reached node: %s", data)
	}
}

func checkStepForkProxy(t *testing.T, id, key string, call func(string, string, string, string, int) string) {
	t.Helper()
	post := func(body string, status int) string {
		t.Helper()
		return call(key, "POST", id+"/checkpoints/step/fork", body, status)
	}
	rewindAPITestJSON(t, post(stepForkBody, 200), fmt.Sprintf(stepForkResult, id))
	rewindAPITestJSON(t, post(`{"step":"build","count":1}`, 200), fmt.Sprintf(`{"sourceSandboxID":%q,"step":"build","artifactRef":"ref-3","created":1,"failed":0,"branches":[{"branch":0,"sandboxID":"fork-a","accessToken":"branch-token"}]}`, id))
	rewindAPITestJSON(t, post(`{"step":"partial","count":3,"rollbackOnError":true}`, 500), fmt.Sprintf(`{"sourceSandboxID":%q,"step":"partial","artifactRef":"ref-3","created":1,"failed":1,"branches":[
		{"branch":0,"sandboxID":"fork-survivor","accessToken":"survivor-token","error":"rollback_failed"},
		{"branch":1,"rolledBack":true},
		{"branch":2,"error":"spawn_failed"}
	]}`, id))
	for _, step := range []string{
		"partial-wrong-source", "partial-wrong-step", "partial-wrong-count", "partial-no-created",
		"partial-no-survivor", "partial-source-token", "partial-trailing", "partial-unrelated",
	} {
		rewindAPITestJSON(t, post(fmt.Sprintf(`{"step":%q,"count":1}`, step), 503), `{"code":503,"message":"rewind unavailable"}`)
	}
	for _, body := range []string{
		`{"count":1}`, `{"step":".bad","count":1}`, `{"step":"build","count":0}`, `{"step":"build","count":65}`,
		`{"step":"build","count":1,"unknown":true}`, `{"step":"build","count":1,"deterministic":{"other":1}}`,
		`{"step":"build","count":1,"deterministic":{"fixedClockUnix":-1}}`,
		`{"step":"build","count":1,"deterministic":{"fixedClockUnix":9223372037}}`,
		`{"step":"build","count":1}{}`,
	} {
		post(body, 400)
	}
	rewindAPITestJSON(t, post(`{"step":"build","count":1,"concurrency":-1}`, 400), `{"code":400,"message":"invalid step fork request"}`)
	rewindAPITestJSON(t, post(`{"step":"rollback","count":1}`, 409), `{"code":409,"message":"step fork rolled back"}`)
	for name, status := range map[string]int{"bad": 400, "missing": 404, "outage": 503, "changed": 503, "negative-created": 503, "negative-failed": 503} {
		post(fmt.Sprintf(`{"step":%q,"count":1}`, name), status)
	}
	rewindAPITestJSON(t, post(`{"step":"volumes","count":1}`, 409), `{"code":409,"message":"step checkpoints and rewind are not supported while writable volumes are attached"}`)
	rewindAPITestJSON(t, post(`{"step":"busy","count":64,"concurrency":0,"rollbackOnError":false}`, 409), `{"code":409,"message":"step already exists or sandbox is busy"}`)
}

type embeddedForkService struct {
	nodeagent.Service
	rewindAPITestBackend
	source         nodeagent.SandboxIdentity
	spawned        []nodeagent.SandboxIdentity
	destroyed      []nodeagent.SandboxIdentity
	forker         *nodeagent.StepForker
	releases       int
	failBranch     int
	failFirstClean bool
}

func (s *embeddedForkService) LocalStepForker(_ context.Context, i core.Instance) (*nodeagent.StepForker, func(), error) {
	if i.ID != s.source.SandboxID || i.AccessToken != s.source.AccessToken {
		return nil, nil, nodeagent.ErrRewindIdentityMismatch
	}
	if s.err != nil {
		return nil, nil, s.err
	}
	return s.forker, func() { s.releases++ }, nil
}

func (s *embeddedForkService) VerifySandboxState(_ context.Context, id nodeagent.SandboxIdentity) error {
	if !id.Equal(s.source) {
		return nodeagent.ErrRewindIdentityMismatch
	}
	return nil
}

func (s *embeddedForkService) SpawnFromStep(_ context.Context, spec nodeagent.ForkSpawnSpec) (nodeagent.SandboxIdentity, error) {
	if !spec.Source.Equal(s.source) || spec.Step != "build" || spec.Deterministic == nil ||
		spec.Deterministic.Seed != 10+uint64(spec.Branch) || spec.Deterministic.FixedClockUnix != 9223372036 {
		return nodeagent.SandboxIdentity{}, errors.New("wrong fork options")
	}
	if spec.Branch == s.failBranch {
		return nodeagent.SandboxIdentity{}, fmt.Errorf("spawn failed for token %s", spec.AccessToken)
	}
	identity := nodeagent.SandboxIdentity{SandboxID: spec.SandboxID, AccessToken: spec.AccessToken}
	s.spawned = append(s.spawned, identity)
	return identity, nil
}

func (s *embeddedForkService) DestroyFork(_ context.Context, id nodeagent.SandboxIdentity) error {
	if s.failFirstClean && id.Equal(s.spawned[0]) {
		return fmt.Errorf("cleanup failed for source token %s", s.source.AccessToken)
	}
	s.destroyed = append(s.destroyed, id)
	return nil
}

func TestForkStepEmbedded(t *testing.T) {
	app, svc := keyedCreateServer(t)
	id := requireKeyedCreate(t, keyedCreate(t.Context(), app, "/v2/sandboxes", "source", `{}`))
	source, err := svc.Instance(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	post := func(body string, want int) string {
		t.Helper()
		r := httptest.NewRequest("POST", "/v2/sandboxes/"+id+"/checkpoints/step/fork", strings.NewReader(body))
		r.Header.Set("X-API-KEY", "test-key")
		w := &createDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
		app.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" ||
			strings.Contains(w.Body.String(), source.AccessToken) {
			t.Fatalf("fork: status %d, want %d, or unsafe response", w.Code, want)
		}
		return w.Body.String()
	}
	const options = `"step":"build","concurrency":1,"deterministic":{"seed":10,"fixedClockUnix":9223372036}`
	const pair = `{"count":2,` + options
	post(pair+`}`, 503) // A local service without a step forker cannot proxy the request.
	for _, clock := range []string{"-1", "9223372037"} {
		post(strings.Replace(pair+`}`, "9223372036", clock, 1), 400) // Reject before acquiring a forker.
	}
	local := &embeddedForkService{Service: svc, failBranch: 1, source: nodeagent.SandboxIdentity{
		SandboxID: id, AccessToken: source.AccessToken, EnvdPort: core.EnvdPort, TemplateID: source.TemplateID, LeaseDeadline: source.ExpiresAt,
	}}
	steps, err := nodeagent.NewRewindManager(local, nodeagent.RewindConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := steps.CaptureStep(t.Context(), nodeagent.CaptureStepRequest{Identity: local.source, Step: "build"}); err != nil {
		t.Fatal(err)
	}
	local.forker, err = nodeagent.NewStepForker(steps, local, nil)
	if err != nil {
		t.Fatal(err)
	}
	n := app.router.nodes()[0]
	n.service = local
	backend := &sandboxEventBackend{}
	app.eventSink = observability.NewAsyncEventSink(backend, observability.AsyncSinkOptions{})
	t.Cleanup(func() { _ = app.closeEventSink() })

	got := post(pair+`}`, 200)
	if len(local.spawned) != 1 {
		t.Fatal("expected one live branch without rollback")
	}
	normal := local.spawned[0]
	rewindAPITestJSON(t, got, fmt.Sprintf(`{"sourceSandboxID":%q,"step":"build","artifactRef":"build-1","created":1,"failed":1,
		"branches":[{"branch":0,"sandboxID":%q,"accessToken":%q},{"branch":1,"error":"spawn_failed"}]}`, id, normal.SandboxID, normal.AccessToken))

	local.spawned = nil
	rewindAPITestJSON(t, post(pair+`,"rollbackOnError":true}`, 409), `{"code":409,"message":"step fork rolled back"}`)
	if local.releases != 2 || len(local.spawned) != 1 || len(local.destroyed) != 1 || !local.destroyed[0].Equal(local.spawned[0]) {
		t.Fatal("step forker was not released or the live branch was not rolled back")
	}

	local.spawned, local.destroyed = nil, nil
	local.failBranch, local.failFirstClean = 2, true
	got = post(`{"count":3,`+options+`,"rollbackOnError":true}`, 500)
	if local.releases != 3 || len(local.spawned) != 2 || len(local.destroyed) != 1 || !local.destroyed[0].Equal(local.spawned[1]) {
		t.Fatal("partial rollback did not release the forker and destroy the other branch")
	}
	survivor := local.spawned[0]
	rewindAPITestJSON(t, got, fmt.Sprintf(`{"sourceSandboxID":%q,"step":"build","artifactRef":"build-1","created":1,"failed":1,
		"branches":[{"branch":0,"sandboxID":%q,"accessToken":%q,"error":"rollback_failed"},{"branch":1,"rolledBack":true},{"branch":2,"error":"spawn_failed"}]}`, id, survivor.SandboxID, survivor.AccessToken))

	app.router.mu.Lock()
	n.draining = true
	app.router.updateEligible(n)
	app.router.mu.Unlock()
	rewindAPITestJSON(t, post(pair+`}`, 503), `{"code":503,"message":"no accepting execution node"}`)
	if local.releases != 3 {
		t.Fatal("draining node processed step fork")
	}
	app.router.mu.Lock()
	n.draining = false
	app.router.updateEligible(n)
	app.router.mu.Unlock()

	local.err = fmt.Errorf("provider: %w", nodeagent.ErrInvalidForkCount)
	rewindAPITestJSON(t, post(pair+`}`, 400), `{"code":400,"message":"invalid step fork count"}`)
	checkStepForkEvents(t, app, backend, source, normal.SandboxID, survivor.SandboxID)
}

func checkStepForkEvents(t *testing.T, app *Server, backend *sandboxEventBackend, source core.Instance, survivors ...string) {
	t.Helper()
	if err := app.closeEventSink(); err != nil {
		t.Fatal(err)
	}
	if len(backend.events) != len(survivors) {
		t.Fatalf("step fork recorded %d events for %d surviving branches", len(backend.events), len(survivors))
	}
	for i, id := range survivors {
		want := observability.RuntimeEvent{
			Type: observability.EventSandboxCreated, SandboxID: id, NodeID: source.Owner.NodeID, TemplateID: source.TemplateID,
			Resources: observability.ResourceCounters{VCPUs: 1, MemoryMB: 512, DiskMB: 1024},
		}
		event := backend.events[i]
		want.EventID, want.Time = event.EventID, event.Time
		if event.EventID == "" || event.Time.IsZero() || !reflect.DeepEqual(event, want) {
			t.Fatalf("step fork event %d did not identify only surviving branch %q and its owner and template", i, id)
		}
	}
}

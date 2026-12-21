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
func serveTestStepFork(t *testing.T, w http.ResponseWriter, id string, data []byte) {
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
	for _, body := range []string{
		`{"count":1}`, `{"step":".bad","count":1}`, `{"step":"build","count":0}`, `{"step":"build","count":65}`,
		`{"step":"build","count":1,"unknown":true}`, `{"step":"build","count":1,"deterministic":{"other":1}}`,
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
	source, spawned, destroyed nodeagent.SandboxIdentity
	forker                     *nodeagent.StepForker
	releases                   int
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
		spec.Deterministic.Seed != 10+uint64(spec.Branch) || spec.Deterministic.FixedClockUnix != 42 {
		return nodeagent.SandboxIdentity{}, errors.New("wrong fork options")
	}
	if spec.Branch == 1 {
		return nodeagent.SandboxIdentity{}, errors.New("capacity")
	}
	s.spawned = nodeagent.SandboxIdentity{SandboxID: spec.SandboxID, AccessToken: spec.AccessToken}
	return s.spawned, nil
}

func (s *embeddedForkService) DestroyFork(_ context.Context, id nodeagent.SandboxIdentity) error {
	s.destroyed = id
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
		if w.Code != want || strings.Contains(w.Body.String(), source.AccessToken) {
			t.Fatalf("fork: status %d, want %d, or source token exposed", w.Code, want)
		}
		return w.Body.String()
	}
	const options = `{"step":"build","count":2,"concurrency":1,"deterministic":{"seed":10,"fixedClockUnix":42}`
	post(options+`}`, 503) // A local service without a step forker cannot proxy the request.
	local := &embeddedForkService{Service: svc, source: nodeagent.SandboxIdentity{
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
	app.router.nodes()[0].service = local
	got := post(options+`}`, 200)
	rewindAPITestJSON(t, got, fmt.Sprintf(`{"sourceSandboxID":%q,"step":"build","artifactRef":"build-1","created":1,"failed":1,
		"branches":[{"branch":0,"sandboxID":%q,"accessToken":%q},{"branch":1,"error":"capacity"}]}`, id, local.spawned.SandboxID, local.spawned.AccessToken))
	rewindAPITestJSON(t, post(options+`,"rollbackOnError":true}`, 409), `{"code":409,"message":"step fork rolled back"}`)
	if local.releases != 2 || !local.destroyed.Equal(local.spawned) {
		t.Fatal("step forker was not released or the live branch was not rolled back")
	}
	local.err = fmt.Errorf("provider: %w", nodeagent.ErrInvalidForkCount)
	rewindAPITestJSON(t, post(options+`}`, 400), `{"code":400,"message":"invalid step fork count"}`)
}

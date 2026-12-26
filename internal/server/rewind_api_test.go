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
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/nodeagent"
)

const (
	rewindAPICreatePath  = "/v2/sandboxes/box/checkpoints/step"
	rewindAPIListPath    = "/v2/sandboxes/box/checkpoints/steps"
	rewindAPIRestorePath = "/v2/sandboxes/box/rewind"
)

func rewindAPITestIdentity() nodeagent.SandboxIdentity {
	return nodeagent.SandboxIdentity{
		SandboxID: "box", AccessToken: "private-access-token", EnvdPort: 49983,
		TemplateID: "base", LeaseDeadline: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
}

type rewindAPITestAuthorizer struct {
	id  nodeagent.SandboxIdentity
	err error
	got string
}

func (a *rewindAPITestAuthorizer) AuthorizeSandbox(_ *http.Request, sandboxID string) (nodeagent.SandboxIdentity, error) {
	a.got = sandboxID
	return a.id, a.err
}

type rewindAPITestService struct {
	step    nodeagent.StepCheckpoint
	result  nodeagent.RewindResult
	err     error
	capture nodeagent.CaptureStepRequest
	listID  string
	rewind  nodeagent.RewindRequest
	calls   int
}

func (s *rewindAPITestService) CaptureStep(_ context.Context, req nodeagent.CaptureStepRequest) (nodeagent.StepCheckpoint, error) {
	s.calls++
	s.capture = req
	return s.step, s.err
}

func (s *rewindAPITestService) ListStepsWithGeneration(id string) ([]nodeagent.StepCheckpoint, uint64, error) {
	s.calls++
	s.listID = id
	return []nodeagent.StepCheckpoint{s.step}, 4, s.err
}

func (s *rewindAPITestService) Rewind(_ context.Context, req nodeagent.RewindRequest) (nodeagent.RewindResult, error) {
	s.calls++
	s.rewind = req
	return s.result, s.err
}

func rewindAPITestMux(svc RewindService, auth RewindAuthorizer, opts ...RewindAPIOption) *http.ServeMux {
	mux := http.NewServeMux()
	NewRewindAPI(svc, auth, opts...).Register(mux)
	return mux
}

func rewindAPITestRequest(t *testing.T, mux http.Handler, method, path, body, contentType string, want int) string {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	text := w.Body.String()
	if w.Code != want {
		t.Fatalf("%s %s: got %d, want %d: %s", method, path, w.Code, want, text)
	}
	if strings.Contains(text, "private") || strings.Contains(strings.ToLower(text), "accesstoken") {
		t.Fatal("response exposed private data")
	}
	if want != http.StatusMethodNotAllowed {
		if w.Header().Get("Content-Type") != "application/json" || !json.Valid(w.Body.Bytes()) {
			t.Fatalf("expected JSON response, got %s", text)
		}
		if want >= 400 {
			var rejection struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &rejection); err != nil || rejection.Code != want || rejection.Message == "" {
				t.Fatalf("invalid rejection: %s", text)
			}
			if want == 503 && rejection.Message != "rewind unavailable" {
				t.Fatalf("non-generic failure: %s", text)
			}
		}
	}
	return text
}

func rewindAPITestJSON(t *testing.T, got, want string) {
	t.Helper()
	var actual, expected any
	if err := json.Unmarshal([]byte(got), &actual); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(want), &expected); err != nil {
		t.Fatal(err)
	}
	if problem, ok := expected.(map[string]any); ok && problem["code"] != nil && problem["message"] != nil {
		reply, ok := actual.(map[string]any)
		if !ok {
			t.Fatalf("expected an error response, got %s", got)
		}
		code, _ := reply["error_code"].(string)
		hint, _ := reply["hint"].(string)
		if code == "" || hint == "" {
			t.Fatalf("missing error code or hint: %s", got)
		}
		if strings.Contains(problem["message"].(string), "writable volumes") && (code != "writable_volumes_attached" || !strings.Contains(hint, "volume detach")) {
			t.Fatalf("missing writable volume remediation: %s", got)
		}
		delete(reply, "error_code")
		delete(reply, "hint")
	}
	if !reflect.DeepEqual(actual, expected) {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestRewindAPISuccess(t *testing.T) {
	id := rewindAPITestIdentity()
	auth := &rewindAPITestAuthorizer{id: id}
	now := id.LeaseDeadline.Add(-time.Hour)
	svc := &rewindAPITestService{
		step: nodeagent.StepCheckpoint{
			SandboxID: "box", Name: "build.1", Active: true, CreatedAt: now, Sequence: 9,
			Artifact:     nodeagent.StepArtifact{Ref: "state-9", Digest: "private-digest", Meta: map[string]string{"token": id.AccessToken}},
			EvictedSteps: []string{"old"},
		},
		result: nodeagent.RewindResult{
			Identity: id, Step: "build.1", IdentityPreserved: true, RestoredAt: now,
			PreviousGeneration: 4, Generation: 5,
		},
	}
	mux := rewindAPITestMux(svc, auth)
	got := rewindAPITestRequest(t, mux, "POST", rewindAPICreatePath, `{"step":"build.1","overwrite":true}`, "application/json; charset=utf-8", 201)
	rewindAPITestJSON(t, got, `{"name":"build.1","sandboxID":"box","active":true,"createdAt":"2026-01-02T02:04:05Z","sequence":9,"artifactRef":"state-9","evictedSteps":["old"]}`)
	if auth.got != "box" || svc.capture != (nodeagent.CaptureStepRequest{Identity: id, Step: "build.1", Overwrite: true}) {
		t.Fatal("capture did not receive the authorized identity, step and overwrite flag")
	}
	svc.step.EvictedSteps = nil
	got = rewindAPITestRequest(t, mux, "GET", rewindAPIListPath, "", "", 200)
	rewindAPITestJSON(t, got, `{"sandboxID":"box","generation":4,"steps":[{"name":"build.1","sandboxID":"box","active":true,"createdAt":"2026-01-02T02:04:05Z","sequence":9,"artifactRef":"state-9"}]}`)
	if svc.listID != "box" {
		t.Fatalf("listed sandbox %q", svc.listID)
	}
	got = rewindAPITestRequest(t, mux, "POST", rewindAPIRestorePath, `{"step":"build.1"}`, "application/json", 200)
	rewindAPITestJSON(t, got, `{"sandboxID":"box","step":"build.1","generation":5,"previousGeneration":4,"restoredAt":"2026-01-02T02:04:05Z","identityPreserved":true,"envdPort":49983,"templateID":"base","leaseDeadline":"2026-01-02T03:04:05Z"}`)
	if svc.rewind != (nodeagent.RewindRequest{Identity: id, Step: "build.1"}) {
		t.Fatal("restore did not receive the authorized identity and step")
	}
}

func TestRewindAPIValidation(t *testing.T) {
	svc := &rewindAPITestService{}
	auth := &rewindAPITestAuthorizer{id: rewindAPITestIdentity()}
	mux := rewindAPITestMux(svc, auth)
	valid := `{"step":"one"}`
	atLimit := valid + strings.Repeat(" ", (16<<10)-len(valid))
	for _, tc := range []struct{ name, path, body string }{
		{"empty", rewindAPICreatePath, ""},
		{"bad JSON", rewindAPIRestorePath, `{"step":`},
		{"null", rewindAPICreatePath, `null`},
		{"unknown field", rewindAPICreatePath, `{"step":"one","identity":{}}`},
		{"injected token", rewindAPIRestorePath, `{"step":"one","accessToken":"fake"}`},
		{"overwrite on restore", rewindAPIRestorePath, `{"step":"one","overwrite":true}`},
		{"wrong type", rewindAPICreatePath, `{"step":"one","overwrite":"yes"}`},
		{"trailing object", rewindAPICreatePath, valid + `{}`},
		{"trailing garbage", rewindAPIRestorePath, valid + `garbage`},
		{"missing step", rewindAPICreatePath, `{}`},
		{"invalid name", rewindAPIRestorePath, `{"step":".bad"}`},
		{"long name", rewindAPICreatePath, `{"step":"` + strings.Repeat("x", 65) + `"}`},
		{"oversize", rewindAPICreatePath, atLimit + " "},
		{"oversize rewind", rewindAPIRestorePath, strings.Repeat(" ", 16<<10) + valid},
		{"escaped slash", "/v2/sandboxes/box%2Fother/rewind", valid},
		{"whitespace", "/v2/sandboxes/box%20/checkpoints/step", valid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rewindAPITestRequest(t, mux, "POST", tc.path, tc.body, "application/json", 400)
		})
	}
	rewindAPITestRequest(t, mux, "GET", "/v2/sandboxes/b%00x/checkpoints/steps", "", "", 400)
	rewindAPITestRequest(t, mux, "GET", rewindAPICreatePath, "", "", 405)
	rewindAPITestRequest(t, mux, "POST", rewindAPIListPath, valid, "application/json", 405)
	rewindAPITestRequest(t, mux, "DELETE", rewindAPIRestorePath, "", "", 405)
	if svc.calls != 0 {
		t.Fatalf("dispatched %d invalid requests", svc.calls)
	}
	rewindAPITestRequest(t, mux, "POST", rewindAPICreatePath, atLimit, "application/json", 201)
}

func TestRewindAPIContentType(t *testing.T) {
	svc := &rewindAPITestService{}
	auth := &rewindAPITestAuthorizer{id: rewindAPITestIdentity()}
	mux := rewindAPITestMux(svc, auth)
	body := `{"step":"one"}`
	rewindAPITestRequest(t, mux, "POST", rewindAPICreatePath, body, "", 400)
	rewindAPITestRequest(t, mux, "POST", rewindAPICreatePath, body, "text/plain", 400)
	mux = rewindAPITestMux(svc, auth, WithRewindOptionalContentType())
	rewindAPITestRequest(t, mux, "POST", rewindAPICreatePath, body, "", 201)
	rewindAPITestRequest(t, mux, "POST", rewindAPICreatePath, body, "text/plain", 400)
}

func TestRewindAPIAuthorization(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"unauthorized", fmt.Errorf("private: %w", ErrRewindUnauthorized), 401},
		{"not owned or missing", fmt.Errorf("private: %w", ErrRewindSandboxNotFound), 404},
		{"authorization outage", errors.New("private lookup failure"), 503},
		{"other sandbox", nil, 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &rewindAPITestService{}
			auth := &rewindAPITestAuthorizer{id: rewindAPITestIdentity(), err: tc.err}
			auth.id.SandboxID = "other"
			mux := rewindAPITestMux(svc, auth)
			rewindAPITestRequest(t, mux, "GET", rewindAPIListPath, "", "", tc.want)
			for _, path := range []string{rewindAPICreatePath, rewindAPIRestorePath} {
				rewindAPITestRequest(t, mux, "POST", path, `{"step":"one"}`, "application/json", tc.want)
			}
			if auth.got != "box" || svc.calls != 0 {
				t.Fatalf("authorization for %q allowed %d calls", auth.got, svc.calls)
			}
		})
	}
}

func TestRewindAPIErrors(t *testing.T) {
	auth := &rewindAPITestAuthorizer{id: rewindAPITestIdentity()}
	for _, tc := range []struct {
		path string
		err  error
		want int
	}{
		{rewindAPICreatePath, nodeagent.ErrInvalidStepName, 400},
		{rewindAPIListPath, nodeagent.ErrInvalidSandboxID, 400},
		{rewindAPIListPath, nodeagent.ErrSandboxNotFound, 404},
		{rewindAPIRestorePath, nodeagent.ErrStepNotFound, 404},
		{rewindAPICreatePath, nodeagent.ErrStepExists, 409},
		{rewindAPIRestorePath, nodeagent.ErrRewindInProgress, 409},
		{rewindAPIRestorePath, nodeagent.ErrRewindIdentityMismatch, 503},
		{rewindAPIListPath, nodeagent.ErrRewindBackendUnavailable, 503},
		{rewindAPICreatePath, errors.New("snapshot storage failed"), 503},
		{rewindAPIRestorePath, errors.New("restore failed"), 503},
	} {
		t.Run(tc.err.Error(), func(t *testing.T) {
			svc := &rewindAPITestService{err: fmt.Errorf("private backend context: %w", tc.err)}
			mux := rewindAPITestMux(svc, auth)
			if tc.path == rewindAPIListPath {
				rewindAPITestRequest(t, mux, "GET", tc.path, "", "", tc.want)
			} else {
				rewindAPITestRequest(t, mux, "POST", tc.path, `{"step":"one"}`, "application/json", tc.want)
			}
		})
	}
	// A successful-looking service response cannot bypass the identity check.
	svc := &rewindAPITestService{result: nodeagent.RewindResult{Identity: auth.id, IdentityPreserved: true}}
	svc.result.Identity.AccessToken = "changed"
	rewindAPITestRequest(t, rewindAPITestMux(svc, auth), "POST", rewindAPIRestorePath, `{"step":"one"}`, "application/json", 503)
}

type rewindAPITestBackend struct {
	captures int
	deleted  []string
	restored string
	err      error
}

func (b *rewindAPITestBackend) CaptureStep(_ context.Context, id nodeagent.SandboxIdentity, step string) (nodeagent.StepArtifact, error) {
	if b.err != nil {
		return nodeagent.StepArtifact{}, b.err
	}
	b.captures++
	return nodeagent.StepArtifact{Ref: fmt.Sprintf("%s-%d", step, b.captures), Meta: map[string]string{"key": id.AccessToken}}, nil
}

func (b *rewindAPITestBackend) RestoreInPlace(_ context.Context, id nodeagent.SandboxIdentity, a nodeagent.StepArtifact) (nodeagent.SandboxIdentity, error) {
	if b.err != nil {
		return nodeagent.SandboxIdentity{}, b.err
	}
	if a.Meta["key"] != id.AccessToken {
		return nodeagent.SandboxIdentity{}, errors.New("wrong artifact owner")
	}
	b.restored = a.Ref
	return id, nil
}

func (b *rewindAPITestBackend) DeleteStep(_ context.Context, _ string, a nodeagent.StepArtifact) error {
	b.deleted = append(b.deleted, a.Ref)
	return nil
}

func (b *rewindAPITestBackend) VerifySandboxState(_ context.Context, id nodeagent.SandboxIdentity) error {
	if !id.Equal(rewindAPITestIdentity()) {
		return errors.New("wrong sandbox identity")
	}
	return nil
}

func TestRewindAPIWritableVolumes(t *testing.T) {
	b := &rewindAPITestBackend{}
	manager, err := nodeagent.NewRewindManager(b, nodeagent.RewindConfig{})
	if err != nil {
		t.Fatal(err)
	}
	mux := rewindAPITestMux(manager, &rewindAPITestAuthorizer{id: rewindAPITestIdentity()})
	rewindAPITestRequest(t, mux, "POST", rewindAPICreatePath, `{"step":"one"}`, "application/json", 201)
	b.err = nodeagent.ErrRewindVolumesAttached
	const want = `{"code":409,"message":"step checkpoints and rewind are not supported while writable volumes are attached"}`
	got := rewindAPITestRequest(t, mux, "POST", rewindAPICreatePath, `{"step":"two"}`, "application/json", 409)
	rewindAPITestJSON(t, got, want)
	got = rewindAPITestRequest(t, mux, "POST", rewindAPIRestorePath, `{"step":"one"}`, "application/json", 409)
	rewindAPITestJSON(t, got, want)
}

func TestRewindAPIVolumeMismatch(t *testing.T) {
	b := &rewindAPITestBackend{}
	manager, err := nodeagent.NewRewindManager(b, nodeagent.RewindConfig{})
	if err != nil {
		t.Fatal(err)
	}
	mux := rewindAPITestMux(manager, &rewindAPITestAuthorizer{id: rewindAPITestIdentity()})
	rewindAPITestRequest(t, mux, "POST", rewindAPICreatePath, `{"step":"one"}`, "application/json", 201)
	b.err = errors.Join(nodeagent.ErrRewindVolumeMismatch, errors.New("private stage identity"))
	got := rewindAPITestRequest(t, mux, "POST", rewindAPIRestorePath, `{"step":"one"}`, "application/json", 409)
	rewindAPITestJSON(t, got, `{"code":409,"message":"step volume identity does not match or cannot be verified"}`)
	if !strings.Contains(got, `"error_code":"rewind_volume_mismatch"`) {
		t.Fatalf("loss of stable or safe volume identity error: %s", got)
	}
}

func TestRewindAPIManager(t *testing.T) {
	b := &rewindAPITestBackend{}
	cfg := nodeagent.RewindConfig{MaxStepsPerSandbox: 2, Clock: func() time.Time { return time.Unix(0, 0).UTC() }}
	manager, err := nodeagent.NewRewindManager(b, cfg)
	if err != nil {
		t.Fatal(err)
	}
	mux := rewindAPITestMux(manager, &rewindAPITestAuthorizer{id: rewindAPITestIdentity()})
	for _, body := range []string{`{"step":"one"}`, `{"step":"two"}`, `{"step":"two","overwrite":true}`} {
		rewindAPITestRequest(t, mux, "POST", rewindAPICreatePath, body, "application/json", 201)
	}
	got := rewindAPITestRequest(t, mux, "POST", rewindAPIRestorePath, `{"step":"one"}`, "application/json", 200)
	rewindAPITestJSON(t, got, `{"sandboxID":"box","step":"one","generation":1,"previousGeneration":0,"restoredAt":"1970-01-01T00:00:00Z","identityPreserved":true,"envdPort":49983,"templateID":"base","leaseDeadline":"2026-01-02T03:04:05Z"}`)
	if b.restored != "one-1" || !slices.Equal(b.deleted, []string{"two-2"}) {
		t.Fatalf("restored %q, deleted %v", b.restored, b.deleted)
	}
	got = rewindAPITestRequest(t, mux, "GET", rewindAPIListPath, "", "", 200)
	rewindAPITestJSON(t, got, `{"sandboxID":"box","generation":1,"steps":[
		{"sandboxID":"box","name":"one","createdAt":"1970-01-01T00:00:00Z","sequence":1,"active":true,"artifactRef":"one-1"},
		{"sandboxID":"box","name":"two","createdAt":"1970-01-01T00:00:00Z","sequence":3,"active":false,"artifactRef":"two-3"}
	]}`)
}

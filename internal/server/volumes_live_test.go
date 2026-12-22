package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/volumes"
)

const liveVolumeAPIKey = "live-volume-api-key"

type liveVolumeHTTPNode struct {
	nodeagent.Service
	sandbox string
	byID    map[string]nodeagent.SandboxVolumeAttachment
	err     error
	calls   int
}

func (n *liveVolumeHTTPNode) check(id string) error {
	n.calls++
	if id != n.sandbox {
		return nodeagent.ErrNotFound
	}
	return n.err
}

func (n *liveVolumeHTTPNode) AttachSandboxVolume(_ context.Context, req nodeagent.LiveVolumeAttachRequest) (nodeagent.SandboxVolumeAttachment, error) {
	if err := n.check(req.SandboxID); err != nil {
		return nodeagent.SandboxVolumeAttachment{}, err
	}
	if _, exists := n.byID[req.VolumeID]; exists {
		return nodeagent.SandboxVolumeAttachment{}, nodeagent.ErrConflict
	}
	attachment := nodeagent.SandboxVolumeAttachment{VolumeID: req.VolumeID, MountPath: req.MountPath, ReadOnly: req.ReadOnly, Slot: len(n.byID)}
	n.byID[req.VolumeID] = attachment
	return attachment, nil
}

func (n *liveVolumeHTTPNode) DetachSandboxVolume(_ context.Context, req nodeagent.LiveVolumeDetachRequest) error {
	if err := n.check(req.SandboxID); err != nil {
		return err
	}
	if _, exists := n.byID[req.VolumeID]; !exists {
		return volumes.ErrAttachmentNotFound
	}
	delete(n.byID, req.VolumeID)
	return nil
}

func (n *liveVolumeHTTPNode) ListSandboxVolumes(_ context.Context, id string) ([]nodeagent.SandboxVolumeAttachment, error) {
	if err := n.check(id); err != nil {
		return nil, err
	}
	var attachments []nodeagent.SandboxVolumeAttachment
	for _, attachment := range n.byID {
		attachments = append(attachments, attachment)
	}
	return attachments, nil
}

func liveVolumeHTTPFixture(t *testing.T, enabled bool) (http.Handler, *liveVolumeHTTPNode, string, string, string) {
	t.Helper()
	router := newExecutionRouter(time.Minute)
	pathFor := func(nodeID string, service nodeagent.Service) string {
		t.Helper()
		tag := core.ExecutionRouteTag(nodeID, "incarnation", "cluster")
		node := &executionNode{
			config:  core.NodeConfig{ID: nodeID},
			info:    nodeagent.NodeInfo{RouteTag: tag, Owner: core.ExecutionOwner{NodeID: nodeID, Incarnation: "incarnation"}},
			service: service,
		}
		if err := router.install(node); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(node.revokeRoute)
		id, err := core.ExecutionIDForOperation(tag, false, "create")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	live := &liveVolumeHTTPNode{byID: make(map[string]nodeagent.SandboxVolumeAttachment)}
	live.sandbox = pathFor("live", live)
	legacy := pathFor("legacy", struct{ nodeagent.Service }{})
	unknown, err := core.ExecutionIDForOperation(core.ExecutionRouteTag("unknown", "incarnation", "cluster"), false, "create")
	if err != nil {
		t.Fatal(err)
	}
	app := &Server{sandboxGateway: &sandboxGateway{
		cfg:        Config{ManagementBodyTimeoutSeconds: 2},
		router:     router,
		apiKeyHash: sha256.Sum256([]byte(liveVolumeAPIKey)),
	}}
	if enabled {
		app.volumes = &volumeAPI{}
	}
	return app.routes(), live, live.sandbox, legacy, unknown
}

func callLiveVolumeHTTP(t *testing.T, handler http.Handler, method, sandboxID, suffix, body, key string, want int) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, "/v2/sandboxes/"+sandboxID+"/volumes"+suffix, strings.NewReader(body))
	if key != "" {
		r.Header.Set("X-API-KEY", key)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(day2Recorder{w}, r)
	if w.Code != want {
		t.Fatalf("%s %s: status %d, want %d: %s", method, r.URL.Path, w.Code, want, w.Body)
	}
	return w
}

func TestSandboxLiveVolumesHTTP(t *testing.T) {
	handler, _, sandboxID, _, _ := liveVolumeHTTPFixture(t, true)
	check := func(method, suffix, body string, status int, wantJSON string) {
		t.Helper()
		w := callLiveVolumeHTTP(t, handler, method, sandboxID, suffix, body, liveVolumeAPIKey, status)
		var got, want any
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(wantJSON), &want); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s %s: got %s want %s", method, suffix, w.Body, wantJSON)
		}
	}
	const readOnly = `{"volumeID":"work","mountPath":"/mnt/work","readOnly":true,"slot":0}`
	check("GET", "", "", 200, `{"volumes":[]}`)
	check("POST", "/attach", `{"volumeID":"work","mountPath":"/mnt/work","readOnly":true}`, 201, readOnly)
	check("GET", "", "", 200, `{"volumes":[`+readOnly+`]}`)
	callLiveVolumeHTTP(t, handler, "POST", sandboxID, "/attach", `{"volumeID":"work"}`, liveVolumeAPIKey, 409)
	check("POST", "/detach", `{"volumeID":"work"}`, 200, `{"detached":true}`)
	callLiveVolumeHTTP(t, handler, "POST", sandboxID, "/detach", `{"volumeID":"work"}`, liveVolumeAPIKey, 404)
	check("GET", "", "", 200, `{"volumes":[]}`)
	check("POST", "/attach", `{"volumeID":"work"}`, 201, `{"volumeID":"work","mountPath":"/workspace","readOnly":false,"slot":0}`)
}

func TestSandboxLiveVolumeHTTPRefusals(t *testing.T) {
	handler, live, sandboxID, legacy, unknown := liveVolumeHTTPFixture(t, true)
	disabled, _, _, _, _ := liveVolumeHTTPFixture(t, false)
	for _, route := range []struct{ method, suffix, body string }{
		{"POST", "/attach", `{"volumeID":"work"}`},
		{"POST", "/detach", `{"volumeID":"work"}`},
		{"GET", "", ""},
	} {
		w := callLiveVolumeHTTP(t, disabled, route.method, sandboxID, route.suffix, route.body, liveVolumeAPIKey, http.StatusNotImplemented)
		if !strings.Contains(w.Body.String(), "persistent workspace volumes are disabled") {
			t.Fatalf("missing disabled-feature explanation: %s", w.Body)
		}
		callLiveVolumeHTTP(t, disabled, route.method, sandboxID, route.suffix, route.body, "", http.StatusUnauthorized)
		callLiveVolumeHTTP(t, handler, route.method, sandboxID, route.suffix, route.body, "", 401)
		callLiveVolumeHTTP(t, handler, route.method, sandboxID, route.suffix, route.body, "wrong-key", 401)
		callLiveVolumeHTTP(t, handler, route.method, legacy, route.suffix, route.body, liveVolumeAPIKey, 501)
		callLiveVolumeHTTP(t, handler, route.method, unknown, route.suffix, route.body, liveVolumeAPIKey, 404)
	}
	for _, tc := range []struct{ suffix, body string }{
		{"/attach", `{"volumeID":"work","sandboxId":"elsewhere"}`},
		{"/attach", `{"volumeID":"work","mountPath":"/dataset"}`},
		{"/attach", `{"volumeID":"work","readOnly":"false"}`},
		{"/attach", `{"volumeID":"work","readOnly":null}`},
		{"/attach", `{"volumeID":"work","readOnly":true,"readOnly":false}`},
		{"/detach", `{"volumeID":"work","volumeId":"other"}`},
		{"/attach", `{"volumeID":"work"}{}`},
		{"/attach", `null`},
		{"/attach", `{"volumeID":null}`},
		{"/detach", `{"volumeID":"work","mountPath":"/mnt"}`},
		{"/detach", `{"volumeID":"../work"}`},
		{"/detach", `{}`},
	} {
		callLiveVolumeHTTP(t, handler, "POST", sandboxID, tc.suffix, tc.body, liveVolumeAPIKey, 400)
	}
	if live.calls != 0 {
		t.Fatalf("invalid or unauthorized requests reached the live owner (%d calls)", live.calls)
	}
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"suspended", nodeagent.ErrConflict, 409},
		{"busy", volumes.ErrVolumeBusy, 409},
		{"in-use", volumes.ErrVolumeInUse, 409},
		{"sandbox-missing", nodeagent.ErrNotFound, 404},
		{"volume-missing", volumes.ErrNotFound, 404},
		{"unsupported", nodeagent.ErrLiveVolumesUnsupported, 501},
		{"unavailable", errors.New("worker disconnected"), 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			live.err = fmt.Errorf("private backend state: %w", tc.err)
			w := callLiveVolumeHTTP(t, handler, "POST", sandboxID, "/attach", `{"volumeID":"work"}`, liveVolumeAPIKey, tc.want)
			if strings.Contains(w.Body.String(), "private backend state") || strings.Contains(w.Body.String(), tc.err.Error()) && tc.want == 503 {
				t.Fatalf("error exposed node details: %s", w.Body)
			}
			if tc.want == 503 && w.Header().Get("Retry-After") == "" {
				t.Fatal("missing retry hint on unavailable response")
			}
		})
	}
}

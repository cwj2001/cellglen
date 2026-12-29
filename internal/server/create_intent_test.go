package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/cwj2001/cellglen/internal/worker"
)

func intentFixtureBody(t *testing.T, f *controllerHTTPFixture, key string) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"version": 1, "clusterId": f.app.cfg.ClusterID,
		"owner": map[string]any{"nodeId": f.heartbeats[0].ID, "incarnation": f.heartbeats[0].Incarnation, "generation": 1},
		"key":   key,
		"spec":  map[string]any{"templateID": "test", "storageBindingID": "dataset-a", "timeout": 300, "envVars": map[string]string{"PRIVATE": "retained"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func requireIntentNoSandbox(t *testing.T, result map[string]any) {
	t.Helper()
	for _, field := range []string{"sandbox", "expiresAt", "envdAccessToken", "envVars", "key", "owner"} {
		if _, exists := result[field]; exists {
			t.Fatalf("non-ready envelope exposed %s", field)
		}
	}
}

func TestCreateIntentHTTPCurrentReadyAndRetiredKey(t *testing.T) {
	f := newControllerHTTPFixture(t)
	body := intentFixtureBody(t, f, "lifecycle")
	created := f.request(f.public, "POST", "/v1/create-intents", body, nil, http.StatusCreated)
	if created["version"] != float64(1) || created["acceptance"] != "accepted" || created["state"] != "ready" {
		t.Fatalf("create did not return current Ready: %+v", created)
	}
	id := created["sandboxID"].(string)
	sandbox := created["sandbox"].(map[string]any)
	if sandbox["sandboxID"] != id || sandbox["envdAccessToken"] == "" || created["expiresAt"] == "" {
		t.Fatal("Ready lost accepted identity, token or deadline")
	}
	path := "/v1/create-intents/" + created["descriptor"].(string)
	lookup := f.request(f.public, "GET", path, "", nil, http.StatusOK)
	replay := f.request(f.public, "POST", "/v1/create-intents", body, nil, http.StatusCreated)
	for _, result := range []map[string]any{lookup, replay} {
		if result["descriptor"] != created["descriptor"] || result["expiresAt"] != created["expiresAt"] || result["sandbox"].(map[string]any)["envdAccessToken"] != sandbox["envdAccessToken"] {
			t.Fatal("reentry changed identity, token or lifetime")
		}
	}
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, http.StatusNoContent)
	for _, result := range []map[string]any{
		f.request(f.public, "GET", path, "", nil, http.StatusGone),
		f.request(f.public, "POST", "/v1/create-intents", body, nil, http.StatusGone),
	} {
		if result["acceptance"] != "accepted" || result["state"] != "gone" {
			t.Fatal("removed execution lost accepted-key retirement")
		}
		requireIntentNoSandbox(t, result)
	}
}

func intentHTTP(t *testing.T, f *controllerHTTPFixture, method, path, body string) (int, map[string]any) {
	t.Helper()
	request, err := http.NewRequest(method, f.server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-API-KEY", f.key)
	response, err := f.public.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("create intent response is cacheable")
	}
	var result map[string]any
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, result
}

func intentSavedLocator(t *testing.T, body string) createIntentLocator {
	t.Helper()
	request, err := decodeCreateIntent(json.RawMessage(body))
	if err != nil {
		t.Fatal(err)
	}
	return newCreateIntentLocator(request)
}

func TestCreateIntentStateless(t *testing.T) {
	const prefix = `{"version":1,"clusterId":"test","owner":{"nodeId":"node","incarnation":"inc","generation":1},"key":"job","spec":{"templateID":"base","timeout":30,`
	for _, storage := range []string{`"storageMode":"none"`, `"storageMode":"none","storageBindingID":""`} {
		req, err := decodeCreateIntent([]byte(prefix + storage + `}}`))
		if err != nil || req.Spec.StorageMode != "none" || req.Spec.StorageBindingID != "" {
			t.Fatalf("stateless intent %s: mode=%q binding=%q err=%v", storage, req.Spec.StorageMode, req.Spec.StorageBindingID, err)
		}
	}
	for _, storage := range []string{
		`"storageMode":null`, `"storageMode":"other"`, `"storageBindingID":""`,
		`"storageMode":"none","storageBindingID":null`, `"storageMode":"none","storageBindingID":"dataset-a"`,
		`"storageMode":"none","volumes":[{"volumeID":"work","mountPath":"/mnt/work"}]`,
	} {
		if _, err := decodeCreateIntent([]byte(prefix + storage + `}}`)); err == nil {
			t.Errorf("accepted invalid storage: %s", storage)
		}
	}
}

func TestCreateIntentHTTPStatelessReplay(t *testing.T) {
	f := newControllerHTTPFixture(t)
	bound := intentFixtureBody(t, f, "stateless")
	body := strings.Replace(bound, `"storageBindingID":"dataset-a"`, `"storageMode":"none"`, 1)
	created := f.request(f.public, "POST", "/v1/create-intents", body, nil, 201)
	i, err := f.app.owned(t.Context(), created["sandboxID"].(string))
	if err != nil || i.StorageMode != "none" || i.StorageBindingID != "" {
		t.Fatalf("stateless intent inherited a binding or failed lookup: %v", err)
	}
	replay := strings.Replace(body, `"storageMode":"none"`, `"storageMode":"none","storageBindingID":""`, 1)
	if got := f.request(f.public, "POST", "/v1/create-intents", replay, nil, 201); got["sandboxID"] != i.ID {
		t.Fatal("empty binding changed the stateless intent")
	}
	f.request(f.public, "POST", "/v1/create-intents", bound, nil, 409)
}

func TestCreateIntentHTTPStrictShapeAndTrustedOwner(t *testing.T) {
	f := newControllerHTTPFixture(t)
	body := intentFixtureBody(t, f, "strict")
	f.request(f.public, "POST", "/v1/create-intents", body, map[string]string{"X-API-KEY": "wrong"}, 401)
	for _, invalid := range []string{
		`null`, `[]`, `{}`, body + `{}`,
		strings.Replace(body, `"version":1`, `"version":null`, 1),
		strings.Replace(body, `"version":1`, `"version":2`, 1),
		strings.Replace(body, `"version":1`, `"Version":1`, 1),
		strings.Replace(body, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(body, `"key":"strict"`, `"key":"contains secret space"`, 1),
		strings.Replace(body, `"key":"strict"`, `"key":"`+strings.Repeat("a", 129)+`"`, 1),
		strings.Replace(body, `"key":"strict"`, `"key":"非ASCII"`, 1),
		strings.Replace(body, `"spec":{`, `"extra":true,"spec":{`, 1),
		strings.Replace(body, `"spec":{`, `"spec":{"storageMode":"none",`, 1),
		strings.Replace(body, `"spec":{`, `"spec":{"allow_internet_access":null,`, 1),
		strings.Replace(body, `"spec":{`, `"spec":{"network":{"allowPublicTraffic":true},`, 1),
		strings.Replace(body, `"spec":{`, `"spec":{"metadata":{"cellglen.lifecycleHooks":""},`, 1),
		strings.Replace(body, `"spec":{`, `"spec":{"metadata":{"cellglen.io/fixed-clock-unix":"-1"},`, 1),
		strings.Replace(body, `"templateID":"test"`, `"templateID":null`, 1),
		strings.Replace(body, `"storageBindingID":"dataset-a",`, ``, 1),
		strings.Replace(body, `"storageBindingID":"dataset-a"`, `"storageBindingID":""`, 1),
		strings.Replace(body, `"timeout":300`, `"timeout":null`, 1),
		strings.Replace(body, `"timeout":300`, `"timeout":0`, 1),
		strings.Replace(body, `"timeout":300`, `"timeout":86401`, 1),
		strings.Replace(body, `"timeout":300`, `"timeout":1.5`, 1),
		strings.Replace(body, `"envVars":{"PRIVATE":"retained"}`, `"envVars":{"PRIVATE":null}`, 1),
		strings.Replace(body, `"envVars":{"PRIVATE":"retained"}`, `"envVars":{"BAD-KEY":"retained"}`, 1),
		strings.Replace(body, `"owner":{`, `"owner":{"unknown":1,`, 1),
		strings.Replace(body, `"generation":1,`, ``, 1),
	} {
		status, result := intentHTTP(t, f, "POST", "/v1/create-intents", invalid)
		if status != 400 || result["acceptance"] != nil {
			t.Fatalf("invalid request was not a rejection: status=%d body=%s result=%+v", status, invalid, result)
		}
	}
	for _, mismatch := range []string{
		strings.Replace(body, `"controller-test"`, `"other-cluster"`, 1),
		strings.Replace(body, `"generation":1`, `"generation":2`, 1),
		strings.Replace(body, f.heartbeats[0].Incarnation, "stale-incarnation", 1),
	} {
		result := f.request(f.public, "POST", "/v1/create-intents", mismatch, nil, 409)
		if result["message"] != "owner_mismatch" || result["acceptance"] != nil {
			t.Fatal("owner mismatch asserted acceptance or lost its reason")
		}
	}
	unknownOwner := strings.Replace(body, `"node-a"`, `"not-configured"`, 1)
	unavailable := f.request(f.public, "POST", "/v1/create-intents", unknownOwner, nil, 503)
	if unavailable["acceptance"] != "unknown" || unavailable["state"] != "unknown" {
		t.Fatal("unavailable owner was treated as exact journal absence")
	}
	requireIntentNoSandbox(t, unavailable)
	f.request(f.public, "GET", "/v1/create-intents/"+unavailable["descriptor"].(string), "", nil, 503)
	locator := intentSavedLocator(t, body)
	path := "/v1/create-intents/" + locator.Descriptor
	f.request(f.public, "GET", path, "", map[string]string{"X-API-KEY": "wrong"}, 401)
	absent := f.request(f.public, "GET", path, "", nil, 404)
	if absent["descriptor"] != locator.Descriptor || absent["operationId"] != locator.OperationID || absent["sandboxID"] != locator.SandboxID || absent["acceptance"] != "unaccepted" || absent["state"] != "not_accepted" {
		t.Fatal("strict rejection or read-only absence minted an identity")
	}
	requireIntentNoSandbox(t, absent)
	for _, engine := range f.engines {
		engine.mu.Lock()
		count := len(engine.live)
		engine.mu.Unlock()
		if count != 0 {
			t.Fatal("rejection or lookup reached native creation")
		}
	}
}

func TestCreateIntentHTTPDescriptorCanonicality(t *testing.T) {
	f := newControllerHTTPFixture(t)
	locator := intentSavedLocator(t, intentFixtureBody(t, f, "descriptor"))
	raw, err := base64.RawURLEncoding.DecodeString(locator.Descriptor)
	if err != nil {
		t.Fatal(err)
	}
	var fields []string
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	encode := func(values []string) string {
		data, err := json.Marshal(values)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(data)
	}
	badGeneration := append([]string(nil), fields...)
	badGeneration[4] = "01"
	badSID := append([]string(nil), fields...)
	badSID[6] = "saaaaaaa-aaaaaaaaaaaaaaaaaaaaaaaaaa"
	badOperation := append([]string(nil), fields...)
	badOperation[5] = strings.ToUpper(fields[5])
	spaced := base64.RawURLEncoding.EncodeToString(append([]byte(" "), raw...))
	for _, descriptor := range []string{
		locator.Descriptor + "=", "not_base64!", strings.Repeat("A", maxCreateIntentDescriptor+1),
		encode(fields[:6]), encode(append(fields, "extra")), encode(badGeneration), encode(badSID), encode(badOperation), spaced,
		base64.RawURLEncoding.EncodeToString([]byte(`null`)),
	} {
		status, result := intentHTTP(t, f, "GET", "/v1/create-intents/"+descriptor, "")
		if status != 400 || result["acceptance"] != nil {
			t.Fatalf("noncanonical descriptor accepted: status=%d result=%+v", status, result)
		}
	}
	wrongCluster := locator
	wrongCluster.ClusterID = "other-cluster"
	tag := core.ExecutionRouteTag(wrongCluster.Owner.NodeID, wrongCluster.Owner.Incarnation, wrongCluster.ClusterID)
	wrongCluster.SandboxID, err = core.ExecutionIDForOperation(tag, false, wrongCluster.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	f.request(f.public, "GET", "/v1/create-intents/"+wrongCluster.encode(), "", nil, 409)
}

func TestCreateIntentHTTPUnresolvedOwnerIsUnknownNotAbsence(t *testing.T) {
	fault := &intentHTTPFaults{}
	f := newControllerHTTPFixtureWithHandler(t, fault.wrap)
	var body map[string]any
	if err := json.Unmarshal([]byte(intentFixtureBody(t, f, "unresolved-owner")), &body); err != nil {
		t.Fatal(err)
	}
	body["owner"].(map[string]any)["nodeId"] = "ci-unresolved-node"
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	locator := intentSavedLocator(t, string(raw))
	creates, lookups := fault.createCalls.Load(), fault.resultCalls.Load()
	for _, result := range []map[string]any{
		f.request(f.public, "POST", "/v1/create-intents", string(raw), nil, http.StatusServiceUnavailable),
		f.request(f.public, "GET", "/v1/create-intents/"+locator.Descriptor, "", nil, http.StatusServiceUnavailable),
	} {
		if result["acceptance"] != "unknown" || result["state"] != "unknown" || result["code"] != "owner_unavailable" ||
			result["descriptor"] != locator.Descriptor || result["operationId"] != locator.OperationID || result["sandboxID"] != locator.SandboxID {
			t.Fatal("unresolved locator claimed mismatch, nonacceptance, or replacement identity")
		}
		requireIntentNoSandbox(t, result)
	}
	if fault.createCalls.Load() != creates || fault.resultCalls.Load() != lookups {
		t.Fatal("unresolved owner was dispatched or silently placed on another node")
	}
}

func TestCreateIntentHTTPPolicyOnlyBeforeAcceptance(t *testing.T) {
	f := newControllerHTTPFixture(t)
	body := intentFixtureBody(t, f, "policy")
	f.state(0, "drain")
	refused := f.request(f.public, "POST", "/v1/create-intents", body, nil, 409)
	if refused["acceptance"] != "unaccepted" || refused["state"] != "not_accepted" || refused["code"] != "node_draining" {
		t.Fatal("drain refusal lost admission distinction")
	}
	f.state(0, "ready")
	created := f.request(f.public, "POST", "/v1/create-intents", body, nil, 201)
	f.state(0, "drain")
	replayed := f.request(f.public, "POST", "/v1/create-intents", body, nil, 201)
	if replayed["descriptor"] != created["descriptor"] || replayed["expiresAt"] != created["expiresAt"] {
		t.Fatal("accepted reentry was gated on new-admission drain policy")
	}
	f.request(f.public, "POST", "/v1/create-intents", strings.Replace(body, `"timeout":300`, `"timeout":301`, 1), nil, 409)
	f.request(f.public, "DELETE", "/sandboxes/"+created["sandboxID"].(string), "", nil, 204)
	f.state(0, "ready")
	// Refusal did not consume an unaccepted key; accepted keys stay consumed.
	invalid := strings.Replace(intentFixtureBody(t, f, "unbound"), `"dataset-a"`, `"missing"`, 1)
	missing := f.request(f.public, "POST", "/v1/create-intents", invalid, nil, 400)
	if missing["code"] != "storage_binding_missing" || missing["state"] != "not_accepted" {
		t.Fatal("binding policy did not produce a conclusive refusal")
	}
	corrected := strings.Replace(invalid, `"missing"`, `"dataset-a"`, 1)
	f.request(f.public, "POST", "/v1/create-intents", corrected, nil, 201)
	capacity := f.request(f.public, "POST", "/v1/create-intents", intentFixtureBody(t, f, "full"), nil, 429)
	if capacity["code"] != "node_capacity" || capacity["acceptance"] != "unaccepted" {
		t.Fatal("exact owner capacity refusal silently placed elsewhere")
	}
}

func restartIntentController(t *testing.T, f *controllerHTTPFixture, cfg Config) {
	t.Helper()
	if err := f.app.Close(); err != nil {
		t.Fatal(err)
	}
	app, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	tc, err := app.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(app)
	server.TLS = tc
	server.StartTLS()
	t.Cleanup(server.Close)
	f.app, f.server = app, server
}

func TestCreateIntentHTTPControllerRestartKeyRotationAndExplicitDefaults(t *testing.T) {
	f := newControllerHTTPFixture(t)
	body := intentFixtureBody(t, f, "rotation")
	created := f.request(f.public, "POST", "/v1/create-intents", body, nil, 201)
	cfg := f.app.cfg
	cfg.DefaultStorageBindingID = "dataset-b"
	cfg.DefaultTimeoutSeconds = 1
	cfg.MaxTimeoutSeconds = 10
	cfg.StorageBindings = cfg.StorageBindings[1:]
	oldKey := f.key
	f.key = "rotated-deployment-credential"
	cfg.APIKeySHA256 = fmtHash(f.key)
	restartIntentController(t, f, cfg)
	path := "/v1/create-intents/" + created["descriptor"].(string)
	f.request(f.public, "GET", path, "", map[string]string{"X-API-KEY": oldKey}, 401)
	replayed := f.request(f.public, "POST", "/v1/create-intents", body, nil, 201)
	if replayed["descriptor"] != created["descriptor"] || replayed["sandbox"].(map[string]any)["envdAccessToken"] != created["sandbox"].(map[string]any)["envdAccessToken"] || replayed["expiresAt"] != created["expiresAt"] {
		t.Fatal("controller restart, credential rotation or changed defaults changed accepted intent")
	}
	changed := strings.Replace(body, `"timeout":300`, `"timeout":301`, 1)
	f.request(f.public, "POST", "/v1/create-intents", changed, nil, 409)
}

// Faults wrap the actual mTLS node handler: journal admission/execution/results
// still come from the real node. Only delivery is interrupted, never echoed.
type intentHTTPFaults struct {
	createCalls             atomic.Int32
	createForwards          atomic.Int32
	resultCalls             atomic.Int32
	resultForwards          atomic.Int32
	dropBeforeCreate        atomic.Bool
	dropCreateReply         atomic.Bool
	blockResultsAfterCreate atomic.Bool
	resultsUnavailable      atomic.Bool
	removeAfterCreate       atomic.Bool
	remove                  func(string)
}

type intentDeadlineRecorder struct {
	*httptest.ResponseRecorder
	writer http.ResponseWriter
}

func (w *intentDeadlineRecorder) SetReadDeadline(deadline time.Time) error {
	return http.NewResponseController(w.writer).SetReadDeadline(deadline)
}

func (fault *intentHTTPFaults) wrap(_ int, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/commands" {
			next.ServeHTTP(w, r)
			return
		}
		raw, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil {
			http.Error(w, "request unavailable", http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		var command struct {
			Operation string `json:"operation"`
			Create    struct {
				ID string `json:"id"`
			} `json:"create"`
		}
		if json.Unmarshal(raw, &command) != nil {
			next.ServeHTTP(w, r)
			return
		}
		if command.Operation == "createResult" {
			fault.resultCalls.Add(1)
			if fault.resultsUnavailable.Load() {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			fault.resultForwards.Add(1)
		}
		if command.Operation != "create" {
			next.ServeHTTP(w, r)
			return
		}
		fault.createCalls.Add(1)
		disconnect := func() {
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "connection unavailable", http.StatusServiceUnavailable)
				return
			}
			connection, _, err := hijacker.Hijack()
			if err == nil {
				connection.Close()
			}
		}
		if fault.dropBeforeCreate.Swap(false) {
			disconnect()
			return
		}
		recorder := &intentDeadlineRecorder{ResponseRecorder: httptest.NewRecorder(), writer: w}
		fault.createForwards.Add(1)
		next.ServeHTTP(recorder, r)
		if fault.removeAfterCreate.Load() {
			fault.remove(command.Create.ID)
		}
		if fault.blockResultsAfterCreate.Load() {
			fault.resultsUnavailable.Store(true)
		}
		if fault.dropCreateReply.Swap(false) {
			disconnect()
			return
		}
		for name, values := range recorder.Header() {
			w.Header()[name] = values
		}
		w.WriteHeader(recorder.Code)
		_, _ = w.Write(recorder.Body.Bytes())
	})
}

func TestCreateIntentHTTPLostRepliesAndUnavailableAuthority(t *testing.T) {
	fault := &intentHTTPFaults{}
	f := newControllerHTTPFixtureWithHandler(t, fault.wrap)
	body := intentFixtureBody(t, f, "lost-completion")
	fault.dropCreateReply.Store(true)
	created := f.request(f.public, "POST", "/v1/create-intents", body, nil, 201)
	if fault.createCalls.Load() != 1 || fault.createForwards.Load() != 1 || fault.resultForwards.Load() != 2 || created["state"] != "ready" {
		t.Fatal("durable completion was not recovered after a lost reply")
	}
	// Controller restart retains no success ledger; node authority recovers it.
	restartIntentController(t, f, f.app.cfg)
	f.request(f.public, "POST", "/v1/create-intents", body, nil, 201)
	if fault.createCalls.Load() != 1 {
		t.Fatal("accepted reentry called Create after restart")
	}
	fault.resultsUnavailable.Store(true)
	forwardedResults := fault.resultForwards.Load()
	unknown := f.request(f.public, "POST", "/v1/create-intents", body, nil, 503)
	if unknown["acceptance"] != "unknown" || unknown["state"] != "unknown" || fault.createCalls.Load() != 1 || fault.resultForwards.Load() != forwardedResults {
		t.Fatal("unavailable authority manufactured absence or retried create")
	}
	requireIntentNoSandbox(t, unknown)
	fault.resultsUnavailable.Store(false)
	f.request(f.public, "DELETE", "/sandboxes/"+created["sandboxID"].(string), "", nil, 204)
	fault.blockResultsAfterCreate.Store(true)
	accepted := f.request(f.public, "POST", "/v1/create-intents", intentFixtureBody(t, f, "known-acceptance"), nil, 503)
	if accepted["acceptance"] != "accepted" || accepted["state"] != "unknown" {
		t.Fatal("confirmed create success lost acceptance during projection outage")
	}
	requireIntentNoSandbox(t, accepted)
	fault.blockResultsAfterCreate.Store(false)
	fault.resultsUnavailable.Store(false)
	f.request(f.public, "GET", "/v1/create-intents/"+accepted["descriptor"].(string), "", nil, 200)
}

func TestCreateIntentHTTPUncertainDeliveryAndPointAbsence(t *testing.T) {
	fault := &intentHTTPFaults{}
	f := newControllerHTTPFixtureWithHandler(t, fault.wrap)
	body := intentFixtureBody(t, f, "lost-admission")
	fault.dropBeforeCreate.Store(true)
	result := f.request(f.public, "POST", "/v1/create-intents", body, nil, 202)
	if result["acceptance"] != "unknown" || result["state"] != "unknown" || fault.createCalls.Load() != 1 || fault.createForwards.Load() != 0 || fault.resultForwards.Load() != 2 {
		t.Fatal("uncertain delivery plus later absence was falsely refused or retried")
	}
	requireIntentNoSandbox(t, result)
	absent := f.request(f.public, "GET", "/v1/create-intents/"+result["descriptor"].(string), "", nil, 404)
	if absent["acceptance"] != "unaccepted" || absent["state"] != "not_accepted" {
		t.Fatal("read-only point absence did not distinguish uncertain prior delivery")
	}
	f.engines[0].mu.Lock()
	count := len(f.engines[0].live)
	f.engines[0].mu.Unlock()
	if count != 0 {
		t.Fatal("lost delivery was automatically recreated")
	}
}

func TestCreateIntentHTTPNoRawReadyAfterConcurrentRemoval(t *testing.T) {
	fault := &intentHTTPFaults{}
	f := newControllerHTTPFixtureWithHandler(t, fault.wrap)
	fault.remove = func(id string) {
		service, err := f.app.router.createIntentOwner("controller-test", core.ExecutionOwner{NodeID: f.heartbeats[0].ID, Incarnation: f.heartbeats[0].Incarnation, Generation: 1})
		if err != nil {
			t.Error(err)
			return
		}
		if err := service.Remove(context.Background(), id); err != nil {
			t.Error(err)
		}
	}
	fault.removeAfterCreate.Store(true)
	result := f.request(f.public, "POST", "/v1/create-intents", intentFixtureBody(t, f, "removed-before-reply"), nil, 410)
	if result["acceptance"] != "accepted" || result["state"] != "gone" {
		t.Fatal("raw historical Create success escaped current eligibility lookup")
	}
	requireIntentNoSandbox(t, result)
}

func TestCreateIntentHTTPExpiryDoesNotExposeHistoricalToken(t *testing.T) {
	f := newControllerHTTPFixture(t)
	body := strings.Replace(intentFixtureBody(t, f, "expiry"), `"timeout":300`, `"timeout":1`, 1)
	created := f.request(f.public, "POST", "/v1/create-intents", body, nil, 201)
	expires, err := time.Parse(time.RFC3339Nano, created["expiresAt"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if delay := time.Until(expires); delay > 0 {
		time.Sleep(delay + 10*time.Millisecond)
	}
	for _, result := range []map[string]any{
		f.request(f.public, "GET", "/v1/create-intents/"+created["descriptor"].(string), "", nil, 410),
		f.request(f.public, "POST", "/v1/create-intents", body, nil, 410),
	} {
		requireIntentNoSandbox(t, result)
		if result["acceptance"] != "accepted" || result["state"] != "gone" {
			t.Fatal("expiry released consumed key or exposed stale Ready")
		}
	}
	f.request(f.public, "POST", "/v1/create-intents", strings.Replace(body, `"timeout":1`, `"timeout":2`, 1), nil, 409)
}

func TestCreateIntentHTTPConcurrentIdenticalAndChangedBody(t *testing.T) {
	fault := &intentHTTPFaults{}
	f := newControllerHTTPFixtureWithHandler(t, fault.wrap)
	body := intentFixtureBody(t, f, "concurrent")
	const callers = 8
	type outcome struct {
		status int
		result map[string]any
		err    error
	}
	outcomes := make(chan outcome, callers)
	start := make(chan struct{})
	var group sync.WaitGroup
	for range callers {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			request, err := http.NewRequest("POST", f.server.URL+"/v1/create-intents", strings.NewReader(body))
			if err != nil {
				outcomes <- outcome{err: err}
				return
			}
			request.Header.Set("X-API-KEY", f.key)
			response, err := f.public.Do(request)
			if err != nil {
				outcomes <- outcome{err: err}
				return
			}
			defer response.Body.Close()
			var result map[string]any
			err = json.NewDecoder(response.Body).Decode(&result)
			outcomes <- outcome{status: response.StatusCode, result: result, err: err}
		}()
	}
	close(start)
	group.Wait()
	close(outcomes)
	var descriptor any
	for outcome := range outcomes {
		if outcome.err != nil || outcome.status != 201 && outcome.status != 202 || outcome.result["acceptance"] != "accepted" {
			t.Fatalf("identical concurrent submission diverged: %+v", outcome)
		}
		if descriptor == nil {
			descriptor = outcome.result["descriptor"]
		} else if outcome.result["descriptor"] != descriptor {
			t.Fatal("concurrent identical requests minted different identities")
		}
	}
	ready := f.request(f.public, "GET", "/v1/create-intents/"+descriptor.(string), "", nil, 200)
	if ready["state"] != "ready" {
		t.Fatal("concurrent accepted create did not become current Ready")
	}
	calls := fault.createCalls.Load()
	reordered := strings.Replace(body, `"timeout":300`, `"metadata":{},"timeout":300`, 1)
	f.request(f.public, "POST", "/v1/create-intents", reordered, nil, 201)
	f.request(f.public, "POST", "/v1/create-intents", strings.Replace(body, `"timeout":300`, `"metadata":null,"timeout":300`, 1), nil, 201)
	changed := strings.Replace(body, `"PRIVATE":"retained"`, `"PRIVATE":"changed"`, 1)
	conflict := f.request(f.public, "POST", "/v1/create-intents", changed, nil, 409)
	if conflict["message"] != "operation_conflict" || fault.createCalls.Load() != calls {
		t.Fatal("accepted changed body replayed Create instead of read-only conflict")
	}
	f.engines[0].mu.Lock()
	count := len(f.engines[0].live)
	f.engines[0].mu.Unlock()
	if count != 1 {
		t.Fatalf("concurrent requests created %d executions", count)
	}
}

func TestCreateIntentHTTPOrdinaryUnkeyedCreateRemainsIndependent(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 3)
	body := intentFixtureBody(t, f, "opt-in")
	keyed := f.request(f.public, "POST", "/v1/create-intents", body, nil, 201)
	first := f.create(201)
	second := f.create(201)
	if first["sandboxID"] == second["sandboxID"] || first["sandboxID"] == keyed["sandboxID"] || second["sandboxID"] == keyed["sandboxID"] {
		t.Fatal("ordinary create acquired opt-in identity or payload deduplication")
	}
	for _, result := range []map[string]any{first, second} {
		token, valid := result["envdAccessToken"].(string)
		if !valid || token == "" || result["descriptor"] != nil || result["acceptance"] != nil {
			t.Fatal("ordinary create lost its direct authorized descriptor")
		}
	}
}

func TestCreateIntentHTTPIdentityProtocolVector(t *testing.T) {
	// This fixed vector is independently derived from section 77's ordered
	// arrays, SHA-256 and RFC 4648 encodings, not from a saved node response.
	owner := core.ExecutionOwner{NodeID: "node-a", Incarnation: "persisted-incarnation", Generation: 1}
	request := createIntentRequest{Version: 1, ClusterID: "controller-test", Owner: owner, Key: "logical.key~1"}
	locator := newCreateIntentLocator(request)
	const operation = "ci1-a687eaa365d7718c5a3fba43892202b459632892929730558bece2631345e5c3"
	const sandbox = "sgg7xizd-kvyzjl4gz3skzabjvfhbmxmdbe"
	const descriptor = "WyIxIiwiY29udHJvbGxlci10ZXN0Iiwibm9kZS1hIiwicGVyc2lzdGVkLWluY2FybmF0aW9uIiwiMSIsImNpMS1hNjg3ZWFhMzY1ZDc3MThjNWEzZmJhNDM4OTIyMDJiNDU5NjMyODkyOTI5NzMwNTU4YmVjZTI2MzEzNDVlNWMzIiwic2dnN3hpemQta3Z5empsNGd6M3NremFianZmaGJteG1kYmUiXQ"
	if locator.OperationID != operation || locator.SandboxID != sandbox || locator.Descriptor != descriptor {
		t.Fatalf("version 1 identity changed: %+v", locator)
	}
	decoded, err := decodeCreateIntentLocator(descriptor)
	if err != nil || decoded != locator {
		t.Fatalf("canonical descriptor failed to decode: %+v %v", decoded, err)
	}
}

func TestCreateIntentHTTPPendingReentryDoesNotSubmitAgain(t *testing.T) {
	fault := &intentHTTPFaults{}
	f := newControllerHTTPFixtureWithHandler(t, fault.wrap)
	body := intentFixtureBody(t, f, "pending")
	locator := intentSavedLocator(t, body)
	engine := f.engines[0]
	engine.mu.Lock()
	locked := true
	defer func() {
		if locked {
			engine.mu.Unlock()
		}
	}()
	type outcome struct {
		status int
		result map[string]any
		err    error
	}
	completed := make(chan outcome, 1)
	go func() {
		request, err := http.NewRequest("POST", f.server.URL+"/v1/create-intents", strings.NewReader(body))
		if err != nil {
			completed <- outcome{err: err}
			return
		}
		request.Header.Set("X-API-KEY", f.key)
		response, err := f.public.Do(request)
		if err != nil {
			completed <- outcome{err: err}
			return
		}
		defer response.Body.Close()
		var result map[string]any
		err = json.NewDecoder(response.Body).Decode(&result)
		completed <- outcome{status: response.StatusCode, result: result, err: err}
	}()
	// The real engine is blocked after durable admission, not replaced with an
	// echoed pending result. Wait only for that externally visible admission.
	deadline := time.Now().Add(time.Second)
	var pending map[string]any
	for {
		status, result := intentHTTP(t, f, "GET", "/v1/create-intents/"+locator.Descriptor, "")
		if status == 200 && result["acceptance"] == "accepted" {
			pending = result
			break
		}
		if status != 404 || time.Now().After(deadline) {
			t.Fatalf("pending admission was not observable: %d %+v", status, result)
		}
		time.Sleep(time.Millisecond)
	}
	if pending["state"] != "pending" && pending["state"] != "unknown" {
		t.Fatal("blocked native work was reported as current Ready")
	}
	requireIntentNoSandbox(t, pending)
	reentry := f.request(f.public, "POST", "/v1/create-intents", body, nil, 202)
	if reentry["acceptance"] != "accepted" || fault.createCalls.Load() != 1 {
		t.Fatal("pending reentry called Create a second time")
	}
	requireIntentNoSandbox(t, reentry)
	engine.mu.Unlock()
	locked = false
	finished := <-completed
	if finished.err != nil || finished.status != 201 || finished.result["state"] != "ready" {
		t.Fatalf("original accepted operation did not finish: %+v", finished)
	}
}

func TestCreateIntentHTTPUnsettledFailureRemainsUnknownAndConsumed(t *testing.T) {
	for _, unavailable := range []bool{false, true} {
		name := "readable_lookup"
		if unavailable {
			name = "lookup_unavailable"
		}
		t.Run(name, func(t *testing.T) {
			fault := &intentHTTPFaults{}
			f := newControllerHTTPFixtureWithHandler(t, fault.wrap)
			engine := f.engines[0]
			engine.mu.Lock()
			storage := engine.storage["dataset-a"]
			storage.CredentialsFile = "/unavailable-business-credentials"
			engine.storage["dataset-a"] = storage
			engine.mu.Unlock()
			body := intentFixtureBody(t, f, "unsettled-failure")
			status := 202
			if unavailable {
				fault.blockResultsAfterCreate.Store(true)
				status = 503
			}
			failed := f.request(f.public, "POST", "/v1/create-intents", body, nil, status)
			if failed["acceptance"] != "accepted" || failed["state"] != "unknown" {
				t.Fatalf("failure without cleanup proof lost acceptance or was falsely settled: %+v", failed)
			}
			requireIntentNoSandbox(t, failed)
			fault.blockResultsAfterCreate.Store(false)
			fault.resultsUnavailable.Store(false)
			for _, result := range []map[string]any{
				f.request(f.public, "GET", "/v1/create-intents/"+failed["descriptor"].(string), "", nil, 200),
				f.request(f.public, "POST", "/v1/create-intents", body, nil, 202),
			} {
				if result["acceptance"] != "accepted" || result["state"] != "unknown" {
					t.Fatalf("unsettled failure did not retain its acceptance and uncertainty: %+v", result)
				}
				requireIntentNoSandbox(t, result)
			}
			f.request(f.public, "POST", "/v1/create-intents", strings.Replace(body, `"timeout":300`, `"timeout":301`, 1), nil, 409)
			if fault.createCalls.Load() != 1 || fault.createForwards.Load() != 1 {
				t.Fatal("unsettled failure released the accepted key for another native attempt")
			}
		})
	}
}

type settledIntentFailure struct{}

func (settledIntentFailure) Error() string         { return "fixture execution failed after cleanup" }
func (settledIntentFailure) CleanupComplete() bool { return true }
func (settledIntentFailure) NativeStarted() bool   { return true }

type settledIntentFailureEngine struct {
	*controllerStateEngine
}

func (engine *settledIntentFailureEngine) Provision(ctx context.Context, instance core.Instance, storage core.Storage) (core.LifecycleResult, error) {
	if _, err := engine.controllerStateEngine.Provision(ctx, instance, storage); err != nil {
		return core.LifecycleResult{}, err
	}
	if err := engine.controllerStateEngine.Remove(ctx, instance); err != nil {
		return core.LifecycleResult{}, err
	}
	return core.LifecycleResult{}, settledIntentFailure{}
}

// This variant retains the existing controller fixture's real PostgreSQL,
// mTLS transport, node journal and state engine. It needs independent node and
// controller bootstrap because their cluster identities must match before any
// request, and its settled failure must originate from the engine, not an
// invented HTTP result.
func newScopedIntentHTTPFixture(t *testing.T, cluster string, fault *intentHTTPFaults, settledFailure bool) *controllerHTTPFixture {
	t.Helper()
	ca := newControllerCA(t)
	controllerFiles := ca.identity(t, "controller")
	nodeFiles := ca.identity(t, "node-a")
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resources.Close() })
	profile := worker.Config{Home: t.TempDir(), CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: 2}
	if err := os.Chmod(profile.Home, 0700); err != nil {
		t.Fatal(err)
	}
	storage := core.Storage{Endpoint: "https://storage.example.test", Bucket: "dataset-a", Region: "us-east-1", Addresses: []string{"192.0.2.1"}, CredentialsFile: filepath.Join(t.TempDir(), "node-only.json"), ReadinessSHA256: strings.Repeat("a", 64)}
	bindings := []core.StorageBinding{{ID: "dataset-a", Storage: storage}}
	engine := &controllerStateEngine{version: "0.11.7-fixture.node", cfg: profile, storage: map[string]core.Storage{"dataset-a": storage}, live: make(map[string]core.Instance), snapshots: make(map[string]core.Instance), files: make(map[string]string)}
	var runtime worker.Engine = engine
	if settledFailure {
		runtime = &settledIntentFailureEngine{controllerStateEngine: engine}
	}
	agent, err := nodeagent.New(nodeagent.Config{ManagementBodyTimeoutSeconds: 2, ID: "node-a", ClusterID: cluster, ControllerIdentity: "controller", StateDir: filepath.Join(t.TempDir(), "journal"), Listen: "127.0.0.1:0", ControlPlaneURL: "https://127.0.0.1:1", TemplateID: "test", TLS: nodeFiles, Worker: profile, StorageBindings: bindings, PortMin: 40000, PortMax: 40000, MaxInstances: 1, MaxSnapshots: 32}, runtime, resources)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { agent.Close() })
	nodeTLS, err := nodeagent.ServerTLS(nodeFiles)
	if err != nil {
		t.Fatal(err)
	}
	nodeServer := httptest.NewUnstartedServer(fault.wrap(0, agent.Handler()))
	nodeServer.TLS = nodeTLS
	nodeServer.StartTLS()
	t.Cleanup(nodeServer.Close)
	pg := testpg.New(t)
	f := &controllerHTTPFixture{t: t, key: "test-api-key", resources: resources, engines: []*controllerStateEngine{engine}, nodes: []*httptest.Server{nodeServer}, heartbeats: []core.NodeHeartbeat{{ID: "node-a", Incarnation: agent.Incarnation(), TemplateID: "test", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256}}}
	cfg := Config{ManagementBodyTimeoutSeconds: 2, Listen: "127.0.0.1:0", DataDir: pg.DataDir, PostgresDSNFile: pg.DSNFile, PostgresSchema: pg.Schema, TemplateID: "test", DefaultTimeoutSeconds: 300, MaxTimeoutSeconds: 600, MaxInstances: 1, Worker: profile, Nodes: []core.NodeConfig{{ID: "node-a", Address: nodeServer.URL, TemplateID: "test", MaxInstances: 1, PortMin: 40000, PortMax: 40000, CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256}}, TLS: &controllerFiles, ControllerIdentity: "controller", ClusterID: cluster, APIKeySHA256: fmtHash(f.key), DefaultStorageBindingID: "dataset-a", StorageBindings: bindings}
	if _, err := PublishConfiguration(context.Background(), cfg, 0); err != nil {
		t.Fatal(err)
	}
	f.app, err = New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.app.Close() })
	controllerTLS, err := f.app.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	f.server = httptest.NewUnstartedServer(f.app)
	f.server.TLS = controllerTLS
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	publicTLS := controllerTLS.Clone()
	publicTLS.Certificates = nil
	publicTLS.ClientAuth = 0
	publicTLS.RootCAs = controllerTLS.ClientCAs
	transport := &http.Transport{TLSClientConfig: publicTLS, Proxy: nil}
	t.Cleanup(transport.CloseIdleConnections)
	f.public = &http.Client{Transport: transport, Timeout: 5 * time.Second}
	requireControllerResourceReady(t, resources, profile)
	return f
}

func TestCreateIntentHTTPSettledFailureRetainsAcceptanceWhenLookupLost(t *testing.T) {
	fault := &intentHTTPFaults{}
	f := newScopedIntentHTTPFixture(t, "controller-test", fault, true)
	body := intentFixtureBody(t, f, "settled-failure-lost-lookup")
	fault.blockResultsAfterCreate.Store(true)
	uncertain := f.request(f.public, "POST", "/v1/create-intents", body, nil, 503)
	if uncertain["acceptance"] != "accepted" || uncertain["state"] != "unknown" || fault.createForwards.Load() != 1 {
		t.Fatalf("settled execution failure lost proved acceptance: %+v", uncertain)
	}
	requireIntentNoSandbox(t, uncertain)
	fault.blockResultsAfterCreate.Store(false)
	fault.resultsUnavailable.Store(false)
	for _, result := range []map[string]any{
		f.request(f.public, "GET", "/v1/create-intents/"+uncertain["descriptor"].(string), "", nil, 200),
		f.request(f.public, "POST", "/v1/create-intents", body, nil, 200),
	} {
		if result["acceptance"] != "accepted" || result["state"] != "failed" {
			t.Fatalf("settled engine failure was not retained: %+v", result)
		}
		requireIntentNoSandbox(t, result)
	}
	f.request(f.public, "POST", "/v1/create-intents", strings.Replace(body, `"timeout":300`, `"timeout":301`, 1), nil, 409)
	if fault.createForwards.Load() != 1 {
		t.Fatal("settled failure reentry submitted another create")
	}
	f.engines[0].mu.Lock()
	count := len(f.engines[0].live)
	f.engines[0].mu.Unlock()
	if count != 0 {
		t.Fatal("settled failure did not clean up its actual fixture execution")
	}
}

func TestCreateIntentHTTPMaximumEscapedClusterDescriptorRoundTrip(t *testing.T) {
	fault := &intentHTTPFaults{}
	f := newScopedIntentHTTPFixture(t, strings.Repeat("<", 256), fault, false)
	body := intentFixtureBody(t, f, "escaped-cluster")
	created := f.request(f.public, "POST", "/v1/create-intents", body, nil, 201)
	descriptor := created["descriptor"].(string)
	observed := f.request(f.public, "GET", "/v1/create-intents/"+descriptor, "", nil, 200)
	replayed := f.request(f.public, "POST", "/v1/create-intents", body, nil, 201)
	for _, result := range []map[string]any{observed, replayed} {
		if result["acceptance"] != "accepted" || result["state"] != "ready" || result["descriptor"] != descriptor || result["sandboxID"] != created["sandboxID"] || result["expiresAt"] != created["expiresAt"] || result["sandbox"].(map[string]any)["envdAccessToken"] != created["sandbox"].(map[string]any)["envdAccessToken"] {
			t.Fatal("maximum HTML-escaped cluster did not retain its canonical public locator")
		}
	}
	if fault.createForwards.Load() != 1 {
		t.Fatal("descriptor round trip submitted another create")
	}
}

func TestCreateIntentMissingVersionPreservesReadyEnvelopeAcrossLostReplyAndRestart(t *testing.T) {
	fault := &intentHTTPFaults{}
	f := newControllerHTTPFixtureWithHandler(t, fault.wrap)
	f.engines[0].mu.Lock()
	f.engines[0].version = ""
	f.engines[0].mu.Unlock()
	body := intentFixtureBody(t, f, "unknown-runtime")
	locator := intentSavedLocator(t, body)
	fault.dropCreateReply.Store(true)
	created := f.request(f.public, "POST", "/v1/create-intents", body, nil, 409)
	instance, err := f.app.owned(context.Background(), locator.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	requireReadyRefusal := func(result map[string]any) {
		t.Helper()
		if result["version"] != float64(1) || result["acceptance"] != "accepted" || result["state"] != "ready" || result["code"] != "runtime_version_unavailable" ||
			result["descriptor"] != locator.Descriptor || result["operationId"] != locator.OperationID || result["sandboxID"] != locator.SandboxID ||
			result["expiresAt"] != instance.ExpiresAt.UTC().Format(time.RFC3339Nano) {
			t.Fatalf("descriptor refusal changed canonical PR46 outcome: %+v", result)
		}
		for field := range result {
			switch field {
			case "version", "descriptor", "operationId", "sandboxID", "acceptance", "state", "code", "expiresAt":
			default:
				t.Fatalf("ready descriptor refusal exposed unexpected field %s", field)
			}
		}
		raw, _ := json.Marshal(result)
		if bytes.Contains(raw, []byte(instance.AccessToken)) {
			t.Fatal("PR46 descriptor refusal disclosed token")
		}
	}
	requireReadyRefusal(created)
	path := "/v1/create-intents/" + locator.Descriptor
	f.request(f.public, "GET", path, "", map[string]string{"X-API-KEY": "wrong"}, 401)
	restartIntentController(t, f, f.app.cfg)
	requireReadyRefusal(f.request(f.public, "GET", path, "", nil, 409))
	requireReadyRefusal(f.request(f.public, "POST", "/v1/create-intents", body, nil, 409))
	if fault.createCalls.Load() != 1 || fault.createForwards.Load() != 1 {
		t.Fatal("missing descriptor retried native Create")
	}
	f.request(f.public, "DELETE", "/sandboxes/"+locator.SandboxID, "", nil, 204)
	gone := f.request(f.public, "GET", path, "", nil, 410)
	if gone["acceptance"] != "accepted" || gone["state"] != "gone" || gone["code"] == "runtime_version_unavailable" {
		t.Fatal("version refusal overrode original gone semantics")
	}
	requireIntentNoSandbox(t, gone)
}

package server

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/worker"
)

var _ worker.SuspensionEngine = (*controllerStateEngine)(nil)

// Extend the existing HTTP state adapter, not the production engine. These
// checks exercise real node acceptance/journals, role transport and HTTP state
// projection; native pause, RAM continuity and physical release require the
// separate real explicit-suspension SDK scenario.
func (e *controllerStateEngine) BeginResidentResume(ctx context.Context, _ core.Instance, _ worker.SuspensionIntent) (context.Context, func(), error) {
	return ctx, func() {}, nil
}

func (e *controllerStateEngine) PauseResident(_ context.Context, i core.Instance, intent worker.SuspensionIntent) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	current, ok := e.live[i.ID]
	if !ok || intent.Origin != "ready" || current.AccessToken != i.AccessToken || current.Owner != i.Owner || intent.OperationKey == "" || intent.FreezeKey == "" {
		return errors.New("resident identity absent")
	}
	if e.suspensionFreeze == nil {
		e.suspensionFreeze = make(map[string]string)
		e.suspensionRunning = make(map[string]worker.SuspensionIntent)
	}
	if current.State == "paused" && e.suspensionFreeze[i.ID] != intent.FreezeKey {
		return errors.New("different suspension freeze owns resident")
	}
	e.suspensionFreeze[i.ID] = intent.FreezeKey
	delete(e.suspensionRunning, i.ID)
	// Provision receives the tentative lease; node completion finalizes the
	// original public timestamps before this accepted suspension is issued.
	current.CreatedAt = i.CreatedAt
	current.ExpiresAt = i.ExpiresAt
	current.State = "paused"
	e.live[i.ID] = current
	return nil
}
func (e *controllerStateEngine) ResumeResident(_ context.Context, i core.Instance, storage core.Storage, intent worker.SuspensionIntent) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	current, ok := e.live[i.ID]
	if !ok || intent.Origin != "paused" || current.AccessToken != i.AccessToken || storage.CredentialsFile != e.storage[i.StorageBindingID].CredentialsFile || intent.OperationKey == "" || intent.FreezeKey == "" {
		return errors.New("paused identity or storage absent")
	}
	if current.State == "running" && e.suspensionFreeze[i.ID] == "" && e.suspensionRunning[i.ID] == intent {
		return nil
	}
	if current.State != "paused" || e.suspensionFreeze[i.ID] != intent.FreezeKey {
		return errors.New("accepted suspension freeze absent")
	}
	current.ExpiresAt = i.ExpiresAt
	current.State = "running"
	e.live[i.ID] = current
	delete(e.suspensionFreeze, i.ID)
	e.suspensionRunning[i.ID] = intent
	return nil
}
func (e *controllerStateEngine) CaptureSuspended(ctx context.Context, i core.Instance, id string, intent worker.SuspensionIntent) (string, error) {
	if intent.Origin != "ready" && intent.Origin != "paused" {
		return "", errors.New("capture origin unavailable")
	}
	if err := e.ProveResidentPaused(ctx, i); err != nil {
		return "", err
	}
	return e.Capture(ctx, i, id)
}
func (e *controllerStateEngine) RestoreSuspended(_ context.Context, i core.Instance, storage core.Storage, snapshot core.Snapshot, intent worker.SuspensionIntent) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	source, ok := e.snapshots[snapshot.EngineRef]
	_, live := e.live[i.ID]
	// The node may promote the settlement lease after capturing the source.
	if !ok || intent.Origin != "hibernated" || live || source.ID != i.ID || source.AccessToken != i.AccessToken || source.Owner != i.Owner || !slices.Equal(source.Ports, i.Ports) || !source.CreatedAt.Equal(i.CreatedAt) || i.ExpiresAt.Before(source.ExpiresAt) || storage.CredentialsFile != e.storage[i.StorageBindingID].CredentialsFile || intent.OperationKey == "" || intent.FreezeKey == "" || e.suspensionFreeze[i.ID] != intent.FreezeKey {
		return errors.New("same suspended identity or storage absent")
	}
	i.State = "running"
	e.live[i.ID] = i
	delete(e.suspensionFreeze, i.ID)
	e.suspensionRunning[i.ID] = intent
	return nil
}
func (e *controllerStateEngine) ProveResidentPaused(_ context.Context, i core.Instance) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	current, ok := e.live[i.ID]
	if !ok || current.State != "paused" || current.AccessToken != i.AccessToken || current.Owner != i.Owner {
		return errors.New("paused identity not proven")
	}
	return nil
}
func (e *controllerStateEngine) ProveResidentRunning(_ context.Context, i core.Instance) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	current, ok := e.live[i.ID]
	if !ok || current.State != "running" || current.AccessToken != i.AccessToken || current.Owner != i.Owner || !slices.Equal(current.Ports, i.Ports) || !current.CreatedAt.Equal(i.CreatedAt) || !current.ExpiresAt.Equal(i.ExpiresAt) || current.CPUCount != i.CPUCount || current.MemoryMB != i.MemoryMB || current.DiskSizeMB != i.DiskSizeMB {
		return errors.New("resident running identity not proven")
	}
	return nil
}
func (e *controllerStateEngine) ProveSuspensionRunning(_ context.Context, i core.Instance, storage core.Storage, intent worker.SuspensionIntent) (core.LifecycleResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	current, ok := e.live[i.ID]
	if !ok || (intent.Origin != "paused" && intent.Origin != "hibernated") || current.State != "running" || current.AccessToken != i.AccessToken || current.Owner != i.Owner || !slices.Equal(current.Ports, i.Ports) || !current.ExpiresAt.Equal(i.ExpiresAt) || storage.CredentialsFile != e.storage[i.StorageBindingID].CredentialsFile || intent.OperationKey == "" || intent.FreezeKey == "" || e.suspensionFreeze[i.ID] != "" || e.suspensionRunning[i.ID] != intent {
		return core.LifecycleResult{}, errors.New("accepted suspension thaw completion not proven")
	}
	return core.LifecycleResult{EnvdVersion: e.version}, nil
}
func (e *controllerStateEngine) ProveSnapshotAbsent(_ context.Context, id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.snapshots["platform-"+id+":capture"]; ok {
		return errors.New("suspension artifact still present")
	}
	return nil
}
func (e *controllerStateEngine) ProveInstanceAbsent(_ context.Context, id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.live[id]; ok {
		return errors.New("resident identity still present")
	}
	return nil
}

func suspensionList(t *testing.T, f *controllerHTTPFixture, query string) []map[string]any {
	t.Helper()
	request, _ := http.NewRequest("GET", f.server.URL+"/v2/sandboxes"+query, nil)
	request.Header.Set("X-API-KEY", f.key)
	response, err := f.public.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var rows []map[string]any
	if response.StatusCode != 200 || json.NewDecoder(response.Body).Decode(&rows) != nil {
		t.Fatal("suspension list unavailable")
	}
	return rows
}

func TestSuspensionHTTPManagementShapeAndAuthority(t *testing.T) {
	f := newControllerHTTPFixture(t)
	created := f.create(201)
	id := created["sandboxID"].(string)
	path := "/v1/sandboxes/" + id
	for _, endpoint := range []string{"suspend", "resume"} {
		f.request(f.public, "POST", path+"/"+endpoint, `{}`, map[string]string{"X-API-KEY": ""}, 401)
		f.request(f.public, "POST", path+"/"+endpoint, `{}`, map[string]string{"X-API-KEY": created["envdAccessToken"].(string), "X-Access-Token": created["envdAccessToken"].(string)}, 401)
	}
	for _, body := range []string{`{}`, `{"level":"resident"}`, `{"level":"disk","operationID":"one"}`, `{"level":"resident","operationID":""}`, `{"level":"resident","operationID":"bad key"}`, `{"level":"resident","operationID":"one","timeout":600}`, `{"level":"resident","operationID":"one"} {}`, `{"level":"remote"}`, `{"level":"remote","operationID":"bad key"}`, `{"level":"remote","operationID":"one","timeout":600}`} {
		f.request(f.public, "POST", path+"/suspend", body, nil, 400)
	}
	for _, body := range []string{`{}`, `{"operationID":""}`, `{"operationID":"one","level":"resident"}`, `{"operationID":"one","timeout":600}`} {
		f.request(f.public, "POST", path+"/resume", body, nil, 400)
	}
	f.request(f.public, "POST", "/v1/sandboxes/unknown-owner/suspend", `{"level":"resident","operationID":"one"}`, nil, 404)
	f.request(f.public, "POST", "/v1/sandboxes/unknown-owner/resume", `{"operationID":"one"}`, nil, 404)
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
}

func TestSuspensionRemoteCompletionRequiresExactStateAndPinnedIdentity(t *testing.T) {
	owner := core.ExecutionOwner{NodeID: "original-node", Incarnation: "original-birth", Generation: 1}
	instance := core.Instance{ID: "original-sandbox", State: "remote-hibernated", Owner: owner, AccessToken: "private-token"}
	if !completedSuspension(instance, "original-sandbox", "remote-hibernated", owner) {
		t.Fatal("completed remote suspension was refused")
	}
	for _, state := range []string{"hibernated", "paused", "running", "unknown", "remote-published", "remote-materialize-intent"} {
		wrong := instance
		wrong.State = state
		if completedSuspension(wrong, "original-sandbox", "remote-hibernated", owner) {
			t.Fatalf("%s was accepted as remote completion", state)
		}
	}
	for _, wrongOwner := range []core.ExecutionOwner{
		{NodeID: "replacement-node", Incarnation: owner.Incarnation, Generation: 1},
		{NodeID: owner.NodeID, Incarnation: "replacement-birth", Generation: 1},
		{NodeID: owner.NodeID, Incarnation: owner.Incarnation},
	} {
		wrong := instance
		wrong.Owner = wrongOwner
		if completedSuspension(wrong, "original-sandbox", "remote-hibernated", owner) {
			t.Fatal("foreign or unfenced owner was accepted as remote completion")
		}
	}
	if completedSuspension(instance, "replacement-sandbox", "remote-hibernated", owner) {
		t.Fatal("replacement identity was accepted as remote completion")
	}
}

func TestSuspensionRemoteUnknownResponseDoesNotDiscloseSourceOrToken(t *testing.T) {
	gateway := &sandboxGateway{}
	for _, err := range []error{&nodeagent.Error{Code: "unknown"}, errors.New("private-token remote archive source detail")} {
		response := httptest.NewRecorder()
		gateway.operationError(response, err, "sandbox suspension failed")
		var body map[string]any
		if response.Code != 502 || json.NewDecoder(response.Body).Decode(&body) != nil || body["error_code"] != "bad_gateway" || body["hint"] == nil || body["message"] != "sandbox suspension failed; outcome unknown" || body["envdAccessToken"] != nil {
			t.Fatal("unknown suspension exposed private data or invited automatic retry")
		}
	}
}

func TestSuspensionRemoteCapabilityRefusalRequiresAuthenticatedNoEffectDisposition(t *testing.T) {
	gateway := &sandboxGateway{}
	for _, test := range []struct {
		err    error
		status int
	}{
		{&nodeagent.Error{Code: "remote_suspension_unsupported"}, 502},
		{&nodeagent.Error{Code: "remote_suspension_unsupported", Pending: true, Started: true}, 502},
		{&nodeagent.Error{Code: "remote_suspension_unsupported", Cleaned: true}, 503},
		{errors.New("remote_suspension_unsupported"), 502},
		{&nodeagent.Error{Code: "suspension_unsupported", Cleaned: true}, 503},
	} {
		response := httptest.NewRecorder()
		gateway.operationError(response, test.err, "sandbox suspension failed")
		if response.Code != test.status {
			t.Fatalf("untrusted or existing refusal changed status: got %d want %d", response.Code, test.status)
		}
	}
}

// Deliberately emulate a backend that substitutes a real local hibernation for
// remote suspension. The source effect and subsequent resume still use the
// actual node journal; no successful remote completion is fabricated.
type localFallbackSuspensionService struct {
	nodeagent.Service
}

func (s localFallbackSuspensionService) Suspend(ctx context.Context, id, level, operationID string) (core.Instance, error) {
	if level == "remote" {
		level = "hibernate"
	}
	return s.Service.(nodeagent.SuspensionService).Suspend(ctx, id, level, operationID)
}

func (s localFallbackSuspensionService) Resume(ctx context.Context, id, operationID string) (core.Instance, error) {
	return s.Service.(nodeagent.SuspensionService).Resume(ctx, id, operationID)
}

func TestSuspensionHTTPRemoteRefusesActualLocalHibernationAsSuccess(t *testing.T) {
	f := newControllerHTTPFixture(t)
	created := f.create(201)
	id := created["sandboxID"].(string)
	node, err := f.app.router.resolve(id)
	if err != nil {
		t.Fatal(err)
	}
	node.service = localFallbackSuspensionService{Service: node.service}
	result := f.request(f.public, "POST", "/v1/sandboxes/"+id+"/suspend", `{"level":"remote","operationID":"refuse-local-substitute"}`, nil, 502)
	if result["message"] != "sandbox suspension failed; outcome unknown" || result["envdAccessToken"] != nil {
		t.Fatal("local substitution was reported as safe failure or disclosed a token")
	}
	info := f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 200)
	if info["state"] != "paused" || info["cellglenState"] != "hibernated" || info["envdAccessToken"] != nil {
		t.Fatal("unknown remote outcome hid the actual local source")
	}
	if len(suspensionList(t, f, "?state=remote-hibernated")) != 0 || len(suspensionList(t, f, "?state=hibernated")) != 1 {
		t.Fatal("local source was listed as a remote success")
	}
	// Explicit resume retains original identity and access token.
	resumed := f.request(f.public, "POST", "/v1/sandboxes/"+id+"/resume", `{"operationID":"resume-local-substitute"}`, nil, 200)
	if resumed["sandboxID"] != id || resumed["envdAccessToken"] != created["envdAccessToken"] {
		t.Fatal("unknown remote result changed explicit resume identity")
	}
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
}

func TestSuspensionHTTPRemoteUnsupportedRetainsOriginalRunningAndPausedSources(t *testing.T) {
	f := newControllerHTTPFixture(t)
	created := f.create(201)
	id := created["sandboxID"].(string)
	path := "/v1/sandboxes/" + id
	before, err := f.app.owned(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"running", "paused"} {
		if source == "paused" {
			f.request(f.public, "POST", path+"/suspend", `{"level":"resident","operationID":"pause-before-remote"}`, nil, 200)
		}
		denied := f.request(f.public, "POST", path+"/suspend", `{"level":"remote","operationID":"remote-unauthorized"}`, map[string]string{"X-API-KEY": created["envdAccessToken"].(string)}, 401)
		if denied["envdAccessToken"] != nil {
			t.Fatal("unauthorized remote response disclosed token")
		}
		result := f.request(f.public, "POST", path+"/suspend", `{"level":"remote","operationID":"remote-unsupported-`+source+`"}`, nil, 501)
		if result["envdAccessToken"] != nil || result["message"] != "remote suspension is not supported" {
			t.Fatal("unsupported remote response disclosed token or changed capability refusal")
		}
		info := f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 200)
		after, err := f.app.owned(context.Background(), id)
		if err != nil || info["state"] != source || info["envdAccessToken"] != nil || after.Owner != before.Owner || after.AccessToken != before.AccessToken || !slices.Equal(after.Ports, before.Ports) || !after.ExpiresAt.Equal(before.ExpiresAt) {
			t.Fatal("unsupported remote changed original source authority")
		}
		for _, engine := range f.engines {
			engine.mu.Lock()
			count := len(engine.snapshots)
			engine.mu.Unlock()
			if count != 0 {
				t.Fatal("unsupported remote captured a local snapshot")
			}
		}
	}
	f.request(f.public, "POST", "/v1/sandboxes/unknown-owner/suspend", `{"level":"remote","operationID":"no-placement"}`, nil, 404)
	f.request(f.public, "POST", path+"/resume", `{"operationID":"resume-after-unsupported"}`, nil, 200)
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
}

func TestSuspensionHTTPOriginalIdentityStatesAndNonwakingConnect(t *testing.T) {
	f := newControllerHTTPFixture(t)
	created := f.create(201)
	id := created["sandboxID"].(string)
	before := f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 200)
	instance, err := f.app.owned(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	owner, other := f.ownerAndOtherNode(instance.Owner)
	f.state(owner, "drain")
	f.state(other, "drain")
	if err := f.app.policy.Close(); err != nil {
		t.Fatal(err)
	}
	data := map[string]string{"E2b-Sandbox-Id": id, "E2b-Sandbox-Port": "49983", "X-Access-Token": created["envdAccessToken"].(string)}
	f.request(f.public, "POST", "/files?path=suspension-retained", "retained", data, 204)
	path := "/v1/sandboxes/" + id
	for cycle, levels := range [][]string{{"resident"}, {"resident", "hibernate"}, {"hibernate"}} {
		for step, level := range levels {
			op := []string{"first", "second", "third"}[cycle] + []string{"-a", "-b"}[step]
			state := "paused"
			var cellglenState any
			if level == "hibernate" {
				state = "hibernated"
				cellglenState = state
			}
			body := `{"level":"` + level + `","operationID":"` + op + `"}`
			for range 2 {
				result := f.request(f.public, "POST", path+"/suspend", body, nil, 200)
				if result["sandboxID"] != id || result["state"] != state || result["envdAccessToken"] != nil {
					t.Fatal("suspend did not return private authoritative state")
				}
			}
			if cycle > 0 && step == 0 {
				previous := []string{"resume-first", "resume-second"}[cycle-1]
				f.request(f.public, "POST", path+"/resume", `{"operationID":"`+previous+`"}`, nil, 409)
			}
			info := f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 200)
			if info["state"] != "paused" || info["cellglenState"] != cellglenState || info["startedAt"] != before["startedAt"] || info["endAt"] != before["endAt"] || info["envdAccessToken"] != nil {
				t.Fatal("suspension changed original public identity or lease")
			}
			rows := suspensionList(t, f, "?state="+state)
			if len(rows) != 1 || rows[0]["sandboxID"] != id || rows[0]["state"] != "paused" || rows[0]["cellglenState"] != cellglenState || rows[0]["envdAccessToken"] != nil || len(suspensionList(t, f, "?state=running")) != 0 || len(suspensionList(t, f, "")) != 1 {
				t.Fatal("suspension list projection or filter lost state")
			}
			f.request(f.public, "GET", "/files?path=suspension-retained", "", data, 502)
		}
		op := []string{"resume-first", "resume-second", "resume-third"}[cycle]
		for range 2 {
			result := f.request(f.public, "POST", path+"/resume", `{"operationID":"`+op+`"}`, nil, 200)
			if result["sandboxID"] != id || result["envdAccessToken"] != created["envdAccessToken"] || result["state"] != "running" {
				t.Fatal("resume changed identity or token")
			}
		}
		for _, level := range levels {
			op := []string{"first", "second", "third"}[cycle] + "-a"
			if level == "hibernate" && len(levels) == 2 {
				op = "second-b"
			}
			f.request(f.public, "POST", path+"/suspend", `{"level":"`+level+`","operationID":"`+op+`"}`, nil, 409)
		}
		after, err := f.app.owned(context.Background(), id)
		if err != nil || after.Owner != instance.Owner || !slices.Equal(after.Ports, instance.Ports) || after.StorageBindingID != instance.StorageBindingID || !after.CreatedAt.Equal(instance.CreatedAt) || !after.ExpiresAt.Equal(instance.ExpiresAt) {
			t.Fatal("resume changed node authority, storage, port or original lease")
		}
		f.request(f.public, "GET", "/files?path=suspension-retained", "", data, 200)
		f.request(f.public, "POST", "/v2/sandboxes/"+id+"/connect", `{}`, nil, 200)
	}
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
}

func TestSuspensionHTTPLostACKAndUnavailableOwnerNeverPlaceReplacement(t *testing.T) {
	var armed atomic.Bool
	f := newControllerHTTPFixtureWithHandler(t, func(_ int, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/commands" && armed.CompareAndSwap(true, false) {
				next.ServeHTTP(&intentDeadlineRecorder{ResponseRecorder: httptest.NewRecorder(), writer: w}, r)
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					conn.Close()
				}
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	created := f.create(201)
	id := created["sandboxID"].(string)
	instance, err := f.app.owned(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	path := "/v1/sandboxes/" + id
	armed.Store(true)
	f.request(f.public, "POST", path+"/suspend", `{"level":"resident","operationID":"lost-pause"}`, nil, 502)
	info := f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 200)
	if info["state"] != "paused" {
		t.Fatal("lost ACK was treated as no effect")
	}
	f.request(f.public, "POST", path+"/suspend", `{"level":"resident","operationID":"lost-pause"}`, nil, 200)
	armed.Store(true)
	f.request(f.public, "POST", path+"/resume", `{"operationID":"lost-resume"}`, nil, 502)
	result := f.request(f.public, "POST", path+"/resume", `{"operationID":"lost-resume"}`, nil, 200)
	if result["sandboxID"] != id || result["envdAccessToken"] != created["envdAccessToken"] {
		t.Fatal("lost resume ACK replaced original handle")
	}
	owner, other := f.ownerAndOtherNode(instance.Owner)
	f.nodes[owner].Close()
	f.request(f.public, "POST", path+"/resume", `{"operationID":"owner-unavailable"}`, nil, 502)
	f.request(f.public, "POST", path+"/suspend", `{"level":"hibernate","operationID":"owner-unavailable"}`, nil, 502)
	f.request(f.public, "POST", path+"/suspend", `{"level":"remote","operationID":"owner-unavailable-remote"}`, nil, 502)
	f.engines[other].mu.Lock()
	count := len(f.engines[other].live)
	f.engines[other].mu.Unlock()
	if count != 0 {
		t.Fatal("unavailable original owner caused replacement execution")
	}
}

func TestSuspensionHTTPDeletionWinsOverResume(t *testing.T) {
	f := newControllerHTTPFixture(t)
	created := f.create(201)
	id := created["sandboxID"].(string)
	path := "/v1/sandboxes/" + id
	f.request(f.public, "POST", path+"/suspend", `{"level":"resident","operationID":"before-delete"}`, nil, 200)
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	f.request(f.public, "POST", path+"/resume", `{"operationID":"after-delete"}`, nil, 404)
	f.request(f.public, "POST", path+"/suspend", `{"level":"resident","operationID":"before-delete"}`, nil, 404)
	f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 404)
	f.request(f.public, "GET", "/v2/sandboxes?state=unknown", "", nil, 400)
	if len(suspensionList(t, f, "?state=paused,hibernated,remote-hibernated")) != 0 {
		t.Fatal("deleted suspended instance remained visible")
	}
}

func TestSuspensionHTTPPausedPaginationDoesNotRequireRunningDescriptor(t *testing.T) {
	f := newControllerHTTPFixture(t)
	var ids []string
	defer func() {
		for _, id := range ids {
			f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
		}
	}()
	for _, operation := range []string{"page-first", "page-second"} {
		created := f.create(201)
		id := created["sandboxID"].(string)
		ids = append(ids, id)
		f.request(f.public, "POST", "/v1/sandboxes/"+id+"/suspend",
			`{"level":"resident","operationID":"`+operation+`"}`, nil, 200)
	}
	rows := suspensionList(t, f, "?state=paused&limit=1")
	if len(rows) != 1 || rows[0]["state"] != "paused" || rows[0]["envdAccessToken"] != nil {
		t.Fatal("paused pagination lost authoritative metadata or disclosed credentials")
	}
}

// This adapter supplies an independent node-authoritative stopped instance at
// the consuming HTTP seam. It does not simulate publication success or qualify
// native/S3 behavior; those remain the Remote producer's integration coverage.
type remoteDetailsHTTPService struct {
	nodeagent.Service
	instance  core.Instance
	reads     atomic.Int32
	mutations atomic.Int32
}

func (s *remoteDetailsHTTPService) Instance(_ context.Context, id string) (core.Instance, error) {
	s.reads.Add(1)
	if id != s.instance.ID {
		return core.Instance{}, nodeagent.ErrNotFound
	}
	return s.instance, nil
}

func (s *remoteDetailsHTTPService) Create(context.Context, nodeagent.CreateRequest) (core.Instance, error) {
	s.mutations.Add(1)
	return core.Instance{}, nodeagent.ErrConflict
}

func (s *remoteDetailsHTTPService) RestoreSandbox(context.Context, string, nodeagent.CreateRequest) (core.Instance, error) {
	s.mutations.Add(1)
	return core.Instance{}, nodeagent.ErrConflict
}

func (s *remoteDetailsHTTPService) RestoreCheckpoint(context.Context, checkpointstore.Receipt, nodeagent.CreateRequest) (core.Instance, error) {
	s.mutations.Add(1)
	return core.Instance{}, nodeagent.ErrConflict
}

func (s *remoteDetailsHTTPService) Suspend(context.Context, string, string, string) (core.Instance, error) {
	s.mutations.Add(1)
	return core.Instance{}, nodeagent.ErrConflict
}

func (s *remoteDetailsHTTPService) Resume(context.Context, string, string) (core.Instance, error) {
	s.mutations.Add(1)
	return core.Instance{}, nodeagent.ErrConflict
}

func (s *remoteDetailsHTTPService) SetTimeout(context.Context, nodeagent.TimeoutRequest) (core.Instance, error) {
	s.mutations.Add(1)
	return core.Instance{}, nodeagent.ErrConflict
}

func TestSuspensionHTTPRemoteDetailsWithoutVersionDoNotGrantConnectionOrWake(t *testing.T) {
	f := newControllerHTTPFixtureWithNodeConfiguration(t, nil, 1, 1, nil, func(_ int, cfg *nodeagent.Config) {
		cfg.HTTPPorts = []int{3000, 8080}
		cfg.PortMax = cfg.PortMin + 2
	})
	created := f.create(http.StatusCreated)
	id := created["sandboxID"].(string)
	before := f.request(f.public, http.MethodGet, "/sandboxes/"+id, "", nil, http.StatusOK)
	original, err := f.app.owned(context.Background(), id)
	if err != nil || len(original.Ports) != 3 {
		t.Fatalf("original full-port authority unavailable: %v", err)
	}
	node, err := f.app.router.resolve(id)
	if err != nil {
		t.Fatal(err)
	}
	sourceService := node.service
	defer func() {
		node.service = sourceService
		f.request(f.public, http.MethodDelete, "/sandboxes/"+id, "", nil, http.StatusNoContent)
	}()
	stopped := original
	stopped.State = "remote-hibernated"
	stopped.EnvdObservation = core.EnvdObservation{}
	authority := &remoteDetailsHTTPService{Service: sourceService, instance: stopped}
	node.service = authority
	for range 2 {
		info := f.request(f.public, http.MethodGet, "/sandboxes/"+id, "", nil, http.StatusOK)
		if info["state"] != "paused" || info["cellglenState"] != "remote-hibernated" {
			t.Fatal("remote metadata did not retain authoritative stopped state")
		}
		for _, field := range []string{"clientID", "sandboxID", "templateID", "cpuCount", "memoryMB", "diskSizeMB", "startedAt", "endAt", "metadata", "allowInternetAccess"} {
			if !reflect.DeepEqual(info[field], before[field]) {
				t.Fatalf("remote details changed original %s", field)
			}
		}
		if _, present := info["envdAccessToken"]; present {
			t.Fatal("stopped metadata disclosed a connection token")
		}
		if _, present := info["envdVersion"]; present {
			t.Fatal("stopped metadata backfilled the original process version")
		}
		denied := f.request(f.public, http.MethodPost, "/v2/sandboxes/"+id+"/connect", `{}`, nil, http.StatusConflict)
		if _, present := denied["envdAccessToken"]; present {
			t.Fatal("failed auto-resume connect disclosed a token")
		}
	}
	// Each connect on a suspended sandbox attempts Resume (2 loops = 2 Resume calls)
	// and when Resume fails with conflict, never discloses a token or mutates stopped metadata.
	if authority.reads.Load() != 4 || authority.mutations.Load() != 2 || !reflect.DeepEqual(authority.instance, stopped) {
		t.Fatal("GET/connect mutated stopped identity, whole ports, lease or observation")
	}
	retained, err := sourceService.Instance(context.Background(), id)
	if err != nil || !reflect.DeepEqual(retained, original) {
		t.Fatal("metadata projection mutated original node custody")
	}
}

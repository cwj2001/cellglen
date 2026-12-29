package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/nodeagent/checkpointtest"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Stateful Service adapter at the agreed HTTP routing seam. Lifecycle/native
// behavior is covered by real-journal/Store assets and native qualification;
// an unexpected legacy/data call has no adapter and must not be made here.
type checkpointHTTPAccepted struct {
	request  nodeagent.CreateRequest
	receipt  checkpointstore.Receipt
	instance core.Instance
}
type checkpointHTTPAuthority struct {
	nodeagent.Service
	mu                                          sync.Mutex
	owner                                       core.ExecutionOwner
	accepted                                    map[string]checkpointHTTPAccepted
	publications                                map[string]checkpointstore.Receipt
	contacts, imports, creates                  int
	lostRestoreACK, lostPublishACK, unavailable bool
	dynamicTemplate                             bool
	restoreErr                                  error
	templateID                                  string
	checkpoints                                 *checkpointstore.Store
}

func (a *checkpointHTTPAuthority) RestoreCheckpoint(_ context.Context, receipt checkpointstore.Receipt, request nodeagent.CreateRequest) (core.Instance, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.contacts++
	if a.unavailable {
		return core.Instance{}, &nodeagent.Error{Code: "transport_uncertain", Pending: true, Started: true}
	}
	if a.restoreErr != nil {
		return core.Instance{}, a.restoreErr
	}
	admission := request.CheckpointAdmission
	request.CheckpointAdmission = ""
	accepted, exists := a.accepted[request.OperationID]
	if exists {
		x, _ := json.Marshal(accepted.request)
		y, _ := json.Marshal(request)
		if string(x) != string(y) || accepted.receipt != receipt {
			return core.Instance{}, &nodeagent.Error{Code: "operation_conflict", Cleaned: true}
		}
	} else {
		if admission == nodeagent.CheckpointReplayOnly {
			return core.Instance{}, &nodeagent.Error{Code: "not_accepted", Cleaned: true}
		}
		if admission == nodeagent.CheckpointStaticOnly && a.dynamicTemplate {
			return core.Instance{}, &nodeagent.Error{Code: "template_manifest_mismatch", Cleaned: true}
		}
		a.imports++
		a.creates++
		ready := time.Now().UTC()
		accepted = checkpointHTTPAccepted{request: request, receipt: receipt, instance: core.Instance{ID: request.ID, Owner: a.owner, TemplateID: request.TemplateID, AccessToken: strings.Repeat("t", 64), CreatedAt: ready, ExpiresAt: ready.Add(time.Duration(request.TimeoutSeconds) * time.Second), State: "running"}}
		origin := core.EnvdObservationOrigin{Owner: a.owner, SandboxID: request.ID, OperationKey: "restore:" + request.OperationID}
		accepted.instance.EnvdObservation = core.EnvdObservation{Version: "0.12.4-fixture.restore", Origin: origin}
		if !accepted.instance.AcceptEnvdObservation(origin) {
			panic("invalid explicit receiver observation fixture")
		}
		a.accepted[request.OperationID] = accepted
	}
	if a.lostRestoreACK {
		a.lostRestoreACK = false
		return accepted.instance, &nodeagent.Error{Code: "transport_uncertain", Pending: true, Started: true}
	}
	return accepted.instance, nil
}
func (a *checkpointHTTPAuthority) CheckpointInfo(ctx context.Context, receipt checkpointstore.Receipt) (checkpointstore.Descriptor, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.contacts++
	if a.unavailable {
		return checkpointstore.Descriptor{}, &nodeagent.Error{Code: "transport_uncertain", Pending: true, Started: true}
	}
	if a.checkpoints != nil {
		desc, err := a.checkpoints.Inspect(ctx, receipt)
		if errors.Is(err, checkpointstore.ErrCorrupt) {
			return desc, &nodeagent.Error{Code: "checkpoint_corrupt"}
		}
		return desc, err
	}
	return checkpointstore.Descriptor{ID: receipt.ID, TemplateID: a.templateID, ArchiveBytes: 1024, ArchiveSHA256: strings.Repeat("c", 64), Runtime: checkpointstore.RuntimeIdentity{EnvdSHA256: strings.Repeat("a", 64)}}, nil
}
func (a *checkpointHTTPAuthority) PublishCheckpoint(_ context.Context, snapshotID, operationID string) (checkpointstore.Receipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.contacts++
	if a.unavailable {
		return checkpointstore.Receipt{}, &nodeagent.Error{Code: "transport_uncertain", Pending: true, Started: true}
	}
	receipt, exists := a.publications[operationID]
	if !exists {
		receipt = checkpointstore.Receipt{Version: 1, ID: "shared-" + snapshotID, ManifestSHA256: strings.Repeat("b", 64)}
		a.publications[operationID] = receipt
	}
	if a.lostPublishACK {
		a.lostPublishACK = false
		return checkpointstore.Receipt{}, &nodeagent.Error{Code: "operation_pending", Pending: true, Started: true}
	}
	return receipt, nil
}
func checkpointHTTPNode(id string, authority *checkpointHTTPAuthority) *executionNode {
	owner := core.ExecutionOwner{NodeID: id, Incarnation: id + "-incarnation", Generation: 1}
	authority.owner = owner
	return &executionNode{config: core.NodeConfig{ID: id, TemplateID: "template", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 1024, MaxInstances: 4}, info: nodeagent.NodeInfo{Owner: owner, RouteTag: core.ExecutionRouteTag(id, owner.Incarnation, "cluster")}, service: authority, seen: time.Now(), heartbeat: core.NodeHeartbeat{Accepting: true}}
}
func checkpointHTTPServer(t *testing.T, router *executionRouter, timeout int) *httptest.Server {
	t.Helper()
	return serveCheckpointHTTPGateway(t, &sandboxGateway{
		cfg:    Config{ManagementBodyTimeoutSeconds: 2, ClusterID: "cluster", TemplateID: "template", DefaultTimeoutSeconds: timeout, MaxTimeoutSeconds: 3600},
		router: router,
	})
}

func serveCheckpointHTTPGateway(t *testing.T, gateway *sandboxGateway) *httptest.Server {
	t.Helper()
	gateway.apiKeyHash = sha256.Sum256([]byte("fixture-management-key"))
	mux := http.NewServeMux()
	gateway.registerCheckpointRoutes(mux)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}
func checkpointHTTPRequest(t *testing.T, server *httptest.Server, method, path string, body []byte) (int, []byte) {
	t.Helper()
	request, err := http.NewRequest(method, server.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-API-KEY", "fixture-management-key")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	result, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, result
}

type checkpointFidelityReceiver struct {
	*checkpointHTTPAuthority
	plan checkpointstore.RestorePlan
}

func (a *checkpointFidelityReceiver) PlanCheckpointRestore(_ context.Context, receipt checkpointstore.Receipt, target nodeagent.CheckpointPlanTarget) (checkpointstore.RestorePlan, error) {
	if receipt.ID != "cp" || receipt.Version != 2 || target.TemplateID == "" {
		return checkpointstore.RestorePlan{}, &nodeagent.Error{Code: "checkpoint_invalid"}
	}
	return a.plan, nil
}

func (a *checkpointFidelityReceiver) RestoreCheckpointWithPlan(ctx context.Context, receipt checkpointstore.Receipt, request nodeagent.CreateRequest) (core.Instance, checkpointstore.RestorePlan, error) {
	if request.MinFidelity != checkpointstore.FidelityRootfs {
		return core.Instance{}, checkpointstore.RestorePlan{}, &nodeagent.Error{Code: "checkpoint_incompatible"}
	}
	instance, err := a.checkpointHTTPAuthority.RestoreCheckpoint(ctx, receipt, request)
	return instance, a.plan, err
}

func (a *checkpointFidelityReceiver) RestoreCheckpoint(ctx context.Context, receipt checkpointstore.Receipt, request nodeagent.CreateRequest) (core.Instance, error) {
	if a.plan.Downgraded() {
		return core.Instance{}, &nodeagent.Error{Code: "checkpoint_incompatible"}
	}
	return a.checkpointHTTPAuthority.RestoreCheckpoint(ctx, receipt, request)
}

func TestCheckpointTemplateRouting(t *testing.T) {
	for _, tc := range []struct {
		name, fields           string
		heterogeneous          bool
		wantNode, wantTemplate string
	}{
		{"no receiver for captured template", "", false, "", ""},
		{"pinned foreign default", `,"nodeID":"node-a"`, false, "", ""},
		{"pinned foreign catalog", `,"nodeID":"node-a"`, true, "", ""},
		{"implicit across fleet", "", true, "node-b", "python"},
		{"explicit cross-template", `,"nodeID":"node-a","templateID":"node20"`, false, "node-a", "node20"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := newExecutionRouter(time.Minute)
			install := func(id string, plan checkpointstore.RestorePlan, templates ...string) *checkpointHTTPAuthority {
				t.Helper()
				authority := &checkpointHTTPAuthority{templateID: "python", accepted: make(map[string]checkpointHTTPAccepted)}
				node := checkpointHTTPNode(id, authority)
				node.service = &checkpointFidelityReceiver{authority, plan}
				node.config.TemplateID = templates[0]
				tpl, _ := node.templateFor(templates[0])
				for _, name := range templates {
					tpl.TemplateID = name
					node.info.TemplateCatalog = append(node.info.TemplateCatalog, tpl)
				}
				node.capabilityObserved = true
				if err := router.install(node); err != nil {
					t.Fatal(err)
				}
				return authority
			}
			cold := checkpointstore.RestorePlan{Fidelity: checkpointstore.FidelityRootfs, Reasons: []checkpointstore.DowngradeReason{checkpointstore.ReasonTemplateABIMismatch}}
			var a *checkpointHTTPAuthority
			if tc.heterogeneous {
				a = install("node-a", cold, "node20", "rust")
				install("node-b", checkpointstore.RestorePlan{Fidelity: checkpointstore.FidelityMemory}, "go", "python")
			} else {
				a = install("node-a", cold, "node20")
			}
			srv := checkpointHTTPServer(t, router, 90)
			prefix := `{"manifestVersion":2,"manifestSHA256":"` + strings.Repeat("b", 64) + `"` + tc.fields
			for _, op := range []string{"plan", "restore"} {
				body, want := prefix, 200
				if op == "restore" {
					// Permission for a cold boot is not a template override.
					body += `,"minFidelity":"rootfs","allowDowngrade":true`
					want = 201
				}
				if tc.wantNode == "" {
					want = 409
				}
				status, data := checkpointHTTPRequest(t, srv, "POST", "/v1/checkpoints/cp/"+op, []byte(body+`}`))
				if status != want {
					t.Fatalf("%s: status %d, want %d", op, status, want)
				}
				if want == 409 {
					continue
				}
				var got struct{ NodeID, TemplateID, SandboxID, Fidelity string }
				if err := json.Unmarshal(data, &got); err != nil {
					t.Fatal(err)
				}
				if op == "restore" {
					owner, err := router.resolve(got.SandboxID)
					if err != nil {
						t.Fatal(err)
					}
					got.NodeID = owner.config.ID
				}
				if got.NodeID != tc.wantNode || got.TemplateID != tc.wantTemplate {
					t.Fatalf("%s selected %+v", op, got)
				}
			}
			if tc.wantNode != "node-a" && a.imports != 0 {
				t.Fatal("foreign template received an implicit restore")
			}
		})
	}
}

func TestCheckpointHTTPPlanAndDowngradeReplay(t *testing.T) {
	router := newExecutionRouter(time.Minute)
	authority := &checkpointHTTPAuthority{templateID: "template", accepted: make(map[string]checkpointHTTPAccepted), lostRestoreACK: true}
	node := checkpointHTTPNode("receiver", authority)
	node.service = &checkpointFidelityReceiver{authority, checkpointstore.RestorePlan{
		Fidelity: checkpointstore.FidelityRootfs, Reasons: []checkpointstore.DowngradeReason{checkpointstore.ReasonVMMEngineMismatch},
	}}
	if err := router.install(node); err != nil {
		t.Fatal(err)
	}
	srv := checkpointHTTPServer(t, router, 90)
	const path = "/v1/checkpoints/cp/"
	prefix := `{"manifestVersion":2,"manifestSHA256":"` + strings.Repeat("b", 64) + `"`
	for _, fields := range []string{"", `,"nodeID":"receiver"`} {
		status, body := checkpointHTTPRequest(t, srv, "POST", path+"plan", []byte(prefix+fields+`}`))
		var result struct {
			NodeID, TemplateID, Fidelity, DowngradeReason string
			Reasons                                       []string
		}
		if status != 200 || json.Unmarshal(body, &result) != nil || result.NodeID != "receiver" || result.TemplateID != "template" ||
			result.Fidelity != "rootfs" || result.DowngradeReason != "vmm_engine_mismatch" || len(result.Reasons) != 1 || result.Reasons[0] != result.DowngradeReason {
			t.Fatalf("plan: %d %s", status, body)
		}
	}
	checkpointExpectError(t, srv, "POST", path+"plan", []byte(prefix+`,"operationID":"mutate"}`), 400, "")
	for _, fields := range []string{`"minFidelity":"unknown"`, `"minFidelity":null`, `"allowDowngrade":null`,
		`"allowDowngrade":false,"allowDowngrade":true`, `"allowDowngrade":false,"AllowDowngrade":true`} {
		checkpointExpectError(t, srv, "POST", path+"restore", []byte(prefix+`,`+fields+`}`), 400, "")
	}
	for _, fields := range []string{"", `,"minFidelity":"rootfs"`, `,"allowDowngrade":true`, `,"minFidelity":"memory","allowDowngrade":true`} {
		checkpointExpectError(t, srv, "POST", path+"restore", []byte(prefix+fields+`}`), 409, "")
	}
	if authority.creates != 0 || authority.imports != 0 {
		t.Fatal("dry-run or strict restore admitted cold work")
	}
	status, pending := checkpointHTTPRequest(t, srv, "POST", path+"restore", []byte(prefix+`,"minFidelity":"rootfs","allowDowngrade":true}`))
	var saved checkpointRestoreRequest
	if status != 202 || json.Unmarshal(pending, &saved) != nil || !saved.AllowDowngrade || saved.MinFidelity != checkpointstore.FidelityRootfs {
		t.Fatalf("lost permission in continuation: %d %s", status, pending)
	}
	status, body := checkpointHTTPRequest(t, srv, "POST", path+"restore", pending)
	var ready struct{ SandboxID, Fidelity, DowngradeReason string }
	if status != 201 || json.Unmarshal(body, &ready) != nil || ready.SandboxID != saved.SandboxID || ready.Fidelity != "rootfs" ||
		ready.DowngradeReason != "vmm_engine_mismatch" || authority.imports != 1 || authority.creates != 1 {
		t.Fatalf("wrong ready restore: status=%d result=%+v", status, ready)
	}
}

func TestCheckpointRestorePublicationAndPinnedReplay(t *testing.T) {
	ctx := t.Context()
	builder := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 0)
	db := builder.app.policy.db
	receiver := &checkpointHTTPAuthority{accepted: make(map[string]checkpointHTTPAccepted), templateID: "template"}
	node := checkpointHTTPNode("receiver", receiver)
	tpl, _ := node.templateFor("template")
	tpl.ManifestSHA256 = strings.Repeat("a", 64)
	node.info.TemplateCatalog = []nodeagent.TemplateInfo{tpl}
	node.capabilityObserved = true
	router := newExecutionRouter(time.Minute)
	if err := router.install(node); err != nil {
		t.Fatal(err)
	}
	gw := &sandboxGateway{router: router, templateMetadata: db, cfg: Config{ManagementBodyTimeoutSeconds: 2, DefaultTimeoutSeconds: 90, MaxTimeoutSeconds: 3600}}
	server := serveCheckpointHTTPGateway(t, gw)
	const path = "/v1/checkpoints/cp/restore"
	post := func(body []byte, want int) []byte {
		t.Helper()
		status, data := checkpointHTTPRequest(t, server, "POST", path, body)
		if status != want {
			t.Fatalf("restore %s: %d want %d: %s", body, status, want, data)
		}
		return data
	}
	fresh := func(name string, want int) []byte {
		t.Helper()
		return post([]byte(`{"templateID":"`+name+`","manifestSHA256":"`+strings.Repeat("b", 64)+`"}`), want)
	}
	both := func(want int) {
		t.Helper()
		fresh("py", want)
		fresh("", want)
	}
	// Unmanaged catalog observations are pinned too.
	fresh("template", 201)
	rec := templatebuild.BuildRecord{BuildID: "build-1", Spec: templatebuild.BuildSpec{TemplateID: "template", Alias: "py"}, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := db.ReserveTemplate(ctx, rec); err != nil {
		t.Fatal(err)
	}
	both(409)
	// With no single default, the checkpoint itself selects the template.
	other := tpl
	other.TemplateID = "other"
	node.info.TemplateCatalog = []nodeagent.TemplateInfo{other, tpl}
	fresh("", 409)
	node.info.TemplateCatalog = []nodeagent.TemplateInfo{tpl}
	rec.Status, rec.ManifestSHA256 = templatebuild.StatusReady, tpl.ManifestSHA256
	if err := db.UpdateTemplateBuild(ctx, rec); err != nil {
		t.Fatal(err)
	}
	node.info.TemplateCatalog[0].ManifestSHA256 = strings.Repeat("c", 64)
	both(409)
	if cat, _, err := gw.visibleTemplates(ctx, false); err != nil || len(cat.Templates) != 0 {
		t.Fatalf("stale generation in installed catalog: %+v, %v", cat, err)
	}
	if cat, _, err := gw.visibleTemplates(ctx, true); err != nil || len(cat.Templates) != 1 || cat.Templates[0].ManifestSHA256 != tpl.ManifestSHA256 || cat.Templates[0].ReadyNodes != 0 {
		t.Fatalf("wrong uninstalled generation: %+v, %v", cat, err)
	}
	if receiver.creates != 1 {
		t.Fatal("unpublished generation reached restore admission")
	}
	node.info.TemplateCatalog[0] = tpl
	receiver.dynamicTemplate = true
	receiver.restoreErr = &nodeagent.Error{Code: "template_manifest_mismatch", Cleaned: true}
	fresh("py", 409)
	receiver.restoreErr = &nodeagent.Error{Code: "checkpoint_unavailable", Pending: true}
	unaccepted := fresh("py", 202)
	retry := fresh("", 202)
	receiver.restoreErr = nil
	var absent checkpointRestoreRequest
	if json.Unmarshal(unaccepted, &absent) != nil || absent.SandboxID == "" || absent.OperationID == "" || absent.TemplateManifestSHA256 != tpl.ManifestSHA256 {
		t.Fatalf("missing pre-admission continuation: %s", unaccepted)
	}
	if _, exists := receiver.accepted[absent.OperationID]; exists || receiver.imports != 1 || receiver.creates != 1 {
		t.Fatal("pending response was not before acceptance")
	}
	// A continuation may make its first admission while publication matches.
	post(retry, 201)
	receiver.lostRestoreACK = true
	saved := fresh("py", 202)
	var pending checkpointRestoreRequest
	if json.Unmarshal(saved, &pending) != nil || pending.TemplateID != "template" || pending.TemplateManifestSHA256 != tpl.ManifestSHA256 {
		t.Fatalf("missing canonical generation on pending restore: %s", saved)
	}
	checkReplay := func(want int) {
		t.Helper()
		post(unaccepted, want)
		post(saved, 201)
		if _, exists := receiver.accepted[absent.OperationID]; exists || receiver.imports != 3 || receiver.creates != 3 {
			t.Fatalf("continuation admitted new work: imports=%d creates=%d", receiver.imports, receiver.creates)
		}
	}
	previous, err := db.BeginTemplateDelete(ctx, "template")
	if err != nil {
		t.Fatal(err)
	}
	both(409)
	checkReplay(409)
	if err := db.CompleteTemplateDelete(ctx, previous); err != nil {
		t.Fatal(err)
	}
	// A stale dynamic catalog entry is not a static template after deletion.
	checkReplay(409)
	rec.BuildID = "build-2"
	if err := db.ReserveTemplate(ctx, rec); err != nil {
		t.Fatal(err)
	}
	checkReplay(409)
	rec.ManifestSHA256 = strings.Repeat("d", 64)
	if err := db.UpdateTemplateBuild(ctx, rec); err != nil {
		t.Fatal(err)
	}
	checkReplay(409) // Published generation differs from the node.
	node.info.TemplateCatalog[0].ManifestSHA256 = rec.ManifestSHA256
	checkReplay(409) // Both differ from the saved generation.
	if err := builder.app.policy.Close(); err != nil {
		t.Fatal(err)
	}
	both(503)
	checkReplay(503)
	for _, result := range receiver.accepted {
		if result.request.TemplateID != "template" || result.request.TemplateManifestSHA256 != tpl.ManifestSHA256 {
			t.Fatalf("wrong receiver command: %+v", result.request)
		}
	}
}

func TestExplicitCheckpointAdmissionAndReplay(t *testing.T) {
	d := newExecutionRouter(time.Minute)
	target := &checkpointHTTPAuthority{templateID: "template", accepted: make(map[string]checkpointHTTPAccepted), lostRestoreACK: true}
	n := checkpointHTTPNode("receiver", target)
	if err := d.install(n); err != nil {
		t.Fatal(err)
	}
	srv := checkpointHTTPServer(t, d, 90)
	const path = "/v1/checkpoints/cp/restore"
	body := []byte(`{"manifestSHA256":"` + strings.Repeat("b", 64) + `","nodeID":"receiver"}`)
	status, saved := checkpointHTTPRequest(t, srv, "POST", path, body)
	if status != 202 {
		t.Fatalf("expected lost ACK: %d %s", status, saved)
	}
	setSchedulingTestTaints(d, map[string][]NodeTaint{"receiver": {{Key: "pool", Effect: TaintEffectNoSchedule}}})
	if status, _ := checkpointHTTPRequest(t, srv, "POST", path, body); status != 503 {
		t.Fatalf("new explicit restore bypassed taint: %d", status)
	}
	if status, data := checkpointHTTPRequest(t, srv, "POST", path, saved); status != 201 {
		t.Fatalf("accepted restore did not replay: %d %s", status, data)
	}
	var unaccepted checkpointRestoreRequest
	if err := json.Unmarshal(saved, &unaccepted); err != nil {
		t.Fatal(err)
	}
	unaccepted.OperationID = "different"
	other, _ := json.Marshal(unaccepted)
	if status, _ := checkpointHTTPRequest(t, srv, "POST", path, other); status != 503 || target.creates != 1 {
		t.Fatalf("saved route authorized new work: status=%d creates=%d", status, target.creates)
	}
}

func TestSharedRestoreHTTPUnknownDescriptorReplaysSameReceiverSIDAfterControllerRestart(t *testing.T) {
	for _, tc := range []struct {
		name            string
		versionField    string
		manifestVersion int
		receiptVersion  int
	}{
		{name: "omitted", receiptVersion: 1},
		{name: "zero", versionField: `,"manifestVersion":0`, receiptVersion: 1},
		{name: "v1", versionField: `,"manifestVersion":1`, manifestVersion: 1, receiptVersion: 1},
		{name: "v2", versionField: `,"manifestVersion":2`, manifestVersion: 2, receiptVersion: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testSharedRestoreReplay(t, tc.versionField, tc.manifestVersion, tc.receiptVersion)
		})
	}
}

func testSharedRestoreReplay(t *testing.T, manifestVersionField string, manifestVersion, receiptVersion int) {
	t.Helper()
	router := newExecutionRouter(time.Minute)
	source := &checkpointHTTPAuthority{unavailable: true, accepted: make(map[string]checkpointHTTPAccepted), publications: make(map[string]checkpointstore.Receipt)}
	target := &checkpointHTTPAuthority{templateID: "template", lostRestoreACK: true, accepted: make(map[string]checkpointHTTPAccepted), publications: make(map[string]checkpointstore.Receipt)}
	if err := router.install(checkpointHTTPNode("source", source)); err != nil {
		t.Fatal(err)
	}
	if err := router.install(checkpointHTTPNode("receiver", target)); err != nil {
		t.Fatal(err)
	}
	server := checkpointHTTPServer(t, router, 90)
	status, body := checkpointHTTPRequest(t, server, http.MethodPost, "/v1/checkpoints/committed/restore", []byte(`{"manifestSHA256":"`+strings.Repeat("b", 64)+`","nodeID":"receiver","operationID":"same-operation"`+manifestVersionField+`}`))
	var descriptor checkpointRestoreRequest
	if json.Unmarshal(body, &descriptor) != nil || status != 202 || descriptor.State != "unknown" || descriptor.Version != 1 || descriptor.ManifestVersion != manifestVersion || descriptor.SandboxID == "" || descriptor.NodeID != "receiver" || descriptor.NodeIncarnation != "receiver-incarnation" || descriptor.Generation != 1 || descriptor.Timeout == nil || *descriptor.Timeout != 90 || descriptor.ManifestSHA256 == "" || descriptor.TemplateID != "template" || descriptor.CPUCount != 1 || descriptor.MemoryMB != 128 || descriptor.DiskSizeMB != 1024 || bytes.Contains(body, []byte("envdAccessToken")) {
		t.Fatal("unknown restore lacked complete non-ready replay descriptor")
	}
	server.Close()
	replacement := checkpointHTTPServer(t, router, 5)
	status, replayed := checkpointHTTPRequest(t, replacement, http.MethodPost, "/v1/checkpoints/committed/restore", body)
	var ready map[string]any
	if json.Unmarshal(replayed, &ready) != nil || status != 201 || ready["sandboxID"] != descriptor.SandboxID || ready["envdAccessToken"] == "" || ready["envdVersion"] != "0.12.4-fixture.restore" || ready["fidelity"] != "memory" || ready["downgradeReason"] != "" {
		t.Fatal("saved descriptor did not converge to same ready execution")
	}
	target.mu.Lock()
	creates := target.creates
	gotReceiptVersion := target.accepted["same-operation"].receipt.Version
	target.mu.Unlock()
	if gotReceiptVersion != receiptVersion {
		t.Fatalf("restore receipt version = %d, want %d", gotReceiptVersion, receiptVersion)
	}
	source.mu.Lock()
	sourceCalls := source.contacts
	source.mu.Unlock()
	if creates != 1 || sourceCalls != 0 {
		t.Fatal("uncertain restore selected another node or reexecuted accepted target")
	}
	descriptor.NodeIncarnation = "new-incarnation"
	changed, _ := json.Marshal(descriptor)
	status, _ = checkpointHTTPRequest(t, replacement, http.MethodPost, "/v1/checkpoints/committed/restore", changed)
	if status != 409 {
		t.Fatal("saved full owner was silently rebound")
	}
}
func TestSharedReceiptInfoNeverNeedsSourceAndPublicationIdentityIsStable(t *testing.T) {
	router := newExecutionRouter(time.Minute)
	source := &checkpointHTTPAuthority{unavailable: true, lostPublishACK: true, accepted: make(map[string]checkpointHTTPAccepted), publications: make(map[string]checkpointstore.Receipt)}
	target := &checkpointHTTPAuthority{accepted: make(map[string]checkpointHTTPAccepted), publications: make(map[string]checkpointstore.Receipt)}
	sourceNode := checkpointHTTPNode("source", source)
	if err := router.install(sourceNode); err != nil {
		t.Fatal(err)
	}
	if err := router.install(checkpointHTTPNode("receiver", target)); err != nil {
		t.Fatal(err)
	}
	server := checkpointHTTPServer(t, router, 60)
	status, body := checkpointHTTPRequest(t, server, http.MethodGet, "/v1/checkpoints/committed?manifestSHA256="+strings.Repeat("b", 64)+"&nodeID=receiver", nil)
	var descriptor checkpointstore.Descriptor
	if json.Unmarshal(body, &descriptor) != nil || status != 200 || descriptor.Runtime.EnvdSHA256 != strings.Repeat("a", 64) {
		t.Fatal("receiver-only receipt info failed")
	}
	source.mu.Lock()
	contacts := source.contacts
	source.unavailable = false
	source.mu.Unlock()
	if contacts != 0 {
		t.Fatal("receipt info consulted unavailable source")
	}
	snapshotID, err := core.NewExecutionID(sourceNode.info.RouteTag, true)
	if err != nil {
		t.Fatal(err)
	}
	status, body = checkpointHTTPRequest(t, server, http.MethodPost, "/v1/snapshots/"+snapshotID+"/publish", []byte(`{}`))
	var pending checkpointPublishRequest
	if json.Unmarshal(body, &pending) != nil || status != 202 || pending.OperationID != snapshotID || pending.SnapshotID != snapshotID || pending.NodeIncarnation != "source-incarnation" || pending.State != "unknown" {
		t.Fatal("publication default identity changed or pending looked ready")
	}
	status, body = checkpointHTTPRequest(t, server, http.MethodPost, "/v1/snapshots/"+snapshotID+"/publish", body)
	var receipt checkpointstore.Receipt
	if json.Unmarshal(body, &receipt) != nil || status != 201 || receipt.Version != 1 || receipt.ManifestSHA256 == "" {
		t.Fatal("same publication descriptor did not resolve receipt")
	}
	source.mu.Lock()
	count := len(source.publications)
	source.mu.Unlock()
	if count != 1 {
		t.Fatal("publication replay invented another shared identity")
	}
}

func checkpointGatewayWithStore(t *testing.T, cfg checkpointstore.Config) (*httptest.Server, *checkpointstore.Store) {
	t.Helper()
	store, err := checkpointstore.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// No execution router or cluster policy: these routes operate on S3 only.
	server := serveCheckpointHTTPGateway(t, &sandboxGateway{cfg: Config{ManagementBodyTimeoutSeconds: 2}, checkpoints: store})
	return server, store
}

func checkpointListPage(t *testing.T, server *httptest.Server, query string) checkpointstore.ListPage {
	t.Helper()
	status, body := checkpointHTTPRequest(t, server, http.MethodGet, "/v1/checkpoints"+query, nil)
	var page checkpointstore.ListPage
	if err := json.Unmarshal(body, &page); status != http.StatusOK || err != nil || page.Items == nil {
		t.Fatalf("list %q: status=%d body=%s err=%v", query, status, body, err)
	}
	return page
}

func checkpointExpectError(t *testing.T, server *httptest.Server, method, path string, request []byte, wantStatus int, wantMessage string) {
	t.Helper()
	status, body := checkpointHTTPRequest(t, server, method, path, request)
	var response struct {
		Code    int
		Message string
	}
	if err := json.Unmarshal(body, &response); status != wantStatus || err != nil || response.Code != wantStatus || response.Message == "" || (wantMessage != "" && response.Message != wantMessage) {
		t.Fatalf("%s %s: status=%d body=%s, want %d %q", method, path, status, body, wantStatus, wantMessage)
	}
}

func TestCheckpointManagementLifecycle(t *testing.T) {
	fixture := checkpointtest.New(t)
	server, store := checkpointGatewayWithStore(t, fixture.Config)
	ctx := context.Background()
	base := checkpointtest.Publish(t, store, "A_base-1", []byte("base"), nil)
	baseInfo, err := store.Inspect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	child := checkpointtest.Publish(t, store, "b-child", []byte("diff"), &checkpointstore.ParentRef{
		CheckpointID: base.ID, BaseArchiveSHA256: baseInfo.ArchiveSHA256, BaseArchiveBytes: baseInfo.ArchiveBytes,
	})
	childInfo, err := store.Inspect(ctx, child)
	if err != nil {
		t.Fatal(err)
	}
	pin := checkpointstore.Pin{
		Version: 1, CheckpointID: child.ID, ManifestSHA256: child.ManifestSHA256,
		SandboxID: "suspended", NodeID: "execution", PinnedAt: time.Now().UTC(),
	}
	if err := store.PutPin(ctx, pin); err != nil {
		t.Fatal(err)
	}

	page := checkpointListPage(t, server, "?limit=200")
	if len(page.Items) != 2 || page.NextCursor != "" {
		t.Fatalf("complete checkpoint list: %+v", page)
	}
	gotBase, gotChild := page.Items[0], page.Items[1]
	if gotBase.ID != base.ID || gotBase.ManifestSHA256 != base.ManifestSHA256 || gotBase.Version != 1 ||
		gotBase.ArchiveBytes != baseInfo.ArchiveBytes || gotBase.TotalBytes != baseInfo.ArchiveBytes ||
		gotBase.CreatedAt.IsZero() || gotBase.ParentCheckpointID != "" || gotBase.Pinned || gotBase.PinnedCount != 0 {
		t.Fatalf("full checkpoint summary: %+v", gotBase)
	}
	if gotChild.ID != child.ID || gotChild.ManifestSHA256 != child.ManifestSHA256 || gotChild.Version != 2 ||
		gotChild.ArchiveBytes != childInfo.ArchiveBytes || gotChild.BaseArchiveBytes != baseInfo.ArchiveBytes ||
		gotChild.TotalBytes != childInfo.ArchiveBytes+baseInfo.ArchiveBytes || gotChild.CreatedAt.IsZero() ||
		gotChild.ParentCheckpointID != base.ID || !gotChild.Pinned || gotChild.PinnedCount != 1 {
		t.Fatalf("incremental checkpoint summary: %+v", gotChild)
	}
	if page := checkpointListPage(t, server, "?limit=1"); len(page.Items) != 1 || page.Items[0] != gotBase || page.NextCursor != base.ID {
		t.Fatalf("first page: %+v", page)
	}
	if page := checkpointListPage(t, server, "?limit=1&cursor="+base.ID); len(page.Items) != 1 || page.Items[0] != gotChild || page.NextCursor != "" {
		t.Fatalf("second page: %+v", page)
	}
	for _, cursor := range []string{"A", "z" + strings.Repeat("_", 127)} {
		checkpointListPage(t, server, "?cursor="+cursor)
	}

	path := "/v1/checkpoints/" + child.ID
	checkpointExpectError(t, server, http.MethodDelete, path, nil, http.StatusConflict, "checkpoint is pinned by active remote-hibernated sandbox")
	if err := store.DeletePin(ctx, child.ID, pin.SandboxID); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{`{"force":true}`, `[]`, `{`, `{} {}`} {
		checkpointExpectError(t, server, http.MethodDelete, path, []byte(invalid), http.StatusBadRequest, "invalid checkpoint delete request")
	}
	status, body := checkpointHTTPRequest(t, server, http.MethodDelete, path, nil)
	var deleted struct {
		ID             string
		ManifestSHA256 string
		DeletedAt      time.Time
		State          string
	}
	if err := json.Unmarshal(body, &deleted); status != http.StatusOK || err != nil || deleted.ID != child.ID ||
		deleted.ManifestSHA256 != child.ManifestSHA256 || deleted.DeletedAt.IsZero() || deleted.State != "tombstoned" {
		t.Fatalf("delete: status=%d body=%s", status, body)
	}
	if page := checkpointListPage(t, server, ""); len(page.Items) != 1 || page.Items[0] != gotBase {
		t.Fatalf("tombstoned checkpoint still listed: %+v", page)
	}
	for _, id := range []string{child.ID, "no-such-checkpoint"} {
		checkpointExpectError(t, server, http.MethodDelete, "/v1/checkpoints/"+id, nil, http.StatusNotFound, "checkpoint is not published")
	}
}

func TestCheckpointManagementRejectsInvalidQueriesAndIDs(t *testing.T) {
	server, _ := checkpointGatewayWithStore(t, checkpointtest.New(t).Config)
	for _, query := range []string{
		"extra=1", "limit", "limit=", "limit=0", "limit=-1", "limit=201", "limit=2.0",
		"limit=%2B1", "limit=1&limit=2", "limit=9999999999999999999", "limit=1;cursor=a",
		"cursor", "cursor=", "cursor=%ZZ", "cursor=a&cursor=b", "cursor=_a", "cursor=-a",
		"cursor=a.b", "cursor=a%2Fb", "cursor=a%20b", "cursor=" + strings.Repeat("a", 129),
	} {
		checkpointExpectError(t, server, http.MethodGet, "/v1/checkpoints?"+query, nil, http.StatusBadRequest, "")
	}
	for _, id := range []string{"_bad", "bad%2Fid"} {
		checkpointExpectError(t, server, http.MethodDelete, "/v1/checkpoints/"+id, nil, http.StatusBadRequest, "invalid checkpoint request")
	}
}

func TestCheckpointManagementSafeStoreErrors(t *testing.T) {
	fixture := checkpointtest.New(t)
	server, store := checkpointGatewayWithStore(t, fixture.Config)
	receipt := checkpointtest.Publish(t, store, "corrupt", []byte("test"), nil)
	fixture.Mu.Lock()
	fixture.Objects[fixture.Config.Prefix+"/v1/manifests/"+receipt.ID] = []byte(`{"private-store-detail":`)
	fixture.Mu.Unlock()
	checkpointExpectError(t, server, http.MethodGet, "/v1/checkpoints", nil, http.StatusConflict, "checkpoint identity or content conflict")
	checkpointExpectError(t, server, http.MethodDelete, "/v1/checkpoints/"+receipt.ID, nil, http.StatusConflict, "checkpoint identity or content conflict")

	unavailable, _ := checkpointGatewayWithStore(t, checkpointtest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `<Error><Code>AccessDenied</Code><Message>private store detail</Message></Error>`)
	})))
	checkpointExpectError(t, unavailable, http.MethodGet, "/v1/checkpoints", nil, http.StatusServiceUnavailable, "checkpoint store unavailable")
	checkpointExpectError(t, unavailable, http.MethodDelete, "/v1/checkpoints/"+receipt.ID, nil, http.StatusServiceUnavailable, "checkpoint store unavailable")
}

func TestCheckpointManagementNotConfigured(t *testing.T) {
	server := checkpointHTTPServer(t, nil, 60)
	checkpointExpectError(t, server, http.MethodGet, "/v1/checkpoints", nil, http.StatusNotImplemented, "shared checkpoints are not configured")
	checkpointExpectError(t, server, http.MethodDelete, "/v1/checkpoints/any", nil, http.StatusNotImplemented, "shared checkpoints are not configured")
}

func TestCheckpointControllerRejectsBadStoreAtStartup(t *testing.T) {
	cfg := Config{
		Listen: "127.0.0.1:8443", TemplateID: "base", ManagementBodyTimeoutSeconds: 2,
		DefaultTimeoutSeconds: 300, MaxTimeoutSeconds: 3600, MaxInstances: 4,
		PortMin: 40000, PortMax: 40099, APIKeySHA256: strings.Repeat("a", 64),
		Worker: worker.Config{CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024, OperationTimeoutSeconds: 60},
	}
	fixture := checkpointtest.New(t)
	for _, tc := range []struct {
		name, endpoint, credentials string
	}{
		{name: "invalid endpoint", endpoint: "https://invalid.example/path", credentials: fixture.Config.CredentialsFile},
		{name: "unreadable credentials", endpoint: fixture.Config.Endpoint, credentials: filepath.Join(t.TempDir(), "missing")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			storeCfg := fixture.Config
			storeCfg.Endpoint, storeCfg.CredentialsFile = tc.endpoint, tc.credentials
			cfg.CheckpointStore = &storeCfg
			server, err := New(context.Background(), cfg)
			if server != nil {
				server.Close()
			}
			if err == nil || !strings.Contains(err.Error(), "checkpoint store configuration") {
				t.Fatalf("startup error = %v, want checkpoint store configuration error", err)
			}
		})
	}
}

func TestCheckpointInfoManifestVersion(t *testing.T) {
	fixture := checkpointtest.New(t)
	store, err := checkpointstore.Open(fixture.Config)
	if err != nil {
		t.Fatal(err)
	}
	base := checkpointtest.Publish(t, store, "base", []byte("base"), nil)
	baseInfo, err := store.Inspect(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	child := checkpointtest.Publish(t, store, "child", []byte("diff"), &checkpointstore.ParentRef{
		CheckpointID: base.ID, BaseArchiveSHA256: baseInfo.ArchiveSHA256, BaseArchiveBytes: baseInfo.ArchiveBytes,
	})
	router := newExecutionRouter(time.Minute)
	if err := router.install(checkpointHTTPNode("receiver", &checkpointHTTPAuthority{checkpoints: store})); err != nil {
		t.Fatal(err)
	}
	server := checkpointHTTPServer(t, router, 60)
	childURL := "/v1/checkpoints/" + child.ID + "?nodeID=receiver&manifestSHA256=" + child.ManifestSHA256
	for _, version := range []string{"", "&manifestVersion=0", "&manifestVersion=1", "&manifestVersion=2"} {
		status, body := checkpointHTTPRequest(t, server, http.MethodGet, childURL+version, nil)
		var info checkpointstore.Descriptor
		if err := json.Unmarshal(body, &info); status != http.StatusOK || err != nil || info.ID != child.ID || info.Version != 2 || info.ParentCheckpointID != base.ID {
			t.Fatalf("info %q: status=%d body=%s", version, status, body)
		}
	}
	baseURL := "/v1/checkpoints/" + base.ID + "?nodeID=receiver&manifestSHA256=" + base.ManifestSHA256
	checkpointExpectError(t, server, http.MethodGet, baseURL+"&manifestVersion=2", nil, http.StatusConflict, "")
}

func TestCheckpointReceiptValidationBeforeRouting(t *testing.T) {
	server := checkpointHTTPServer(t, nil, 60)
	infoURL := "/v1/checkpoints/a?manifestSHA256=" + strings.Repeat("a", 64)
	for _, suffix := range []string{"&manifestVersion=3", "&manifestVersion=-1", "&manifestVersion=2.0", "&manifestVersion=", "&manifestVersion=1&manifestVersion=2", "&nodeID=", "&nodeID=a&nodeID=b", "&manifestSHA256=again", "&unknown=1", "&nodeID=%ZZ"} {
		checkpointExpectError(t, server, http.MethodGet, infoURL+suffix, nil, http.StatusBadRequest, "")
	}
	checkpointExpectError(t, server, http.MethodGet, "/v1/checkpoints/a?nodeID=receiver", nil, http.StatusBadRequest, "checkpoint receipt digest required")
	for _, version := range []string{"-1", "3", `"2"`, "2.0"} {
		request := []byte(`{"manifestSHA256":"` + strings.Repeat("a", 64) + `","manifestVersion":` + version + `}`)
		checkpointExpectError(t, server, http.MethodPost, "/v1/checkpoints/a/restore", request, http.StatusBadRequest, "invalid checkpoint restore request")
	}
}

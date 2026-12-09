package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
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
	contacts, creates                           int
	lostRestoreACK, lostPublishACK, unavailable bool
	restoreErr                                  error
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
	accepted, exists := a.accepted[request.OperationID]
	if exists {
		x, _ := json.Marshal(accepted.request)
		y, _ := json.Marshal(request)
		if string(x) != string(y) || accepted.receipt != receipt {
			return core.Instance{}, &nodeagent.Error{Code: "operation_conflict", Cleaned: true}
		}
	} else {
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
func (a *checkpointHTTPAuthority) CheckpointInfo(_ context.Context, receipt checkpointstore.Receipt) (checkpointstore.Descriptor, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.contacts++
	if a.unavailable {
		return checkpointstore.Descriptor{}, &nodeagent.Error{Code: "transport_uncertain", Pending: true, Started: true}
	}
	return checkpointstore.Descriptor{ID: receipt.ID, ArchiveBytes: 1024, ArchiveSHA256: strings.Repeat("c", 64), Runtime: checkpointstore.RuntimeIdentity{EnvdSHA256: strings.Repeat("a", 64)}}, nil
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
	gateway := &sandboxGateway{cfg: Config{ManagementBodyTimeoutSeconds: 2, ClusterID: "cluster", TemplateID: "template", DefaultTimeoutSeconds: timeout, MaxTimeoutSeconds: 3600}, router: router, apiKeyHash: sha256.Sum256([]byte("fixture-management-key"))}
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

func TestSharedRestoreHTTPUnknownDescriptorReplaysSameReceiverSIDAfterControllerRestart(t *testing.T) {
	router := newExecutionRouter(time.Minute)
	source := &checkpointHTTPAuthority{unavailable: true, accepted: make(map[string]checkpointHTTPAccepted), publications: make(map[string]checkpointstore.Receipt)}
	target := &checkpointHTTPAuthority{lostRestoreACK: true, accepted: make(map[string]checkpointHTTPAccepted), publications: make(map[string]checkpointstore.Receipt)}
	if err := router.install(checkpointHTTPNode("source", source)); err != nil {
		t.Fatal(err)
	}
	if err := router.install(checkpointHTTPNode("receiver", target)); err != nil {
		t.Fatal(err)
	}
	server := checkpointHTTPServer(t, router, 90)
	status, body := checkpointHTTPRequest(t, server, http.MethodPost, "/v1/checkpoints/committed/restore", []byte(`{"manifestSHA256":"`+strings.Repeat("b", 64)+`","nodeID":"receiver","operationID":"same-operation"}`))
	var descriptor checkpointRestoreRequest
	if json.Unmarshal(body, &descriptor) != nil || status != 202 || descriptor.State != "unknown" || descriptor.Version != 1 || descriptor.SandboxID == "" || descriptor.NodeID != "receiver" || descriptor.NodeIncarnation != "receiver-incarnation" || descriptor.Generation != 1 || descriptor.Timeout == nil || *descriptor.Timeout != 90 || descriptor.ManifestSHA256 == "" || descriptor.TemplateID != "template" || descriptor.CPUCount != 1 || descriptor.MemoryMB != 128 || descriptor.DiskSizeMB != 1024 || bytes.Contains(body, []byte("envdAccessToken")) {
		t.Fatal("unknown restore lacked complete non-ready replay descriptor")
	}
	server.Close()
	replacement := checkpointHTTPServer(t, router, 5)
	status, replayed := checkpointHTTPRequest(t, replacement, http.MethodPost, "/v1/checkpoints/committed/restore", body)
	var ready map[string]any
	if json.Unmarshal(replayed, &ready) != nil || status != 201 || ready["sandboxID"] != descriptor.SandboxID || ready["envdAccessToken"] == "" || ready["envdVersion"] != "0.12.4-fixture.restore" {
		t.Fatal("saved descriptor did not converge to same ready execution")
	}
	target.mu.Lock()
	creates := target.creates
	target.mu.Unlock()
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

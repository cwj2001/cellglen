package nodeagent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// Same stateful signed-S3 protocol convention as checkpointstore/store_test.go.
// Node tests use the REAL Store/minio-go/TLS/hash/conditional-write path. Native
// effects use the existing lifecycle state model; physical Full/MinIO execution
// is separately qualified by the integration owner's native fixture.
type nodeCheckpointS3 struct {
	mu           sync.Mutex
	objects      map[string][]byte
	manifestPuts int
	archiveGets  int
	failManifest bool
	config       checkpointstore.Config
}

func checkpointS3(t *testing.T) *nodeCheckpointS3 {
	t.Helper()
	fixture := &nodeCheckpointS3{objects: make(map[string][]byte)}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			w.WriteHeader(403)
			return
		}
		fixture.mu.Lock()
		defer fixture.mu.Unlock()
		key := strings.TrimPrefix(r.URL.Path, "/private-checkpoints/")
		fail := func(status int, code string) {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(status)
			fmt.Fprintf(w, "<Error><Code>%s</Code><Message>fixture fault</Message></Error>", code)
		}
		w.Header().Set("ETag", `"not-sha256"`)
		w.Header().Set("Last-Modified", "Mon, 02 Jan 2006 15:04:05 GMT")
		switch r.Method {
		case http.MethodPut:
			if fixture.failManifest && strings.Contains(key, "/manifests/") {
				fail(503, "ServiceUnavailable")
				return
			}
			if r.Header.Get("If-None-Match") != "*" {
				fail(400, "InvalidRequest")
				return
			}
			if _, exists := fixture.objects[key]; exists {
				fail(412, "PreconditionFailed")
				return
			}
			body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
			if err != nil {
				fail(400, "IncompleteBody")
				return
			}
			fixture.objects[key] = body
			if strings.Contains(key, "/manifests/") {
				fixture.manifestPuts++
			}
			w.WriteHeader(200)
		case http.MethodGet, http.MethodHead:
			body, exists := fixture.objects[key]
			if !exists {
				fail(404, "NoSuchKey")
				return
			}
			w.Header().Set("Content-Length", fmt.Sprint(len(body)))
			w.WriteHeader(200)
			if r.Method == http.MethodGet {
				if strings.Contains(key, "/archives/") {
					fixture.archiveGets++
				}
				w.Write(body)
			}
		default:
			fail(405, "MethodNotAllowed")
		}
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	root := t.TempDir()
	credentials := filepath.Join(root, "operator.json")
	mustOK(t, os.WriteFile(credentials, []byte(`{"accessKey":"operator-test","secretKey":"operator-test-secret"}`), 0600))
	ca := filepath.Join(root, "ca.pem")
	mustOK(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	fixture.config = checkpointstore.Config{Endpoint: server.URL, Bucket: "private-checkpoints", Region: "us-east-1", Prefix: "node-tests", CredentialsFile: credentials, CAFile: ca, MaxArchiveBytes: 1 << 20}
	return fixture
}

type checkpointModelArchive struct {
	Source   instanceDTO              `json:"source"`
	Evidence worker.CheckpointCapture `json:"evidence"`
	Graph    worker.CheckpointGraph   `json:"graph"`
}
type checkpointModel struct {
	*stateEngine
	graphMu                                       sync.Mutex
	archives                                      map[string]checkpointModelArchive
	groups                                        map[string]map[string]worker.CheckpointMember
	uses                                          map[string]string
	heads, lastCapture                            map[string]string
	exports, imports, restores, graphRemoves      int
	partialImport, lostImportACK, partialRemove   bool
	runtimeUnavailable                            bool
	importFence                                   func(string) error
	poolUUID                                      string
	importAttempts                                int
	publisherRunning, stagingPresent, absenceFail bool
	restoreErr, captureErr                        error
}

func newCheckpointModel(base *stateEngine) *checkpointModel {
	return &checkpointModel{stateEngine: base, archives: make(map[string]checkpointModelArchive), groups: make(map[string]map[string]worker.CheckpointMember), uses: make(map[string]string), heads: make(map[string]string), lastCapture: make(map[string]string)}
}
func (e *checkpointModel) CaptureCheckpoint(ctx context.Context, instance core.Instance, id string) (worker.CheckpointCapture, error) {
	e.graphMu.Lock()
	injectedCaptureErr := e.captureErr
	e.graphMu.Unlock()
	if injectedCaptureErr != nil {
		return worker.CheckpointCapture{}, injectedCaptureErr
	}
	ref, err := e.stateEngine.Capture(ctx, instance, id)
	if err != nil {
		return worker.CheckpointCapture{}, err
	}
	e.graphMu.Lock()
	missingRuntime := e.runtimeUnavailable
	e.graphMu.Unlock()
	if missingRuntime {
		return worker.CheckpointCapture{Reference: ref}, errors.New("capture-time runtime proof unavailable")
	}
	e.mu.Lock()
	source := e.artifacts[ref]
	e.mu.Unlock()
	encoded, _ := json.Marshal(instanceWire(source))
	identity := checkpointstore.RuntimeIdentity{Architecture: "x86_64", Format: "firecracker.checkpoint/2", EngineSHA256: strings.Repeat("1", 64), FirmwareSHA256: strings.Repeat("2", 64), EnvdSHA256: digestPayload([]byte("captured model envd executable")), CPUCount: e.cfg.CPUCount, MemoryMB: e.cfg.MemoryMB, DiskSizeMB: e.cfg.DiskSizeMB, RAMBytes: int64(e.cfg.MemoryMB) << 20}
	head := worker.CheckpointMember{ID: "snap_" + digestPayload([]byte(id))[:32], Digest: "sha256:" + digestPayload(encoded), Name: "capture", Scope: "full"}
	parent := worker.CheckpointMember{ID: "snap_" + digestPayload([]byte("parent:" + id))[:32], Digest: "sha256:" + digestPayload([]byte("parent:"+id)), Name: "ancestor", Scope: "full"}
	evidence := worker.CheckpointCapture{Reference: ref, NativeID: head.ID, NativeDigest: head.Digest, Runtime: identity}
	graph := worker.CheckpointGraph{HeadID: head.ID, CapturedAt: time.Now().UTC(), Members: []worker.CheckpointMember{head, parent}}
	e.graphMu.Lock()
	if previousRef := e.lastCapture[source.ID]; previousRef != "" {
		if previous, exists := e.archives[previousRef]; exists {
			head.ParentID = previous.Graph.HeadID
			graph.Members = append([]worker.CheckpointMember{head}, previous.Graph.Members...)
		} else {
			head.ParentID = parent.ID
			graph.Members[0] = head
		}
	} else {
		head.ParentID = parent.ID
		graph.Members[0] = head
	}
	e.lastCapture[source.ID] = ref
	e.archives[ref] = checkpointModelArchive{Source: instanceWire(source), Evidence: evidence, Graph: graph}
	e.graphMu.Unlock()
	return evidence, nil
}
func (e *checkpointModel) ExportCheckpoint(_ context.Context, snapshot core.Snapshot, evidence worker.CheckpointCapture, path string) error {
	e.graphMu.Lock()
	defer e.graphMu.Unlock()
	archive, exists := e.archives[snapshot.EngineRef]
	if !exists || archive.Evidence != evidence {
		return errors.New("artifact capture identity lost")
	}
	e.exports++
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	err = json.NewEncoder(file).Encode(archive)
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}
func (e *checkpointModel) CheckpointCompatible(identity checkpointstore.RuntimeIdentity) error {
	if identity.CPUCount != e.cfg.CPUCount || identity.MemoryMB != e.cfg.MemoryMB || identity.DiskSizeMB != e.cfg.DiskSizeMB || identity.EngineSHA256 != strings.Repeat("1", 64) || identity.FirmwareSHA256 != strings.Repeat("2", 64) {
		return errors.New("incompatible model runtime")
	}
	return nil
}
func (e *checkpointModel) InspectCheckpointArchive(_ context.Context, file checkpointstore.ArchiveReader, identity checkpointstore.RuntimeIdentity) (worker.CheckpointGraph, error) {
	var archive checkpointModelArchive
	if e.CheckpointCompatible(identity) != nil || json.NewDecoder(io.NewSectionReader(file, 0, file.Size())).Decode(&archive) != nil || archive.Evidence.Runtime != identity {
		return worker.CheckpointGraph{}, errors.New("archive runtime corrupt")
	}
	seenNames := make(map[string]bool, len(archive.Graph.Members))
	for _, member := range archive.Graph.Members {
		if seenNames[member.Name] {
			return worker.CheckpointGraph{}, errors.New("duplicate native model alias")
		}
		seenNames[member.Name] = true
	}
	if _, err := archive.Graph.DeletionOrder(nil); err != nil {
		return worker.CheckpointGraph{}, err
	}
	return archive.Graph, nil
}
func (e *checkpointModel) ProveCheckpointImportSettled(_ context.Context, fence worker.CheckpointImportFence, graph worker.CheckpointGraph) error {
	expected, err := worker.NewCheckpointImportFence(fence.ArtifactID, fence.PoolUUID, e.cfg.Home, fence.ArchiveSHA256, graph)
	e.graphMu.Lock()
	defer e.graphMu.Unlock()
	if err != nil || fence != expected || fence.PoolUUID != e.poolUUID || e.publisherRunning || e.stagingPresent {
		return errors.New("native model publisher lease unavailable")
	}
	return nil
}
func (e *checkpointModel) ImportCheckpoint(_ context.Context, file *os.File, id string, graph worker.CheckpointGraph, fence worker.CheckpointImportFence) error {
	e.graphMu.Lock()
	hook := e.importFence
	e.importAttempts++
	e.graphMu.Unlock()
	if hook != nil {
		if err := hook(id); err != nil {
			return err
		}
	}
	var archive checkpointModelArchive
	if json.NewDecoder(io.NewSectionReader(file, 0, 1<<20)).Decode(&archive) != nil {
		return errors.New("invalid model archive")
	}
	x, _ := json.Marshal(archive.Graph)
	y, _ := json.Marshal(graph)
	if string(x) != string(y) {
		return errors.New("import graph identity changed")
	}
	e.graphMu.Lock()
	defer e.graphMu.Unlock()
	e.imports++
	if _, exists := e.groups[id]; exists {
		return errors.New("duplicate native import")
	}
	e.groups[id] = make(map[string]worker.CheckpointMember)
	for _, member := range graph.Members {
		if e.partialImport && member.ID != graph.HeadID {
			continue
		}
		e.groups[id][member.Name] = member
	}
	e.heads[id] = graph.HeadID
	ref := "platform-" + id + ":capture"
	archive.Evidence.Reference = ref
	e.archives[ref] = archive
	e.mu.Lock()
	e.artifacts[ref] = archive.Source.core()
	e.mu.Unlock()
	if e.partialImport || e.lostImportACK {
		return errors.New("native import acknowledgement unavailable")
	}
	return nil
}
func (e *checkpointModel) SnapshotRefs(ctx context.Context) ([]string, error) {
	base, err := e.stateEngine.SnapshotRefs(ctx)
	if err != nil {
		return nil, err
	}
	refs := make(map[string]bool)
	for _, ref := range base {
		refs[ref] = true
	}
	e.graphMu.Lock()
	for id, members := range e.groups {
		for name := range members {
			refs["platform-"+id+":"+name] = true
		}
	}
	e.graphMu.Unlock()
	result := make([]string, 0, len(refs))
	for ref := range refs {
		result = append(result, ref)
	}
	sort.Strings(result)
	return result, nil
}
func (e *checkpointModel) ProveCheckpointCapture(ctx context.Context, snapshot core.Snapshot, evidence worker.CheckpointCapture) error {
	if err := e.stateEngine.ProveSnapshot(ctx, snapshot); err != nil {
		return err
	}
	e.graphMu.Lock()
	defer e.graphMu.Unlock()
	actual, exists := e.archives[snapshot.EngineRef]
	if !exists || actual.Evidence != evidence {
		return errors.New("captured native identity changed")
	}
	return nil
}
func (e *checkpointModel) ProveCheckpointGraph(_ context.Context, id string, graph worker.CheckpointGraph) error {
	return e.proveGraph(id, graph, true)
}
func (e *checkpointModel) ProveCheckpointGraphSubset(_ context.Context, id string, graph worker.CheckpointGraph) error {
	return e.proveGraph(id, graph, false)
}
func (e *checkpointModel) proveGraph(id string, graph worker.CheckpointGraph, complete bool) error {
	e.graphMu.Lock()
	defer e.graphMu.Unlock()
	actual := e.groups[id]
	expected := make(map[string]worker.CheckpointMember)
	for _, member := range graph.Members {
		expected[member.Name] = member
	}
	for name, member := range actual {
		if expected[name] != member {
			return errors.New("foreign native graph member")
		}
	}
	if complete && len(actual) != len(expected) {
		return errors.New("native graph incomplete")
	}
	return nil
}
func (e *checkpointModel) ProveCheckpointGraphAbsent(_ context.Context, id string) error {
	e.graphMu.Lock()
	defer e.graphMu.Unlock()
	if len(e.groups[id]) != 0 || e.publisherRunning || e.stagingPresent || e.absenceFail {
		return errors.New("native graph remains")
	}
	return nil
}
func (e *checkpointModel) RestoreCheckpoint(_ context.Context, instance core.Instance, storage core.Storage, snapshot core.Snapshot, identity checkpointstore.RuntimeIdentity) (core.LifecycleResult, error) {
	e.graphMu.Lock()
	defer e.graphMu.Unlock()
	if e.restoreErr != nil {
		return core.LifecycleResult{}, e.restoreErr
	}
	archive, exists := e.archives[snapshot.EngineRef]
	if !exists || identity != archive.Evidence.Runtime || e.CheckpointCompatible(identity) != nil || instance.ID == archive.Source.ID || instance.Owner == archive.Source.Owner || instance.AccessToken == archive.Source.AccessToken || snapshot.AccessToken != archive.Source.AccessToken || snapshot.Owner != instance.Owner || instance.StorageMode != archive.Source.StorageMode || snapshot.StorageMode != archive.Source.StorageMode || instance.StorageBindingID != archive.Source.StorageBindingID || snapshot.StorageBindingID != archive.Source.StorageBindingID || !storageSelectionMatches(instance, storage, e.storage) || storage.Endpoint != snapshot.Endpoint || storage.Bucket != snapshot.Bucket || instance.EnvVars["PRIVATE_VALUE"] != archive.Source.EnvVars["PRIVATE_VALUE"] {
		return core.LifecycleResult{}, errors.New("receiver identity, runtime, private fork or current storage lost")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, exists = e.live[instance.ID]; exists {
		return core.LifecycleResult{}, errors.New("duplicate native restore")
	}
	e.restores++
	e.live[instance.ID] = instance
	e.uses[instance.ID] = snapshot.ID
	return core.LifecycleResult{EnvdVersion: e.restoreVersion}, nil
}
func (e *checkpointModel) RemoveCheckpointGraph(_ context.Context, id string, graph worker.CheckpointGraph) error {
	if err := e.proveGraph(id, graph, false); err != nil {
		return err
	}
	e.graphMu.Lock()
	defer e.graphMu.Unlock()
	if e.publisherRunning || e.stagingPresent || e.absenceFail {
		return errors.New("native producer or absence remains unproven")
	}
	e.mu.Lock()
	for instance, snapshot := range e.uses {
		if snapshot == id {
			if _, live := e.live[instance]; live {
				e.mu.Unlock()
				return errors.New("native snapshot lease held")
			}
		}
	}
	e.mu.Unlock()
	e.graphRemoves++
	missing := make(map[string]worker.CheckpointMember)
	for _, member := range graph.Members {
		if _, present := e.groups[id][member.Name]; !present {
			missing[member.Name] = member
		}
	}
	order, err := graph.DeletionOrder(missing)
	if err != nil {
		return err
	}
	if len(order) > 0 {
		e.heads[id] = order[len(order)-1].ID
	}
	for _, member := range order {
		if len(e.groups[id]) > 1 && e.heads[id] == member.ID {
			return errors.New("native current HEAD cannot be removed before other members")
		}
		for _, child := range e.groups[id] {
			if child.ParentID == member.ID {
				return errors.New("native indexed child prevents parent deletion")
			}
		}
		delete(e.groups[id], member.Name)
		if member.Name == "capture" {
			e.mu.Lock()
			delete(e.artifacts, "platform-"+id+":capture")
			e.mu.Unlock()
		}
		if e.partialRemove {
			e.partialRemove = false
			return errors.New("partial native deletion")
		}
	}
	delete(e.groups, id)
	delete(e.archives, "platform-"+id+":capture")
	return nil
}
func checkpointHarness(t *testing.T, s3 *nodeCheckpointS3, id string) (*harness, *checkpointModel) {
	return checkpointHarnessPorts(t, s3, id, nil)
}
func checkpointHarnessPorts(t *testing.T, s3 *nodeCheckpointS3, id string, apps []int) (*harness, *checkpointModel) {
	t.Helper()
	resourceConfig := worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20}
	resources, err := worker.NewNodeResources(resourceConfig)
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })
	h := newHarnessConfig(t, resources, 1024, 65535)
	h.cfg.NodeResources = resourceConfig
	h.cfg.ID = id
	h.cfg.TLS = h.ca.identity(t, id)
	h.cfg.CheckpointStore = &s3.config
	h.cfg.HTTPPorts = append([]int(nil), apps...)
	model := newCheckpointModel(h.engine)
	model.poolUUID = resources.Identity()
	restartCheckpointHarness(t, h, model)
	return h, model
}
func restartCheckpointHarness(t *testing.T, h *harness, model *checkpointModel) {
	t.Helper()
	h.stop()
	agent, err := New(h.cfg, model, h.resources)
	mustOK(t, err)
	h.agent = agent
	tlsConfig, err := tlsMaterial(h.cfg.TLS, h.cfg.ID)
	mustOK(t, err)
	h.server = httptest.NewUnstartedServer(agent.Handler())
	h.server.TLS = tlsConfig
	h.server.StartTLS()
	h.client, err = NewClient(ClientConfig{Address: h.server.URL, TLS: h.controller, NodeID: h.cfg.ID, Incarnation: agent.Incarnation(), ControllerIdentity: h.cfg.ControllerIdentity, ClusterID: h.cfg.ClusterID, Worker: h.cfg.Worker})
	mustOK(t, err)
}

func (e *checkpointModel) RemoveSnapshot(ctx context.Context, snapshot core.Snapshot) error {
	if err := e.stateEngine.RemoveSnapshot(ctx, snapshot); err != nil {
		return err
	}
	e.graphMu.Lock()
	delete(e.archives, snapshot.EngineRef)
	e.graphMu.Unlock()
	return nil
}

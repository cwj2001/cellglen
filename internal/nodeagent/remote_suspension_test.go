package nodeagent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

// This is a stateful consumer fixture, not native/Guest execution evidence.
// The suspension adapter owns freeze/run lineage; the retained checkpoint model
// owns actual serialized archive bytes and imported graph custody. Neither a
// receipt nor an import alone makes the original execution runnable.
type remoteSuspensionEngine struct {
	*suspensionStateEngine
	checkpointBackend
	model          *checkpointModel
	portable       map[string]string
	restoreIntents map[string]worker.SuspensionIntent
	restoreCalls   int
	unknownRestore bool
	unknownThaw    bool
}

var _ worker.RemoteSuspensionEngine = (*remoteSuspensionEngine)(nil)

func (e *remoteSuspensionEngine) PauseResidentPortable(ctx context.Context, i core.Instance, op worker.SuspensionIntent) error {
	if err := e.PauseResident(ctx, i, op); err != nil {
		return err
	}
	e.mu.Lock()
	e.portable[i.ID] = op.FreezeKey
	e.mu.Unlock()
	return nil
}

func (e *remoteSuspensionEngine) ProvePortableSuspension(ctx context.Context, i core.Instance, op worker.SuspensionIntent) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, live := e.live[i.ID]
	if e.portable[i.ID] != op.FreezeKey || op.FreezeKey == "" || e.freeze[i.ID] != op.FreezeKey {
		return worker.ErrSuspensionPortableUnavailable
	}
	switch op.Origin {
	case "ready", "paused":
		if !live || !e.paused[i.ID] || !e.pauseACK[i.ID] {
			return errors.New("portable resident source is not frozen")
		}
	case "hibernated":
		if live {
			return errors.New("portable ended source still has a run")
		}
	default:
		return errors.New("foreign portable suspension origin")
	}
	return ctx.Err()
}

func (e *remoteSuspensionEngine) CaptureSuspended(ctx context.Context, i core.Instance, id string, op worker.SuspensionIntent) (string, error) {
	if err := e.ProvePortableSuspension(ctx, i, op); err != nil {
		return "", err
	}
	capture, err := e.model.CaptureCheckpoint(ctx, i, id)
	return capture.Reference, err
}

func (e *remoteSuspensionEngine) ProveSuspendedCheckpoint(ctx context.Context, i core.Instance, s core.Snapshot, op worker.SuspensionIntent) (worker.CheckpointCapture, error) {
	if err := e.ProvePortableSuspension(ctx, i, op); err != nil {
		return worker.CheckpointCapture{}, err
	}
	e.model.graphMu.Lock()
	archive, exists := e.model.archives[s.EngineRef]
	e.model.graphMu.Unlock()
	if !exists || archive.Source.ID != i.ID || archive.Source.AccessToken != i.AccessToken || archive.Source.Owner != i.Owner || s.SourceID != i.ID || s.AccessToken != i.AccessToken || s.Owner != i.Owner || s.StorageMode != i.StorageMode || s.StorageBindingID != i.StorageBindingID {
		return worker.CheckpointCapture{}, errors.New("frozen checkpoint source changed")
	}
	if err := e.model.ProveCheckpointCapture(ctx, s, archive.Evidence); err != nil {
		return worker.CheckpointCapture{}, err
	}
	return archive.Evidence, nil
}

func (e *remoteSuspensionEngine) RestoreSuspendedCheckpoint(ctx context.Context, i core.Instance, storage core.Storage, s core.Snapshot, runtime checkpointstore.RuntimeIdentity, op worker.SuspensionIntent) error {
	e.mu.Lock()
	e.restoreCalls++
	unknownRestore, unknownThaw := e.unknownRestore, e.unknownThaw
	portable := e.portable[i.ID] == op.FreezeKey && op.FreezeKey != ""
	e.mu.Unlock()
	e.model.graphMu.Lock()
	archive, exists := e.model.archives[s.EngineRef]
	e.model.graphMu.Unlock()
	if !portable || !exists || archive.Evidence.Runtime != runtime || e.model.CheckpointCompatible(runtime) != nil || op.Origin != "hibernated" {
		return errors.New("remote continuation lacks original frozen runtime")
	}
	if err := e.model.ProveCheckpointGraph(ctx, s.ID, archive.Graph); err != nil {
		return err
	}
	e.mu.Lock()
	if previous, accepted := e.restoreIntents[i.ID]; accepted && previous.FreezeKey == op.FreezeKey {
		e.mu.Unlock()
		return errors.New("original remote restore intent cannot be replayed")
	}
	e.restoreIntents[i.ID] = op
	e.mu.Unlock()
	if unknownRestore {
		// An accepted native restore with no observable completion. There is no
		// clean-failure permission and no completed run to infer or replay.
		return disposition{}
	}
	if unknownThaw {
		e.mu.Lock()
		if _, live := e.live[i.ID]; live {
			e.mu.Unlock()
			return errors.New("duplicate remote native restore")
		}
		e.live[i.ID], e.paused[i.ID] = i, true
		e.mu.Unlock()
		return disposition{}
	}
	return e.suspensionStateEngine.RestoreSuspended(ctx, i, storage, s, op)
}

func (e *remoteSuspensionEngine) SnapshotRefs(ctx context.Context) ([]string, error) {
	return e.model.SnapshotRefs(ctx)
}

func (e *remoteSuspensionEngine) RemoveSnapshot(ctx context.Context, s core.Snapshot) error {
	return e.model.RemoveSnapshot(ctx, s)
}

var _ worker.SuspensionBackingEngine = (*remoteSuspensionEngine)(nil)

func (e *remoteSuspensionEngine) InspectSuspensionBacking(ctx context.Context, i core.Instance, s core.Snapshot) (worker.CheckpointMember, error) {
	if s.EngineRef != "platform-"+s.ID+":capture" || s.SourceID != i.ID || s.Owner != i.Owner || s.AccessToken != i.AccessToken || s.StorageMode != i.StorageMode || s.StorageBindingID != i.StorageBindingID {
		return worker.CheckpointMember{}, errors.New("captured backing differs from the original instance")
	}
	e.model.graphMu.Lock()
	archive, exists := e.model.archives[s.EngineRef]
	e.model.graphMu.Unlock()
	source := archive.Source.core()
	if !exists || !sameInstanceCustody(&source, &i) {
		return worker.CheckpointMember{}, errors.New("original captured backing bytes are unavailable")
	}
	if err := e.model.ProveCheckpointCapture(ctx, s, archive.Evidence); err != nil {
		return worker.CheckpointMember{}, err
	}
	head, found := archive.Graph.Head()
	if !found || head.Name != "capture" || head.Scope != "full" || head.ID != archive.Evidence.NativeID || head.Digest != archive.Evidence.NativeDigest || !suspensionCapturedNativeID.MatchString(head.ID) || !strings.HasPrefix(head.Digest, "sha256:") || !validCheckpointDigest(strings.TrimPrefix(head.Digest, "sha256:")) {
		return worker.CheckpointMember{}, errors.New("captured backing catalog identity differs from the actual Full")
	}
	// A single original native member is custody, not a complete export graph.
	// Its parent is deliberately not transferred as a fabricated graph claim.
	head.ParentID = ""
	return head, nil
}

func (e *remoteSuspensionEngine) ProveSuspensionBackingSubset(ctx context.Context, s core.Snapshot, original worker.CheckpointMember) error {
	if s.EngineRef != "platform-"+s.ID+":capture" || !suspensionCapturedNativeID.MatchString(original.ID) || original.Name != "capture" || original.Scope != "full" || original.ParentID != "" || !strings.HasPrefix(original.Digest, "sha256:") || !validCheckpointDigest(strings.TrimPrefix(original.Digest, "sha256:")) {
		return errors.New("original captured backing cleanup identity is invalid")
	}
	prefix := "platform-" + s.ID + ":"
	e.model.graphMu.Lock()
	defer e.model.graphMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	for ref := range e.artifacts {
		if strings.HasPrefix(ref, prefix) && ref != s.EngineRef {
			return errors.New("captured backing has a foreign native group member")
		}
	}
	for ref := range e.model.archives {
		if strings.HasPrefix(ref, prefix) && ref != s.EngineRef {
			return errors.New("captured backing has unrecognized retained native bytes")
		}
	}
	for name, member := range e.model.groups[s.ID] {
		member.ParentID = ""
		if name != "capture" || member != original {
			return errors.New("captured backing native catalog differs from original member")
		}
	}
	source, indexed := e.artifacts[s.EngineRef]
	archive, retained := e.model.archives[s.EngineRef]
	if indexed && (!retained || source.ID != s.SourceID || source.Owner != s.Owner || source.AccessToken != s.AccessToken || source.StorageMode != s.StorageMode || source.StorageBindingID != s.StorageBindingID) {
		return errors.New("captured backing contains unauthenticated native contents")
	}
	if retained {
		head, found := archive.Graph.Head()
		head.ParentID = ""
		if !found || head != original || archive.Evidence.Reference != s.EngineRef || archive.Evidence.NativeID != original.ID || archive.Evidence.NativeDigest != original.Digest || archive.Source.ID != s.SourceID || archive.Source.Owner != s.Owner || archive.Source.AccessToken != s.AccessToken || archive.Source.StorageMode != s.StorageMode || archive.Source.StorageBindingID != s.StorageBindingID {
			return errors.New("remaining captured backing contents differ from accepted Full custody")
		}
	}
	// Missing indexed contents are allowed only at this explicit cleanup seam;
	// no Running, import, restore, or complete-Full proof is inferred.
	return ctx.Err()
}

func (e *remoteSuspensionEngine) ProveCheckpointGraphAbsent(ctx context.Context, id string) error {
	if err := e.model.ProveCheckpointGraphAbsent(ctx, id); err != nil {
		return err
	}
	prefix := "platform-" + id + ":"
	e.model.graphMu.Lock()
	defer e.model.graphMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	for ref := range e.artifacts {
		if strings.HasPrefix(ref, prefix) {
			return errors.New("native Full catalog member remains")
		}
	}
	for ref := range e.model.archives {
		if strings.HasPrefix(ref, prefix) {
			return errors.New("native Full contents remain after catalog removal")
		}
	}
	return ctx.Err()
}

func immutablePublicationKey(key string) bool {
	return strings.Contains(key, "/manifests/") || strings.Contains(key, "/archives/") || strings.Contains(key, "/specs/")
}

// Observe immutable checkpoint PUTs, including unsuccessful conditional writes. The
// retained signed TLS S3 fixture remains the actual byte store. Losing a commit
// ACK happens AFTER it accepted the exact manifest; reads can be withheld until
// the caller explicitly performs its next lookup.
type remoteSuspensionStore struct {
	*nodeCheckpointS3
	mu              sync.Mutex
	puts            int
	loseCommitACK   bool
	failPinMethod   string
	withholdLookup  bool
	lostManifestKey string
}

func remoteSuspensionS3(t *testing.T) *remoteSuspensionStore {
	t.Helper()
	store := &remoteSuspensionStore{nodeCheckpointS3: checkpointS3(t)}
	upstream, err := url.Parse(store.config.Endpoint)
	mustOK(t, err)
	ca, err := os.ReadFile(store.config.CAFile)
	mustOK(t, err)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("checkpoint fixture CA is invalid")
	}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}
	t.Cleanup(transport.CloseIdleConnections)
	proxy.Transport = transport
	proxy.ModifyResponse = func(res *http.Response) error {
		store.mu.Lock()
		defer store.mu.Unlock()
		if res.Request.Method == http.MethodPut && strings.Contains(res.Request.URL.Path, "/manifests/") && res.StatusCode == http.StatusOK && store.loseCommitACK {
			store.loseCommitACK = false
			store.withholdLookup = true
			store.lostManifestKey = strings.TrimPrefix(res.Request.URL.Path, "/private-checkpoints/")
			res.Body.Close()
			body := []byte("<Error><Code>AccessDenied</Code><Message>committed response unavailable</Message></Error>")
			res.StatusCode = http.StatusForbidden
			res.Body = io.NopCloser(bytes.NewReader(body))
			res.ContentLength = int64(len(body))
			res.Header.Set("Content-Length", fmt.Sprint(len(body)))
			res.Header.Set("Content-Type", "application/xml")
		}
		return nil
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		store.mu.Lock()
		if r.Method == http.MethodPut && immutablePublicationKey(r.URL.Path) {
			store.puts++
		}
		blocked := store.withholdLookup && (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.Contains(r.URL.Path, "/manifests/") ||
			r.Method == store.failPinMethod && strings.Contains(r.URL.Path, "/pins/")
		store.mu.Unlock()
		if blocked {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, "<Error><Code>AccessDenied</Code></Error>")
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	store.config.Endpoint = server.URL
	store.config.CAFile = filepath.Join(t.TempDir(), "proxy-ca.pem")
	mustOK(t, os.WriteFile(store.config.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	return store
}

func (s *remoteSuspensionStore) writes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.puts
}

func remoteSuspensionServices(t *testing.T, run func(*testing.T, *harness, *remoteSuspensionEngine, *remoteSuspensionStore, Service, bool)) {
	t.Helper()
	for _, local := range []bool{true, false} {
		t.Run(fmt.Sprintf("local=%t", local), func(t *testing.T) {
			store := remoteSuspensionS3(t)
			resourceConfig := worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20}
			resources, err := worker.NewNodeResources(resourceConfig)
			mustOK(t, err)
			t.Cleanup(func() { resources.Close() })
			h := newHarnessConfig(t, resources, 12000, 12015)
			h.cfg.NodeResources = resourceConfig
			h.cfg.CheckpointStore = &store.config
			h.cfg.HTTPPorts = []int{8080, 3000}
			base := &suspensionStateEngine{stateEngine: h.engine, paused: map[string]bool{}, freeze: map[string]string{}, pauseACK: map[string]bool{}, completed: map[string]worker.SuspensionIntent{}}
			model := newCheckpointModel(h.engine)
			model.poolUUID = resources.Identity()
			engine := &remoteSuspensionEngine{suspensionStateEngine: base, checkpointBackend: model, model: model, portable: map[string]string{}, restoreIntents: map[string]worker.SuspensionIntent{}}
			service := startRemoteSuspensionHarness(t, h, engine, local)
			run(t, h, engine, store, service, local)
		})
	}
}

func startRemoteSuspensionHarness(t *testing.T, h *harness, e worker.Engine, local bool) Service {
	t.Helper()
	var err error
	if local {
		service, err := NewLocal(h.cfg, e, h.resources)
		mustOK(t, err)
		h.agent = service.(*Agent)
		return service
	}
	h.agent, err = New(h.cfg, e, h.resources)
	mustOK(t, err)
	tc, err := tlsMaterial(h.cfg.TLS, h.cfg.ID)
	mustOK(t, err)
	h.server = httptest.NewUnstartedServer(h.agent.Handler())
	h.server.TLS = tc
	h.server.StartTLS()
	h.client, err = NewClient(ClientConfig{Address: h.server.URL, TLS: h.controller, NodeID: h.cfg.ID, Incarnation: h.agent.Incarnation(), ControllerIdentity: h.cfg.ControllerIdentity, ClusterID: h.cfg.ClusterID, Worker: h.cfg.Worker})
	mustOK(t, err)
	return h.client
}

func remoteSuspensionObjects(store *remoteSuspensionStore) map[string][]byte {
	store.nodeCheckpointS3.mu.Lock()
	defer store.nodeCheckpointS3.mu.Unlock()
	objects := make(map[string][]byte, len(store.objects))
	for key, body := range store.objects {
		if immutablePublicationKey(key) {
			objects[key] = bytes.Clone(body)
		}
	}
	return objects
}

func requireRemoteArchivesRetained(t *testing.T, store *remoteSuspensionStore, original map[string][]byte, writes int) {
	t.Helper()
	current := remoteSuspensionObjects(store)
	if len(original) == 0 || len(current) != len(original) || store.writes() != writes {
		t.Fatal("resume/delete/expiry changed immutable checkpoint publication inventory")
	}
	for key, body := range original {
		if !bytes.Equal(current[key], body) {
			t.Fatal("retained remote checkpoint bytes changed")
		}
	}
}

func remoteSuspensionPublication(t *testing.T, h *harness, key string) checkpointPublication {
	t.Helper()
	var raw []byte
	mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM checkpoint_publications WHERE key=?", key).Scan(&raw))
	var publication checkpointPublication
	mustOK(t, json.Unmarshal(raw, &publication))
	return publication
}

func discardRemoteSuspensionLocalSource(t *testing.T, h *harness, e *remoteSuspensionEngine, record suspensionRecord, publication checkpointPublication) {
	t.Helper()
	if record.Remote == nil || publication.SnapshotID != record.SnapshotID || publication.ArchivePath != filepath.Join(h.cfg.StateDir, "checkpoint-exports", digestPayload([]byte(record.Remote.PublicationKey)), "archive.fc") {
		t.Fatal("local discard is not scoped to the original test-owned publication")
	}
	info, err := os.Lstat(publication.ArchivePath)
	if err == nil {
		if !info.Mode().IsRegular() {
			t.Fatal("local publication artifact is not a regular test-owned file")
		}
		mustOK(t, os.Remove(publication.ArchivePath))
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if _, err = os.Lstat(publication.ArchivePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("local publication dependency remains or absence is unproven: %v", err)
	}
	mustOK(t, e.ProveSnapshotAbsent(context.Background(), record.SnapshotID))
	e.model.graphMu.Lock()
	_, retained := e.model.archives["platform-"+record.SnapshotID+":capture"]
	e.model.graphMu.Unlock()
	if retained {
		t.Fatal("local serialized Full source remains before remote-only continuation")
	}
}

// Refuse the actual native removal unless the exact S3 pin is already visible.
type remotePinGuard struct {
	*remoteSuspensionEngine
	store *nodeCheckpointS3
	key   string
}

func (e *remotePinGuard) RemoveSnapshot(ctx context.Context, snapshot core.Snapshot) error {
	e.store.mu.Lock()
	_, pinned := e.store.objects[e.key]
	e.store.mu.Unlock()
	if !pinned {
		return errors.New("retiring local source before pin")
	}
	return e.remoteSuspensionEngine.RemoveSnapshot(ctx, snapshot)
}

func TestRemoteSuspensionPinProtectsSourceUntilRunning(t *testing.T) {
	remoteSuspensionServices(t, func(t *testing.T, h *harness, e *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, local bool) {
		ctx := t.Context()
		original, err := s.Create(ctx, h.request())
		mustOK(t, err)
		failPins := func(method string) {
			store.mu.Lock()
			store.failPinMethod = method
			store.mu.Unlock()
		}
		failPins(http.MethodPut)
		_, err = s.(SuspensionService).Suspend(ctx, original.ID, "remote", "suspend")
		requirePending(t, err)
		r, err := h.agent.suspension(original.ID)
		mustOK(t, err)
		if r.Stage != "remote-published" || r.Remote == nil || r.Remote.LocalRetired {
			t.Fatal("pin failure lost the published receipt or retired the local source")
		}
		snapshot, ok := h.agent.suspensionSnapshot(r, original)
		if !ok {
			t.Fatal("pin failure lost snapshot custody")
		}
		mustOK(t, e.ProveSnapshot(ctx, snapshot))
		receipt := r.Remote.Receipt
		requirePin := func(want bool) {
			t.Helper()
			pinned, err := h.agent.checkpoints.HasPin(ctx, receipt.ID, original.ID)
			mustOK(t, err)
			if pinned != want {
				t.Fatalf("pinned = %v, want %v", pinned, want)
			}
		}
		requirePin(false)
		objects, writes := remoteSuspensionObjects(store), store.writes()
		failPins("")
		h.stop()
		guard := &remotePinGuard{e, store.nodeCheckpointS3, store.config.Prefix + "/v1/pins/" + receipt.ID + "/" + original.ID + ".json"}
		s = startRemoteSuspensionHarness(t, h, guard, local)
		suspended, err := s.(SuspensionService).Suspend(ctx, original.ID, "remote", "suspend")
		mustOK(t, err)
		sameSuspensionIdentity(t, original, suspended, "remote-hibernated")
		mustOK(t, e.ProveCheckpointGraphAbsent(ctx, snapshot.ID))
		pins, err := h.agent.checkpoints.ListPins(ctx, receipt.ID)
		mustOK(t, err)
		if len(pins) != 1 || pins[0].SandboxID != original.ID || pins[0].ManifestSHA256 != receipt.ManifestSHA256 || pins[0].NodeID != h.cfg.ID {
			t.Fatal("remote source lacks its original sandbox, manifest and node pin")
		}
		if _, err := h.agent.checkpoints.Delete(ctx, receipt.ID); !errors.Is(err, checkpointstore.ErrPinned) {
			t.Fatalf("delete pinned checkpoint: %v", err)
		}
		report, err := h.agent.checkpoints.RunGC(ctx, checkpointstore.GCOptions{})
		mustOK(t, err)
		if report.PinnedManifests != 1 || report.LiveManifests != 1 || report.DeletedManifests != 0 || report.ReclaimableArchives != 0 || report.ReclaimableSpecs != 0 {
			t.Fatalf("pinned checkpoint not protected: %+v", report)
		}
		requirePin(true)
		requireRemoteArchivesRetained(t, store, objects, writes)

		failPins(http.MethodDelete)
		_, err = s.(SuspensionService).Resume(ctx, original.ID, "resume")
		requirePending(t, err)
		requirePin(true)
		r, err = h.agent.suspension(original.ID)
		mustOK(t, err)
		if r.Stage != "restored" || r.Remote == nil || r.Remote.Receipt != receipt {
			t.Fatal("failed unpin discarded the original resume responsibility")
		}
		failPins("")
		running, err := s.(SuspensionService).Resume(ctx, original.ID, "resume")
		mustOK(t, err)
		sameSuspensionIdentity(t, original, running, "running")
		requirePin(false)
		if e.model.importAttempts != 1 || e.restoreCalls != 1 {
			t.Fatal("retrying unpin replayed import or restore")
		}
		mustOK(t, s.Remove(ctx, original.ID))
		requireRemoteArchivesRetained(t, store, objects, writes)
	})
}

func TestRemoteSuspensionDiscardsLocalSourceRestartsAndContinuesOriginalIdentity(t *testing.T) {
	remoteSuspensionServices(t, func(t *testing.T, h *harness, e *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, local bool) {
		ctx := context.Background()
		for _, selection := range []struct{ mode, binding string }{{"binding", "dataset-a"}, {"none", ""}} {
			captures, restores, imports := e.captures, e.restoreCalls, e.model.imports
			request := h.request()
			request.StorageMode, request.StorageBindingID = selection.mode, selection.binding
			original, err := s.Create(ctx, request)
			mustOK(t, err)
			for cycle := range 2 {
				op := fmt.Sprintf("remote-%d", cycle)
				suspended, err := s.(SuspensionService).Suspend(ctx, original.ID, "remote", op)
				mustOK(t, err)
				sameSuspensionIdentity(t, original, suspended, "remote-hibernated")
				assertSuspensionDataDenied(t, s, original)
				record, err := h.agent.suspension(original.ID)
				mustOK(t, err)
				if record.Remote == nil || record.Remote.Receipt.Version != 1 || !record.Remote.LocalRetired || record.FreezeKey == "" || len(e.live) != 0 || len(e.artifacts) != 0 || h.agent.snapshotCount != 0 || !slices.Equal(h.agent.reservedPorts[original.ID], original.Ports) {
					t.Fatal("remote completion did not separate committed receipt, local source retirement and logical custody")
				}
				publication := remoteSuspensionPublication(t, h, record.Remote.PublicationKey)
				descriptor, err := h.agent.checkpoints.Inspect(ctx, record.Remote.Receipt)
				mustOK(t, err)
				if descriptor.ArchiveBytes < 1 {
					t.Fatal("remote completion lacks committed archive bytes")
				}
				// Prove both the transport archive and Full are absent, whether
				// production already retired the export or this fixture must do so.
				discardRemoteSuspensionLocalSource(t, h, e, record, publication)
				objects, writes := remoteSuspensionObjects(store), store.writes()
				incarnation := h.agent.Incarnation()
				h.stop()
				s = startRemoteSuspensionHarness(t, h, e, local)
				current, err := s.Instance(ctx, original.ID)
				mustOK(t, err)
				sameSuspensionIdentity(t, original, current, "remote-hibernated")
				if h.agent.Incarnation() != incarnation || e.captures != captures+cycle+1 {
					t.Fatal("restart changed original owner or recaptured remote source")
				}
				e.model.importFence = func(id string) error {
					accepted, err := h.agent.suspension(original.ID)
					if err != nil || accepted.Remote == nil || accepted.Remote.Import == nil || accepted.Remote.Import.Fence.ArtifactID != id || accepted.Remote.Import.Phase != "effect" || accepted.Remote.Import.Fence.GraphSHA256 == "" {
						return errors.New("native import preceded durable exact graph/fence custody")
					}
					return nil
				}
				resumed, err := s.(SuspensionService).Resume(ctx, original.ID, fmt.Sprintf("resume-%d", cycle))
				mustOK(t, err)
				sameSuspensionIdentity(t, original, resumed, "running")
				for _, port := range []int{core.EnvdPort, 8080, 3000} {
					_, _, err = s.DataTarget(ctx, original.ID, original.AccessToken, port)
					mustOK(t, err)
				}
				page, err := s.Instances(ctx, CatalogRequest{})
				mustOK(t, err)
				if len(page.Items) != 1 || page.Items[0].State != "running" || page.Items[0].AccessToken != "" || page.Running != 1 || len(e.live) != 1 || e.restoreCalls != restores+cycle+1 || e.model.imports != imports+cycle+1 {
					t.Fatal("original continuation did not regain readiness exactly once")
				}
				requireRemoteSuspensionBacking(t, h, e, s, original, record)
				requireRemoteArchivesRetained(t, store, objects, writes)
				if _, err = s.(SuspensionService).Suspend(ctx, original.ID, "remote", op); !errors.Is(err, ErrConflict) {
					t.Fatal("old remote cycle could be adopted after continuation")
				}
			}
			objects, writes := remoteSuspensionObjects(store), store.writes()
			mustOK(t, s.Remove(ctx, original.ID))
			requireRemoteArchivesRetained(t, store, objects, writes)
		}
	})
}

func TestRemoteSuspensionCommitACKLossResolvesExactReceiptWithoutLocalSourceOrRecapture(t *testing.T) {
	remoteSuspensionServices(t, func(t *testing.T, h *harness, e *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, local bool) {
		ctx := context.Background()
		original, err := s.Create(ctx, h.request())
		mustOK(t, err)
		store.mu.Lock()
		store.loseCommitACK = true
		store.mu.Unlock()
		unknown, err := s.(SuspensionService).Suspend(ctx, original.ID, "remote", "lost-commit")
		requirePending(t, err)
		sameSuspensionIdentity(t, original, unknown, "unknown")
		record, err := h.agent.suspension(original.ID)
		mustOK(t, err)
		if record.Remote == nil || record.Remote.Receipt.Version != 0 || record.Remote.LocalRetired {
			t.Fatal("unacknowledged remote commit retired the only confirmed local source")
		}
		publication := remoteSuspensionPublication(t, h, record.Remote.PublicationKey)
		expected, err := h.agent.checkpoints.ExpectedReceipt(publication.ID, publication.Archive.SHA256, publication.Archive.Bytes, publication.Captured.Spec)
		mustOK(t, err)
		store.mu.Lock()
		key := store.lostManifestKey
		store.mu.Unlock()
		objects, writes := remoteSuspensionObjects(store), store.writes()
		if key == "" || len(objects[key]) == 0 || e.captures != 1 || e.model.exports != 1 || len(e.artifacts) != 1 {
			t.Fatal("fixture did not lose the response after a real immutable manifest commit")
		}
		// Simulate complete local-source loss after the uncertain commit. Lookup
		// must use the saved manifest identity, not re-export or hash local bytes.
		snapshot, valid := h.agent.suspensionSnapshot(record, original)
		if !valid {
			t.Fatal("accepted source identity unavailable")
		}
		mustOK(t, e.RemoveSnapshot(ctx, snapshot))
		discardRemoteSuspensionLocalSource(t, h, e, record, publication)
		store.mu.Lock()
		store.withholdLookup = false
		store.mu.Unlock()
		h.stop()
		s = startRemoteSuspensionHarness(t, h, e, local)
		report, err := s.Reconcile(ctx, record.Key)
		mustOK(t, err)
		pinned, err := h.agent.checkpoints.HasPin(ctx, expected.ID, original.ID)
		mustOK(t, err)
		if pinned || report.Recovered != 0 || len(report.Unknown) != 1 {
			t.Fatal("read-only recovery created a pin or completed without it")
		}
		completed, err := s.(SuspensionService).Suspend(ctx, original.ID, "remote", "lost-commit")
		mustOK(t, err)
		sameSuspensionIdentity(t, original, completed, "remote-hibernated")
		recovered, err := h.agent.suspension(original.ID)
		mustOK(t, err)
		if recovered.Remote == nil || recovered.Remote.Receipt != expected || recovered.FreezeKey != record.FreezeKey || e.captures != 1 || e.model.exports != 1 {
			t.Fatal("lost commit ACK resolved another publication or replayed capture/export")
		}
		requireRemoteArchivesRetained(t, store, objects, writes)
		resumed, err := s.(SuspensionService).Resume(ctx, original.ID, "resume")
		mustOK(t, err)
		sameSuspensionIdentity(t, original, resumed, "running")
		mustOK(t, s.Remove(ctx, original.ID))
		requireRemoteArchivesRetained(t, store, objects, writes)
	})
}

func TestRemoteSuspensionUnknownImportRestoreAndThawNeverReplay(t *testing.T) {
	for _, fault := range []string{"import-completed", "import-partial", "restore", "thaw", "restore-ack"} {
		t.Run(fault, func(t *testing.T) {
			remoteSuspensionServices(t, func(t *testing.T, h *harness, e *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, local bool) {
				ctx := context.Background()
				e.version, e.restoreVersion = "0.10.0-source-before-ack", "0.11.0-current-after-ack"
				original, err := s.Create(ctx, h.request())
				mustOK(t, err)
				_, err = s.(SuspensionService).Suspend(ctx, original.ID, "remote", "suspend")
				mustOK(t, err)
				objects, writes := remoteSuspensionObjects(store), store.writes()
				switch fault {
				case "import-completed":
					e.model.lostImportACK = true
				case "import-partial":
					e.model.partialImport = true
				case "restore":
					e.unknownRestore = true
				case "thaw":
					e.unknownThaw = true
				case "restore-ack":
					e.loseRestore = true
				}
				unknown, err := s.(SuspensionService).Resume(ctx, original.ID, "resume")
				requirePending(t, err)
				sameSuspensionIdentity(t, original, unknown, "unknown")
				requireEnvdVersion(t, unknown, "")
				assertSuspensionDataDenied(t, s, original)
				imports, restores := e.model.importAttempts, e.restoreCalls
				if imports != 1 || fault == "import-completed" && restores != 0 || fault == "import-partial" && restores != 0 || fault != "import-completed" && fault != "import-partial" && restores != 1 {
					t.Fatal("unknown native effect crossed an unproven continuation boundary")
				}
				h.stop()
				s = startRemoteSuspensionHarness(t, h, e, local)
				_, err = s.Reconcile(ctx, "resume:"+original.ID+":resume")
				mustOK(t, err)
				if e.model.importAttempts != imports || e.restoreCalls != restores {
					t.Fatal("startup or readonly reconciliation replayed unknown import/restore/thaw")
				}
				completed := fault == "import-completed" || fault == "restore-ack"
				for range 2 {
					current, err := s.(SuspensionService).Resume(ctx, original.ID, "resume")
					if completed {
						mustOK(t, err)
						sameSuspensionIdentity(t, original, current, "running")
						requireEnvdVersion(t, current, e.restoreVersion)
					} else {
						requirePending(t, err)
						sameSuspensionIdentity(t, original, current, "unknown")
						requireEnvdVersion(t, current, "")
						assertSuspensionDataDenied(t, s, original)
					}
				}
				expectedRestores := restores
				if fault == "import-completed" {
					expectedRestores = 1
				}
				if e.model.importAttempts != imports || e.restoreCalls != expectedRestores || e.captures != 1 || e.model.exports != 1 {
					t.Fatal("same-operation query redelivered an already-accepted native mutation")
				}
				requireRemoteArchivesRetained(t, store, objects, writes)
				mustOK(t, s.Remove(ctx, original.ID))
				requireRemoteArchivesRetained(t, store, objects, writes)
			})
		})
	}
}

func TestRemoteSuspensionMissingOrCorruptCommittedSourceNeverImportsOrFallsBack(t *testing.T) {
	for _, fault := range []string{"missing-manifest", "corrupt-manifest", "missing-archive", "corrupt-archive"} {
		t.Run(fault, func(t *testing.T) {
			remoteSuspensionServices(t, func(t *testing.T, h *harness, e *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, local bool) {
				ctx := context.Background()
				original, err := s.Create(ctx, h.request())
				mustOK(t, err)
				_, err = s.(SuspensionService).Suspend(ctx, original.ID, "remote", "suspend")
				mustOK(t, err)
				record, err := h.agent.suspension(original.ID)
				mustOK(t, err)
				publication := remoteSuspensionPublication(t, h, record.Remote.PublicationKey)
				discardRemoteSuspensionLocalSource(t, h, e, record, publication)
				store.nodeCheckpointS3.mu.Lock()
				var sourceKey string
				for key := range store.objects {
					manifest := strings.Contains(key, "/manifests/")
					if strings.HasSuffix(fault, "manifest") && manifest || strings.HasSuffix(fault, "archive") && strings.Contains(key, "/archives/") {
						sourceKey = key
						break
					}
				}
				originalBytes := bytes.Clone(store.objects[sourceKey])
				if strings.HasPrefix(fault, "missing") {
					delete(store.objects, sourceKey)
				} else {
					store.objects[sourceKey] = []byte("corrupt committed checkpoint bytes")
				}
				store.nodeCheckpointS3.mu.Unlock()
				if sourceKey == "" {
					t.Fatal("committed checkpoint source object missing from fixture")
				}
				writes := store.writes()
				h.stop()
				s = startRemoteSuspensionHarness(t, h, e, local)
				for range 2 {
					unknown, err := s.(SuspensionService).Resume(ctx, original.ID, "resume")
					requirePending(t, err)
					sameSuspensionIdentity(t, original, unknown, "unknown")
				}
				assertSuspensionDataDenied(t, s, original)
				if e.model.importAttempts != 0 || e.restoreCalls != 0 || e.captures != 1 || e.model.exports != 1 || store.writes() != writes || len(e.live) != 0 {
					t.Fatal("bad remote bytes caused import, local fallback, publication or execution")
				}
				// Repair the external fixture only for normal exact-owned cleanup;
				// the failed resumes did not receive replacement source authority.
				store.nodeCheckpointS3.mu.Lock()
				store.objects[sourceKey] = originalBytes
				store.nodeCheckpointS3.mu.Unlock()
				mustOK(t, s.Remove(ctx, original.ID))
				if store.writes() != writes {
					t.Fatal("source failure cleanup uploaded a replacement checkpoint")
				}
			})
		})
	}
}

func TestRemoteSuspensionNaturalExpiryNeverCapturesOrPublishesNewBackup(t *testing.T) {
	for _, phase := range []string{"running", "resident", "hibernate", "remote", "remote-restored"} {
		t.Run(phase, func(t *testing.T) {
			remoteSuspensionServices(t, func(t *testing.T, h *harness, e *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, _ bool) {
				ctx := context.Background()
				request := h.request()
				request.TimeoutSeconds = 2
				original, err := s.Create(ctx, request)
				mustOK(t, err)
				if phase != "running" {
					level := phase
					if phase == "remote-restored" {
						level = "remote"
					}
					_, err = s.(SuspensionService).Suspend(ctx, original.ID, level, "suspend")
					mustOK(t, err)
					if phase == "remote-restored" {
						resumed, err := s.(SuspensionService).Resume(ctx, original.ID, "resume")
						mustOK(t, err)
						sameSuspensionIdentity(t, original, resumed, "running")
					}
				}
				e.mu.Lock()
				captures := e.captures
				e.mu.Unlock()
				objects, writes := remoteSuspensionObjects(store), store.writes()
				if phase == "running" || phase == "resident" || phase == "hibernate" {
					if writes != 0 || len(objects) != 0 {
						t.Fatal("nonremote lifecycle published checkpoint objects before expiry")
					}
				}
				<-time.After(time.Until(original.ExpiresAt) + 10*time.Millisecond)
				cleanupDeadline := time.Now().Add(4 * time.Second)
				for {
					h.agent.mu.Lock()
					_, state, readErr := h.agent.journal.instance(original.ID)
					cleaned := readErr == nil && state == "removed" && h.agent.instanceCount == 0 && h.agent.snapshotCount == 0
					h.agent.mu.Unlock()
					if cleaned {
						break
					}
					if time.Now().After(cleanupDeadline) {
						t.Fatal("natural expiry failed to reclaim exact local responsibility")
					}
					time.Sleep(10 * time.Millisecond)
				}
				e.mu.Lock()
				newCaptures, live, artifacts := e.captures, len(e.live), len(e.artifacts)
				e.mu.Unlock()
				if newCaptures != captures || store.writes() != writes || live != 0 || artifacts != 0 {
					t.Fatal("natural expiry captured/uploaded a new Full or retained local execution/source")
				}
				if len(objects) != 0 {
					requireRemoteArchivesRetained(t, store, objects, writes)
				} else if len(remoteSuspensionObjects(store)) != 0 {
					t.Fatal("natural expiry published checkpoint objects")
				}
				if _, err = s.(SuspensionService).Resume(ctx, original.ID, "too-late"); err == nil {
					t.Fatal("natural expiry granted a new execution lifetime")
				}
				assertSuspensionDataDenied(t, s, original)
			})
		})
	}
}

func TestRemoteSuspensionDeletePreservesArchiveAndPreventsLateResume(t *testing.T) {
	remoteSuspensionServices(t, func(t *testing.T, h *harness, e *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, local bool) {
		ctx := context.Background()
		original, err := s.Create(ctx, h.request())
		mustOK(t, err)
		_, err = s.(SuspensionService).Suspend(ctx, original.ID, "remote", "suspend")
		mustOK(t, err)
		record, err := h.agent.suspension(original.ID)
		mustOK(t, err)
		id := record.Remote.Receipt.ID
		if pinned, err := h.agent.checkpoints.HasPin(ctx, id, original.ID); err != nil || !pinned {
			t.Fatalf("missing pin before removal: %v", err)
		}
		objects, writes := remoteSuspensionObjects(store), store.writes()
		mustOK(t, s.Remove(ctx, original.ID))
		if pinned, err := h.agent.checkpoints.HasPin(ctx, id, original.ID); err != nil || pinned {
			t.Fatalf("remove left the remote checkpoint pinned: %v", err)
		}
		h.stop()
		s = startRemoteSuspensionHarness(t, h, e, local)
		if _, err = s.(SuspensionService).Resume(ctx, original.ID, "late"); err == nil {
			t.Fatal("deleted remote source granted continuation")
		}
		if e.restoreCalls != 0 || e.model.importAttempts != 0 || e.captures != 1 || h.agent.instanceCount != 0 || h.agent.snapshotCount != 0 {
			t.Fatal("delete retained local responsibility or reexecuted remote lifecycle work")
		}
		requireRemoteArchivesRetained(t, store, objects, writes)
	})
}

func TestRemoteSuspensionLateFreezeCompletionCannotPublishAfterDelete(t *testing.T) {
	remoteSuspensionServices(t, func(t *testing.T, h *harness, e *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, _ bool) {
		ctx := context.Background()
		original, err := s.Create(ctx, h.request())
		mustOK(t, err)
		e.enteredPause, e.releasePause = make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(e.releasePause) })
		defer release()
		done := make(chan error, 1)
		go func() {
			_, err := s.(SuspensionService).Suspend(ctx, original.ID, "remote", "late")
			done <- err
		}()
		<-e.enteredPause
		if err = s.Remove(ctx, original.ID); err == nil {
			t.Fatal("delete forgot the in-flight freeze responsibility")
		}
		release()
		if err = <-done; err == nil {
			t.Fatal("late remote freeze completion defeated deletion")
		}
		mustOK(t, s.Remove(ctx, original.ID))
		if e.captures != 0 || e.model.exports != 0 || store.writes() != 0 || len(remoteSuspensionObjects(store)) != 0 || len(e.live) != 0 || h.agent.instanceCount != 0 || h.agent.snapshotCount != 0 {
			t.Fatal("late completion created a remote backup or leaked local custody")
		}
	})
}

func TestRemoteSuspensionUpgradesRetainedFrozenSourceWithoutRecapture(t *testing.T) {
	for _, origin := range []string{"resident", "hibernate"} {
		t.Run(origin, func(t *testing.T) {
			remoteSuspensionServices(t, func(t *testing.T, h *harness, e *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, local bool) {
				ctx := context.Background()
				original, err := s.Create(ctx, h.request())
				mustOK(t, err)
				_, err = s.(SuspensionService).Suspend(ctx, original.ID, origin, "local-source")
				mustOK(t, err)
				localRecord, err := h.agent.suspension(original.ID)
				mustOK(t, err)
				if store.writes() != 0 || len(remoteSuspensionObjects(store)) != 0 {
					t.Fatal("local suspension implicitly published a remote source")
				}
				remote, err := s.(SuspensionService).Suspend(ctx, original.ID, "remote", "upgrade")
				mustOK(t, err)
				sameSuspensionIdentity(t, original, remote, "remote-hibernated")
				remoteRecord, err := h.agent.suspension(original.ID)
				mustOK(t, err)
				if remoteRecord.FreezeKey != localRecord.FreezeKey || origin == "hibernate" && remoteRecord.SnapshotID != localRecord.SnapshotID || e.captures != 1 || e.pauseCalls != 1 || e.model.exports != 1 || len(e.artifacts) != 0 {
					t.Fatal("remote upgrade replaced original freeze/Full lineage or replayed a local effect")
				}
				objects, writes := remoteSuspensionObjects(store), store.writes()
				h.stop()
				s = startRemoteSuspensionHarness(t, h, e, local)
				running, err := s.(SuspensionService).Resume(ctx, original.ID, "resume")
				mustOK(t, err)
				sameSuspensionIdentity(t, original, running, "running")
				mustOK(t, s.Remove(ctx, original.ID))
				requireRemoteArchivesRetained(t, store, objects, writes)
			})
		})
	}
}

func TestRemoteSuspensionAcceptedOperationRemainsPendingAfterStoreCapabilityLoss(t *testing.T) {
	remoteSuspensionServices(t, func(t *testing.T, h *harness, e *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, local bool) {
		ctx := context.Background()
		original, err := s.Create(ctx, h.request())
		mustOK(t, err)
		fresh, err := s.Create(ctx, h.request())
		mustOK(t, err)
		store.mu.Lock()
		store.loseCommitACK = true
		store.mu.Unlock()
		unknown, err := s.(SuspensionService).Suspend(ctx, original.ID, "remote", "accepted")
		requirePending(t, err)
		sameSuspensionIdentity(t, original, unknown, "unknown")
		accepted, err := h.agent.suspension(original.ID)
		mustOK(t, err)
		if accepted.Remote == nil || accepted.Remote.Receipt.Version != 0 || e.captures != 1 || e.model.exports != 1 {
			t.Fatal("fixture did not retain an accepted remote operation with an uncertain committed publication")
		}
		store.mu.Lock()
		manifestKey := store.lostManifestKey
		store.mu.Unlock()
		objects, writes := remoteSuspensionObjects(store), store.writes()
		if manifestKey == "" || len(objects[manifestKey]) == 0 {
			t.Fatal("uncertain publication lacks actual committed manifest bytes")
		}
		checkpointConfig := h.cfg.CheckpointStore
		h.stop()
		h.cfg.CheckpointStore = nil
		s = startRemoteSuspensionHarness(t, h, e, local)
		replayed, err := s.(SuspensionService).Suspend(ctx, original.ID, "remote", "accepted")
		requirePending(t, err)
		if NotAccepted(err) {
			t.Fatal("accepted remote custody became a clean capability refusal")
		}
		sameSuspensionIdentity(t, original, replayed, "unknown")
		current, err := s.Instance(ctx, original.ID)
		requirePending(t, err)
		sameSuspensionIdentity(t, original, current, "unknown")
		assertSuspensionDataDenied(t, s, original)
		retained, err := h.agent.suspension(original.ID)
		mustOK(t, err)
		if retained.Key != accepted.Key || retained.Digest != accepted.Digest || retained.FreezeKey != accepted.FreezeKey || retained.SnapshotID != accepted.SnapshotID || retained.Remote == nil || retained.Remote.PublicationKey != accepted.Remote.PublicationKey || e.captures != 1 || e.model.exports != 1 || e.model.importAttempts != 0 || e.restoreCalls != 0 {
			t.Fatal("capability loss discarded or replayed accepted original remote custody")
		}
		_, err = s.(SuspensionService).Suspend(ctx, fresh.ID, "remote", "unaccepted")
		var refused *Error
		if !errors.As(err, &refused) || refused.Code != "remote_suspension_unsupported" || !NotAccepted(err) {
			t.Fatalf("fresh remote request did not retain clean capability refusal: %v", err)
		}
		running, err := s.Instance(ctx, fresh.ID)
		mustOK(t, err)
		sameSuspensionIdentity(t, fresh, running, "running")
		requireRemoteArchivesRetained(t, store, objects, writes)
		// Restore the configured capability only after checking both consumer
		// dispositions, then settle the same original publication for cleanup.
		h.stop()
		h.cfg.CheckpointStore = checkpointConfig
		store.mu.Lock()
		store.withholdLookup = false
		store.mu.Unlock()
		s = startRemoteSuspensionHarness(t, h, e, local)
		completed, err := s.(SuspensionService).Suspend(ctx, original.ID, "remote", "accepted")
		mustOK(t, err)
		sameSuspensionIdentity(t, original, completed, "remote-hibernated")
		mustOK(t, s.Remove(ctx, original.ID))
		mustOK(t, s.Remove(ctx, fresh.ID))
		requireRemoteArchivesRetained(t, store, objects, writes)
	})
}

// Unlike the basic effect model, this fixture retains the native relationship
// between a restored run and its snapshot HEAD. A new Full references that HEAD
// even after its indexed graph was deleted. Export-with-parents must find the
// complete ancestry in the native catalog; a fresh synthetic parent is not a
// substitute for the restored run's actual parent.
type remoteSuspensionAncestryEngine struct {
	*remoteSuspensionEngine
	nativeMu      sync.Mutex
	catalog       map[string]worker.CheckpointMember
	pristine      map[string]bool
	restoredHeads map[string]string
	cleanup       []string
}

var _ worker.RemoteSuspensionEngine = (*remoteSuspensionAncestryEngine)(nil)
var _ checkpointBackend = (*remoteSuspensionAncestryEngine)(nil)

func (e *remoteSuspensionAncestryEngine) CaptureSuspended(ctx context.Context, i core.Instance, id string, op worker.SuspensionIntent) (string, error) {
	ref, err := e.remoteSuspensionEngine.CaptureSuspended(ctx, i, id, op)
	if err != nil {
		return ref, err
	}
	e.model.graphMu.Lock()
	defer e.model.graphMu.Unlock()
	archive := e.model.archives[ref]
	e.nativeMu.Lock()
	defer e.nativeMu.Unlock()
	if restoredHead := e.restoredHeads[i.ID]; restoredHead != "" {
		head := archive.Graph.Members[0]
		head.ParentID = restoredHead
		archive.Graph.Members = []worker.CheckpointMember{head}
		e.catalog[head.ID] = head
		seen := map[string]bool{head.ID: true}
		for parentID := head.ParentID; parentID != ""; {
			parent, exists := e.catalog[parentID]
			if !exists {
				// Capture itself succeeds; the required parent can be absent
				// from the catalog until export traverses --with-parents.
				break
			}
			if seen[parentID] {
				return "", errors.New("native restored ancestry contains a cycle")
			}
			seen[parentID] = true
			archive.Graph.Members = append(archive.Graph.Members, parent)
			parentID = parent.ParentID
		}
		e.model.archives[ref] = archive
	} else {
		for _, member := range archive.Graph.Members {
			e.catalog[member.ID] = member
			if member.ParentID == "" {
				e.pristine[member.ID] = true
			}
		}
	}
	return ref, nil
}

func (e *remoteSuspensionAncestryEngine) ExportCheckpoint(ctx context.Context, s core.Snapshot, evidence worker.CheckpointCapture, path string) error {
	e.nativeMu.Lock()
	current := evidence.NativeID
	seen := make(map[string]bool)
	for current != "" {
		member, exists := e.catalog[current]
		if !exists || seen[current] {
			e.nativeMu.Unlock()
			return errors.New("native export-with-parents cannot find restored-run ancestry")
		}
		seen[current] = true
		current = member.ParentID
	}
	e.nativeMu.Unlock()
	return e.model.ExportCheckpoint(ctx, s, evidence, path)
}

func (e *remoteSuspensionAncestryEngine) ImportCheckpoint(ctx context.Context, file *os.File, id string, graph worker.CheckpointGraph, fence worker.CheckpointImportFence) error {
	if err := e.model.ImportCheckpoint(ctx, file, id, graph, fence); err != nil {
		return err
	}
	e.nativeMu.Lock()
	for _, member := range graph.Members {
		e.catalog[member.ID] = member
	}
	e.nativeMu.Unlock()
	return nil
}

func (e *remoteSuspensionAncestryEngine) RestoreSuspendedCheckpoint(ctx context.Context, i core.Instance, storage core.Storage, s core.Snapshot, runtime checkpointstore.RuntimeIdentity, op worker.SuspensionIntent) error {
	e.model.graphMu.Lock()
	archive, exists := e.model.archives[s.EngineRef]
	e.model.graphMu.Unlock()
	if !exists {
		return errors.New("native restored HEAD is unavailable")
	}
	if err := e.remoteSuspensionEngine.RestoreSuspendedCheckpoint(ctx, i, storage, s, runtime, op); err != nil {
		return err
	}
	e.nativeMu.Lock()
	e.restoredHeads[i.ID] = archive.Graph.HeadID
	e.nativeMu.Unlock()
	return nil
}

func (e *remoteSuspensionAncestryEngine) RestoreSuspended(ctx context.Context, i core.Instance, storage core.Storage, s core.Snapshot, op worker.SuspensionIntent) error {
	e.model.graphMu.Lock()
	archive, exists := e.model.archives[s.EngineRef]
	e.model.graphMu.Unlock()
	if !exists {
		return errors.New("native local restore HEAD is unavailable")
	}
	if err := e.suspensionStateEngine.RestoreSuspended(ctx, i, storage, s, op); err != nil {
		return err
	}
	e.nativeMu.Lock()
	e.restoredHeads[i.ID] = archive.Graph.HeadID
	e.nativeMu.Unlock()
	return nil
}

func (e *remoteSuspensionAncestryEngine) RemoveSnapshot(ctx context.Context, s core.Snapshot) error {
	e.model.graphMu.Lock()
	archive, exists := e.model.archives[s.EngineRef]
	e.model.graphMu.Unlock()
	if exists {
		e.nativeMu.Lock()
		for _, member := range e.catalog {
			if member.ParentID == archive.Graph.HeadID {
				e.nativeMu.Unlock()
				return errors.New("native captured child still requires local backing")
			}
		}
		e.nativeMu.Unlock()
	}
	if err := e.remoteSuspensionEngine.RemoveSnapshot(ctx, s); err != nil {
		return err
	}
	if exists {
		e.nativeMu.Lock()
		delete(e.catalog, archive.Graph.HeadID)
		e.cleanup = append(e.cleanup, s.ID)
		e.nativeMu.Unlock()
	}
	return nil
}

func (e *remoteSuspensionAncestryEngine) RemoveCheckpointGraph(ctx context.Context, id string, graph worker.CheckpointGraph) error {
	e.nativeMu.Lock()
	removing := make(map[string]bool, len(graph.Members))
	for _, member := range graph.Members {
		removing[member.ID] = true
	}
	for _, member := range e.catalog {
		if removing[member.ParentID] && !removing[member.ID] {
			e.nativeMu.Unlock()
			return errors.New("native captured child still requires imported backing")
		}
	}
	e.nativeMu.Unlock()
	if err := e.model.RemoveCheckpointGraph(ctx, id, graph); err != nil {
		return err
	}
	e.nativeMu.Lock()
	e.cleanup = append(e.cleanup, id)
	for _, member := range graph.Members {
		if !e.pristine[member.ID] {
			delete(e.catalog, member.ID)
		}
	}
	e.nativeMu.Unlock()
	return nil
}

func TestRemoteSuspensionRepeatedCyclesPreserveRestoredRunExportAncestry(t *testing.T) {
	remoteSuspensionServices(t, func(t *testing.T, h *harness, base *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, local bool) {
		ctx := context.Background()
		h.stop()
		e := &remoteSuspensionAncestryEngine{remoteSuspensionEngine: base, catalog: make(map[string]worker.CheckpointMember), pristine: make(map[string]bool), restoredHeads: make(map[string]string)}
		s = startRemoteSuspensionHarness(t, h, e, local)
		original, err := s.Create(ctx, h.request())
		mustOK(t, err)
		for cycle := range 2 {
			suspended, err := s.(SuspensionService).Suspend(ctx, original.ID, "remote", fmt.Sprintf("ancestry-suspend-%d", cycle))
			mustOK(t, err)
			sameSuspensionIdentity(t, original, suspended, "remote-hibernated")
			record, err := h.agent.suspension(original.ID)
			mustOK(t, err)
			if record.Remote == nil || record.Remote.Receipt.Version != 1 {
				t.Fatal("remote cycle lacks a committed receipt")
			}
			descriptor, err := h.agent.checkpoints.Inspect(ctx, record.Remote.Receipt)
			mustOK(t, err)
			if descriptor.ArchiveBytes == 0 {
				t.Fatal("remote cycle did not publish actual archive bytes")
			}
			publication := remoteSuspensionPublication(t, h, record.Remote.PublicationKey)
			discardRemoteSuspensionLocalSource(t, h, base, record, publication)
			objects, writes := remoteSuspensionObjects(store), store.writes()
			h.stop()
			s = startRemoteSuspensionHarness(t, h, e, local)
			running, err := s.(SuspensionService).Resume(ctx, original.ID, fmt.Sprintf("ancestry-resume-%d", cycle))
			mustOK(t, err)
			sameSuspensionIdentity(t, original, running, "running")
			_, _, err = s.DataTarget(ctx, original.ID, original.AccessToken, core.EnvdPort)
			mustOK(t, err)
			requireRemoteArchivesRetained(t, store, objects, writes)
			requireRemoteSuspensionBacking(t, h, base, s, original, record)
		}
		if e.captures != 2 || e.model.exports != 2 || e.model.importAttempts != 2 || e.restoreCalls != 2 {
			t.Fatal("two remote cycles replayed or omitted a capture/export/import/restore")
		}
		objects, writes := remoteSuspensionObjects(store), store.writes()
		mustOK(t, s.Remove(ctx, original.ID))
		requireRemoteArchivesRetained(t, store, objects, writes)
	})
}

func requireRemoteSuspensionBacking(t *testing.T, h *harness, e *remoteSuspensionEngine, s Service, i core.Instance, source suspensionRecord) {
	t.Helper()
	ctx := context.Background()
	record, err := h.agent.suspension(i.ID)
	mustOK(t, err)
	if record.SnapshotID != "" || record.Remote != nil || len(record.Backings) == 0 {
		t.Fatal("running continuation did not transfer source into declared runtime backing")
	}
	backing := record.Backings[len(record.Backings)-1]
	if backing.Version != 1 || backing.SnapshotID != source.SnapshotID || backing.FreezeKey != source.FreezeKey || backing.OperationKey != record.Key {
		t.Fatal("runtime backing lost exact accepted source/freeze/restore identity")
	}
	if source.Remote != nil {
		publication := remoteSuspensionPublication(t, h, source.Remote.PublicationKey)
		if backing.Kind != "imported" || backing.Graph == nil || backing.Fence == nil || backing.Fence.ArtifactID != source.SnapshotID || backing.Fence.ArchiveSHA256 != publication.Archive.SHA256 {
			t.Fatal("imported runtime backing is not bound to the exact committed archive")
		}
		mustOK(t, e.model.ProveCheckpointImportSettled(ctx, *backing.Fence, *backing.Graph))
		mustOK(t, e.model.ProveCheckpointGraph(ctx, backing.SnapshotID, *backing.Graph))
	} else if backing.Kind != "captured" {
		t.Fatal("local continuation did not retain its captured runtime backing")
	}
	for _, retained := range record.Backings {
		snapshot, phase, err := h.agent.journal.snapshot(retained.SnapshotID)
		mustOK(t, err)
		if phase != "runtime-backing" || snapshot.SourceID != i.ID || snapshot.Owner != i.Owner || snapshot.AccessToken != i.AccessToken {
			t.Fatal("runtime backing charge lost original snapshot custody")
		}
		mustOK(t, e.ProveSnapshot(ctx, snapshot))
		detail, _ := s.Snapshot(ctx, retained.SnapshotID)
		if detail.State == "ready" {
			t.Fatal("snapshot detail advertised an internal runtime backing as ready")
		}
		if err = s.RemoveSnapshot(ctx, retained.SnapshotID); err == nil {
			t.Fatal("snapshot API removed a live runtime backing")
		}
	}
	page, err := s.Snapshots(ctx, CatalogRequest{})
	mustOK(t, err)
	for _, snapshot := range page.Items {
		for _, retained := range record.Backings {
			if snapshot.ID == retained.SnapshotID && snapshot.State == "ready" {
				t.Fatal("snapshot catalog advertised an internal runtime backing as ready")
			}
		}
	}
	h.agent.mu.Lock()
	charged := h.agent.snapshotCount
	for _, retained := range record.Backings {
		if !h.agent.reservedSnapshots[retained.SnapshotID] {
			h.agent.mu.Unlock()
			t.Fatal("runtime backing lost its charged snapshot reservation")
		}
	}
	h.agent.mu.Unlock()
	if charged != len(record.Backings) {
		t.Fatal("snapshot capacity does not account for every declared runtime backing")
	}
}

func TestRemoteSuspensionMixedLocalAndRemoteCyclesRetainChargedAncestryUntilSafeCleanup(t *testing.T) {
	for _, terminal := range []string{"delete", "expiry"} {
		t.Run(terminal, func(t *testing.T) {
			remoteSuspensionServices(t, func(t *testing.T, h *harness, base *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, local bool) {
				ctx := context.Background()
				h.stop()
				e := &remoteSuspensionAncestryEngine{remoteSuspensionEngine: base, catalog: make(map[string]worker.CheckpointMember), pristine: make(map[string]bool), restoredHeads: make(map[string]string)}
				s = startRemoteSuspensionHarness(t, h, e, local)
				request := h.request()
				if terminal == "expiry" {
					request.TimeoutSeconds = 4
				}
				original, err := s.Create(ctx, request)
				mustOK(t, err)
				var remoteSource, localSource suspensionRecord
				for step, level := range []string{"remote", "hibernate", "remote"} {
					objectsBefore, writesBefore := remoteSuspensionObjects(store), store.writes()
					e.nativeMu.Lock()
					cleanupBefore := len(e.cleanup)
					e.nativeMu.Unlock()
					suspended, err := s.(SuspensionService).Suspend(ctx, original.ID, level, fmt.Sprintf("mixed-suspend-%d", step))
					mustOK(t, err)
					state := "hibernated"
					if level == "remote" {
						state = "remote-hibernated"
					}
					sameSuspensionIdentity(t, original, suspended, state)
					source, err := h.agent.suspension(original.ID)
					mustOK(t, err)
					if step == 0 {
						remoteSource = source
					} else if step == 1 {
						localSource = source
						requireRemoteArchivesRetained(t, store, objectsBefore, writesBefore)
						if len(source.Backings) != 1 || source.Backings[0].SnapshotID != remoteSource.SnapshotID {
							t.Fatal("local Hibernate discarded the restored remote parent's charge")
						}
					} else {
						e.nativeMu.Lock()
						retired := slices.Clone(e.cleanup[cleanupBefore:])
						e.nativeMu.Unlock()
						if !slices.Equal(retired, []string{source.SnapshotID, localSource.SnapshotID, remoteSource.SnapshotID}) {
							t.Fatal("remote publication did not retire current child then local/imported backings newest-first")
						}
					}
					if level == "remote" {
						publication := remoteSuspensionPublication(t, h, source.Remote.PublicationKey)
						discardRemoteSuspensionLocalSource(t, h, base, source, publication)
					}
					objects, writes := remoteSuspensionObjects(store), store.writes()
					h.stop()
					s = startRemoteSuspensionHarness(t, h, e, local)
					running, err := s.(SuspensionService).Resume(ctx, original.ID, fmt.Sprintf("mixed-resume-%d", step))
					mustOK(t, err)
					sameSuspensionIdentity(t, original, running, "running")
					requireRemoteSuspensionBacking(t, h, base, s, original, source)
					requireRemoteArchivesRetained(t, store, objects, writes)
					if step == 1 {
						record, err := h.agent.suspension(original.ID)
						mustOK(t, err)
						if len(record.Backings) != 2 {
							t.Fatal("local restore did not retain both captured child and imported parent backings")
						}
					}
				}
				backed, err := h.agent.suspension(original.ID)
				mustOK(t, err)
				e.nativeMu.Lock()
				cleanupBefore := len(e.cleanup)
				e.nativeMu.Unlock()
				objects, writes := remoteSuspensionObjects(store), store.writes()
				captures := e.captures
				if terminal == "delete" {
					mustOK(t, s.Remove(ctx, original.ID))
				} else {
					<-time.After(time.Until(original.ExpiresAt) + 10*time.Millisecond)
					deadline := time.Now().Add(4 * time.Second)
					for {
						h.agent.mu.Lock()
						_, phase, readErr := h.agent.journal.instance(original.ID)
						removed := readErr == nil && phase == "removed"
						h.agent.mu.Unlock()
						if removed {
							break
						}
						if time.Now().After(deadline) {
							t.Fatal("mixed ancestry natural expiry did not settle native responsibility")
						}
						time.Sleep(10 * time.Millisecond)
					}
				}
				e.nativeMu.Lock()
				retired := slices.Clone(e.cleanup[cleanupBefore:])
				nativeRetained := 0
				for id := range e.catalog {
					if !e.pristine[id] {
						nativeRetained++
					}
				}
				e.nativeMu.Unlock()
				expected := make([]string, 0, len(backed.Backings))
				for index := len(backed.Backings) - 1; index >= 0; index-- {
					expected = append(expected, backed.Backings[index].SnapshotID)
				}
				if !slices.Equal(retired, expected) || nativeRetained != 0 || e.captures != captures {
					t.Fatal("terminal cleanup lost newest-first native ancestry ownership or captured another Full")
				}
				mustOK(t, e.ProveInstanceAbsent(ctx, original.ID))
				mustOK(t, h.resources.ConfirmAbsent(original.ID, h.cfg.Worker.Home))
				if h.agent.instanceCount != 0 || h.agent.snapshotCount != 0 || len(e.artifacts) != 0 || len(e.model.groups) != 0 {
					t.Fatal("native absence did not release exact instance and backing charges")
				}
				requireRemoteArchivesRetained(t, store, objects, writes)
			})
		})
	}
}

type remoteSuspensionUnknownExportEngine struct {
	*remoteSuspensionEngine
	exportEntered  chan struct{}
	exportRelease  chan struct{}
	readerHeld     bool
	absenceUnknown bool
	sourceRemovals int
}

func (e *remoteSuspensionUnknownExportEngine) ExportCheckpoint(ctx context.Context, s core.Snapshot, evidence worker.CheckpointCapture, path string) error {
	if err := e.model.ExportCheckpoint(ctx, s, evidence, path); err != nil {
		return err
	}
	if e.exportEntered != nil {
		close(e.exportEntered)
		<-e.exportRelease
	}
	return disposition{}
}

func (e *remoteSuspensionUnknownExportEngine) ProveInstanceAbsent(ctx context.Context, id string) error {
	e.mu.Lock()
	unknown := e.absenceUnknown
	e.mu.Unlock()
	if unknown {
		return errors.New("native run absence is not observable")
	}
	return e.suspensionStateEngine.ProveInstanceAbsent(ctx, id)
}

func (e *remoteSuspensionUnknownExportEngine) Remove(ctx context.Context, i core.Instance) error {
	e.mu.Lock()
	unknown := e.absenceUnknown
	e.mu.Unlock()
	if unknown {
		return disposition{}
	}
	return e.stateEngine.Remove(ctx, i)
}

func (e *remoteSuspensionUnknownExportEngine) RemoveSnapshot(ctx context.Context, s core.Snapshot) error {
	e.mu.Lock()
	reader := e.readerHeld
	e.mu.Unlock()
	if reader {
		return errors.New("native export reader still owns the Full")
	}
	if err := e.remoteSuspensionEngine.RemoveSnapshot(ctx, s); err != nil {
		return err
	}
	e.mu.Lock()
	e.sourceRemovals++
	e.mu.Unlock()
	return nil
}

func TestRemoteSuspensionTerminalUnknownExportRetiresOnlyNativeObligation(t *testing.T) {
	for _, boundary := range []string{"nonterminal", "active-export", "reader", "absence-unknown", "terminal", "expired"} {
		t.Run(boundary, func(t *testing.T) {
			remoteSuspensionServices(t, func(t *testing.T, h *harness, base *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, local bool) {
				ctx := context.Background()
				h.stop()
				e := &remoteSuspensionUnknownExportEngine{remoteSuspensionEngine: base}
				if boundary == "active-export" {
					e.exportEntered, e.exportRelease = make(chan struct{}), make(chan struct{})
				}
				s = startRemoteSuspensionHarness(t, h, e, local)
				request := h.request()
				if boundary == "expired" {
					request.TimeoutSeconds = 2
				}
				original, err := s.Create(ctx, request)
				mustOK(t, err)
				done := make(chan error, 1)
				var release func()
				if boundary == "active-export" {
					release = sync.OnceFunc(func() { close(e.exportRelease) })
					defer release()
					go func() {
						_, err := s.(SuspensionService).Suspend(ctx, original.ID, "remote", "unknown-export")
						done <- err
					}()
					<-e.exportEntered
				} else {
					_, err = s.(SuspensionService).Suspend(ctx, original.ID, "remote", "unknown-export")
					requirePending(t, err)
				}
				record, err := h.agent.suspension(original.ID)
				mustOK(t, err)
				snapshot, valid := h.agent.suspensionSnapshot(record, original)
				if !valid || record.Remote == nil || record.Remote.Receipt.Version != 0 {
					t.Fatal("unknown native export lost its uncommitted source authority")
				}
				publication := remoteSuspensionPublication(t, h, record.Remote.PublicationKey)
				var originalDigest, originalPhase string
				var originalPayload []byte
				mustOK(t, h.agent.journal.db.QueryRow("SELECT digest,phase,payload FROM checkpoint_publications WHERE key=?", record.Remote.PublicationKey).Scan(&originalDigest, &originalPhase, &originalPayload))
				transportBytes, err := os.ReadFile(publication.ArchivePath)
				mustOK(t, err)
				if originalPhase != "export" || publication.Archive.Bytes != 0 || publication.Archive.SHA256 != "" || len(transportBytes) == 0 {
					t.Fatal("fixture did not retain the original unknown export and transport bytes")
				}
				assertPublicationUnchanged := func() {
					t.Helper()
					var currentDigest, currentPhase string
					var currentPayload []byte
					mustOK(t, h.agent.journal.db.QueryRow("SELECT digest,phase,payload FROM checkpoint_publications WHERE key=?", record.Remote.PublicationKey).Scan(&currentDigest, &currentPhase, &currentPayload))
					currentBytes, err := os.ReadFile(publication.ArchivePath)
					mustOK(t, err)
					if currentDigest != originalDigest || currentPhase != originalPhase || !bytes.Equal(currentPayload, originalPayload) || !bytes.Equal(currentBytes, transportBytes) || store.writes() != 0 || len(remoteSuspensionObjects(store)) != 0 || e.model.exports != 1 || e.captures != 1 {
						t.Fatal("native-only disposal rewrote, replayed, uploaded or deleted independent unknown publication custody")
					}
				}
				if boundary == "nonterminal" {
					_, err = s.Reconcile(ctx, "remoteHibernate:"+original.ID+":unknown-export")
					mustOK(t, err)
					if err = s.RemoveSnapshot(ctx, snapshot.ID); err == nil {
						t.Fatal("nonterminal source escaped current suspension custody")
					}
					mustOK(t, e.ProveSnapshot(ctx, snapshot))
					assertPublicationUnchanged()
				}
				if boundary == "reader" || boundary == "absence-unknown" {
					e.mu.Lock()
					e.readerHeld = boundary == "reader"
					e.absenceUnknown = boundary == "absence-unknown"
					e.mu.Unlock()
				}
				if boundary == "active-export" || boundary == "reader" || boundary == "absence-unknown" {
					requirePending(t, s.Remove(ctx, original.ID))
					mustOK(t, e.ProveSnapshot(ctx, snapshot))
					if e.sourceRemovals != 0 {
						t.Fatal("unknown publisher/reader/native absence released the current Full")
					}
					assertPublicationUnchanged()
					if release != nil {
						release()
						requirePending(t, <-done)
					}
					e.mu.Lock()
					e.readerHeld, e.absenceUnknown = false, false
					e.mu.Unlock()
				}
				if boundary == "expired" {
					<-time.After(time.Until(original.ExpiresAt) + 10*time.Millisecond)
					deadline := time.Now().Add(4 * time.Second)
					for {
						h.agent.mu.Lock()
						_, phase, readErr := h.agent.journal.instance(original.ID)
						removed := readErr == nil && phase == "removed"
						h.agent.mu.Unlock()
						if removed {
							break
						}
						if time.Now().After(deadline) {
							t.Fatal("expired unknown export retained disposable current native obligation")
						}
						time.Sleep(10 * time.Millisecond)
					}
				} else {
					mustOK(t, s.Remove(ctx, original.ID))
				}
				mustOK(t, e.ProveSnapshotAbsent(ctx, snapshot.ID))
				mustOK(t, e.ProveInstanceAbsent(ctx, original.ID))
				mustOK(t, h.resources.ConfirmAbsent(original.ID, h.cfg.Worker.Home))
				cleaned, err := h.agent.suspension(original.ID)
				mustOK(t, err)
				if cleaned.SnapshotID != "" || cleaned.Remote != nil || len(cleaned.Backings) != 0 || h.agent.instanceCount != 0 || h.agent.snapshotCount != 0 || e.sourceRemovals != 1 {
					t.Fatal("terminal exact-owned native disposal failed to settle its current local charge")
				}
				assertPublicationUnchanged()
				// This is deliberately NOT a scope-zero assertion: the original
				// unresolved publication row and private transport still exist.
			})
		})
	}
}

func TestRemoteSuspensionTerminalChildBeforeResumeRetiresChildAndBackingAncestors(t *testing.T) {
	for _, level := range []string{"hibernate", "remote"} {
		for _, terminal := range []string{"delete", "expiry"} {
			t.Run(level+"/"+terminal, func(t *testing.T) {
				remoteSuspensionServices(t, func(t *testing.T, h *harness, e *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, local bool) {
					ctx := context.Background()
					request := h.request()
					if terminal == "expiry" {
						request.TimeoutSeconds = 3
					}
					original, err := s.Create(ctx, request)
					mustOK(t, err)
					_, err = s.(SuspensionService).Suspend(ctx, original.ID, "remote", "parent")
					mustOK(t, err)
					_, err = s.(SuspensionService).Resume(ctx, original.ID, "parent-resume")
					mustOK(t, err)
					parent, err := h.agent.suspension(original.ID)
					mustOK(t, err)
					if len(parent.Backings) != 1 {
						t.Fatal("fixture lacks the restored parent backing")
					}
					objects, writes := remoteSuspensionObjects(store), store.writes()
					if level == "remote" {
						h.stop()
						s = startRemoteSuspensionHarness(t, h, &remoteSuspensionUnknownExportEngine{remoteSuspensionEngine: e}, local)
					}
					_, err = s.(SuspensionService).Suspend(ctx, original.ID, level, "child")
					if level == "remote" {
						requirePending(t, err)
					} else {
						mustOK(t, err)
					}
					child, err := h.agent.suspension(original.ID)
					mustOK(t, err)
					if child.SnapshotID == "" || len(child.Backings) != 1 || child.Backings[0].SnapshotID != parent.Backings[0].SnapshotID {
						t.Fatal("child suspension lost its exact retained parent lineage")
					}
					captures, imports, restores := e.captures, e.model.importAttempts, e.restoreCalls
					if terminal == "delete" {
						mustOK(t, s.Remove(ctx, original.ID))
					} else {
						<-time.After(time.Until(original.ExpiresAt) + 10*time.Millisecond)
						deadline := time.Now().Add(4 * time.Second)
						for {
							h.agent.mu.Lock()
							_, phase, readErr := h.agent.journal.instance(original.ID)
							removed := readErr == nil && phase == "removed"
							h.agent.mu.Unlock()
							if removed {
								break
							}
							if time.Now().After(deadline) {
								t.Fatal("expiry failed to finish child-before-resume ancestry cleanup")
							}
							time.Sleep(10 * time.Millisecond)
						}
					}
					cleaned, err := h.agent.suspension(original.ID)
					mustOK(t, err)
					if cleaned.SnapshotID != "" || cleaned.Remote != nil || len(cleaned.Backings) != 0 || h.agent.instanceCount != 0 || h.agent.snapshotCount != 0 {
						t.Fatal("terminal child cleanup left invalid authority or charged ancestors")
					}
					for _, id := range []string{child.SnapshotID, parent.Backings[0].SnapshotID} {
						mustOK(t, e.ProveSnapshotAbsent(ctx, id))
						mustOK(t, e.model.ProveCheckpointGraphAbsent(ctx, id))
					}
					mustOK(t, e.ProveInstanceAbsent(ctx, original.ID))
					mustOK(t, h.resources.ConfirmAbsent(original.ID, h.cfg.Worker.Home))
					if e.captures != captures || e.model.importAttempts != imports || e.restoreCalls != restores {
						t.Fatal("terminal child cleanup recaptured or replayed continuation")
					}
					requireRemoteArchivesRetained(t, store, objects, writes)
				})
			})
		}
	}
}

func TestRemoteSuspensionBackingCleanupRestartsFromOwnedSubsetOrAbsentGraph(t *testing.T) {
	for _, fault := range []string{"partial-native-remove", "removed-before-journal-projection"} {
		t.Run(fault, func(t *testing.T) {
			remoteSuspensionServices(t, func(t *testing.T, h *harness, e *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, local bool) {
				ctx := context.Background()
				original, err := s.Create(ctx, h.request())
				mustOK(t, err)
				_, err = s.(SuspensionService).Suspend(ctx, original.ID, "remote", "suspend")
				mustOK(t, err)
				_, err = s.(SuspensionService).Resume(ctx, original.ID, "resume")
				mustOK(t, err)
				backed, err := h.agent.suspension(original.ID)
				mustOK(t, err)
				if len(backed.Backings) != 1 || backed.Backings[0].Graph == nil {
					t.Fatal("fixture lacks the exact imported runtime backing graph")
				}
				backing := backed.Backings[0]
				objects, writes := remoteSuspensionObjects(store), store.writes()
				imports, restores, captures := e.model.importAttempts, e.restoreCalls, e.captures
				if fault == "partial-native-remove" {
					e.model.partialRemove = true
				} else {
					_, err = h.agent.journal.db.Exec(fmt.Sprintf("CREATE TRIGGER backing_retirement_projection_fault BEFORE UPDATE ON bindings WHEN OLD.id='%s' AND NEW.phase='removed' BEGIN SELECT RAISE(FAIL,'backing retirement journal fault'); END", backing.SnapshotID))
					mustOK(t, err)
				}
				requirePending(t, s.Remove(ctx, original.ID))
				mustOK(t, e.ProveInstanceAbsent(ctx, original.ID))
				if fault == "partial-native-remove" {
					mustOK(t, e.model.ProveCheckpointGraphSubset(ctx, backing.SnapshotID, *backing.Graph))
					if e.model.ProveCheckpointGraph(ctx, backing.SnapshotID, *backing.Graph) == nil {
						t.Fatal("fixture did not retain a proper native graph subset")
					}
				} else {
					mustOK(t, e.model.ProveCheckpointGraphAbsent(ctx, backing.SnapshotID))
					_, err = h.agent.journal.db.Exec("DROP TRIGGER backing_retirement_projection_fault")
					mustOK(t, err)
				}
				pendingBacking, err := h.agent.suspension(original.ID)
				mustOK(t, err)
				if len(pendingBacking.Backings) != 1 || h.agent.snapshotCount != 1 {
					t.Fatal("failed cleanup projection released original backing custody")
				}
				h.stop()
				s = startRemoteSuspensionHarness(t, h, e, local)
				mustOK(t, s.Remove(ctx, original.ID))
				mustOK(t, e.model.ProveCheckpointGraphAbsent(ctx, backing.SnapshotID))
				mustOK(t, e.ProveSnapshotAbsent(ctx, backing.SnapshotID))
				mustOK(t, e.ProveInstanceAbsent(ctx, original.ID))
				mustOK(t, h.resources.ConfirmAbsent(original.ID, h.cfg.Worker.Home))
				settled, err := h.agent.suspension(original.ID)
				mustOK(t, err)
				if len(settled.Backings) != 0 || h.agent.snapshotCount != 0 || h.agent.instanceCount != 0 || e.model.importAttempts != imports || e.restoreCalls != restores || e.captures != captures {
					t.Fatal("restart failed to settle cleanup-eligible ancestry without import/restore/capture replay")
				}
				requireRemoteArchivesRetained(t, store, objects, writes)
			})
		})
	}
}

type remoteSuspensionCapturedCustodyEngine struct {
	*remoteSuspensionEngine
	backingSubsetCalls int
	snapshotRemovals   int
}

func (e *remoteSuspensionCapturedCustodyEngine) ProveSuspensionBackingSubset(ctx context.Context, s core.Snapshot, original worker.CheckpointMember) error {
	e.mu.Lock()
	e.backingSubsetCalls++
	e.mu.Unlock()
	return e.remoteSuspensionEngine.ProveSuspensionBackingSubset(ctx, s, original)
}

func (e *remoteSuspensionCapturedCustodyEngine) RemoveSnapshot(ctx context.Context, s core.Snapshot) error {
	e.mu.Lock()
	e.snapshotRemovals++
	e.mu.Unlock()
	return e.remoteSuspensionEngine.RemoveSnapshot(ctx, s)
}

func TestRemoteSuspensionCapturedBackingSubsetRefusalPreventsTerminalNativeRemoval(t *testing.T) {
	remoteSuspensionServices(t, func(t *testing.T, h *harness, base *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, local bool) {
		ctx := context.Background()
		h.stop()
		e := &remoteSuspensionCapturedCustodyEngine{remoteSuspensionEngine: base}
		s = startRemoteSuspensionHarness(t, h, e, local)
		original, err := s.Create(ctx, h.request())
		mustOK(t, err)
		_, err = s.(SuspensionService).Suspend(ctx, original.ID, "hibernate", "local-capture")
		mustOK(t, err)
		_, err = s.(SuspensionService).Resume(ctx, original.ID, "local-resume")
		mustOK(t, err)
		record, err := h.agent.suspension(original.ID)
		mustOK(t, err)
		if len(record.Backings) != 1 || record.Backings[0].Kind != "captured" || record.Backings[0].Captured == nil {
			t.Fatal("fixture lacks original captured-member runtime backing authority")
		}
		backing := record.Backings[0]
		snapshot, _, err := h.agent.journal.snapshot(backing.SnapshotID)
		mustOK(t, err)
		e.model.graphMu.Lock()
		originalArchive := e.model.archives[snapshot.EngineRef]
		foreignArchive := originalArchive
		foreignArchive.Graph.Members = slices.Clone(originalArchive.Graph.Members)
		changed := false
		for index := range foreignArchive.Graph.Members {
			if foreignArchive.Graph.Members[index].ID == backing.Captured.ID {
				foreignArchive.Graph.Members[index].Digest = "sha256:" + strings.Repeat("f", 64)
				if foreignArchive.Graph.Members[index].Digest == backing.Captured.Digest {
					foreignArchive.Graph.Members[index].Digest = "sha256:" + strings.Repeat("e", 64)
				}
				changed = true
			}
		}
		e.model.archives[snapshot.EngineRef] = foreignArchive
		e.model.graphMu.Unlock()
		if !changed || e.ProveSuspensionBackingSubset(ctx, snapshot, *backing.Captured) == nil {
			t.Fatal("fixture did not produce a real native member/custody mismatch")
		}
		e.mu.Lock()
		proofsBefore := e.backingSubsetCalls
		e.mu.Unlock()
		if e.ProveCheckpointGraphAbsent(ctx, backing.SnapshotID) == nil {
			t.Fatal("foreign native contents were incorrectly proven absent")
		}
		captures, restores, imports := e.captures, e.restores, e.model.importAttempts
		removeErr := s.Remove(ctx, original.ID)
		e.mu.Lock()
		removals, proofs := e.snapshotRemovals, e.backingSubsetCalls
		e.mu.Unlock()
		if removals != 0 {
			t.Fatal("terminal cleanup invoked native RemoveSnapshot despite rejected captured backing custody")
		}
		requirePending(t, removeErr)
		if proofs <= proofsBefore {
			t.Fatal("terminal cleanup did not consult original captured-member subset ownership")
		}
		pending, err := h.agent.suspension(original.ID)
		mustOK(t, err)
		if len(pending.Backings) != 1 || pending.Backings[0].Captured == nil || *pending.Backings[0].Captured != *backing.Captured || h.agent.snapshotCount != 1 || !h.agent.reservedSnapshots[backing.SnapshotID] {
			t.Fatal("subset refusal discarded original backing identity or snapshot capacity charge")
		}
		if e.captures != captures || e.restores != restores || e.model.importAttempts != imports || store.writes() != 0 || len(remoteSuspensionObjects(store)) != 0 {
			t.Fatal("subset refusal replayed continuation or uploaded a checkpoint")
		}
		if _, err = s.(SuspensionService).Resume(ctx, original.ID, "unsafe-resume"); err == nil {
			t.Fatal("terminal backing custody failure granted another execution")
		}
		// Restore only the external native fixture's original catalog identity,
		// not the accepted authority, for ordinary exact-owned cleanup.
		e.model.graphMu.Lock()
		e.model.archives[snapshot.EngineRef] = originalArchive
		e.model.graphMu.Unlock()
		mustOK(t, s.Remove(ctx, original.ID))
		mustOK(t, e.ProveCheckpointGraphAbsent(ctx, backing.SnapshotID))
		mustOK(t, e.ProveInstanceAbsent(ctx, original.ID))
		if h.agent.snapshotCount != 0 || store.writes() != 0 {
			t.Fatal("settled captured cleanup retained charge or published state")
		}
	})
}

type remoteSuspensionRunningObservationEngine struct {
	*remoteSuspensionEngine
	unavailable string
}

func (e *remoteSuspensionRunningObservationEngine) ProveInstance(ctx context.Context, i core.Instance, storage core.Storage) error {
	e.mu.Lock()
	unavailable := e.unavailable == "generic"
	e.mu.Unlock()
	if unavailable {
		return errors.New("generic Running observation unavailable")
	}
	return e.remoteSuspensionEngine.ProveInstance(ctx, i, storage)
}

func (e *remoteSuspensionRunningObservationEngine) ProveSuspensionRunning(ctx context.Context, i core.Instance, storage core.Storage, op worker.SuspensionIntent) (core.LifecycleResult, error) {
	e.mu.Lock()
	unavailable := e.unavailable == "strong"
	e.mu.Unlock()
	if unavailable {
		return core.LifecycleResult{}, errors.New("original native/thaw Running observation unavailable")
	}
	return e.remoteSuspensionEngine.ProveSuspensionRunning(ctx, i, storage, op)
}

func TestRemoteSuspensionRestoredWitnessRecoversBackingTransferAfterProjectionFailure(t *testing.T) {
	for _, level := range []string{"hibernate", "remote"} {
		for _, unavailable := range []string{"generic", "strong"} {
			t.Run(level+"/"+unavailable, func(t *testing.T) {
				remoteSuspensionServices(t, func(t *testing.T, h *harness, base *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, local bool) {
					ctx := context.Background()
					h.stop()
					e := &remoteSuspensionRunningObservationEngine{remoteSuspensionEngine: base}
					s = startRemoteSuspensionHarness(t, h, e, local)
					e.version, e.restoreVersion = "0.10.0-original-source", "0.11.0-actual-destination"
					original, err := s.Create(ctx, h.request())
					mustOK(t, err)
					_, err = s.(SuspensionService).Suspend(ctx, original.ID, level, "suspend")
					mustOK(t, err)
					key := "resume:" + original.ID + ":resume"
					trigger := fmt.Sprintf("CREATE TRIGGER remote_restored_projection_fault BEFORE UPDATE ON authority WHEN NEW.key='suspension:%s' AND json_extract(CAST(NEW.value AS TEXT),'$.key')='%s' AND json_extract(CAST(NEW.value AS TEXT),'$.stage')='restored' BEGIN SELECT RAISE(FAIL,'selected restored authority projection unavailable'); END", original.ID, key)
					_, err = h.agent.journal.db.Exec(trigger)
					mustOK(t, err)
					unknown, err := s.(SuspensionService).Resume(ctx, original.ID, "resume")
					requirePending(t, err)
					sameSuspensionIdentity(t, original, unknown, "unknown")
					record, err := h.agent.suspension(original.ID)
					mustOK(t, err)
					if record.Stage != "restore-intent" || record.Key != key || record.SnapshotID == "" || len(record.Backings) != 0 {
						t.Fatal("projection fault did not retain the original restore-intent/source obligation")
					}
					snapshot, snapshotPhase, err := h.agent.journal.snapshot(record.SnapshotID)
					mustOK(t, err)
					witnessPath := filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte(key+":restored"))+".suspension.json")
					witnessBytes, err := os.ReadFile(witnessPath)
					mustOK(t, err)
					var envelope witnessEnvelope
					mustOK(t, json.Unmarshal(witnessBytes, &envelope))
					witness, err := decodeSuspensionAuthority(envelope.Payload)
					mustOK(t, err)
					if envelope.SHA256 != digestPayload(envelope.Payload) || witness.Stage != "restored" || witness.Key != record.Key || witness.Digest != record.Digest || witness.SnapshotID != record.SnapshotID || witness.FreezeKey != record.FreezeKey {
						t.Fatal("fault did not leave an exact durable original restored witness")
					}
					var captured worker.CheckpointMember
					if level == "hibernate" {
						captured, err = e.InspectSuspensionBacking(ctx, original, snapshot)
						mustOK(t, err)
					} else if record.Remote == nil || record.Remote.Import == nil || record.Remote.Import.Phase != "verified" {
						t.Fatal("remote post-thaw fault lost the verified original import graph/fence")
					}
					originalAuthority := h.agent
					var authorityBefore []byte
					mustOK(t, h.agent.journal.db.QueryRow("SELECT value FROM authority WHERE key=?", "suspension:"+original.ID).Scan(&authorityBefore))
					captures, restores, remoteRestores := e.captures, e.restores, e.restoreCalls
					exports, imports, pauses := e.model.exports, e.model.importAttempts, e.pauseCalls
					objects, writes := remoteSuspensionObjects(store), store.writes()
					if captures != 1 || restores != 1 || pauses != 1 || level == "hibernate" && (exports != 0 || imports != 0 || remoteRestores != 0 || writes != 0) || level == "remote" && (exports != 1 || imports != 1 || remoteRestores != 1) {
						t.Fatal("fixture did not complete exactly one actual modeled restore before projection loss")
					}
					assertNoReplay := func() {
						t.Helper()
						if h.agent != originalAuthority || e.captures != captures || e.restores != restores || e.restoreCalls != remoteRestores || e.model.exports != exports || e.model.importAttempts != imports || e.pauseCalls != pauses || store.writes() != writes {
							t.Fatal("metadata recovery replaced authority or replayed pause/capture/export/import/restore/publication")
						}
						currentObjects := remoteSuspensionObjects(store)
						if len(currentObjects) != len(objects) {
							t.Fatal("metadata recovery changed immutable publication inventory")
						}
						for objectKey, body := range objects {
							if !bytes.Equal(currentObjects[objectKey], body) {
								t.Fatal("metadata recovery replaced committed checkpoint bytes")
							}
						}
						e.mu.Lock()
						live, present := e.live[original.ID]
						completed := e.completed[original.ID]
						paused := e.paused[original.ID]
						e.mu.Unlock()
						if !present || paused || !sameInstanceCustody(&live, &original) || completed.OperationKey != record.Key || completed.FreezeKey != record.FreezeKey {
							t.Fatal("metadata fault destroyed the completed original native/thaw responsibility")
						}
					}
					assertSourceRetained := func() {
						t.Helper()
						var currentRaw []byte
						mustOK(t, h.agent.journal.db.QueryRow("SELECT value FROM authority WHERE key=?", "suspension:"+original.ID).Scan(&currentRaw))
						_, phase, err := h.agent.journal.snapshot(record.SnapshotID)
						mustOK(t, err)
						if !bytes.Equal(currentRaw, authorityBefore) || phase != snapshotPhase || h.agent.snapshotCount != 1 || !h.agent.reservedSnapshots[record.SnapshotID] || !slices.Equal(h.agent.reservedPorts[original.ID], original.Ports) {
							t.Fatal("uncommitted restored projection cleared or rewrote source/charge/port custody")
						}
						mustOK(t, e.ProveSnapshot(ctx, snapshot))
						if level == "remote" {
							mustOK(t, e.model.ProveCheckpointGraph(ctx, record.SnapshotID, record.Remote.Import.Graph))
						}
						assertSuspensionDataDenied(t, s, original)
						assertNoReplay()
					}
					// Keep the original service alive while this test-owned trigger
					// rejects projection; no schema scaffold crosses a constructor.
					_, err = s.Reconcile(ctx, key)
					mustOK(t, err)
					_, err = s.(SuspensionService).Resume(ctx, original.ID, "resume")
					requirePending(t, err)
					assertSourceRetained()
					e.mu.Lock()
					e.unavailable = unavailable
					e.mu.Unlock()
					_, err = h.agent.journal.db.Exec("DROP TRIGGER remote_restored_projection_fault")
					mustOK(t, err)
					// A valid witness is not a Running grant. Either generic or
					// strong proof loss must keep original execution UNKNOWN.
					_, err = s.Reconcile(ctx, key)
					mustOK(t, err)
					unknown, err = s.(SuspensionService).Resume(ctx, original.ID, "resume")
					requirePending(t, err)
					sameSuspensionIdentity(t, original, unknown, "unknown")
					assertSourceRetained()
					e.mu.Lock()
					e.unavailable = ""
					e.mu.Unlock()
					report, err := s.Reconcile(ctx, key)
					mustOK(t, err)
					if report.Recovered != 1 || len(report.Unknown) != 0 {
						t.Fatal("exact restored witness plus both Running proofs did not recover original backing transfer")
					}
					for range 2 {
						running, err := s.(SuspensionService).Resume(ctx, original.ID, "resume")
						mustOK(t, err)
						sameSuspensionIdentity(t, original, running, "running")
					}
					settled, err := h.agent.suspension(original.ID)
					mustOK(t, err)
					if settled.Stage != "running" || settled.Key != record.Key || settled.Digest != record.Digest || settled.FreezeKey != record.FreezeKey || len(settled.Backings) != 1 {
						t.Fatal("recovered completion lost original cycle or charged backing responsibility")
					}
					backing := settled.Backings[0]
					if level == "hibernate" {
						if backing.Kind != "captured" || backing.Captured == nil || *backing.Captured != captured {
							t.Fatal("recovered local continuation changed actual captured native member custody")
						}
					} else {
						actualGraph, _ := json.Marshal(backing.Graph)
						expectedGraph, _ := json.Marshal(record.Remote.Import.Graph)
						if backing.Kind != "imported" || backing.Fence == nil || *backing.Fence != record.Remote.Import.Fence || !bytes.Equal(actualGraph, expectedGraph) {
							t.Fatal("recovered remote continuation changed original graph/fence custody")
						}
					}
					var operationPhase string
					mustOK(t, h.agent.journal.db.QueryRow("SELECT phase FROM operations WHERE key=?", key).Scan(&operationPhase))
					if operationPhase != "done" {
						t.Fatal("recovered same accepted resume did not commit consumer completion")
					}
					requireRemoteSuspensionBacking(t, h, base, s, original, record)
					assertNoReplay()
					mustOK(t, s.Remove(ctx, original.ID))
					if store.writes() != writes {
						t.Fatal("final cleanup uploaded a new checkpoint")
					}
				})
			})
		}
	}
}

func TestRemoteSuspensionRestoredWitnessCannotRepairDeletedOriginalCycle(t *testing.T) {
	for _, level := range []string{"hibernate", "remote"} {
		t.Run(level, func(t *testing.T) {
			remoteSuspensionServices(t, func(t *testing.T, h *harness, e *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, _ bool) {
				ctx := context.Background()
				original, err := s.Create(ctx, h.request())
				mustOK(t, err)
				_, err = s.(SuspensionService).Suspend(ctx, original.ID, level, "suspend")
				mustOK(t, err)
				key := "resume:" + original.ID + ":resume"
				trigger := fmt.Sprintf("CREATE TRIGGER deleted_restored_projection_fault BEFORE UPDATE ON authority WHEN NEW.key='suspension:%s' AND json_extract(CAST(NEW.value AS TEXT),'$.key')='%s' AND json_extract(CAST(NEW.value AS TEXT),'$.stage')='restored' BEGIN SELECT RAISE(FAIL,'selected restored projection unavailable'); END", original.ID, key)
				_, err = h.agent.journal.db.Exec(trigger)
				mustOK(t, err)
				_, err = s.(SuspensionService).Resume(ctx, original.ID, "resume")
				requirePending(t, err)
				record, err := h.agent.suspension(original.ID)
				mustOK(t, err)
				witnessPath := filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte(key+":restored"))+".suspension.json")
				witnessBefore, err := os.ReadFile(witnessPath)
				mustOK(t, err)
				var envelope witnessEnvelope
				mustOK(t, json.Unmarshal(witnessBefore, &envelope))
				witness, err := decodeSuspensionAuthority(envelope.Payload)
				mustOK(t, err)
				if record.Stage != "restore-intent" || witness.Stage != "restored" || envelope.SHA256 != digestPayload(envelope.Payload) || witness.Key != key || witness.FreezeKey != record.FreezeKey || witness.SnapshotID != record.SnapshotID {
					t.Fatal("fixture did not retain the original completed restore witness before deletion")
				}
				captures, restores, imports, remoteRestores := e.captures, e.restores, e.model.importAttempts, e.restoreCalls
				objects, writes := remoteSuspensionObjects(store), store.writes()
				_, err = h.agent.journal.db.Exec("DROP TRIGGER deleted_restored_projection_fault")
				mustOK(t, err)
				mustOK(t, s.Remove(ctx, original.ID))
				_, err = s.Reconcile(ctx, key)
				mustOK(t, err)
				if current, err := s.(SuspensionService).Resume(ctx, original.ID, "resume"); err == nil || current.State == "running" {
					t.Fatal("retained restored witness repaired or regranted a deleted original cycle")
				}
				_, phase, err := h.agent.journal.instance(original.ID)
				mustOK(t, err)
				retired, err := h.agent.suspension(original.ID)
				mustOK(t, err)
				if phase != "removed" && phase != "cancelled" || retired.SnapshotID != "" || retired.Remote != nil || len(retired.Backings) != 0 || h.agent.instanceCount != 0 || h.agent.snapshotCount != 0 {
					t.Fatal("stale restored witness recreated deleted source/backing/instance custody")
				}
				mustOK(t, e.ProveInstanceAbsent(ctx, original.ID))
				mustOK(t, e.ProveCheckpointGraphAbsent(ctx, record.SnapshotID))
				witnessAfter, err := os.ReadFile(witnessPath)
				mustOK(t, err)
				if !bytes.Equal(witnessAfter, witnessBefore) || e.captures != captures || e.restores != restores || e.model.importAttempts != imports || e.restoreCalls != remoteRestores || store.writes() != writes {
					t.Fatal("deleted-cycle reconciliation rewrote evidence or replayed native/publication effects")
				}
				currentObjects := remoteSuspensionObjects(store)
				if len(currentObjects) != len(objects) {
					t.Fatal("deleted-cycle reconciliation changed remote archive inventory")
				}
				for objectKey, body := range objects {
					if !bytes.Equal(currentObjects[objectKey], body) {
						t.Fatal("deleted-cycle reconciliation replaced retained remote archive bytes")
					}
				}
			})
		})
	}
}

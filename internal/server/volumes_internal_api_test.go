package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/nodeagent/checkpointtest"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

// The journal, TLS transports, catalog, object driver and bucket are real. Only
// the native guest is substituted; retain the drive paths it actually receives.
type brokerVolumeEngine struct {
	*controllerStateEngine
	boot, hot worker.FCVolumeDrive
}

func (*brokerVolumeEngine) SupportsVolumeDrives(string, int, bool) bool { return true }
func (*brokerVolumeEngine) SupportsLiveVolumeAttach(string) (int, bool) { return 2, true }
func (e *brokerVolumeEngine) Provision(ctx context.Context, i core.Instance, storage core.Storage) (core.LifecycleResult, error) {
	if drives := worker.VolumeDrivesFromContext(ctx); len(drives) > 0 {
		e.mu.Lock()
		e.boot = drives[0]
		e.mu.Unlock()
	}
	return e.controllerStateEngine.Provision(ctx, i, storage)
}
func (e *brokerVolumeEngine) RestoreSuspended(ctx context.Context, i core.Instance, storage core.Storage, snap core.Snapshot, op worker.SuspensionIntent) error {
	drives := worker.VolumeDrivesFromContext(ctx)
	if len(drives) != 1 {
		return errors.New("resume lost the boot drive")
	}
	e.mu.Lock()
	e.boot = drives[0]
	e.mu.Unlock()
	return e.controllerStateEngine.RestoreSuspended(ctx, i, storage, snap, op)
}
func (e *brokerVolumeEngine) AttachLiveVolume(_ context.Context, _ core.Instance, d worker.FCVolumeDrive) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.hot = d
	return nil
}
func (e *brokerVolumeEngine) DetachLiveVolume(_ context.Context, _ core.Instance, d worker.FCVolumeDrive) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if d.HostPath != e.hot.HostPath || d.FenceToken != e.hot.FenceToken {
		return errors.New("detaching wrong drive")
	}
	e.hot = worker.FCVolumeDrive{}
	return nil
}

func TestRemoteObjectVolumeLifecycleViaControllerMTLS(t *testing.T) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pg, ca, bucket := testpg.New(t), newControllerCA(t), checkpointtest.New(t)
	cfg := registryControllerConfig(t, ca)
	cfg.DataDir, cfg.PostgresDSNFile, cfg.PostgresSchema = pg.DataDir, pg.DSNFile, pg.Schema
	cfg.Volumes = &VolumesConfig{Enabled: true, Backend: "object"}
	cfg.CheckpointStore = &bucket.Config
	s, err := New(ctx, cfg)
	must(err)
	defer s.Close()
	rc := worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 1 << 30}
	resources, err := worker.NewNodeResourcesWithObservationSource(rc, newControllerResourceObservations())
	must(err)
	defer resources.Close()
	f := serveRegistryController(t, s, resources)
	nc, state := newJournalHTTPNode(t, "test", 5)
	nc.Listen, nc.ControlPlaneURL, nc.ControllerIdentity = "127.0.0.1:0", f.server.URL, cfg.ControllerIdentity
	nc.PortMin, nc.PortMax = 42400, 42400
	nc.TLS = ca.identity(t, nc.ID)
	e := &brokerVolumeEngine{controllerStateEngine: state}
	// No volume-free bootstrap or restart: the first start must expose
	// the journal's incarnation so the operator can register it.
	nc.Volumes = &nodeagent.VolumeNodeConfig{Backend: "object"}
	nc.CheckpointStore = cfg.CheckpointStore
	var current atomic.Pointer[nodeagent.Agent]
	node := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if agent := current.Load(); agent != nil {
			agent.Handler().ServeHTTP(w, r)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	node.TLS, err = nodeagent.ServerTLS(nc.TLS)
	must(err)
	node.StartTLS()
	defer node.Close()
	start := func() *nodeagent.Agent {
		t.Helper()
		a, err := nodeagent.New(nc, e, resources)
		must(err)
		current.Store(a)
		t.Cleanup(func() { a.Close() })
		if _, err := os.Lstat(filepath.Join(nc.StateDir, "volume-data", "volumes.sqlite")); !os.IsNotExist(err) {
			t.Fatalf("unexpected local authority: %v", err)
		}
		return a
	}
	a := start()
	inc := a.Incarnation()
	registerExecutionNode(t, f, registerNodeRequest{NodeID: nc.ID, Identity: nc.ID, Address: node.URL, Incarnation: inc})
	requireControllerResourceReady(t, resources, nc.Worker)
	awaitRegisteredLease(t, f, nc.ID)
	for _, id := range []string{"work", "cache"} {
		_, err := s.volumes.manager.Create(ctx, volumes.VolumeSpec{ID: id, Name: id, SizeMiB: 8})
		must(err)
	}
	created := f.request(f.public, "POST", "/v2/sandboxes", `{"volumes":[{"volumeID":"work"}]}`, nil, 201)
	sid := created["sandboxID"].(string)
	boot, err := s.volumes.store.GetAttachment(ctx, "work", sid)
	must(err)
	e.mu.Lock()
	drive := e.boot
	e.mu.Unlock()
	if boot.State != volumes.AttachmentStateAttached || drive.FenceToken != boot.FenceToken || boot.NodeID != nc.ID {
		t.Fatalf("incorrect initial lease: %+v drive=%+v", boot, drive)
	}
	file, err := os.OpenFile(drive.HostPath, os.O_RDWR, 0)
	must(err)
	const marker = "dirty bytes retained across recovery"
	_, err = file.WriteAt([]byte(marker), 0)
	must(err)
	must(file.Close())
	path := "/v2/sandboxes/" + sid + "/volumes/"
	f.request(f.public, "POST", path+"attach", `{"volumeID":"cache","mountPath":"/mnt/cache"}`, nil, 201)
	if leases, err := s.volumes.store.ListNodeAttachments(ctx, nc.ID); err != nil || len(leases) != 2 {
		t.Fatalf("missing live drive lease: %+v %v", leases, err)
	}
	f.request(f.public, "POST", path+"detach", `{"volumeID":"cache"}`, nil, 200)
	if _, err := s.volumes.store.GetAttachment(ctx, "cache", sid); !errors.Is(err, volumes.ErrAttachmentNotFound) {
		t.Fatalf("detached drive still bound: %v", err)
	}
	current.Store(nil)
	must(a.Close())
	a = start()
	if a.Incarnation() != inc {
		t.Fatal("restarted with different catalog identity")
	}
	renewed, err := s.volumes.store.GetAttachment(ctx, "work", sid)
	must(err)
	if renewed.FenceToken != boot.FenceToken || !renewed.LeaseExpiresAt.After(boot.LeaseExpiresAt) {
		t.Fatalf("startup failed to renew the original binding: %+v", renewed)
	}
	if _, err := a.Suspend(ctx, sid, "hibernate", "sleep"); err != nil {
		t.Fatal(err)
	}
	suspended, err := s.volumes.store.GetAttachment(ctx, "work", sid)
	must(err)
	if suspended.State != volumes.AttachmentStateSuspendedBound {
		t.Fatalf("not suspended: %+v", suspended)
	}
	_, err = a.Resume(ctx, sid, "wake")
	must(err)
	e.mu.Lock()
	restored := e.boot
	e.mu.Unlock()
	file, err = os.Open(restored.HostPath)
	must(err)
	buf := make([]byte, len(marker))
	_, err = file.ReadAt(buf, 0)
	must(err)
	must(file.Close())
	if string(buf) != marker || restored.FenceToken != boot.FenceToken {
		t.Fatal("resume lost published bytes or lease identity")
	}
	must(a.Remove(ctx, sid))
	if leases, err := s.volumes.store.ListNodeAttachments(ctx, nc.ID); err != nil || len(leases) != 0 {
		t.Fatalf("residual leases: %+v %v", leases, err)
	}
	// No heartbeat loop is running. A matching catalog 409 alone must revoke
	// admission and retire the existing native execution.
	i, err := a.Create(ctx, nodeagent.CreateRequest{TemplateID: "test", StorageMode: "none", TimeoutSeconds: 60})
	must(err)
	f.request(f.admin, "POST", "/internal/nodes/"+nc.ID+"/fence", `{"incarnation":"`+inc+`"}`, nil, 200)
	if _, err = a.AttachSandboxVolume(ctx, nodeagent.LiveVolumeAttachRequest{SandboxID: i.ID, VolumeID: "cache"}); err == nil {
		t.Fatal("fenced incarnation attached a volume")
	}
	current.Store(nil)
	must(a.Close())
	if live, err := e.RunningIDs(ctx); err != nil || len(live) != 0 {
		t.Fatalf("catalog fencing left native guests: %v %v", live, err)
	}
}

func TestControllerVolumeBootstrapOnlyReturnsEmptySelfInventory(t *testing.T) {
	ctx := t.Context()
	ca := newControllerCA(t)
	store, err := volumes.OpenSQLiteStore(ctx, filepath.Join(t.TempDir(), "catalog.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	f := cleanupController(t, ca, func(s *Server) { s.volumes = &volumeAPI{store: store} })
	const node, inc = "node-a", "first-boot"
	client := controllerHTTPClient(t, ca.identity(t, node), node)
	headers := map[string]string{
		nodeagent.HeaderNodeID: node, nodeagent.HeaderIncarnation: inc,
		nodeagent.HeaderGeneration: "0", nodeagent.HeaderClusterID: f.app.cfg.ClusterID,
	}
	call := func(c *http.Client, op, body string, status int) []byte {
		t.Helper()
		return cleanupRequest(t, c, "POST", f.server.URL+"/internal/volumes/"+op, body, headers, status)
	}
	const list, self = "list-node-attachments", `{"nodeID":"node-a"}`
	// A reused node name must not reveal the prior owner's inventory.
	if _, err := store.CreateVolume(ctx, volumes.Volume{ID: "work", Name: "work", SizeMiB: 1}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.AttachVolume(ctx, volumes.AttachSpec{VolumeID: "work", NodeID: node, SandboxID: "prior"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	var reply nodeagent.VolumeLeaseResponse
	if err := json.Unmarshal(call(client, list, self, 200), &reply); err != nil || reply.Attachments == nil || len(*reply.Attachments) != 0 {
		t.Fatalf("unregistered inventory: %+v, %v", reply, err)
	}
	for _, c := range []*http.Client{f.public, f.admin} {
		call(c, list, self, 403)
	}
	for key, invalid := range map[string]string{nodeagent.HeaderGeneration: "1", nodeagent.HeaderClusterID: "other", nodeagent.HeaderIncarnation: "", nodeagent.HeaderNodeID: "node-b"} {
		prev := headers[key]
		headers[key] = invalid
		call(client, list, self, 403)
		headers[key] = prev
	}
	call(client, list, `{"nodeID":"node-b"}`, 403)
	call(client, list, `{}`, 403)
	call(client, list, `{`, 400)
	for _, op := range []string{"can-attach", "inspect-node-volume", "publish-head", "attach", "renew", "suspend", "reattach", "detach"} {
		call(client, op, `{"volumeID":"work","sandboxID":"prior","nodeID":"node-a","phase":"begin","fenceToken":1}`, 503)
	}

	// Commit directly, like a second replica: the one-shot poll must discover
	// the owner before the handler decides whether to return a synthetic list.
	registry := f.app.registryAPI.cfg.Store
	if _, err := registry.RegisterNode(ctx, RegisteredNode{NodeID: node, Identity: node, Incarnation: inc, Address: "https://node-a.example"}); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(call(client, list, self, 200), &reply); err != nil || reply.Attachments == nil || len(*reply.Attachments) != 1 || (*reply.Attachments)[0].SandboxID != "prior" {
		t.Fatalf("registered owner lost inventory: %+v, %v", reply, err)
	}
	headers[nodeagent.HeaderIncarnation] = "other-boot"
	requireCleanupCode(t, call(client, list, self, 409), 409, "node_incarnation_superseded")
	headers[nodeagent.HeaderIncarnation] = inc
	cleanupFence(t, f, RegisteredNode{NodeID: node, Incarnation: inc})
	requireCleanupCode(t, call(client, list, self, 409), 409, nodeagent.ErrorCodeNodeIncarnationFenced)
}

func TestControllerVolumeBootstrapRequiresUnfencedDirectoryEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		code   string
	}{
		{"poll unavailable", 503, ""},
		{"static fence without installed node", 409, nodeagent.ErrorCodeNodeIncarnationFenced},
		{"static fence without drain", 409, nodeagent.ErrorCodeNodeIncarnationFenced},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ca := newControllerCA(t)
			f := cleanupController(t, ca, func(s *Server) {
				s.volumes = &volumeAPI{}
				if tc.status == 503 {
					s.directory.cfg.Store = unavailableCleanupRegistry{s.registryAPI.cfg.Store}
				} else {
					s.cfg.NodeFailover = &NodeFailoverConfig{FencedIncarnations: map[string]string{"node-a": "boot-1"}}
				}
			})
			if tc.name == "static fence without drain" {
				cleanupRegister(t, f, "node-a", "boot-1", "https://node-a.example", 0)
			}
			client := controllerHTTPClient(t, ca.identity(t, "node-a"), "node-a")
			headers := map[string]string{
				nodeagent.HeaderNodeID: "node-a", nodeagent.HeaderIncarnation: "boot-1",
				nodeagent.HeaderGeneration: "0", nodeagent.HeaderClusterID: f.app.cfg.ClusterID,
			}
			body := cleanupRequest(t, client, "POST", f.server.URL+"/internal/volumes/list-node-attachments", `{"nodeID":"node-a"}`, headers, tc.status)
			requireCleanupCode(t, body, tc.status, tc.code)
		})
	}
}

func TestControllerVolumeRPCIsolatesNodeBindings(t *testing.T) {
	f := newControllerHTTPFixtureConfigured(t, nil, 2, 1, func(cfg *Config) {
		cfg.Volumes = &VolumesConfig{Enabled: true, Backend: "object"}
		cfg.CheckpointStore = &checkpointtest.New(t).Config
	})
	ctx := t.Context()
	api := f.app.volumes
	_, err := api.manager.Create(ctx, volumes.VolumeSpec{ID: "work", Name: "work", SizeMiB: 8})
	if err != nil {
		t.Fatal(err)
	}
	_, b, err := api.manager.Attach(ctx, volumes.AttachSpec{VolumeID: "work", NodeID: "node-a", SandboxID: "private-sandbox"})
	if err != nil {
		t.Fatal(err)
	}
	headers := func(n int) map[string]string {
		h := f.heartbeats[n]
		return map[string]string{nodeagent.HeaderNodeID: h.ID, nodeagent.HeaderIncarnation: h.Incarnation,
			nodeagent.HeaderGeneration: "0", nodeagent.HeaderClusterID: f.app.cfg.ClusterID}
	}
	const base = "/internal/volumes/"
	body := fmt.Sprintf(`"volumeID":"work","sandboxID":"private-sandbox","fenceToken":%d`, b.FenceToken)
	for _, op := range []string{"renew", "suspend", "detach", "attach", "reattach"} {
		q := "{" + body + ` ,"nodeID":"node-b","leaseTTLNs":1000000000}`
		if op == "attach" {
			q = "{" + body + `,"phase":"confirm"}`
		}
		f.request(f.nodeClients[1], "POST", base+op, q, headers(1), 403)
	}
	f.request(f.nodeClients[1], "POST", base+"list-node-attachments", `{"nodeID":"node-a"}`, headers(1), 403)
	f.request(f.nodeClients[1], "POST", base+"attach", `{"phase":"begin","nodeID":"node-a","volumeID":"work","sandboxID":"other"}`, headers(1), 403)
	digest := strings.Repeat("a", 64)
	publication := fmt.Sprintf(`{%s,"publication":{"expectedHeadETag":"wrong","baseGeneration":1,"manifestSHA256":%q,"imageSHA256":%q}}`, body, digest, digest)
	for _, client := range []*http.Client{f.public, f.admin, f.nodeClients[1]} {
		f.request(client, "POST", base+"inspect-node-volume", `{"volumeID":"work"}`, headers(0), 403)
		f.request(client, "POST", base+"publish-head", publication, headers(0), 403)
	}
	f.request(f.nodeClients[1], "POST", base+"publish-head", publication, headers(1), 403)
	f.request(f.nodeClients[0], "POST", base+"publish-head", "{"+body+"}", headers(0), 400)
	f.request(f.nodeClients[0], "POST", base+"publish-head", publication, headers(0), 412)
	inspect := f.request(f.nodeClients[1], "POST", base+"inspect-node-volume", `{"volumeID":"work"}`, headers(1), 200)
	if hidden, ok := inspect["attachments"].([]any); !ok || len(hidden) != 0 || inspect["volume"].(map[string]any)["fence_token"] != float64(0) {
		t.Fatalf("another node's identity leaked: %v", inspect)
	}
	wrong := headers(0)
	wrong[nodeagent.HeaderIncarnation] = "old"
	f.request(f.nodeClients[0], "POST", base+"publish-head", publication, wrong, 409)
	if got := f.request(f.nodeClients[0], "POST", base+"detach", "{"+body+"}", wrong, 409); got["error_code"] != "node_incarnation_superseded" {
		t.Fatalf("wrong incarnation response: %v", got)
	}
	if got, err := api.store.GetAttachment(ctx, "work", "private-sandbox"); err != nil || got != b {
		t.Fatalf("unauthorized mutation: %+v %v", got, err)
	}
	if _, err := api.store.DetachVolume(volumes.WithAttachmentNode(ctx, "node-b"), "work", b.SandboxID, b.FenceToken, time.Now()); !errors.Is(err, volumes.ErrAttachmentOwner) {
		t.Fatalf("missing transactional owner check: %v", err)
	}
}

func TestPublishHeadWithoutVolumeManager(t *testing.T) {
	api := &volumeAPI{}
	q := nodeagent.VolumeLeaseRequest{VolumeID: "work", SandboxID: "box", FenceToken: 1, Publication: &volumes.HeadPublication{}}
	if _, err := api.nodeLease(t.Context(), "node-a", "publish-head", q); !errors.Is(err, volumes.ErrUnsupportedState) {
		t.Fatalf("publish without manager: %v", err)
	}
}

func TestInternalVolumeErrorsAreStructuredAndSanitized(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{volumes.ErrInvalidInput, 400, "invalid_input"}, {volumes.ErrNotFound, 404, "not_found"},
		{volumes.ErrAttachmentNotFound, 404, "attachment_not_found"}, {volumes.ErrStaleFenceToken, 409, "stale_fence_token"},
		{volumes.ErrVolumeBusy, 409, "volume_busy"}, {volumes.ErrVolumeInUse, 409, "volume_in_use"},
		{volumes.ErrRevisionConflict, 409, "revision_conflict"}, {volumes.ErrUnsupportedState, 409, "unsupported_state"},
		{volumes.ErrPreconditionFailed, 412, "precondition_failed"}, {volumes.ErrCorrupt, 409, "corrupt"},
		{context.DeadlineExceeded, 503, "catalog_unavailable"},
	} {
		w := httptest.NewRecorder()
		writeInternalVolumeError(w, fmt.Errorf("sensitive diagnostics: %w", tc.err))
		var reply nodeagent.VolumeLeaseError
		if w.Code != tc.status || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.VolumeError != tc.code ||
			strings.Contains(w.Body.String(), "sensitive") || (tc.status == 503 && w.Header().Get("Retry-After") != "1") {
			t.Fatalf("wrong %v response: %d %s", tc.err, w.Code, w.Body)
		}
	}
}

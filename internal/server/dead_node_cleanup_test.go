package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/nodeagent/checkpointtest"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/cwj2001/cellglen/internal/volumes"
)

func TestForceDetachVolumeRequiresFencedOrAbsentNodeAndEvictsSuspendedBound(t *testing.T) {
	for _, backend := range []string{"SQLite", "Postgres"} {
		t.Run(backend, func(t *testing.T) {
			ctx := t.Context()
			bucket := checkpointtest.New(t)
			cfg := Config{DataDir: t.TempDir(), Volumes: &VolumesConfig{Enabled: true, Backend: "object"}, CheckpointStore: &bucket.Config}
			if backend == "Postgres" {
				pg := testpg.New(t)
				cfg.DataDir, cfg.PostgresDSNFile, cfg.PostgresSchema = pg.DataDir, pg.DSNFile, pg.Schema
			}
			api, err := openVolumes(ctx, &cfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = api.store.Close() })
			f := cleanupController(t, newControllerCA(t), func(s *Server) { s.volumes = api })
			n := cleanupRegister(t, f, "node-1", "boot-1", "https://node.example", 0)
			m := api.manager
			v, err := m.Create(ctx, volumes.VolumeSpec{ID: "workspace", Name: "workspace", SizeMiB: 8})
			if err != nil {
				t.Fatal(err)
			}
			_, a, err := m.Attach(ctx, volumes.AttachSpec{VolumeID: v.ID, SandboxID: "box", NodeID: n.NodeID})
			if err != nil {
				t.Fatal(err)
			}
			stage, err := m.Stage(ctx, v.ID, a.FenceToken, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = stage.Release() })
			file, err := os.OpenFile(stage.HostPath, os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, err = file.WriteString("dirty data from old owner")
			if err := errors.Join(err, file.Close()); err != nil {
				t.Fatal(err)
			}
			v, a, err = m.PrepareSuspend(ctx, v.ID, a.SandboxID, a.FenceToken)
			if err != nil || a.State != volumes.AttachmentStateSuspendedBound {
				t.Fatalf("suspend = %+v, %v", a, err)
			}
			if gone, err := m.ForceEvictExpiredAt(ctx, a.LeaseExpiresAt.Add(time.Hour)); err != nil || len(gone) != 0 {
				t.Fatalf("timer evicted suspended lease: %+v, %v", gone, err)
			}
			bucket.Mu.Lock()
			before := maps.Clone(bucket.Objects)
			bucket.Mu.Unlock()

			d := f.app.router
			d.mu.Lock()
			d.byID[n.NodeID].seen = time.Now().Add(-2 * d.lease)
			d.mu.Unlock()
			url := f.server.URL + "/v1/volumes/" + v.ID + "/force-detach"
			auth := map[string]string{"X-API-KEY": f.key}
			cleanupRequest(t, f.public, http.MethodPost, url, "", nil, http.StatusUnauthorized)
			cleanupRequest(t, f.public, http.MethodPost, url, `{"nodeID":null}`, auth, http.StatusBadRequest)
			data := cleanupRequest(t, f.public, http.MethodPost, url, "", auth, http.StatusConflict)
			requireCleanupCode(t, data, http.StatusConflict, "owning_node_not_fenced")
			if backend == "SQLite" {
				cleanupFence(t, f, n)
			} else {
				// Explicitly force removal. Lease expiry authorizes neither removal nor detach.
				cleanupRequest(t, f.admin, http.MethodDelete, f.server.URL+"/internal/nodes/"+n.NodeID+fmt.Sprintf("?expectedRevision=%d&force=true", n.Revision), "", nil, http.StatusNoContent)
				url = strings.Replace(url, "/v1/", "/v2/", 1)
			}
			data = cleanupRequest(t, f.public, http.MethodPost, url, "{}", auth, http.StatusOK)
			var out struct {
				VolumeID, NodeID string
				EvictedCount     int
				NewFenceToken    uint64
				Evicted          []volumes.EvictedAttachment
			}
			if err := json.Unmarshal(data, &out); err != nil || out.VolumeID != v.ID || out.NodeID != n.NodeID ||
				out.EvictedCount != 1 || len(out.Evicted) != 1 || out.Evicted[0].Attachment != a ||
				out.NewFenceToken != v.FenceToken+1 || out.Evicted[0].NewFenceToken != out.NewFenceToken {
				t.Fatalf("force detach response: %s (%v)", data, err)
			}
			cleanupRequest(t, f.public, http.MethodPost, url, "", auth, http.StatusNotFound)
			if parent, err := m.Get(ctx, v.ID); err != nil || parent.State != volumes.VolumeStateAvailable || parent.FenceToken != out.NewFenceToken {
				t.Fatalf("parent after detach: %+v, %v", parent, err)
			}
			if _, _, err := m.ReattachOnResume(ctx, volumes.ReattachSpec{VolumeID: v.ID, NodeID: n.NodeID, SandboxID: a.SandboxID, FenceToken: a.FenceToken}); !errors.Is(err, volumes.ErrStaleFenceToken) {
				t.Fatalf("old lease reattached: %v", err)
			}
			if err := m.SyncAndRelease(ctx, stage); !errors.Is(err, volumes.ErrStaleFenceToken) {
				t.Fatalf("old stage was not fenced: %v", err)
			}
			bucket.Mu.Lock()
			unchanged := maps.EqualFunc(before, bucket.Objects, bytes.Equal)
			bucket.Mu.Unlock()
			if !unchanged {
				t.Fatal("fenced writer changed object storage")
			}
		})
	}
}

func TestForceDetachVolumeExplicitOwnerAndSandbox(t *testing.T) {
	ctx := t.Context()
	catalog, err := volumes.OpenSQLiteStore(ctx, filepath.Join(t.TempDir(), "volumes.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = catalog.Close() })
	m, err := volumes.NewManager(volumes.ManagerConfig{Store: catalog})
	if err != nil {
		t.Fatal(err)
	}
	f := cleanupController(t, newControllerCA(t), func(s *Server) { s.volumes = &volumeAPI{store: catalog, manager: m} })
	v, err := m.Create(ctx, volumes.VolumeSpec{Name: "workspace", SizeMiB: 8})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []struct{ node, sandbox string }{{"node-1", "a"}, {"node-1", "b"}, {"node-2", "c"}} {
		if _, _, err := m.Attach(ctx, volumes.AttachSpec{VolumeID: v.ID, NodeID: a.node, SandboxID: a.sandbox, ReadOnly: true}); err != nil {
			t.Fatal(err)
		}
	}
	url := f.server.URL + "/v1/volumes/" + v.ID + "/force-detach"
	auth := map[string]string{"X-API-KEY": f.key}
	cleanupRequest(t, f.public, http.MethodPost, url, `{"sandboxID":"a"}`, auth, http.StatusBadRequest)
	cleanupRequest(t, f.public, http.MethodPost, url, `{"nodeID":"node-1","sandboxID":"c"}`, auth, http.StatusNotFound)
	cleanupRequest(t, f.public, http.MethodPost, url, `{"nodeID":"node-1","sandboxID":"a"}`, auth, http.StatusOK)
	left, err := catalog.ListAttachments(ctx, v.ID)
	if err != nil || len(left) != 2 || left[0].SandboxID != "b" || left[1].SandboxID != "c" {
		t.Fatalf("force-detach touched unrelated leases or retained the selected lease: %+v (%v)", left, err)
	}
}

func TestCheckpointUnpinRequiresFencedOrAbsentNode(t *testing.T) {
	ctx := t.Context()
	store, err := checkpointstore.Open(checkpointtest.New(t).Config)
	if err != nil {
		t.Fatal(err)
	}
	f := cleanupController(t, newControllerCA(t), func(s *Server) { s.checkpoints = store })
	n := cleanupRegister(t, f, "node-1", "boot-1", "https://node.example", 0)
	r := checkpointtest.Publish(t, store, "orphaned", []byte("checkpoint"), nil)
	pin := checkpointstore.Pin{Version: 1, CheckpointID: r.ID, ManifestSHA256: r.ManifestSHA256, SandboxID: "box", NodeID: n.NodeID, PinnedAt: time.Now().UTC()}
	if err := store.PutPin(ctx, pin); err != nil {
		t.Fatal(err)
	}
	url := f.server.URL + "/v1/checkpoints/" + r.ID
	auth := map[string]string{"X-API-KEY": f.key}
	cleanupRequest(t, f.public, http.MethodDelete, url, "", auth, http.StatusConflict)
	cleanupRequest(t, f.public, http.MethodPost, url+"/unpin", `{"sandboxID":"box","force":true}`, nil, http.StatusUnauthorized)
	cleanupRequest(t, f.public, http.MethodPost, url+"/unpin", `{"sandboxID":"box","force":false,"force":true}`, auth, http.StatusBadRequest)
	cleanupRequest(t, f.public, http.MethodPost, url+"/unpin", `{"sandboxID":"missing"}`, auth, http.StatusNotFound)
	data := cleanupRequest(t, f.public, http.MethodPost, url+"/unpin", `{"sandboxID":"box","nodeID":"wrong","force":true}`, auth, http.StatusConflict)
	requireCleanupCode(t, data, http.StatusConflict, "pin_owner_mismatch")
	data = cleanupRequest(t, f.public, http.MethodPost, url+"/unpin", `{"sandboxID":"box"}`, auth, http.StatusConflict)
	requireCleanupCode(t, data, http.StatusConflict, "pin_owner_not_fenced")
	cleanupFence(t, f, n)
	data = cleanupRequest(t, f.public, http.MethodPost, url+"/unpin", `{"sandboxID":"box","nodeID":"node-1"}`, auth, http.StatusOK)
	var unpinned struct {
		CheckpointID, SandboxID, NodeID string
		Unpinned                        bool
	}
	if err := json.Unmarshal(data, &unpinned); err != nil || !unpinned.Unpinned || unpinned.CheckpointID != r.ID || unpinned.SandboxID != pin.SandboxID || unpinned.NodeID != pin.NodeID {
		t.Fatalf("unpin response: %s (%v)", data, err)
	}
	cleanupRequest(t, f.public, http.MethodDelete, url, "", auth, http.StatusOK)
}

type unavailableCleanupRegistry struct{ NodeRegistryStore }

func (unavailableCleanupRegistry) ListNodes(context.Context) ([]RegisteredNode, uint64, error) {
	return nil, 0, errors.New("registry unavailable")
}

func (unavailableCleanupRegistry) ListNodeDirectory(context.Context) ([]RegisteredNode, []NodeFenceTombstone, uint64, error) {
	return nil, nil, 0, errors.New("registry unavailable")
}

func TestDeadNodeCleanupUsesFreshRegistryNotCachedAbsenceOrFence(t *testing.T) {
	ctx := t.Context()
	for _, status := range []string{"absent from cache", "fenced in cache", "retired incarnation reuse refused", "registry unavailable"} {
		t.Run(status, func(t *testing.T) {
			store, err := checkpointstore.Open(checkpointtest.New(t).Config)
			if err != nil {
				t.Fatal(err)
			}
			f := cleanupController(t, newControllerCA(t), func(s *Server) {
				s.checkpoints = store
				if status == "registry unavailable" {
					s.registryAPI.cfg.Store = unavailableCleanupRegistry{s.registryAPI.cfg.Store}
				}
			})
			reg := f.app.registryAPI.cfg.Store
			n := registryTestNode("worker")
			switch status {
			case "fenced in cache":
				n = cleanupFence(t, f, cleanupRegister(t, f, n.NodeID, n.Incarnation, n.Address, 0))
				n.Incarnation, n.FencedIncarnation = "boot-2", ""
			case "retired incarnation reuse refused":
				n = cleanupFence(t, f, cleanupRegister(t, f, n.NodeID, n.Incarnation, n.Address, 0))
				if err := reg.RemoveNode(ctx, n.NodeID, n.Revision); err != nil {
					t.Fatal(err)
				}
				n.FencedIncarnation, n.Revision = "", 0
				if _, err := reg.RegisterNode(ctx, n); !errors.Is(err, ErrNodeRegistryConflict) {
					t.Fatalf("removed incarnation reused: %v", err)
				}
				n.Incarnation = "boot-2"
			}
			if status != "registry unavailable" {
				n, err = reg.RegisterNode(ctx, n)
				if err != nil {
					t.Fatal(err)
				}
			}
			if status == "retired incarnation reuse refused" {
				d := f.app.router
				d.mu.Lock()
				d.byID[n.NodeID].seen = time.Now()
				d.mu.Unlock()
				url := f.server.URL + "/internal/nodes/" + n.NodeID + fmt.Sprintf("?expectedRevision=%d", n.Revision)
				data := cleanupRequest(t, f.admin, http.MethodDelete, url, "", nil, http.StatusConflict)
				requireCleanupCode(t, data, http.StatusConflict, "node_active_unfenced")
			}
			r := checkpointtest.Publish(t, store, "pinned", []byte("checkpoint"), nil)
			pin := checkpointstore.Pin{Version: 1, CheckpointID: r.ID, ManifestSHA256: r.ManifestSHA256, SandboxID: "box", NodeID: n.NodeID, PinnedAt: time.Now().UTC()}
			if err := store.PutPin(ctx, pin); err != nil {
				t.Fatal(err)
			}
			want, code := http.StatusConflict, "pin_owner_not_fenced"
			if status == "registry unavailable" {
				want, code = http.StatusServiceUnavailable, "unavailable"
			}
			data := cleanupRequest(t, f.public, http.MethodPost, f.server.URL+"/v1/checkpoints/"+r.ID+"/unpin", `{"sandboxID":"box"}`, map[string]string{"X-API-KEY": f.key}, want)
			requireCleanupCode(t, data, want, code)
			if exists, err := store.HasPin(ctx, r.ID, pin.SandboxID); err != nil || !exists {
				t.Fatalf("refusal lost pin: %t, %v", exists, err)
			}
		})
	}
}

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func TestHeartbeatReturns409FencedOnlyForFencedIncarnation(t *testing.T) {
	ca := newControllerCA(t)
	f := cleanupController(t, ca, nil)
	n := cleanupRegister(t, f, "node-1", "boot-1", "https://node.example", 0)
	client := controllerHTTPClient(t, ca.identity(t, n.NodeID), n.NodeID)
	d := f.app.router
	d.mu.Lock()
	node := d.byID[n.NodeID]
	node.config.CPUCount, node.config.MemoryMB, node.config.DiskSizeMB = 1, 128, 256
	node.config.TemplateID, node.capabilityObserved = "test", true
	d.mu.Unlock()
	h := core.NodeHeartbeat{
		ID: n.NodeID, Incarnation: n.Incarnation, TemplateID: "test", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256,
	}
	post := func(client *http.Client, h core.NodeHeartbeat, want int) []byte {
		t.Helper()
		data, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}
		return cleanupRequest(t, client, http.MethodPost, f.server.URL+"/internal/nodes/heartbeat", string(data), map[string]string{
			nodeagent.HeaderClusterID: f.app.cfg.ClusterID, nodeagent.HeaderNodeID: h.ID,
			nodeagent.HeaderIncarnation: h.Incarnation, nodeagent.HeaderGeneration: "0",
		}, want)
	}
	post(client, h, http.StatusOK)
	d.mu.RLock()
	seen := node.seen
	d.mu.RUnlock()
	invalid := h
	invalid.MemoryMB++
	// A generic conflict must never carry the incarnation-fenced code.
	requireCleanupCode(t, post(client, invalid, http.StatusConflict), http.StatusConflict, "conflict")

	fenced := cleanupFence(t, f, n)
	if f.app.directory.AppliedRevision() != fenced.Revision {
		t.Fatalf("fence was not projected before its HTTP response")
	}
	post(f.public, h, http.StatusForbidden)
	want := nodeagent.HeartbeatFenceResponse{
		Code: http.StatusConflict, ErrorCode: nodeagent.ErrorCodeNodeIncarnationFenced,
		Message: "node incarnation is fenced", NodeID: n.NodeID, FencedIncarnation: n.Incarnation,
	}
	data := post(client, h, want.Code)
	var got nodeagent.HeartbeatFenceResponse
	if err := json.Unmarshal(data, &got); err != nil || got != want {
		t.Fatalf("fenced response %s, want %+v (%v)", data, want, err)
	}
	wrong := h
	wrong.Incarnation = "not-explicitly-fenced"
	requireCleanupCode(t, post(client, wrong, http.StatusConflict), http.StatusConflict, "conflict")
	if err := d.observe(h); err == nil {
		t.Fatal("router accepted a fenced heartbeat")
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if node.seen.IsZero() || node.seen != seen || node.slot >= 0 {
		t.Fatalf("fenced heartbeat refreshed owner: seen=%v (was %v), slot=%d", node.seen, seen, node.slot)
	}
}

type failingTombstoneRegistry struct {
	NodeRegistryStore
	unavailable *atomic.Bool
}

func (s failingTombstoneRegistry) IsIncarnationTombstoned(ctx context.Context, id, incarnation string) (bool, error) {
	if s.unavailable.Load() {
		return false, errors.New("private registry error")
	}
	return s.NodeRegistryStore.IsIncarnationTombstoned(ctx, id, incarnation)
}

func TestBootHeartbeatChecksMatchingOwnerOnStaleReplica(t *testing.T) {
	for _, action := range []string{"fence", "remove"} {
		t.Run(action, func(t *testing.T) {
			var unavailable atomic.Bool
			ca := newControllerCA(t)
			f := cleanupController(t, ca, func(s *Server) {
				s.directory.cfg.Store = failingTombstoneRegistry{s.directory.cfg.Store, &unavailable}
			})
			n := cleanupRegister(t, f, "node-1", "boot-1", "https://node.example", 0)
			client := controllerHTTPClient(t, ca.identity(t, n.NodeID), n.NodeID)
			d := f.app.router
			d.mu.Lock()
			node := d.byID[n.NodeID]
			node.config.CPUCount, node.config.MemoryMB, node.config.DiskSizeMB = 1, 128, 256
			node.config.TemplateID, node.capabilityObserved = "test", true
			d.mu.Unlock()
			body, err := json.Marshal(core.NodeHeartbeat{
				ID: n.NodeID, Incarnation: n.Incarnation, TemplateID: "test", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256,
			})
			if err != nil {
				t.Fatal(err)
			}
			headers := map[string]string{
				nodeagent.HeaderClusterID: f.app.cfg.ClusterID, nodeagent.HeaderNodeID: n.NodeID,
				nodeagent.HeaderIncarnation: n.Incarnation, nodeagent.HeaderGeneration: "0",
			}
			post := func(want int) []byte {
				t.Helper()
				return cleanupRequest(t, client, http.MethodPost, f.server.URL+"/internal/nodes/heartbeat", string(body), headers, want)
			}
			unavailable.Store(true)
			post(http.StatusOK) // Steady-state heartbeats do not need the registry.
			headers[nodeagent.HeaderBootVerify] = "1"
			post(http.StatusServiceUnavailable)
			unavailable.Store(false)
			post(http.StatusOK)

			// Another replica commits the change without updating this router.
			store := f.app.registryAPI.cfg.Store
			if action == "fence" {
				_, err = store.FenceNodeIncarnation(t.Context(), n.NodeID, n.Incarnation)
			} else {
				err = store.RemoveNode(t.Context(), n.NodeID, n.Revision)
			}
			if err != nil || f.app.directory.AppliedRevision() != n.Revision {
				t.Fatalf("failed to arrange stale replica: %v", err)
			}
			data := post(http.StatusConflict)
			var got nodeagent.HeartbeatFenceResponse
			if json.Unmarshal(data, &got) != nil || got.ErrorCode != nodeagent.ErrorCodeNodeIncarnationFenced ||
				got.NodeID != n.NodeID || got.FencedIncarnation != n.Incarnation {
				t.Fatalf("missing exact boot fence: %s", data)
			}
		})
	}
}

func TestRetiredOwnerRPCsUseExactEvidenceBeyondProjection(t *testing.T) {
	var elapsed atomic.Int64
	var unavailable atomic.Bool
	ca := newControllerCA(t)
	f := cleanupController(t, ca, func(s *Server) {
		s.volumes = &volumeAPI{}
		reg := s.registryAPI.cfg.Store.(*InMemoryNodeRegistry)
		reg.Now = func() time.Time { return registryTestTime().Add(time.Duration(elapsed.Load())) }
		s.directory.cfg.Store = failingTombstoneRegistry{reg, &unavailable}
	})
	const id, addr = "node-1", "https://node.example"
	node := cleanupRegister(t, f, id, "boot-1", addr, 0)
	client := controllerHTTPClient(t, ca.identity(t, id), id)
	headers := func(inc string) map[string]string {
		return map[string]string{
			nodeagent.HeaderClusterID: f.app.cfg.ClusterID, nodeagent.HeaderNodeID: id,
			nodeagent.HeaderIncarnation: inc, nodeagent.HeaderGeneration: "0",
		}
	}
	heartbeat := func(inc string, want int) []byte {
		t.Helper()
		return cleanupRequest(t, client, http.MethodPost, f.server.URL+"/internal/nodes/heartbeat",
			fmt.Sprintf(`{"id":%q,"incarnation":%q}`, id, inc), headers(inc), want)
	}
	volume := func(inc string, want int) []byte {
		t.Helper()
		return cleanupRequest(t, client, http.MethodPost, f.server.URL+"/internal/volumes/list-node-attachments",
			fmt.Sprintf(`{"nodeID":%q}`, id), headers(inc), want)
	}
	expectHeartbeatFence := func(inc string) {
		t.Helper()
		data := heartbeat(inc, http.StatusConflict)
		var got nodeagent.HeartbeatFenceResponse
		if err := json.Unmarshal(data, &got); err != nil || got.Code != http.StatusConflict ||
			got.ErrorCode != nodeagent.ErrorCodeNodeIncarnationFenced || got.NodeID != id || got.FencedIncarnation != inc {
			t.Fatalf("missing exact heartbeat fence: %s (%v)", data, err)
		}
	}
	expectVolumeFence := func(inc string) {
		t.Helper()
		data := volume(inc, http.StatusConflict)
		var got nodeagent.VolumeLeaseError
		if err := json.Unmarshal(data, &got); err != nil || got.Code != http.StatusConflict ||
			got.ErrorCode != nodeagent.ErrorCodeNodeIncarnationFenced || got.VolumeError != "stale_fence_token" ||
			got.NodeID != id || got.FencedIncarnation != inc {
			t.Fatalf("missing exact volume fence: %s (%v)", data, err)
		}
	}

	// A write on a different controller retires the installed owner, even
	// before this controller's router stops recognizing that incarnation.
	store := f.app.registryAPI.cfg.Store
	next, err := store.RegisterNode(t.Context(), RegisteredNode{
		NodeID: id, Identity: id, Address: addr, Incarnation: "boot-2", Revision: node.Revision,
	})
	if err != nil {
		t.Fatal(err)
	}
	expectVolumeFence(node.Incarnation)
	if f.app.directory.AppliedRevision() != node.Revision {
		t.Fatal("test did not exercise a stale router entry")
	}
	elapsed.Add(int64(recentTombstoneWindow + time.Hour))
	pollDirectory(t, f.app, next.Revision)
	expectHeartbeatFence(node.Incarnation)
	expectVolumeFence(node.Incarnation)
	requireCleanupCode(t, heartbeat("unknown", http.StatusConflict), http.StatusConflict, "conflict")
	requireCleanupCode(t, volume("unknown", http.StatusConflict), http.StatusConflict, "node_incarnation_superseded")

	cleanupRequest(t, f.admin, http.MethodDelete, f.server.URL+"/internal/nodes/"+id+
		fmt.Sprintf("?expectedRevision=%d&force=true", next.Revision), "", nil, http.StatusNoContent)
	elapsed.Add(int64(recentTombstoneWindow + time.Hour))
	pollDirectory(t, f.app, next.Revision+1)
	snap, _ := f.app.directory.Snapshot()
	if len(snap.Nodes)+len(snap.RecentTombstones)+len(snap.FencedIncarnations) != 0 {
		t.Fatalf("test did not exercise durable authority beyond projection: %+v", snap)
	}
	expectHeartbeatFence(next.Incarnation)
	expectVolumeFence(next.Incarnation)
	var bootstrap nodeagent.VolumeLeaseResponse
	if data := volume("unknown", http.StatusOK); json.Unmarshal(data, &bootstrap) != nil ||
		bootstrap.Attachments == nil || len(*bootstrap.Attachments) != 0 {
		t.Fatalf("unretired bootstrap did not receive empty inventory: %s", data)
	}

	unavailable.Store(true)
	requireCleanupCode(t, heartbeat("unknown", http.StatusServiceUnavailable), http.StatusServiceUnavailable, "unavailable")
	data := volume("unknown", http.StatusServiceUnavailable)
	var failure nodeagent.VolumeLeaseError
	if json.Unmarshal(data, &failure) != nil || failure.Code != http.StatusServiceUnavailable ||
		failure.ErrorCode != "" || failure.FencedIncarnation != "" || strings.Contains(string(data), "private registry error") {
		t.Fatalf("lookup failure was not a sanitized transient error: %s", data)
	}
}

func TestGatewayNodesAndColocatedProxyExcludeFencedIncarnation(t *testing.T) {
	ctx := t.Context()
	ca := newControllerCA(t)
	f := cleanupController(t, ca, nil)
	const id = "node-1"
	cluster := f.app.cfg.ClusterID
	executionID := func(incarnation string) string {
		t.Helper()
		sid, err := core.NewExecutionID(core.ExecutionRouteTag(id, incarnation, cluster), false)
		if err != nil {
			t.Fatal(err)
		}
		return sid
	}
	boot1, boot2 := executionID("boot-1"), executionID("boot-2")
	relay := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inc := r.Header.Get(nodeagent.HeaderIncarnation)
		paths := map[string]string{"boot-1": "/v1/executions/" + boot1 + "/health", "boot-2": "/v1/executions/" + boot2 + "/health"}
		if (!verifiedRole(r, "gateway") && !verifiedRole(r, f.app.cfg.ControllerIdentity)) ||
			r.URL.Path != paths[inc] || r.Header.Get(nodeagent.HeaderNodeID) != id {
			t.Errorf("unexpected relay request: path=%s incarnation=%q", r.URL.Path, inc)
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	var err error
	relay.TLS, err = nodeagent.ServerTLS(ca.identity(t, id))
	if err != nil {
		t.Fatal(err)
	}
	relay.StartTLS()
	t.Cleanup(relay.Close)
	public := ca.identity(t, "public")
	gateway, err := datagateway.New(datagateway.Config{
		Listen: "127.0.0.1:0", ClusterID: cluster, GatewayIdentity: "gateway", TLS: ca.identity(t, "gateway"),
		PublicTLS: datagateway.PublicTLS{CertFile: public.CertFile, KeyFile: public.KeyFile},
		Nodes:     []datagateway.Node{registryTestNode("initial").GatewayNode()},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gateway.Close() })
	edge := httptest.NewServer(gateway)
	t.Cleanup(edge.Close)
	watch, err := NewNodeDirectoryWatcher(NodeDirectoryWatcherConfig{
		Store: f.app.registryAPI.cfg.Store, OnUpdate: GatewayDirectoryUpdater(gateway),
	})
	if err != nil {
		t.Fatal(err)
	}
	poll := func(incarnation string) {
		t.Helper()
		if changed, err := watch.PollOnce(ctx); err != nil || !changed {
			t.Fatalf("gateway refresh: changed=%v, err=%v", changed, err)
		}
		snap, ok := watch.Snapshot()
		if !ok || snap.GatewayNodes == nil {
			t.Fatal("missing gateway directory")
		}
		if incarnation == "" && len(snap.GatewayNodes) != 0 ||
			incarnation != "" && (len(snap.GatewayNodes) != 1 || snap.GatewayNodes[0].Incarnation != incarnation) {
			t.Fatalf("gateway directory = %+v, want %q", snap.GatewayNodes, incarnation)
		}
	}
	assertData := func(sid string, colocated, standalone int) {
		t.Helper()
		headers := map[string]string{"E2b-Sandbox-Id": sid, "E2b-Sandbox-Port": "49983", "X-Access-Token": strings.Repeat("t", 48)}
		cleanupRequest(t, f.public, http.MethodGet, f.server.URL+"/health", "", headers, colocated)
		cleanupRequest(t, edge.Client(), http.MethodGet, edge.URL+"/health", "", headers, standalone)
	}

	n := cleanupRegister(t, f, id, "boot-1", relay.URL, 0)
	poll("boot-1")
	assertData(boot1, http.StatusNoContent, http.StatusNoContent)
	fenced := cleanupFence(t, f, n)
	poll("")
	assertData(boot1, http.StatusNotFound, http.StatusUnauthorized)
	replacement := cleanupRegister(t, f, id, "boot-2", relay.URL, fenced.Revision)
	if replacement.FencedIncarnation != "" {
		t.Fatalf("replacement inherited older fence: %+v", replacement)
	}
	poll("boot-2")
	assertData(boot1, http.StatusUnauthorized, http.StatusUnauthorized)
	assertData(boot2, http.StatusNoContent, http.StatusNoContent)
}

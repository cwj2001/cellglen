package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/volumes"
)

func TestVolumeCatalogAuthorityResolution(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cfg   VolumeNodeConfig
		local bool
		want  string
	}{
		{"local image", VolumeNodeConfig{}, true, VolumeCatalogLocalSQLite},
		{"remote object", VolumeNodeConfig{Backend: "object"}, false, VolumeCatalogController},
		{"inferred object", VolumeNodeConfig{ObjectClient: volumes.NewMemoryObjectClient()}, false, VolumeCatalogController},
		{"explicit postgres", VolumeNodeConfig{Backend: "object", PostgresDSNFile: "dsn"}, false, VolumeCatalogPostgres},
		{"standalone object", VolumeNodeConfig{Backend: "object", CatalogMode: VolumeCatalogLocalSQLite, ObjectSweep: true}, true, VolumeCatalogLocalSQLite},
		{"local object without explicit authority", VolumeNodeConfig{Backend: "object"}, true, ""},
		{"local controller", VolumeNodeConfig{Backend: "object", CatalogMode: VolumeCatalogController}, true, ""},
		{"local image controller", VolumeNodeConfig{CatalogMode: VolumeCatalogController}, false, ""},
		{"missing postgres", VolumeNodeConfig{Backend: "object", CatalogMode: VolumeCatalogPostgres}, false, ""},
		{"ambiguous postgres", VolumeNodeConfig{Backend: "object", CatalogMode: VolumeCatalogController, PostgresDSNFile: "dsn"}, false, ""},
		{"ambiguous sqlite", VolumeNodeConfig{Backend: "object", CatalogMode: VolumeCatalogLocalSQLite, PostgresDSNFile: "dsn"}, false, ""},
		{"remote sweep", VolumeNodeConfig{Backend: "object", ObjectSweep: true}, false, ""},
		{"shared sweep", VolumeNodeConfig{Backend: "object", PostgresDSNFile: "dsn", ObjectSweep: true}, true, ""},
		{"injected sweep", VolumeNodeConfig{Backend: "object", CatalogMode: VolumeCatalogLocalSQLite, Manager: &volumes.Manager{}, ObjectSweep: true}, true, ""},
		{"unknown catalog", VolumeNodeConfig{Backend: "object", CatalogMode: "standby"}, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, mode, err := resolveVolumeCatalogMode(tc.cfg, tc.local)
			if (err != nil) != (tc.want == "") || mode != tc.want {
				t.Fatalf("catalog=%q err=%v, want %q", mode, err, tc.want)
			}
		})
	}
}

func TestControllerVolumeColdStartBeforeControllerIsListening(t *testing.T) {
	offline := httptest.NewTLSServer(http.NotFoundHandler())
	offline.Close()
	synctest.Test(t, func(t *testing.T) {
		h, _ := autoPauseHarness(t, 13000, 13009)
		h.cfg.ControlPlaneURL = offline.URL
		h.cfg.Volumes = &VolumeNodeConfig{Backend: "object", ObjectClient: volumes.NewMemoryObjectClient()}
		started := time.Now()
		a, err := New(h.cfg, h.engine, h.resources)
		mustOK(t, err)
		h.agent = a
		if elapsed := time.Since(started); elapsed < startupVolumeRecoveryBudget || elapsed > startupVolumeRecoveryBudget+time.Second {
			t.Fatalf("cold start did not respect the recovery window: %v", elapsed)
		}
		info, err := a.Info(t.Context())
		mustOK(t, err)
		if info.Owner.Incarnation == "" || info.Owner.NodeID != h.cfg.ID || a.selfFenced.Load() || a.ownsLocalVolumeCatalog {
			t.Fatalf("new worker not discoverable with controller authority: %+v", info.Owner)
		}
		if _, err := os.Lstat(filepath.Join(h.cfg.StateDir, "volume-data", "volumes.sqlite")); !os.IsNotExist(err) {
			t.Fatalf("started with a local catalog: %v", err)
		}
		if _, err := a.volumeMgr.CanAttach(t.Context(), "work", "box", false); err == nil {
			t.Fatal("bootstrap granted offline access to leases")
		}
	})
}

type unavailableVolumeInventory struct {
	volumes.Store
	err error
}

func (s unavailableVolumeInventory) ListNodeAttachments(context.Context, string) ([]volumes.Attachment, error) {
	return nil, s.err
}

func TestControllerVolumeBootstrapRequiresProofOfEmptyState(t *testing.T) {
	offline := &controllerVolumeRPCError{StatusCode: 503, Transient: true}
	for _, tc := range []struct {
		name, mode, sql, stage string
		err                    error
		start                  bool
	}{
		{name: "empty", err: offline, start: true},
		{name: "empty stage directory", stage: "empty", err: context.DeadlineExceeded, start: true},
		{name: "only snapshots and terminal guests", sql: `INSERT INTO bindings VALUES('snap','snapshot','','ready'),('gone','instance','','removed'),('cancel','instance','','cancelled')`, err: offline, start: true},
		{name: "running instance", sql: `INSERT INTO bindings VALUES('box','instance','','ready')`, err: offline},
		{name: "suspended instance", sql: `INSERT INTO bindings VALUES('box','instance','','hibernated')`, err: context.DeadlineExceeded},
		{name: "slot receipt", sql: `INSERT INTO authority VALUES('volume-slots:box','{}')`, err: offline},
		{name: "staging remains", stage: "nonempty", err: offline},
		{name: "untrusted staging symlink", stage: "symlink", err: offline},
		{name: "unreadable inventory", sql: `DROP TABLE bindings`, err: offline},
		{name: "other catalog", mode: VolumeCatalogPostgres, err: offline},
		{name: "access denied", err: &controllerVolumeRPCError{StatusCode: 403}},
		{name: "lease lost", err: volumes.ErrStaleFenceToken},
		{name: "node fenced", err: errors.Join(errControllerNodeFenced, offline)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := autoPauseHarness(t, 13000, 13009)
			cfg := h.cfg
			cfg.Volumes = &VolumeNodeConfig{Backend: "object", CatalogMode: VolumeCatalogController}
			if tc.mode != "" {
				cfg.Volumes.CatalogMode = tc.mode
			}
			j, err := openJournal(cfg, h.resources.Identity())
			mustOK(t, err)
			defer j.close()
			if tc.sql != "" {
				_, err := j.db.Exec(tc.sql)
				mustOK(t, err)
			}
			root := filepath.Join(cfg.StateDir, volumeStageDirectory)
			switch tc.stage {
			case "empty":
				mustOK(t, os.Mkdir(root, 0700))
			case "nonempty":
				mustOK(t, os.MkdirAll(filepath.Join(root, "box"), 0700))
			case "symlink":
				mustOK(t, os.Symlink(t.TempDir(), root))
			}
			m, err := volumes.NewManager(volumes.ManagerConfig{Store: unavailableVolumeInventory{err: tc.err}})
			mustOK(t, err)
			a := &Agent{cfg: cfg, journal: j, volumeMgr: m, volumeRecoveryBudget: 10 * time.Millisecond}
			err = a.recoverVolumes(t.Context())
			if tc.start && err != nil || !tc.start && !errors.Is(err, tc.err) {
				t.Fatalf("recovery error %v, want start=%v or original catalog error %v", err, tc.start, tc.err)
			}
			if tc.stage == "nonempty" {
				_, err := os.Stat(filepath.Join(root, "box"))
				mustOK(t, err)
			}
		})
	}
}

func TestControllerVolumeCatalogRecoveryAndFence(t *testing.T) {
	h, _ := autoPauseHarness(t, 13000, 13009)
	var calls, status atomic.Int32
	var outageStart atomic.Int64
	controller := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != h.cfg.ID ||
			r.Header.Get(HeaderGeneration) != "0" || r.Header.Get(HeaderClusterID) != h.cfg.ClusterID || r.Header.Get(HeaderNodeID) != h.cfg.ID || r.Header.Get(HeaderIncarnation) == "" {
			t.Error("missing node identity on catalog request")
			w.WriteHeader(403)
			return
		}
		if r.URL.Path == "/internal/volumes/list-node-attachments" {
			calls.Add(1)
			outageStart.CompareAndSwap(0, time.Now().UnixNano())
			if time.Since(time.Unix(0, outageStart.Load())) < 1500*time.Millisecond {
				w.WriteHeader(503)
				return
			}
			fmt.Fprint(w, `{"attachments":[],"newField":true}`)
			return
		}
		code := int(status.Load())
		switch code {
		case -1:
			panic(http.ErrAbortHandler)
		case 200:
			fmt.Fprint(w, `{"canAttach":true,"newDiagnostics":{}}`)
		case 409:
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(VolumeLeaseError{Code: code, ErrorCode: ErrorCodeNodeIncarnationFenced,
				VolumeError: "stale_fence_token", NodeID: h.cfg.ID, FencedIncarnation: r.Header.Get(HeaderIncarnation)})
		default:
			// Neither proxy status nor stale-looking error text is authority.
			w.WriteHeader(code)
			fmt.Fprint(w, `{"volume_error":"stale_fence_token","error_code":"node_incarnation_fenced"}`)
		}
	}))
	var err error
	controller.TLS, err = ServerTLS(h.controller)
	mustOK(t, err)
	controller.StartTLS()
	defer controller.Close()
	h.cfg.ControlPlaneURL = controller.URL
	h.cfg.Volumes = &VolumeNodeConfig{Backend: "object", ObjectClient: volumes.NewMemoryObjectClient()}
	h.start()
	a := h.agent
	if calls.Load() < 4 || a.cfg.Volumes.CatalogMode != VolumeCatalogController || a.ownsLocalVolumeCatalog {
		t.Fatalf("wrong recovery authority/retry count: %q local=%t attempts=%d", a.cfg.Volumes.CatalogMode, a.ownsLocalVolumeCatalog, calls.Load())
	}
	if _, err := os.Lstat(filepath.Join(a.cfg.StateDir, "volume-data", "volumes.sqlite")); !os.IsNotExist(err) {
		t.Fatalf("unexpected worker-local catalog: %v", err)
	}
	ctx := t.Context()
	instance, err := a.Create(ctx, h.request())
	mustOK(t, err)
	catalog := a.volumeStore
	for _, code := range []int32{500, 502, 503, 504, 429, -1} {
		status.Store(code)
		now := time.Now()
		_, err := catalog.RenewLease(ctx, "work", instance.ID, 1, now.Add(time.Hour), now)
		if reason, retry := volumeRenewalFailure(err); !retry || reason != "catalog_transient" {
			t.Fatalf("status %d: retry=%v code=%s err=%v", code, retry, reason, err)
		}
		if live, err := a.engine.IsRunning(ctx, instance); err != nil || !live || a.selfFenced.Load() {
			t.Fatalf("transient %d killed VM: %t %v", code, live, err)
		}
	}
	status.Store(200)
	if ok, err := catalog.CanAttach(ctx, "work", instance.ID, false); !ok || err != nil {
		t.Fatalf("future response fields broke recovery: %t %v", ok, err)
	}
	status.Store(409)
	_, err = catalog.CanAttach(ctx, "work", instance.ID, false)
	if !errors.Is(err, errControllerNodeFenced) || !errors.Is(err, volumes.ErrStaleFenceToken) || !a.selfFenced.Load() {
		t.Fatalf("controller fence not propagated: %v", err)
	}
	mustOK(t, a.Close())
	if live, err := a.engine.IsRunning(ctx, instance); err != nil || live {
		t.Fatalf("node fence left running VM: %t %v", live, err)
	}
}

func TestControllerVolumeRenewalWakesHeartbeatAndFailsOver(t *testing.T) {
	h, _ := autoPauseHarness(t, 13000, 13009)
	var primaryDown atomic.Bool
	var primaryRenewals, backupRenewals atomic.Int32
	primaryReady := make(chan struct{}, 1)
	primaryAttempted := make(chan struct{})
	backupProbing, allowVerification := make(chan struct{}, 1), make(chan struct{})
	backupRenewed := make(chan struct{})
	serve := func(handle http.HandlerFunc) string {
		t.Helper()
		srv := httptest.NewUnstartedServer(handle)
		var err error
		srv.TLS, err = ServerTLS(h.controller)
		mustOK(t, err)
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv.URL
	}
	primary := serve(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/internal/nodes/heartbeat":
			if primaryDown.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
			select {
			case primaryReady <- struct{}{}:
			default:
			}
		case "/internal/volumes/list-node-attachments":
			fmt.Fprint(w, `{"attachments":[]}`)
		case "/internal/volumes/renew":
			if primaryRenewals.Add(1) == 1 {
				close(primaryAttempted)
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			http.NotFound(w, r)
		}
	})
	backup := serve(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/internal/nodes/heartbeat":
			select {
			case backupProbing <- struct{}{}:
			default:
			}
			select {
			case <-allowVerification:
				w.WriteHeader(http.StatusOK)
			case <-r.Context().Done():
			}
		case "/internal/volumes/renew":
			if backupRenewals.Add(1) == 1 {
				defer close(backupRenewed)
			}
			var q VolumeLeaseRequest
			if json.NewDecoder(r.Body).Decode(&q) != nil || q.VolumeID != "work" || q.FenceToken != 9 || q.LeaseTTL != volumes.MaxLeaseTTL {
				t.Error("backup received a malformed renewal")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(VolumeLeaseResponse{Attachment: &volumes.Attachment{
				VolumeID: q.VolumeID, SandboxID: q.SandboxID, NodeID: h.cfg.ID, FenceToken: q.FenceToken,
				State: volumes.AttachmentStateAttached, LeaseExpiresAt: time.Now().Add(q.LeaseTTL),
			}})
		default:
			http.NotFound(w, r)
		}
	})
	h.cfg.ControlPlaneURL = primary
	h.cfg.ControlPlaneURLs = []string{primary, backup}
	h.cfg.HeartbeatIntervalSeconds = 60
	h.cfg.Volumes = &VolumeNodeConfig{Backend: "object", ObjectClient: volumes.NewMemoryObjectClient()}
	h.start()
	a := h.agent
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	runDone := make(chan error, 1)
	go func() { runDone <- a.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		mustOK(t, <-runDone)
	})
	waitFor := func(ch <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-ch:
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %s", what)
		}
	}
	waitFor(primaryReady, "initial heartbeat")
	instance, err := a.Create(ctx, h.request())
	mustOK(t, err)

	// Seed only the custody state. The real wheel and catalog client send
	// both renewals, and only Run's heartbeat loop can verify the backup.
	// Advance past any real-clock tick already in flight before freezing time.
	now := time.Now().UTC().Add(time.Minute)
	setWallTime(a, now)
	lease := volumes.Attachment{VolumeID: "work", SandboxID: instance.ID, NodeID: a.cfg.ID, FenceToken: 9,
		State: volumes.AttachmentStateAttached, LeaseExpiresAt: now.Add(volumes.DefaultLeaseTTL)}
	set := &sandboxVolumes{manager: a.volumeMgr, bindings: []volumeBinding{{Attachment: lease}}}
	key := instance.ID
	unlock := a.sandboxLocks.Lock(key)
	shard := a.shard(key)
	if shard.volumes == nil {
		shard.volumes = make(map[string]*sandboxVolumes)
	}
	shard.volumes[key] = set
	primaryDown.Store(true)
	a.scheduleVolumeRenewal(key, set)
	unlock()
	a.expiryWheel.Advance(now)
	waitFor(primaryAttempted, "failed renewal on primary")
	unlock = a.sandboxLocks.Lock(key)
	failed := set.bindings[0]
	unlock()
	if failed.renewal.failures != 1 || failed.renewal.code != "catalog_transient" || !failed.renewalDue().Equal(now.Add(volumeRenewalRetryBase)) {
		t.Fatalf("failed renewal did not schedule fast retry: %+v", failed.renewal)
	}
	waitFor(backupProbing, "heartbeat wakeup on backup")
	if verified := a.streams.verifiedURL.Load(); verified != 0 || backupRenewals.Load() != 0 {
		t.Fatalf("unverified backup selected or mutation replayed: verified=%d backup renewals=%d", verified, backupRenewals.Load())
	}
	close(allowVerification)
	poll := time.NewTicker(time.Millisecond)
	defer poll.Stop()
	for a.streams.verifiedURL.Load() != 1 {
		select {
		case <-poll.C:
		case <-ctx.Done():
			t.Fatal("heartbeat did not verify backup")
		}
	}

	next := failed.renewalDue()
	setWallTime(a, next)
	a.expiryWheel.Advance(next)
	waitFor(backupRenewed, "scheduled renewal on verified backup")
	unlock = a.sandboxLocks.Lock(key)
	renewed := set.bindings[0]
	unlock()
	if renewed.renewal.failures != 0 || renewed.renewal.lastSuccess.IsZero() || !renewed.renewal.lastSuccess.Before(lease.LeaseExpiresAt) ||
		renewed.FenceToken != lease.FenceToken || !renewed.LeaseExpiresAt.After(lease.LeaseExpiresAt) {
		t.Fatalf("lease did not recover before expiry: %+v", renewed)
	}
	if primaryRenewals.Load() != 1 || backupRenewals.Load() != 1 {
		t.Fatalf("unexpected renewal attempts: primary=%d backup=%d", primaryRenewals.Load(), backupRenewals.Load())
	}
	if live, err := a.engine.IsRunning(ctx, instance); err != nil || !live || a.selfFenced.Load() {
		t.Fatalf("transient failover killed guest or fenced node: live=%t err=%v", live, err)
	}
}

func TestControllerCatalogRejectsUnprovenAuthorityLoss(t *testing.T) {
	a := &Agent{cfg: Config{ID: "worker"}, journal: &journal{incarnation: "current"}}
	s := &controllerVolumeStore{agent: a}
	for _, tc := range []struct {
		code int
		body string
	}{
		{409, `{"error_code":"node_incarnation_fenced","nodeId":"other","fencedIncarnation":"current","volume_error":"stale_fence_token"}`},
		{409, `{"error_code":"node_incarnation_fenced","nodeId":"worker","fencedIncarnation":"old","volume_error":"stale_fence_token"}`},
		{409, `{"message":"owner changed"}`}, {404, `{"message":"endpoint not found"}`},
		{409, `{"volume_error":"attachment_not_found"}`}, {403, `{"volume_error":"stale_fence_token"}`},
	} {
		r := httptest.NewRecorder()
		r.WriteHeader(tc.code)
		r.WriteString(tc.body)
		resp := r.Result()
		err := s.rpcError(resp)
		resp.Body.Close()
		if code, _ := volumeRenewalFailure(err); code == "lease_authority_lost" || a.selfFenced.Load() {
			t.Fatalf("response %d %s granted authority: %v", tc.code, tc.body, err)
		}
	}
}

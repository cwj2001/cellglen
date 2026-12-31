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
	"strings"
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
		{"unbrokered store", VolumeNodeConfig{Backend: "object", CatalogMode: VolumeCatalogController, Store: unavailableVolumeInventory{}}, false, ""},
		{"unbrokered manager", VolumeNodeConfig{Backend: "object", CatalogMode: VolumeCatalogController, Manager: &volumes.Manager{}}, false, ""},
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
		{name: "aliased stage claim", sql: `INSERT INTO authority VALUES('volume-stage-owner:sb-325258356c47469aac8d8265ca0a210d','{"sandboxID":"box","fences":{"work":1}}')`, err: offline},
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
			err = a.recoverVolumes(t.Context(), nil)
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

func serveVolumeController(t *testing.T, files TLSFiles, handle http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(handle)
	var err error
	srv.TLS, err = ServerTLS(files)
	mustOK(t, err)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestControllerVolumeStartupFailover(t *testing.T) {
	for _, tc := range []struct {
		name, failAt string
		stall        bool
	}{
		{"primary down", "list-node-attachments", false},
		{"during inspection", "inspect-node-volume", false},
		{"during renewal", "renew", false},
		{"renewal deadline", "renew", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			h, _ := autoPauseHarness(t, 13000, 13009)
			manager, catalog, objects := fenceTestObjectVolumes(t, nil, "work")
			v, lease, err := manager.Attach(ctx, volumes.AttachSpec{VolumeID: "work", SandboxID: "box", NodeID: h.cfg.ID})
			mustOK(t, err)
			dir := filepath.Join(h.cfg.StateDir, volumeStageDirectory, lease.SandboxID)
			mustOK(t, protectedDir(dir))
			stage, err := manager.Stage(ctx, v.ID, lease.FenceToken, dir)
			mustOK(t, err)
			writeVolumeMarker(t, stage.HostPath, "retained")
			mustOK(t, stage.Close())

			var failures, renewals atomic.Int32
			serve := func(primary bool) string {
				return serveVolumeController(t, h.controller, func(w http.ResponseWriter, r *http.Request) {
					var q VolumeLeaseRequest
					if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
						t.Error(err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					if primary && (failures.Load() != 0 || r.URL.Path == "/internal/volumes/"+tc.failAt) {
						if failures.Add(1) != 1 {
							t.Error("startup returned to the failed primary")
							w.WriteHeader(http.StatusForbidden)
							return
						}
						if tc.stall {
							<-r.Context().Done()
							return
						}
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					var out VolumeLeaseResponse
					switch r.URL.Path {
					case "/internal/volumes/list-node-attachments":
						out.Attachments = &[]volumes.Attachment{lease}
					case "/internal/volumes/inspect-node-volume":
						out.Volume, out.Attachments = &v, &[]volumes.Attachment{lease}
					case "/internal/volumes/renew":
						if primary || q.LeaseTTL != volumes.MaxLeaseTTL {
							t.Error("expected the backup to renew the recovered lease")
						}
						renewals.Add(1)
						renewed, err := manager.RenewLease(r.Context(), q.VolumeID, q.SandboxID, q.FenceToken, q.LeaseTTL)
						if err != nil {
							t.Error(err)
							w.WriteHeader(http.StatusConflict)
							return
						}
						out.Attachment = &renewed
					default:
						t.Errorf("unexpected startup RPC %s", r.URL.Path)
						http.NotFound(w, r)
						return
					}
					_ = json.NewEncoder(w).Encode(out)
				})
			}
			primary, backup := serve(true), serve(false)
			h.cfg.ControlPlaneURL = primary
			h.cfg.ControlPlaneURLs = []string{primary, backup}
			h.cfg.Volumes = &VolumeNodeConfig{ObjectClient: objects}

			// New must recover the working image and extend custody before Run.
			started := time.Now()
			h.agent, err = New(h.cfg, h.engine, h.resources)
			mustOK(t, err)
			if elapsed := time.Since(started); elapsed > volumeRenewalAttemptTimeout+2*time.Second || failures.Load() != 1 || renewals.Load() != 1 {
				t.Fatalf("startup took %v, primary failures=%d backup renewals=%d", elapsed, failures.Load(), renewals.Load())
			}
			renewed, err := catalog.GetAttachment(ctx, v.ID, lease.SandboxID)
			mustOK(t, err)
			if renewed.FenceToken != lease.FenceToken || !renewed.LeaseExpiresAt.After(lease.LeaseExpiresAt) {
				t.Fatalf("retained lease not extended: %+v", renewed)
			}
			set, unlock := h.agent.lockVolumes(lease.SandboxID)
			defer unlock()
			if len(set.bindings) != 1 || set.bindings[0].staged == nil || !set.bindings[0].LeaseExpiresAt.Equal(renewed.LeaseExpiresAt) {
				t.Fatal("startup did not recover the staged volume with its renewed lease")
			}
			checkVolumeMarker(t, set.bindings[0].staged.HostPath, "retained")
		})
	}
}

type volumeDeadlineTransport struct {
	http.RoundTripper
	deadline time.Time
}

func (tr *volumeDeadlineTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	tr.deadline, _ = r.Context().Deadline()
	return tr.RoundTripper.RoundTrip(r)
}

func TestControllerHeadPublicationLeavesTimeForStructuredReply(t *testing.T) {
	h, _ := autoPauseHarness(t, 13000, 13009)
	h.cfg.ControlPlaneURL = serveVolumeController(t, h.controller, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/volumes/publish-head" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var q VolumeLeaseRequest
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil || q.Publication == nil {
			t.Errorf("invalid publication: %+v, %v", q, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(VolumeLeaseFailure(context.DeadlineExceeded))
	})
	h.start()
	store, err := newControllerVolumeStore(h.agent)
	mustOK(t, err)
	transport := &volumeDeadlineTransport{RoundTripper: store.client.Transport}
	store.client.Transport = transport
	p := volumes.HeadPublication{ExpectedHeadETag: "old", BaseGeneration: 1, ManifestSHA256: strings.Repeat("a", 64), ImageSHA256: strings.Repeat("b", 64)}
	checkReply := func(ctx context.Context) {
		t.Helper()
		err := store.PublishHead(ctx, "work", "box", 1, p)
		var rpc *controllerVolumeRPCError
		if !errors.As(err, &rpc) || rpc.StatusCode != http.StatusServiceUnavailable || !rpc.Transient {
			t.Fatalf("lost structured controller failure: %v", err)
		}
	}
	start := time.Now()
	checkReply(t.Context())
	if transport.deadline.Before(start.Add(14*time.Second)) || transport.deadline.After(time.Now().Add(15*time.Second)) {
		t.Fatalf("publish client deadline %s did not leave room for the 12s controller budget", transport.deadline.Sub(start))
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	checkReply(ctx)
	if want, _ := ctx.Deadline(); !transport.deadline.Equal(want) {
		t.Fatalf("publish widened caller deadline: got %s want %s", transport.deadline, want)
	}
}

func TestControllerVolumeReadFailoverSharesDeadline(t *testing.T) {
	h, _ := autoPauseHarness(t, 13000, 13009)
	var stalled atomic.Int32
	primary := serveVolumeController(t, h.controller, func(w http.ResponseWriter, r *http.Request) {
		_ = r.Body.Close()
		stalled.Add(1)
		<-r.Context().Done()
	})
	backup := serveVolumeController(t, h.controller, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"canAttach":true}`)
	})
	h.cfg.ControlPlaneURL = primary
	h.cfg.ControlPlaneURLs = []string{primary, backup}
	h.start()
	store, err := newControllerVolumeStore(h.agent)
	mustOK(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for range 2 {
		ok, err := store.CanAttach(ctx, "work", "box", false)
		if !ok || err != nil {
			t.Fatalf("backup starved: allowed=%t err=%v", ok, err)
		}
	}
	if stalled.Load() != 1 {
		t.Fatalf("expected one stalled request before preferring the backup, got %d", stalled.Load())
	}
}

func TestControllerVolumeFailoverStopsOnAuthorityOrMutation(t *testing.T) {
	h, _ := autoPauseHarness(t, 13000, 13009)
	primary := serveVolumeController(t, h.controller, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/internal/volumes/inspect-node-volume":
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(VolumeLeaseFailure(volumes.ErrStaleFenceToken))
		case "/internal/volumes/can-attach":
			sendFenceHeartbeat(w, h.cfg.ID, r.Header.Get(HeaderIncarnation))
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	backup := serveVolumeController(t, h.controller, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected replay of %s", r.URL.Path)
		w.WriteHeader(http.StatusForbidden)
	})
	h.cfg.ControlPlaneURL = primary
	h.cfg.ControlPlaneURLs = []string{primary, backup}
	h.start()
	store, err := newControllerVolumeStore(h.agent)
	mustOK(t, err)
	ctx := t.Context()
	for _, tc := range []struct{ op, phase string }{
		{"attach", "begin"}, {"attach", "confirm"}, {"detach", ""}, {"suspend", ""}, {"renew", ""}, {"reattach", ""},
	} {
		_, err := store.call(ctx, tc.op, VolumeLeaseRequest{Phase: tc.phase, VolumeID: "work", SandboxID: "box"})
		var rpcErr *controllerVolumeRPCError
		if !errors.As(err, &rpcErr) || rpcErr.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("lost %s %s failure: %v", tc.op, tc.phase, err)
		}
	}
	if _, _, err := store.InspectNodeVolume(ctx, "work"); !errors.Is(err, volumes.ErrStaleFenceToken) {
		t.Fatalf("lost authoritative response: %v", err)
	}
	if _, err := store.CanAttach(ctx, "work", "box", false); !errors.Is(err, errControllerNodeFenced) || !h.agent.selfFenced.Load() {
		t.Fatalf("lost controller fence: %v", err)
	}
}

func TestControllerVolumeFailoverStopsOnWrongTLSRole(t *testing.T) {
	h, _ := autoPauseHarness(t, 13000, 13009)
	primary := serveVolumeController(t, h.ca.identity(t, "other"), http.NotFound)
	backup := serveVolumeController(t, h.controller, func(w http.ResponseWriter, r *http.Request) {
		t.Error("retried a TLS role mismatch")
		fmt.Fprint(w, `{"canAttach":true}`)
	})
	h.cfg.ControlPlaneURL = primary
	h.cfg.ControlPlaneURLs = []string{primary, backup}
	h.start()
	store, err := newControllerVolumeStore(h.agent)
	mustOK(t, err)
	if _, err := store.CanAttach(t.Context(), "work", "box", false); !errors.Is(err, errTLSPeerRoleMismatch) {
		t.Fatalf("lost TLS role mismatch: %v", err)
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
	primary := serveVolumeController(t, h.controller, func(w http.ResponseWriter, r *http.Request) {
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
	backup := serveVolumeController(t, h.controller, func(w http.ResponseWriter, r *http.Request) {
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
	key := instance.ID
	set, unlock := a.lockVolumes(key)
	*set = sandboxVolumes{manager: a.volumeMgr, bindings: []volumeBinding{{Attachment: lease}}}
	primaryDown.Store(true)
	a.scheduleVolumeRenewal(key, set)
	unlock()
	a.expiryWheel.Advance(now)
	waitFor(primaryAttempted, "failed renewal on primary")
	set, unlock = a.lockVolumes(key)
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
	set, unlock = a.lockVolumes(key)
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

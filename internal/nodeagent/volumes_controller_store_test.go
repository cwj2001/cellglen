package nodeagent

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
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

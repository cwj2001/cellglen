package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/nodeagent/checkpointtest"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/cwj2001/cellglen/internal/volumes"
)

type volumeMutationRecorder struct{ *httptest.ResponseRecorder }

func (volumeMutationRecorder) SetReadDeadline(time.Time) error { return nil }

type stalledVolumeMutations struct{ volumes.Store }

func (stalledVolumeMutations) CreateVolume(ctx context.Context, _ volumes.Volume) (volumes.Volume, error) {
	<-ctx.Done()
	return volumes.Volume{}, ctx.Err()
}

func (stalledVolumeMutations) DeleteVolume(ctx context.Context, _ string, _ uint64) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestVolumeMutationHandlersBoundForegroundWait(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manager, err := volumes.NewManager(volumes.ManagerConfig{Store: stalledVolumeMutations{}})
				if err != nil {
					t.Fatal(err)
				}
				api := &volumeAPI{manager: manager}
				mux := http.NewServeMux()
				gateway := &sandboxGateway{cfg: Config{ManagementBodyTimeoutSeconds: 2}}
				mux.HandleFunc("POST /v2/volumes", gateway.managementInput(api.create))
				mux.HandleFunc("DELETE /v2/volumes/{id}", api.delete)
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
				defer cancel()
				path, body := "/v2/volumes", `{"id":"work","name":"work","sizeMiB":1}`
				if method == http.MethodDelete {
					path, body = "/v2/volumes/work", ""
				}
				r := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
				w := httptest.NewRecorder()
				start := time.Now()
				mux.ServeHTTP(volumeMutationRecorder{w}, r)
				if w.Code != http.StatusServiceUnavailable || time.Since(start) != 2*time.Minute {
					t.Fatalf("%s stalled: status %d after %s, body %s", method, w.Code, time.Since(start), w.Body)
				}
			})
		})
	}
}

func TestVolumeInvalidBackend(t *testing.T) {
	for _, backend := range []string{"object", "unknown"} {
		t.Run(backend, func(t *testing.T) {
			cfg := Config{DataDir: t.TempDir(), Volumes: &VolumesConfig{Enabled: true, Backend: backend}}
			api, err := openVolumes(t.Context(), &cfg, nil)
			if err == nil {
				api.store.Close()
				t.Fatalf("accepted backend %q without a checkpoint store", backend)
			}
		})
	}
}

func TestVolumeObjectBackend(t *testing.T) {
	ctx := t.Context()
	bucket := checkpointtest.New(t)
	cfg := Config{DataDir: t.TempDir(), Volumes: &VolumesConfig{Enabled: true, Backend: "object", ObjectSweep: true}, CheckpointStore: &bucket.Config}
	api, err := openVolumes(ctx, &cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer api.store.Close()
	v, err := api.manager.Create(ctx, volumes.VolumeSpec{ID: "work", Name: "work", SizeMiB: 8})
	if err != nil {
		t.Fatal(err)
	}
	bucket.Mu.Lock()
	_, published := bucket.Objects[bucket.Config.Prefix+"/volume-store/volumes/work/head.json"]
	bucket.Mu.Unlock()
	if !published {
		t.Fatal("missing volume head in checkpoint bucket")
	}
	_, a, err := api.manager.Attach(ctx, volumes.AttachSpec{VolumeID: v.ID, SandboxID: "box", NodeID: "node"})
	if err != nil {
		t.Fatal(err)
	}
	stage, err := api.manager.Stage(ctx, v.ID, a.FenceToken, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Release()
	if file, err := os.Stat(stage.HostPath); err != nil || file.Size() != 8<<20 {
		t.Fatalf("missing staged object image: %v", err)
	}
}

func TestVolumePostgresRequiresObject(t *testing.T) {
	for _, backend := range []string{"", "local"} {
		cfg := Config{DataDir: filepath.Join(t.TempDir(), "data"), PostgresDSNFile: "unused", Volumes: &VolumesConfig{Enabled: true, Backend: backend}}
		if _, err := openVolumes(t.Context(), &cfg, nil); err == nil || !strings.Contains(err.Error(), `volumes.backend "object"`) {
			t.Fatalf("backend %q: expected shared storage error, got %v", backend, err)
		}
		if _, err := os.Lstat(cfg.DataDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("backend %q touched dataDir: %v", backend, err)
		}
	}
}

func TestVolumePostgresStore(t *testing.T) {
	ctx := t.Context()
	pg := testpg.New(t)
	cfg := Config{DataDir: pg.DataDir, PostgresDSNFile: pg.DSNFile, PostgresSchema: pg.Schema,
		Volumes: &VolumesConfig{Enabled: true, Backend: "object"}, CheckpointStore: &checkpointtest.New(t).Config}
	open := func() *volumeAPI {
		t.Helper()
		api, err := openVolumes(ctx, &cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { api.store.Close() })
		if _, ok := api.store.(*volumes.PostgresStore); !ok {
			t.Fatalf("unexpected catalog %T", api.store)
		}
		return api
	}
	api := open()
	sqlitePath := filepath.Join(cfg.DataDir, "volumes.sqlite")
	if _, err := os.Lstat(sqlitePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PostgreSQL startup created a local catalog: %v", err)
	}
	v, err := api.manager.Create(ctx, volumes.VolumeSpec{Name: "cache", SizeMiB: 8})
	if err != nil {
		t.Fatal(err)
	}
	if err := api.store.Close(); err != nil {
		t.Fatal(err)
	}
	legacy, err := volumes.OpenSQLiteStore(ctx, sqlitePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := open().manager.Get(ctx, v.ID)
	if err != nil || got.Name != v.Name || got.CreatedAt != v.CreatedAt || got.Revision != v.Revision {
		t.Fatalf("reopened volume: %+v, %v", got, err)
	}

	if err := os.WriteFile(sqlitePath, []byte("not a SQLite database"), 0600); err != nil {
		t.Fatal(err)
	}
	// Neither a corrupt catalog nor a failed lookup (dataDir is a file) is absence.
	for _, cfg.DataDir = range []string{pg.DataDir, sqlitePath} {
		if api, err := openVolumes(ctx, &cfg, nil); err == nil {
			api.store.Close()
			t.Fatalf("ignored invalid local catalog under %s", cfg.DataDir)
		}
	}
}

func TestVolumePostgresRejectsLegacyData(t *testing.T) {
	ctx := t.Context()
	cfg := Config{DataDir: t.TempDir(), PostgresDSNFile: "unused",
		Volumes: &VolumesConfig{Enabled: true, Backend: "object"}, CheckpointStore: &checkpointtest.New(t).Config}
	sqlitePath := filepath.Join(cfg.DataDir, "volumes.sqlite")
	legacy, err := volumes.OpenSQLiteStore(ctx, sqlitePath)
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	check := func() {
		t.Helper()
		if _, err := openVolumes(ctx, &cfg, nil); err == nil || !strings.Contains(err.Error(), "unmigrated local volumes.sqlite") {
			t.Fatalf("expected migration error, got %v", err)
		}
	}
	if _, err := legacy.CreateVolume(ctx, volumes.Volume{ID: "work", Name: "work", SizeMiB: 8}); err != nil {
		t.Fatal(err)
	}
	check()
	if _, _, err := legacy.AttachVolume(ctx, volumes.AttachSpec{VolumeID: "work", SandboxID: "box", NodeID: "node"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	// Leave only the lease, so a check of the volumes table alone cannot pass.
	db, err := sql.Open("sqlite3", sqlitePath+"?_foreign_keys=off")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, "DELETE FROM volumes"); err != nil {
		t.Fatal(err)
	}
	check()
}

type volumeHTTPWorker struct{ *controllerStateEngine }

func (volumeHTTPWorker) SupportsVolumeDrives(string, int, bool) bool { return true }

func TestVolumeAttachmentsCreateAndRestore(t *testing.T) {
	ctx := t.Context()
	api, err := openVolumes(ctx, &Config{DataDir: t.TempDir(), Volumes: &VolumesConfig{Enabled: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { api.store.Close() })
	if _, err := api.manager.Create(ctx, volumes.VolumeSpec{ID: "work", Name: "work", SizeMiB: 8}); err != nil {
		t.Fatal(err)
	}
	cfg, engine := newJournalHTTPNode(t, "base", 5)
	cfg.MaxInstances = 2
	cfg.PortMin, cfg.PortMax = 14000, 14003
	cfg.Volumes = &nodeagent.VolumeNodeConfig{Manager: api.manager}
	f := newJournalHTTPFixture(t, cfg, volumeHTTPWorker{engine}, false, httptest.NewServer)
	for _, invalid := range []string{
		`[{"volumeID":"work","mountPath":"/home"}]`,
		`[{"volumeID":"work"},{"volumeID":"work","mountPath":"/mnt"}]`,
		`[{"volumeID":"work","mountPath":"/mnt"},{"volumeID":"two","mountPath":"/mnt/sub"}]`,
		`[{"volumeID":"work","readOlny":true}]`,
	} {
		f.request(f.public, "POST", "/v2/sandboxes", `{"volumes":`+invalid+`}`, nil, 400)
	}
	const field = `"volumes":[{"volumeID":"work","mountPath":"/mnt/work"}]`
	create := func(path, body string) string {
		t.Helper()
		id := f.request(f.public, "POST", path, body, nil, 201)["sandboxID"].(string)
		lease, err := api.store.GetAttachment(ctx, "work", id)
		if err != nil || lease.MountPath != "/mnt/work" || lease.ReadOnly || lease.NodeID != cfg.ID {
			t.Fatalf("attachment missing from controller catalog: %+v %v", lease, err)
		}
		return id
	}
	id := create("/v2/sandboxes", `{`+field+`}`)
	if msg := f.request(f.public, "POST", "/v1/sandboxes/"+id+"/snapshots", `{}`, nil, 409)["message"]; msg != "snapshot capture is not supported while writable volumes are attached" {
		t.Fatalf("writable volume snapshot conflict: %v", msg)
	}
	source := f.request(f.public, "POST", "/v2/sandboxes", `{}`, nil, 201)["sandboxID"].(string)
	snap := f.request(f.public, "POST", "/v1/sandboxes/"+source+"/snapshots", `{}`, nil, 201)["id"].(string)
	f.request(f.public, "DELETE", "/sandboxes/"+source, "", nil, 204)
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	id = create("/v1/snapshots/"+snap+"/restore", `{`+field+`}`)
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	id = create("/v2/sandboxes", `{"templateID":"`+snap+`",`+field+`}`)
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
}

func TestVolumesAPI(t *testing.T) {
	const key = "volumes-key"
	ctx := t.Context()
	cfg := Config{DataDir: filepath.Join(t.TempDir(), "data"), ManagementBodyTimeoutSeconds: 2}
	start := func() (*Server, *httptest.Server) {
		t.Helper()
		policy, err := openClusterPolicy(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		_, cancel := context.WithCancel(ctx)
		app := &Server{sandboxGateway: &sandboxGateway{cfg: cfg, apiKeyHash: sha256.Sum256([]byte(key))}, policy: policy, cancel: cancel, observeDone: make(chan struct{})}
		close(app.observeDone)
		t.Cleanup(func() { app.Close() })
		app.volumes, err = openVolumes(ctx, &cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(app.routes())
		t.Cleanup(srv.Close)
		return app, srv
	}
	app, srv := start()
	call := func(auth, method, suffix, body string, want int) []byte {
		t.Helper()
		resp, data := doE2BReq(t, srv, auth, method, "/v2/volumes"+suffix, body)
		if resp.StatusCode != want {
			t.Fatalf("%s %s: got %d want %d: %s", method, suffix, resp.StatusCode, want, data)
		}
		return data
	}
	call(key, "GET", "", "", 404)
	call(key, "POST", "", `{}`, 404)
	for _, name := range []string{"volumes", "volumes.sqlite"} {
		if _, err := os.Stat(filepath.Join(cfg.DataDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("disabled feature opened %s: %v", name, err)
		}
	}
	srv.Close()
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.Volumes = &VolumesConfig{Enabled: true}
	app, srv = start()
	if _, ok := app.volumes.store.(*volumes.SQLiteStore); !ok {
		t.Fatalf("unexpected default catalog %T", app.volumes.store)
	}
	for _, tc := range []struct{ method, path string }{{"GET", ""}, {"POST", ""}, {"GET", "/one"}, {"DELETE", "/one"}} {
		call("", tc.method, tc.path, "", 401)
	}
	call(key, "POST", "", `{"name":"one","sizeMiB":8,"mountPath":"/home"}`, 400)
	const spec = `{"id":"one","name":"cache","sizeMiB":8,"mountPath":"/data","labels":{"team":"a+b"}}`
	var vol volumes.Volume
	if err := json.Unmarshal(call(key, "POST", "", spec, 201), &vol); err != nil || vol.ID != "one" || vol.MountPath != "/data" || vol.Revision != 1 {
		t.Fatalf("create: %+v %v", vol, err)
	}
	image := filepath.Join(cfg.DataDir, "volumes", "one", "image.ext4")
	if file, err := os.Stat(image); err != nil || file.Size() != 8<<20 {
		t.Fatalf("missing local image: %v", err)
	}
	call(key, "POST", "", spec, 409)
	call(key, "POST", "", `{"name":"second","sizeMiB":8,"labels":{"team":"a+b"}}`, 201)
	call(key, "POST", "", `{"name":"other","sizeMiB":8}`, 201)
	for _, suffix := range []string{"?limit=501", "?limit=bad", "?state=unknown", "?cursor=bad", "?label=bad"} {
		call(key, "GET", suffix, "", 400)
	}
	const filter = "?label=team%3Da%2Bb&state=available&limit=1"
	var first, second volumes.ListResult
	if err := json.Unmarshal(call(key, "GET", filter, "", 200), &first); err != nil || len(first.Volumes) != 1 || first.Volumes[0].ID != "one" || first.NextCursor == "" {
		t.Fatalf("first page: %+v %v", first, err)
	}
	if err := json.Unmarshal(call(key, "GET", filter+"&cursor="+first.NextCursor, "", 200), &second); err != nil || len(second.Volumes) != 1 || second.Volumes[0].Name != "second" || second.NextCursor != "" {
		t.Fatalf("filtered continuation: %+v %v", second, err)
	}
	srv.Close()
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := app.volumes.manager.Get(ctx, "one"); err == nil {
		t.Fatal("volume store still open after Server.Close")
	}
	app, srv = start()
	if err := json.Unmarshal(call(key, "GET", "/one", "", 200), &vol); err != nil || vol.Name != "cache" || vol.Labels["team"] != "a+b" {
		t.Fatalf("restart lost volume: %+v %v", vol, err)
	}
	call(key, "DELETE", "/one?expectedRevision=invalid", "", 400)
	call(key, "DELETE", "/one?expectedRevision=2", "", 409)
	call(key, "DELETE", "/one?expectedRevision=1", "", 204)
	if _, err := os.Stat(image); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("image still present: %v", err)
	}
	call(key, "GET", "/one", "", 404)
	call(key, "DELETE", "/one", "", 404)
	id := second.Volumes[0].ID
	if _, _, err := app.volumes.manager.Attach(ctx, volumes.AttachSpec{VolumeID: id, SandboxID: "box", NodeID: "node"}); err != nil {
		t.Fatal(err)
	}
	call(key, "DELETE", "/"+id, "", 409)
}

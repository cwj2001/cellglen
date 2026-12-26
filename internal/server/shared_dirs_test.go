//go:build linux

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/sharedfs"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Use the host filesystem server at the native engine boundary. The controller
// and mTLS agent must supply the grants, not a fixture-side copy of the request.
type sharedDirEngine struct {
	*controllerStateEngine
	manager *sharedfs.Manager
	started chan *sharedfs.Server
}

func (e *sharedDirEngine) Provision(ctx context.Context, i core.Instance, storage core.Storage) (core.LifecycleResult, error) {
	s, err := e.manager.NewServer(i.ID, worker.SharedDirMountsFromContext(ctx))
	if err != nil {
		return core.LifecycleResult{}, err
	}
	result, err := e.controllerStateEngine.Provision(ctx, i, storage)
	if err != nil {
		s.Close()
		return result, err
	}
	e.started <- s
	return result, nil
}

func awaitSharedDirServer(t *testing.T, started <-chan *sharedfs.Server) *sharedfs.Server {
	t.Helper()
	select {
	case s := <-started:
		return s
	case <-time.After(2 * time.Second):
		t.Fatal("missing shared directory service")
		return nil
	}
}

func connectSharedDirGuest(t *testing.T, s *sharedfs.Server) *sharedfs.Client {
	t.Helper()
	host, guest := net.Pipe()
	go s.ServeConn(host)
	c := sharedfs.NewClient(guest)
	t.Cleanup(func() { c.Close() })
	return c
}

type sharedDirAPIMount struct {
	Name      string `json:"name"`
	GuestPath string `json:"guestPath"`
	SubPath   string `json:"subPath"`
	ReadOnly  bool   `json:"readOnly"`
	MountID   string `json:"mountID,omitempty"`
}

func testSharedDirMultiMount(t *testing.T, f *controllerHTTPFixture, e *sharedDirEngine, route, root string, mounts []sharedDirAPIMount) {
	t.Helper()
	encodeMounts := func(explicit bool) string {
		t.Helper()
		specs := mounts
		if !explicit {
			specs = append([]sharedDirAPIMount(nil), mounts...)
			for i := range specs {
				specs[i].MountID = ""
			}
		}
		b, err := json.Marshal(specs)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	omitted, explicit := encodeMounts(false), encodeMounts(true)
	autoKeys := [...]string{"m1", "m2", "m3", "m4"}
	requirePrivate := func(label string, response map[string]any) {
		t.Helper()
		if _, found := response["sharedDirs"]; found {
			t.Fatalf("%s leaked sharedDirs", label)
		}
	}

	for _, mode := range []string{"implicit", "explicit", "batch"} {
		var created map[string]any
		if mode == "batch" {
			batch := f.request(f.public, "POST", batchTestPath+"?async=true",
				`{"items":[{"op":"create","templateID":"base-vsock","sharedDirs":`+omitted+`}]}`,
				map[string]string{"Content-Type": "application/json"}, 202)
			requirePrivate("batch response", batch)
			results, ok := batch["results"].([]any)
			if !ok || len(results) != 1 || batch["succeeded"] != float64(1) {
				t.Fatalf("expected one successful batch item, got %d results, %v succeeded", len(results), batch["succeeded"])
			}
			created, ok = results[0].(map[string]any)
			if !ok || created["status"] != float64(202) {
				t.Fatalf("batch create status: %v", created["status"])
			}
		} else {
			body := omitted
			if mode == "explicit" {
				body = explicit
			}
			created = f.request(f.public, "POST", route, `{"sharedDirs":`+body+`}`, nil, 201)
		}
		requirePrivate(mode+" create", created)
		id, ok := created["sandboxID"].(string)
		if !ok || id == "" {
			t.Fatalf("%s create did not return a sandbox ID", mode)
		}
		if mode == "batch" {
			waitHTTPAutoPause(t, f, id, "running")
		}
		requirePrivate(mode+" GET", f.request(f.public, "GET", route+"/"+id, "", nil, 200))

		s := awaitSharedDirServer(t, e.started)
		if _, err := connectSharedDirGuest(t, s).Hello("projects"); !errors.Is(err, syscall.EACCES) {
			t.Fatalf("%s: export name authorized as a guest key: %v", mode, err)
		}
		for i, mount := range mounts {
			key := autoKeys[i]
			if mode == "explicit" {
				key = mount.MountID
			}
			c := connectSharedDirGuest(t, s)
			if ro, err := c.Hello(key); err != nil || ro != mount.ReadOnly {
				t.Fatalf("%s %s key %q: read-only=%v, want %v: %v", mode, mount.GuestPath, key, ro, mount.ReadOnly, err)
			}
			h, err := c.Open("marker", uint32(os.O_RDONLY))
			if err != nil {
				t.Fatalf("%s key %q open: %v", mode, key, err)
			}
			if b, err := c.Read(h, 0, 64); err != nil || string(b) != mount.SubPath {
				t.Fatalf("%s key %q marker: got %q, want %q: %v", mode, key, b, mount.SubPath, err)
			}
			h, _, err = c.Create(mode, uint32(os.O_RDWR), 0600)
			if mount.ReadOnly {
				if !errors.Is(err, syscall.EROFS) {
					t.Fatalf("%s key %q read-only create: %v", mode, key, err)
				}
				continue
			}
			if err != nil {
				t.Fatalf("%s key %q writable create: %v", mode, key, err)
			}
			if _, err := c.Write(h, 0, []byte(key)); err != nil {
				t.Fatalf("%s key %q write: %v", mode, key, err)
			}
			if b, err := os.ReadFile(filepath.Join(root, mount.SubPath, mode)); err != nil || string(b) != key {
				t.Fatalf("%s key %q host write: got %q: %v", mode, key, b, err)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		f.request(f.public, "DELETE", route+"/"+id, "", nil, 204)
	}
}

func testSharedDirNestedMounts(t *testing.T, f *controllerHTTPFixture, e *sharedDirEngine, route string) {
	t.Helper()
	for _, tc := range []struct {
		parentRO, childRO bool
		status            int
	}{
		{parentRO: true, childRO: false, status: 201},
		{parentRO: true, childRO: true, status: 201},
		{parentRO: false, childRO: true, status: 400},
	} {
		mounts := [...]sharedDirAPIMount{
			{Name: "projects", GuestPath: "/repo", SubPath: "demo", ReadOnly: tc.parentRO},
			{Name: "projects", GuestPath: "/work", SubPath: "demo/modules/search", ReadOnly: tc.childRO},
		}
		body, err := json.Marshal(mounts)
		if err != nil {
			t.Fatal(err)
		}
		created := f.request(f.public, "POST", route, `{"sharedDirs":`+string(body)+`}`, nil, tc.status)
		if tc.status == 400 {
			continue
		}
		id, ok := created["sandboxID"].(string)
		if !ok || id == "" {
			t.Fatal("nested mount create did not return a sandbox ID")
		}
		s := awaitSharedDirServer(t, e.started)
		for i, key := range [...]string{"m1", "m2"} {
			c := connectSharedDirGuest(t, s)
			if ro, err := c.Hello(key); err != nil || ro != mounts[i].ReadOnly {
				t.Fatalf("nested mount %s key %q: read-only=%v, want %v: %v", mounts[i].GuestPath, key, ro, mounts[i].ReadOnly, err)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		f.request(f.public, "DELETE", route+"/"+id, "", nil, 204)
	}
}

func TestSharedDirCreate(t *testing.T) {
	const route = "/v2/sandboxes"
	const read = `{"sharedDirs":[{"name":"data","guestPath":"/mnt/share","readOnly":true}]}`
	const scopedRead = `{"sharedDirs":[{"name":"data","guestPath":"/mnt/share","readOnly":true,"subPath":"projects/team"}]}`
	const scopedWrite = `{"sharedDirs":[{"name":"data","guestPath":"/mnt/share","subPath":"projects/team"}]}`
	const rootRead = `{"sharedDirs":[{"name":"data","guestPath":"/mnt/share","readOnly":true,"subPath":""}]}`
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "disabled", true: "enabled"}[enabled], func(t *testing.T) {
			cfg, state := newJournalHTTPNode(t, "base-vsock", 5)
			cfg.PortMin, cfg.PortMax, cfg.MaxInstances = 31000, 31003, 4
			var exports sharedfs.Config
			var dataRoot, projectsRoot string
			projectMounts := []sharedDirAPIMount{
				{Name: "projects", GuestPath: "/workspace", SubPath: "team/source", MountID: "Source_RW"},
				{Name: "projects", GuestPath: "/dependencies", SubPath: "team/dependencies", ReadOnly: true, MountID: "deps-ro"},
				{Name: "projects", GuestPath: "/reports", SubPath: "team/reports", MountID: "reports_rw"},
				{Name: "projects", GuestPath: "/documents", SubPath: "team/documents", ReadOnly: true, MountID: "docs-ro"},
			}
			if enabled {
				dataRoot = t.TempDir()
				for _, dir := range []string{"projects/team", "projects/sibling"} {
					if err := os.MkdirAll(filepath.Join(dataRoot, dir), 0700); err != nil {
						t.Fatal(err)
					}
				}
				for _, file := range []string{"outside", "projects/sibling/outside"} {
					if err := os.WriteFile(filepath.Join(dataRoot, file), []byte("out of scope"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				projectsRoot = t.TempDir()
				if err := os.MkdirAll(filepath.Join(projectsRoot, "demo/modules/search"), 0700); err != nil {
					t.Fatal(err)
				}
				for _, mount := range projectMounts {
					dir := filepath.Join(projectsRoot, mount.SubPath)
					if err := os.MkdirAll(dir, 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, "marker"), []byte(mount.SubPath), 0600); err != nil {
						t.Fatal(err)
					}
				}
				exports = sharedfs.Config{Enabled: true, Exports: []sharedfs.ExportConfig{
					{Name: "data", HostPath: dataRoot}, sharedfs.DefaultExportConfig("docs", t.TempDir()),
					{Name: "projects", HostPath: projectsRoot},
				}}
				cfg.Worker.SharedFS = &exports
				state.cfg = cfg.Worker
			}
			m, err := sharedfs.NewManager(exports)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { m.Close() })
			e := &sharedDirEngine{state, m, make(chan *sharedfs.Server, cfg.MaxInstances)}
			f := newJournalHTTPFixture(t, cfg, e, true, httptest.NewServer)
			for _, body := range []string{
				`{"sharedDirs":null}`,
				`{"sharedDirs":[{"name":"data","guestPath":"/proc"}]}`,
				`{"sharedDirs":[{"name":"data","guestPath":"/work","hostPath":"/tmp"}]}`,
				`{"sharedDirs":[{"name":"data","guestPath":"/work","readOnly":null}]}`,
				`{"sharedDirs":[{"name":"data","guestPath":"/work","readOnly":true,"readOnly":false}]}`,
				`{"sharedDirs":[{"name":"data","guestPath":"/work","subPath":null}]}`,
				`{"sharedDirs":[{"name":"data","guestPath":"/work","subPath":"one","subPath":"two"}]}`,
				`{"sharedDirs":[{"name":"data","guestPath":"/work"},{"name":"docs","guestPath":"/work/docs","readOnly":true}]}`,
				`{"sharedDirs":[{"name":"projects","guestPath":"/workspace","subPath":"team/source","mountID":"bad/id"}]}`,
				`{"sharedDirs":[{"name":"projects","guestPath":"/workspace","subPath":"team/source","mountID":"same"},{"name":"projects","guestPath":"/reports","subPath":"team/reports","mountID":"same"}]}`,
				`{"sharedDirs":[{"name":"projects","guestPath":"/workspace","subPath":"team"},{"name":"projects","guestPath":"/reports","subPath":"team/reports"}]}`,
			} {
				f.request(f.public, "POST", route, body, nil, 400)
			}
			for _, subPath := range []string{
				`/absolute`, `.`, `..`, `prefix/./child`, `prefix/../child`, `prefix//child`, `prefix/child/`,
				`prefix\\child`, `prefix\u0000child`, `prefix\u0085child`, "prefix/\xff",
				strings.Repeat("x", 256), strings.Repeat(strings.Repeat("x", 255)+"/", 15) + strings.Repeat("x", 254) + "/x",
				strings.Repeat("x/", 128) + "x",
			} {
				f.request(f.public, "POST", route, `{"sharedDirs":[{"name":"data","guestPath":"/work","subPath":"`+subPath+`"}]}`, nil, 400)
			}
			if !enabled {
				f.request(f.public, "POST", route, scopedRead, nil, 409)
				return
			}
			f.request(f.public, "POST", route, strings.Replace(read, "data", "missing", 1), nil, 409)
			f.request(f.public, "POST", route+"?async=true", `{"sharedDirs":[{"name":"docs","guestPath":"/mnt/share"}]}`, nil, 409)
			testSharedDirMultiMount(t, f, e, route, projectsRoot, projectMounts)
			testSharedDirNestedMounts(t, f, e, route)
			connect := func(body, name string, async, wantRO bool) *sharedfs.Client {
				t.Helper()
				path, status := route, 201
				if async {
					path, status = path+"?async=true", 202
				}
				created := f.request(f.public, "POST", path, body, nil, status)
				id := created["sandboxID"].(string)
				if async {
					waitHTTPAutoPause(t, f, id, "running")
				}
				c := connectSharedDirGuest(t, awaitSharedDirServer(t, e.started))
				if ro, err := c.Hello(name); err != nil || ro != wantRO {
					t.Fatalf("%s read-only=%v: %v", name, ro, err)
				}
				return c
			}
			writer := connect(scopedWrite, "data", false, false)
			h, _, err := writer.Create("file", uint32(os.O_RDWR), 0600)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := writer.Write(h, 0, []byte("shared value")); err != nil {
				t.Fatal(err)
			}
			if b, err := os.ReadFile(filepath.Join(dataRoot, "projects/team/file")); err != nil || string(b) != "shared value" {
				t.Fatalf("scoped write on host %q: %v", b, err)
			}
			reader := connect(scopedRead, "data", true, true)
			h, err = reader.Open("file", uint32(os.O_RDONLY))
			if err != nil {
				t.Fatal(err)
			}
			if b, err := reader.Read(h, 0, 32); err != nil || string(b) != "shared value" {
				t.Fatalf("read %q: %v", b, err)
			}
			for _, file := range []string{"outside", "projects/sibling/outside"} {
				if _, err := reader.Open(file, uint32(os.O_RDONLY)); !errors.Is(err, syscall.ENOENT) {
					t.Fatalf("scoped read of %q: %v", file, err)
				}
			}
			root := connect(rootRead, "data", false, true)
			for _, file := range []string{"outside", "projects/sibling/outside"} {
				if _, err := root.Open(file, uint32(os.O_RDONLY)); err != nil {
					t.Fatalf("root read of %q: %v", file, err)
				}
			}
			docs := connect(strings.Replace(read, "data", "docs", 1), "docs", false, true)
			for _, client := range []*sharedfs.Client{reader, docs} {
				if _, _, err := client.Create("denied", uint32(os.O_RDWR), 0600); !errors.Is(err, syscall.EROFS) {
					t.Fatalf("read-only write: %v", err)
				}
			}
		})
	}
}

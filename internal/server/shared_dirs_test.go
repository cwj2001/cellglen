//go:build linux

package server

import (
	"context"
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
			var dataRoot string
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
				exports = sharedfs.Config{Enabled: true, Exports: []sharedfs.ExportConfig{
					{Name: "data", HostPath: dataRoot}, sharedfs.DefaultExportConfig("docs", t.TempDir()),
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
				var s *sharedfs.Server
				select {
				case s = <-e.started:
				case <-time.After(2 * time.Second):
					t.Fatal("missing shared directory service")
				}
				host, guest := net.Pipe()
				go s.ServeConn(host)
				c := sharedfs.NewClient(guest)
				t.Cleanup(func() { c.Close() })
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

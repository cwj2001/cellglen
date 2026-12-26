package nodeagent

import (
	"encoding/json"
	"errors"
	"maps"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/sharedfs"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

type sharedReloadEngine struct {
	admissionPeerEngine
	fc *worker.Firecracker
}

func (e sharedReloadEngine) ReloadSharedFS(cfg sharedfs.Config) error {
	return e.fc.ReloadSharedFS(cfg)
}

func TestReloadSharedFSAdmissionAndRetainedGrant(t *testing.T) {
	h := peerAdmissionHarness(t)
	root := t.TempDir()
	mustOK(t, os.WriteFile(root+"/pinned", []byte("original"), 0600))
	original := sharedfs.Config{Enabled: true, Exports: []sharedfs.ExportConfig{sharedfs.DefaultExportConfig("old", root)}}
	h.cfg.Worker.SharedFS = &original
	h.engine.cfg = h.cfg.Worker
	manager, err := sharedfs.NewManager(original)
	mustOK(t, err)
	fc := new(worker.Firecracker)
	mustOK(t, fc.SetSharedFSManager(manager))
	defer fc.CloseSharedFS()
	a, err := New(h.cfg, sharedReloadEngine{admissionPeerEngine{h.engine}, fc}, h.resources)
	mustOK(t, err)
	h.agent = a
	mount := firecracker.SharedDirMountSpec{Name: "old", GuestPath: "/mnt/shared", ReadOnly: true}
	q := h.request()
	q.SharedDirs = []firecracker.SharedDirMountSpec{mount}
	instance, err := a.Create(t.Context(), q)
	mustOK(t, err)
	s, err := manager.NewServer(instance.ID, q.SharedDirs)
	mustOK(t, err)
	host, guest := net.Pipe()
	go s.ServeConn(host)
	client := sharedfs.NewClient(guest)
	defer client.Close()
	_, err = client.Hello("old")
	mustOK(t, err)
	handle, err := client.Open("pinned", sharedfs.OpenFlagRdOnly)
	mustOK(t, err)

	next := &sharedfs.Config{Enabled: true, Exports: []sharedfs.ExportConfig{{Name: "next", HostPath: t.TempDir()}}}
	mustOK(t, a.ReloadSharedFS(next))
	check := func(want map[string]bool) {
		t.Helper()
		info, err := a.Info(t.Context())
		mustOK(t, err)
		if !maps.Equal(info.SharedFSExports, want) {
			t.Fatalf("advertised grants: %v, want %v", info.SharedFSExports, want)
		}
	}
	check(map[string]bool{"next": false})
	if err := a.ReloadSharedFS(&sharedfs.Config{Enabled: true, Exports: []sharedfs.ExportConfig{{Name: "bad", HostPath: root + "/missing"}}}); err == nil {
		t.Fatal("unavailable export was published")
	}
	check(map[string]bool{"next": false})
	q = h.request()
	q.SharedDirs = []firecracker.SharedDirMountSpec{mount}
	if _, err := a.Create(t.Context(), q); !NotAccepted(err) {
		t.Fatalf("retired export admitted: %v", err)
	}
	q.SharedDirs[0].Name, q.SharedDirs[0].ReadOnly = "next", false
	mustOK(t, manager.ValidateMounts(q.SharedDirs))
	_, err = a.Create(t.Context(), q)
	mustOK(t, err)

	// Proof reads a different projection than routine Info; exercise both
	// while entire generations are being replaced.
	done := make(chan error, 1)
	go func() {
		for range 10 {
			if _, err := ProveQuiescent(t.Context(), a); err != nil {
				done <- err
				return
			}
			if _, err := a.Info(t.Context()); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for range 10 {
		mustOK(t, a.ReloadSharedFS(nil))
		mustOK(t, a.ReloadSharedFS(next))
	}
	mustOK(t, <-done)
	mustOK(t, a.ReloadSharedFS(nil))
	check(nil)
	if !errors.Is(manager.ValidateMounts(q.SharedDirs), sharedfs.ErrDisabled) {
		t.Fatal("disable left new grants enabled")
	}
	got, err := client.Read(handle, 0, 32)
	mustOK(t, err)
	if string(got) != "original" {
		t.Fatalf("live grant switched roots: %q", got)
	}
}

func TestSharedDirSameExportReplay(t *testing.T) {
	h := peerAdmissionHarness(t)
	root := t.TempDir()
	for _, dir := range []string{"source", "docs"} {
		mustOK(t, os.Mkdir(root+"/"+dir, 0700))
	}
	export := sharedfs.DefaultExportConfig("projects", root)
	export.ReadOnly = false
	h.cfg.Worker.SharedFS = &sharedfs.Config{Enabled: true, Exports: []sharedfs.ExportConfig{export}}
	h.engine.cfg = h.cfg.Worker
	h.start()

	q := createIntentRequest(h)
	q.SharedDirs = []firecracker.SharedDirMountSpec{
		{Name: "projects", GuestPath: "/workspace", SubPath: "source"},
		{Name: "projects", GuestPath: "/documents", SubPath: "docs", ReadOnly: true},
	}
	first, err := h.agent.Create(t.Context(), q)
	mustOK(t, err)
	if q.SharedDirs[0].MountID != "" || q.SharedDirs[1].MountID != "" {
		t.Fatal("admission modified the caller's grants")
	}
	lookupCreateResult(t, h.client, q, true, "accepted", "ready")
	q.SharedDirs[0].MountID, q.SharedDirs[1].MountID = "m1", "m2"
	replay, err := h.client.Create(t.Context(), q)
	mustOK(t, err)
	if replay.ID != first.ID || replay.AccessToken != first.AccessToken {
		t.Fatal("explicit equivalent grant keys did not replay the original admission")
	}
	q.SharedDirs[0].MountID = "different"
	requireCreateResultConflict(t, h.client, q)
}

func TestSharedDirAuthorityOverMTLS(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		h := peerAdmissionHarness(t)
		root := t.TempDir()
		h.cfg.Worker.SharedFS = &sharedfs.Config{Enabled: enabled, Exports: []sharedfs.ExportConfig{sharedfs.DefaultExportConfig("docs", root)}}
		h.engine.cfg = h.cfg.Worker
		h.start()
		info, err := h.client.Info(t.Context())
		mustOK(t, err)
		b, err := json.Marshal(info)
		mustOK(t, err)
		if strings.Contains(string(b), root) || info.SharedFSExports["docs"] != enabled {
			t.Fatal("private placement must advertise only enabled export names and access modes")
		}
		for _, mount := range []firecracker.SharedDirMountSpec{
			{Name: "docs", GuestPath: "/mnt/shared", ReadOnly: !enabled},
			{Name: "missing", GuestPath: "/mnt/shared", ReadOnly: true},
		} {
			q := h.request()
			q.SharedDirs = []firecracker.SharedDirMountSpec{mount}
			_, err := h.client.Create(t.Context(), q)
			var remote *Error
			if !NotAccepted(err) || !errors.As(err, &remote) || !remote.AuthenticatedDisposition() || remote.Code != "shared_dirs_unavailable" {
				t.Fatalf("unauthorized mount accepted or not fenced: %v", err)
			}
		}
		h.stop()
	}
}

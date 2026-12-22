package nodeagent

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/sharedfs"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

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

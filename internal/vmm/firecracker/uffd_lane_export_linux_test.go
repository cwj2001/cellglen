//go:build linux

package firecracker

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// StartLaneTestFault lets the external-package test use the actual worker
// range pager without an import cycle. Only kernel ioctls are replaced.
func StartLaneTestFault(t *testing.T, b UFFDBacking, sibling *UFFDHandler) (*UFFDHandler, func()) {
	t.Helper()
	if sibling != nil {
		uffdNextID.Add(uint64(len(uffdPollerPool) - 1))
	}
	h := uffdStartTest(t, filepath.Join(t.TempDir(), "uffd.sock"), b, withUFFDOps(new(uffdRecorder)))
	if sibling != nil && h.poller != sibling.poller {
		t.Fatal("lane test sessions assigned to different shards")
	}
	fd := uffdAttach(t, h, UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Size: uint64(b.Size())})
	t.Cleanup(func() { unix.Close(fd) })
	return h, func() {
		uffdSendEvents(t, fd, uffdFault(0))
		uffdMust(t, unix.Shutdown(fd, unix.SHUT_WR))
	}
}

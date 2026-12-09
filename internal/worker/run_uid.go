package worker

import (
	"errors"
	"os"
	"sync"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// Accepted native runs execute either as the node UID (launched directly) or a
// jailed slot UID. The same root-owned helper configuration binds nodeUID,
// runtime paths and this UID range; it is read once per process.
var jailRange = sync.OnceValues(func() (*firecracker.JailConfig, error) {
	if _, err := os.Lstat(firecracker.JailConfigPath); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	c, err := firecracker.LoadJailConfig(firecracker.JailConfigPath)
	if err != nil {
		return nil, err
	}
	return &c, nil
})

// runUID classifies an accepted run's UID. jailed means the process lives in a
// helper jail whose root contains only the pinned VMM binary, so its executable
// is fixed by construction and cannot be re-read without ptrace rights.
func runUID(uid uint32) (accepted, jailed bool) {
	if uid == uint32(os.Getuid()) {
		return true, false
	}
	c, err := jailRange()
	if err != nil || c == nil || !c.Owns(uid) {
		return false, false
	}
	return true, true
}

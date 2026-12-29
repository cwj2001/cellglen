package worker

import (
	"os"
	"sync"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

var jailRange jailUIDCache

type jailUIDCache struct {
	mu   sync.Mutex
	file os.FileInfo
	conf firecracker.JailConfig
}

// Check the policy file only on a miss: publication can expand the slot range
// by replacing the root-owned file. Cache only successful validated loads.
func (c *jailUIDCache) owns(uid uint32, path string, load func(string) (firecracker.JailConfig, error)) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conf.Owns(uid) {
		return true
	}
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	if prev := c.file; prev != nil && os.SameFile(prev, info) && prev.ModTime().Equal(info.ModTime()) && prev.Size() == info.Size() {
		return false
	}
	conf, err := load(path)
	if err != nil {
		return false
	}
	c.file, c.conf = info, conf
	return conf.Owns(uid)
}

// runUID classifies an accepted run's UID. jailed means the process lives in a
// helper jail whose root contains only the pinned VMM binary, so its executable
// is fixed by construction and cannot be re-read without ptrace rights.
func runUID(uid uint32) (accepted, jailed bool) {
	if uid == uint32(os.Getuid()) {
		return true, false
	}
	jailed = jailRange.owns(uid, firecracker.JailConfigPath, firecracker.LoadJailConfig)
	return jailed, jailed
}

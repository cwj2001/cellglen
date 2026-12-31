package worker

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func nativeMaterializedDir(home, nativeID string) string {
	return filepath.Join(home, "snapshots", "mat-"+digestBytes([]byte(nativeID))[:32])
}

func (n *NodeResources) syncNativeFile(file *os.File) error {
	if n.nativeSync != nil {
		return n.nativeSync(file)
	}
	return file.Sync()
}

func (n *NodeResources) syncNativeDirectory(path string) error {
	dir, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	return errors.Join(n.syncNativeFile(dir), dir.Close())
}

// Even when retrying an already-visible unlink, durably retire every name
// before the last SQL key identifying its owner can disappear.
func (n *NodeResources) syncNativeRemoval(home string) error {
	for _, dir := range [...]string{"vms", "snapshots", "networks"} {
		if err := n.syncNativeDirectory(filepath.Join(home, dir)); err != nil {
			return err
		}
	}
	return nil
}

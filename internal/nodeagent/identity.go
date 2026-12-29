package nodeagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/cwj2001/cellglen/internal/core"
	"golang.org/x/sys/unix"
)

func homeIdentity(path string) (string, error) {
	// Test adapters without a native home cannot claim migration custody.
	if path == "" {
		return "", nil
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("invalid native home identity")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", errors.New("native home identity unavailable")
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0 {
		return "", errors.New("native home custody invalid")
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d\x00%d", path, st.Dev, st.Ino)))
	return hex.EncodeToString(sum[:]), nil
}

// Only absence under a verified private parent, or an empty private
// directory, proves there is no staged data. Never follow a substituted link.
func (a *Agent) proveEmptyStagingDir(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	root, err := unix.Open(a.cfg.StateDir, flags, 0)
	if err != nil {
		return fmt.Errorf("%s parent custody unavailable", name)
	}
	defer unix.Close(root)
	var stat unix.Stat_t
	if unix.Fstat(root, &stat) != nil || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0777 != 0700 {
		return fmt.Errorf("%s parent custody invalid", name)
	}
	fd, err := unix.Openat(root, name, flags, 0)
	if errors.Is(err, unix.ENOENT) {
		return ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("%s inventory unavailable", name)
	}
	dir := os.NewFile(uintptr(fd), name)
	defer dir.Close()
	if unix.Fstat(fd, &stat) != nil || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0777 != 0700 {
		return fmt.Errorf("%s custody invalid", name)
	}
	if entries, err := dir.Readdirnames(1); len(entries) != 0 || !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s staging remains unproven", name)
	}
	return ctx.Err()
}

func bindingTerminal(phase string) bool { return phase == "removed" || phase == "cancelled" }

func sameInstanceIdentity(a, b core.Instance) bool {
	return a.Placement.Equal(b.Placement) && a.Egress.Digest == b.Egress.Digest && a.EnvdObservation == b.EnvdObservation && a.ID == b.ID && a.Owner == b.Owner && slices.Equal(a.Ports, b.Ports) && a.AccessToken == b.AccessToken && a.StorageBindingID == b.StorageBindingID && a.StorageMode == b.StorageMode && a.TemplateID == b.TemplateID && a.CPUCount == b.CPUCount && a.MemoryMB == b.MemoryMB && a.DiskSizeMB == b.DiskSizeMB && maps.Equal(a.EnvVars, b.EnvVars) && sameQoSOverride(a.QoS, b.QoS)
}

func sameSnapshotIdentity(a, b core.Snapshot) bool {
	return a.Egress.Digest == b.Egress.Digest && a.Owner == b.Owner &&
		a.ID == b.ID && a.StorageBindingID == b.StorageBindingID &&
		a.StorageMode == b.StorageMode && a.SourceID == b.SourceID &&
		a.EngineRef == b.EngineRef && a.AccessToken == b.AccessToken &&
		a.State == b.State && a.Endpoint == b.Endpoint && a.Bucket == b.Bucket &&
		a.CreatedAt.Equal(b.CreatedAt)
}

func validCheckpointDigest(s string) bool { return placementHex(s, 64) }

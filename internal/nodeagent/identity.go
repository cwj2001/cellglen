package nodeagent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/cwj2001/cellglen/internal/core"
	"golang.org/x/sys/unix"
	"maps"
	"os"
	"path/filepath"
	"slices"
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

func bindingTerminal(phase string) bool { return phase == "removed" || phase == "cancelled" }

func sameInstanceIdentity(a, b core.Instance) bool {
	return a.Placement.Equal(b.Placement) && a.Egress.Digest == b.Egress.Digest && a.EnvdObservation == b.EnvdObservation && a.ID == b.ID && a.Owner == b.Owner && slices.Equal(a.Ports, b.Ports) && a.AccessToken == b.AccessToken && a.StorageBindingID == b.StorageBindingID && a.StorageMode == b.StorageMode && a.TemplateID == b.TemplateID && a.CPUCount == b.CPUCount && a.MemoryMB == b.MemoryMB && a.DiskSizeMB == b.DiskSizeMB && maps.Equal(a.EnvVars, b.EnvVars)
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

package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/imagespec"
)

// Worker holds the engine-neutral guest plumbing (envd calls, freeze/thaw,
// storage marker, suspension witness) used by the Firecracker engine.
// The platform serializes operations on each instance; different instances may run concurrently.
type Worker struct {
	config           Config
	client           *http.Client
	guestAddr        func(core.Instance, int) (netip.AddrPort, error)
	usesVsock        func(string) bool
	resources        *NodeResources
	templateManifest imagespec.Manifest
}

var identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,100}$`)

func (w *Worker) Config() Config { return w.config }

func (w *Worker) guestDialTarget(i core.Instance, guestPort int) (netip.AddrPort, bool, error) {
	if w != nil && w.guestAddr != nil {
		addr, err := w.guestAddr(i, guestPort)
		return addr, true, err
	}
	port, ok := i.HostPort(guestPort)
	if !ok {
		return netip.AddrPort{}, false, errors.New("guest port is not published")
	}
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(port)), false, nil
}

func (w *Worker) envdURL(i core.Instance) (string, error) {
	if err := core.ValidateGuestPortMappings(i.Ports); err != nil {
		return "", err
	}
	addr, _, err := w.guestDialTarget(i, core.EnvdPort)
	if err != nil {
		return "", err
	}
	if w != nil && w.usesVsock != nil && w.usesVsock(i.ID) {
		return "http://" + i.ID + vsockEnvdAddrSuffix, nil
	}
	return "http://" + addr.String(), nil
}

func privateDir(p string) error {
	if err := os.MkdirAll(p, 0700); err != nil {
		return errors.New("cannot create private worker directory")
	}
	s, err := os.Lstat(p)
	if err != nil || !s.IsDir() || s.Mode().Perm() != 0700 {
		return errors.New("worker directory must be owned private0700, not a symlink")
	}
	st, ok := s.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return errors.New("worker directory owner mismatch")
	}
	return nil
}
func privateFile(p string, mode os.FileMode) (*os.File, error) {
	if !filepath.IsAbs(p) {
		return nil, errors.New("trusted file path must be absolute")
	}
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("trusted file unavailable")
	}
	s, err := f.Stat()
	if err != nil || !s.Mode().IsRegular() || s.Mode().Perm() != mode {
		f.Close()
		return nil, errors.New("trusted file must be regular with required private permissions")
	}
	st, ok := s.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		f.Close()
		return nil, errors.New("trusted file owner mismatch")
	}
	return f, nil
}
func pinnedFile(p, digest string) error {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return errors.New("pinned asset unavailable")
	}
	defer f.Close()
	s, err := f.Stat()
	if err != nil || !s.Mode().IsRegular() || s.Mode().Perm()&0022 != 0 {
		return errors.New("pinned asset must be regular and not writable by other users")
	}
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return errors.New("cannot hash pinned asset")
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return errors.New("pinned asset checksum mismatch")
	}
	return nil
}

func (w *Worker) operation(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, time.Duration(w.config.OperationTimeoutSeconds)*time.Second)
}

func (w *Worker) validateInstance(i core.Instance) error {
	if !identifier.MatchString(i.ID) || core.ValidateStorageMode(i.StorageMode, i.StorageBindingID) != nil || (i.StorageMode != "none" && !identifier.MatchString(i.StorageBindingID)) || core.ValidateGuestPortMappings(i.Ports) != nil || len(i.AccessToken) < 32 || strings.ContainsAny(i.AccessToken, "\r\n\x00") || i.CPUCount != w.config.CPUCount || i.MemoryMB != w.config.MemoryMB || i.DiskSizeMB != w.config.DiskSizeMB {
		return errors.New("instance violates fixed worker contract")
	}
	return nil
}

// Only exact host identity disappearance is evidence that an old accepted run
// ended. A new pinned executable after agent upgrade never invalidates old ownership.
func acceptedRunState(identity RunIdentity) string {
	state, _ := acceptedRunStateDetail(identity)
	return state
}

// acceptedRunStateDetail preserves the conservative state classification while
// retaining the fixed, redacted counter-read reason for suspension failures.
func acceptedRunStateDetail(identity RunIdentity) (string, error) {
	if identity.PID <= 1 {
		return "no-run-receipt", nil
	}
	path := fmt.Sprintf("/proc/%d", identity.PID)
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "run-ended", nil
		}
		return "accepted-run-unreadable", errors.New("accepted native process directory unavailable")
	}
	startTicks, err := readProcessStartTicks(identity.PID)
	if err != nil {
		if _, e := os.Stat(path); errors.Is(e, os.ErrNotExist) {
			return "run-ended", nil
		}
		return "accepted-run-unreadable", err
	}
	if startTicks != identity.StartTicks {
		return "run-ended", nil
	}
	return "accepted-run-live", nil
}

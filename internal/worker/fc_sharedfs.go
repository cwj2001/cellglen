package worker

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/sharedfs"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// Each mount can carry both a guest path and a subPath, including JSON escaping.
const maxSharedFSMetadataBytes = 512 << 10

type sharedDirMountsKey struct{}

// WithSharedDirMounts attaches the operator-admitted grants to a fresh start.
func WithSharedDirMounts(ctx context.Context, mounts []firecracker.SharedDirMountSpec) context.Context {
	return context.WithValue(ctx, sharedDirMountsKey{}, slices.Clone(mounts))
}

// SharedDirMountsFromContext returns a copy of the granted mounts.
func SharedDirMountsFromContext(ctx context.Context) []firecracker.SharedDirMountSpec {
	return slices.Clone(sharedDirMounts(ctx))
}

func sharedDirMounts(ctx context.Context) []firecracker.SharedDirMountSpec {
	mounts, _ := ctx.Value(sharedDirMountsKey{}).([]firecracker.SharedDirMountSpec)
	return mounts
}

func sharedDirGrantDigest(mounts []firecracker.SharedDirMountSpec) string {
	if len(mounts) == 0 {
		return ""
	}
	// The snapshot records compatibility, never capability or host paths.
	body, _ := json.Marshal(mounts)
	return digestBytes(body)
}

// SetSharedFSManager transfers ownership of m to the worker. Install before
// admitting VMs; passing nil revokes all grants and detaches the manager.
func (f *Firecracker) SetSharedFSManager(m *sharedfs.Manager) error {
	f.sharedFSMu.Lock()
	defer f.sharedFSMu.Unlock()
	if old := f.sharedFS.Swap(m); old != nil && old != m {
		return old.Close()
	}
	return nil
}

// ReloadSharedFS changes future grants without detaching existing listeners,
// even when the new policy disables exports entirely.
func (f *Firecracker) ReloadSharedFS(cfg sharedfs.Config) error {
	f.sharedFSMu.Lock()
	defer f.sharedFSMu.Unlock()
	if m := f.sharedFS.Load(); m != nil {
		return m.Reload(cfg)
	}
	if !cfg.Enabled {
		return cfg.Validate()
	}
	m, err := sharedfs.NewManager(cfg)
	if err != nil {
		return err
	}
	f.sharedFS.Store(m)
	return nil
}

// CloseSharedFS revokes all listeners and closes the pinned export roots.
func (f *Firecracker) CloseSharedFS() error { return f.SetSharedFSManager(nil) }

func (f *Firecracker) SharedFSUDSPath(sid string) (string, error) {
	return firecracker.HostSharedFSUDSPath(f.w.config.Home, f.resolveRunBinding(sid).nativeID)
}

func (f *Firecracker) validateSharedFS(specs []firecracker.SharedDirMountSpec) error {
	if len(specs) == 0 {
		return nil
	}
	if m := f.sharedFS.Load(); m != nil {
		return m.ValidateMounts(specs)
	}
	return sharedfs.ErrDisabled
}

// vmCtx must outlive provisioning; lifecycle teardown closes the listener.
func (f *Firecracker) startSharedFSForVM(vmCtx context.Context, id string, specs []firecracker.SharedDirMountSpec) error {
	if len(specs) == 0 {
		return nil
	}
	m := f.sharedFS.Load()
	if m == nil {
		return sharedfs.ErrDisabled
	}
	path, err := f.SharedFSUDSPath(id)
	if err != nil {
		return err
	}
	// The manager tracks grants by sandbox, independently of the jail socket.
	_, err = m.ServeSandbox(vmCtx, id, path, specs)
	return err
}

func (f *Firecracker) setSharedFSPaused(id string, paused bool) error {
	if m := f.sharedFS.Load(); m != nil {
		err := m.SetSandboxPaused(id, paused)
		if !paused || !errors.Is(err, net.ErrClosed) {
			return err
		}
	}
	if paused {
		return nil // A missing listener already grants no access.
	}
	return sharedfs.ErrDisabled
}

func (f *Firecracker) sharedFSActive(id string) bool {
	m := f.sharedFS.Load()
	return m != nil && m.SandboxActive(id)
}

func (f *Firecracker) proveSharedFS(id string, paused *suspensionWitness) error {
	n, err := f.readNetwork(id)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if paused != nil && (!slices.Equal(n.SharedDirs, paused.SharedDirs) ||
		len(n.SharedDirs) != 0 && n.Index != paused.SharedFSSlot) {
		return errors.New("Firecracker paused shared directory grants changed")
	}
	if len(n.SharedDirs) == 0 {
		return nil
	}
	// A paused listener must still own the jail's socket, but must not
	// admit streams. Never unpause it just to prove residency.
	m := f.sharedFS.Load()
	if m == nil || paused != nil && !m.SandboxPaused(id) || paused == nil && !m.SandboxActive(id) {
		return errors.New("Firecracker shared directory listener unavailable")
	}
	return nil
}

func (f *Firecracker) stopSharedFSForVM(id string) error {
	if m := f.sharedFS.Load(); m != nil {
		return m.StopSandbox(id)
	}
	return nil
}

func (w *Worker) bootstrapSharedFS(ctx context.Context, i core.Instance, mounts []firecracker.SharedDirMountSpec, reconnect bool) error {
	base, err := w.envdURL(i)
	if err != nil {
		return err
	}
	// SubPath selects the host pin; it is not part of the guest v1 schema.
	guestMounts := slices.Clone(mounts)
	for j := range guestMounts {
		guestMounts[j].SubPath = ""
	}
	body, err := json.Marshal(struct {
		Mounts    []firecracker.SharedDirMountSpec `json:"mounts"`
		Reconnect bool                             `json:"reconnect,omitempty"`
	}{guestMounts, reconnect})
	if err != nil {
		return err
	}
	client := *w.client
	client.CheckRedirect = stopEnvdRedirect
	return postHostUpdate(ctx, &client, base+"/bootstrap/sharedfs-v1", i.AccessToken, body, "guest shared directory bootstrap", http.StatusNoContent)
}

// SharedDirOverlaps reports whether path and an admitted mount cover one another.
func SharedDirOverlaps(mounts []firecracker.SharedDirMountSpec, path string) bool {
	for _, mount := range mounts {
		p := mount.GuestPath
		if p == path || strings.HasPrefix(p, path+"/") || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

func checkSharedDirOverlap(mounts []firecracker.SharedDirMountSpec, path string) error {
	if SharedDirOverlaps(mounts, path) {
		return errors.New("shared directory overlaps another guest mount")
	}
	return nil
}

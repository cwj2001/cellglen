package templatebuild

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	managerWorkspacesDir    = ".manager-workspaces"
	managerLegacyReconciled = ".legacy-reconciled"
	workspaceLockName       = ".lock"
)

func openWorkspaceLock(dir *os.File, create bool) (*os.File, error) {
	fd := int(dir.Fd())
	lock, err := openBundleRegularAt(fd, workspaceLockName)
	if create && errors.Is(err, os.ErrNotExist) {
		lock, err = createBundleFileAt(fd, workspaceLockName)
		if errors.Is(err, os.ErrExist) {
			lock, err = openBundleRegularAt(fd, workspaceLockName)
		}
	}
	return lock, err
}

func lockWorkspaceShared(ctx context.Context, lock *os.File) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := unix.Flock(int(lock.Fd()), unix.LOCK_SH|unix.LOCK_NB)
		if err != unix.EWOULDBLOCK && err != unix.EINTR {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// os.MkdirTemp used this decimal suffix for legacy jobs and still uses it for Manager.
func workspaceBuildID(name string) (string, bool) {
	last := strings.LastIndexByte(name, '-')
	if last < 1 {
		return "", false
	}
	id, suffix := name[:last], name[last+1:]
	_, err := strconv.ParseUint(suffix, 10, 32)
	return id, err == nil && (len(suffix) == 1 || suffix[0] != '0') && ValidBuildID(id)
}

func managerBuildID(id string) bool {
	id, ok := strings.CutPrefix(id, "build-")
	return ok && len(id) == 32 && strings.Trim(id, "0123456789abcdef") == ""
}

func workspaceDirOwned(dir *os.File, modeMask, wantMode uint32) (bool, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &st); err != nil {
		return false, err
	}
	return st.Uid == uint32(os.Geteuid()) && st.Mode&modeMask == wantMode, nil
}

func openManagerWorkspaces(work *os.File, create bool) (*os.File, error) {
	spaces, err := openBundleDirectoryAt(work, managerWorkspacesDir, create)
	if err != nil {
		return nil, err
	}
	owned, err := workspaceDirOwned(spaces, 0777, 0700)
	if err == nil && !owned {
		err = os.ErrPermission
	}
	if err != nil {
		spaces.Close()
		return nil, err
	}
	return spaces, nil
}

func (m *Manager) openWorkspaces() (*os.File, error) {
	work, err := openBundleDirectory(m.cfg.WorkDir, false, nil)
	if err != nil {
		return nil, fmt.Errorf("open template build work directory: %w", err)
	}
	defer work.Close()
	spaces, err := openManagerWorkspaces(work, false)
	if err != nil {
		return nil, fmt.Errorf("open manager workspace directory: %w", err)
	}
	return spaces, nil
}

// Older builders and managers used the same top-level staging layout. A
// matching layout is not on its own evidence that either role owned the job.
func legacyWorkspaceLayout(parent *os.File, name string) (recognized, empty bool, err error) {
	dir, err := openBundleDirectoryAt(parent, name, false)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOTDIR) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	defer dir.Close()
	if owned, err := workspaceDirOwned(dir, 0777, 0700); err != nil || !owned {
		return false, false, err
	}
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return false, false, err
	}
	for _, entry := range entries {
		base := entry.Name()
		if base == "template" && entry.IsDir() || base == bundleObjectName && entry.Type().IsRegular() {
			continue
		}
		if entry.IsDir() && strings.HasPrefix(base, "template-disk-") {
			if id, valid := workspaceBuildID(base); valid && id == "template-disk" {
				continue
			}
		}
		return false, false, nil
	}
	return true, len(entries) == 0, nil
}

func managerLegacyMarkerExists(spaces *os.File) (bool, error) {
	marker, err := openBundleRegularAt(int(spaces.Fd()), managerLegacyReconciled)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, marker.Close()
}

func managerReconciledLegacyWorkDir(work *os.File) (bool, error) {
	spaces, err := openManagerWorkspaces(work, false)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer spaces.Close()
	return managerLegacyMarkerExists(spaces)
}

type managerWorkspace struct {
	id, path string
	legacy   bool
}

func scanManagerWorkspaces(dir *os.File, legacy bool, candidates []managerWorkspace) ([]managerWorkspace, error) {
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	parent := bundleFDPath(dir.Fd())
	for _, entry := range entries {
		id, valid := workspaceBuildID(entry.Name())
		if !valid || !managerBuildID(id) || !entry.IsDir() {
			continue
		}
		var owned bool
		if legacy {
			owned, _, err = legacyWorkspaceLayout(dir, entry.Name())
		} else {
			var child *os.File
			child, err = openBundleDirectoryAt(dir, entry.Name(), false)
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOTDIR) {
				continue
			}
			if err == nil {
				owned, err = workspaceDirOwned(child, 0777, 0700)
				child.Close()
			}
		}
		if err != nil {
			return nil, err
		}
		if owned {
			candidates = append(candidates, managerWorkspace{id: id, path: filepath.Join(parent, entry.Name()), legacy: legacy})
		}
	}
	return candidates, nil
}

func (m *Manager) recoverWorkspaces(ctx context.Context) error {
	work, err := openBundleDirectory(m.cfg.WorkDir, true, nil)
	if err != nil {
		return err
	}
	defer work.Close()
	spaces, err := openManagerWorkspaces(work, true)
	if err != nil {
		return err
	}
	defer spaces.Close()
	lock, err := openWorkspaceLock(spaces, true)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); errors.Is(err, unix.EWOULDBLOCK) {
		return nil // Live builds (or another startup) own the namespace.
	} else if err != nil {
		return err
	}

	if err := m.recoverBasePins(ctx, ""); err != nil {
		return fmt.Errorf("recover Firecracker base pins: %w", err)
	}
	candidates, err := scanManagerWorkspaces(spaces, false, nil)
	if err != nil {
		return err
	}
	// A configured root may also contain daemon jobs or unrelated data.
	// Only an owner-controlled root is eligible for legacy cleanup.
	owned, err := workspaceDirOwned(work, 0022, 0)
	if err != nil {
		return err
	}
	var reconcileLegacy bool
	if owned {
		reconciled, err := managerLegacyMarkerExists(spaces)
		if err != nil {
			return err
		}
		reconcileLegacy = !reconciled
		if reconcileLegacy {
			candidates, err = scanManagerWorkspaces(work, true, candidates)
			if err != nil {
				return err
			}
		}
	}

	var removedLegacy bool
	if len(candidates) != 0 {
		records, err := m.metadata.ListManagedTemplates(ctx)
		if err != nil {
			return fmt.Errorf("check workspace build metadata: %w", err)
		}
		active := make(map[string]bool, len(records))
		for _, rec := range records {
			active[rec.BuildID] = active[rec.BuildID] || rec.Status == StatusBuilding || rec.Status == StatusDeleting
		}
		for _, candidate := range candidates {
			busy, known := active[candidate.id]
			if busy || candidate.legacy && !known {
				continue
			}
			if err := os.RemoveAll(candidate.path); err != nil {
				return err
			}
			removedLegacy = removedLegacy || candidate.legacy
		}
	}
	if reconcileLegacy {
		if removedLegacy {
			if err := work.Sync(); err != nil {
				return err
			}
		}
		marker, err := createBundleFileAt(int(spaces.Fd()), managerLegacyReconciled)
		if err != nil {
			return err
		}
		if err := marker.Close(); err != nil {
			return err
		}
		return spaces.Sync()
	}
	return nil
}

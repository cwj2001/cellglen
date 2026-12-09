package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// cachedHandlePath returns the canonical private handle cache path for sid
// without creating any directories.
func cachedHandlePath(sid string) (string, error) {
	if !identifier(sid) {
		return "", hintErr("invalid sandbox identifier")
	}
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		h, e := os.UserHomeDir()
		if e != nil {
			return "", hintErr("cannot determine home directory for sandbox handle cache")
		}
		base = filepath.Join(h, ".local", "state")
	}
	p := filepath.Join(base, "cellglen", "handles", sid+".json")
	if !isCanonicalAbs(p) {
		return "", hintErr("sandbox handle cache path must be absolute")
	}
	return p, nil
}

// verifyPrivateDirAncestors validates that dir is a caller-owned 0700 directory
// and no ancestor is a symlink or group/world writable (unless sticky).
func verifyPrivateDirAncestors(dir string) error {
	if !isCanonicalAbs(dir) {
		return hintErr("private directory path must be absolute and canonical")
	}
	for cur := dir; ; cur = filepath.Dir(cur) {
		st, e := os.Lstat(cur)
		if e != nil {
			if errors.Is(e, os.ErrNotExist) {
				return hintErr("directory not found: " + cur)
			}
			return hintErr("cannot inspect directory: " + cur)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return hintErr("refusing symlink directory: " + cur)
		}
		if !st.IsDir() {
			return hintErr("not a directory: " + cur)
		}
		s, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			return hintErr("cannot verify ownership of directory: " + cur)
		}
		if s.Uid != 0 && s.Uid != uint32(os.Geteuid()) {
			return hintErr("directory must be owned by current user or root: " + cur)
		}
		if cur == dir {
			if s.Uid != uint32(os.Geteuid()) {
				return hintErr("private directory must be owned by current user: " + cur)
			}
			if st.Mode().Perm() != 0700 {
				return hintErr(fmt.Sprintf("private directory %s has mode %04o; must be 0700 (fix: chmod 0700 %s)", cur, st.Mode().Perm(), cur))
			}
		}
		if st.Mode().Perm()&0022 != 0 && st.Mode()&os.ModeSticky == 0 {
			return hintErr(fmt.Sprintf("directory %s is group/world writable (fix: chmod go-w %s)", cur, cur))
		}
		if cur == "/" {
			break
		}
	}
	return nil
}

// saveCachedHandle atomically writes/updates the private 0600 cached handle at
// $XDG_STATE_HOME/cellglen/handles/<sid>.json inside a verified 0700 directory.
func saveCachedHandle(p profile, sid, token string) (string, error) {
	if !identifier(sid) || token == "" {
		return "", errInput
	}
	dest, err := statePath("handles", sid+".json")
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(dest)
	if err := verifyPrivateDirAncestors(dir); err != nil {
		return "", err
	}
	if st, err := os.Lstat(dest); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return "", hintErr("refusing to overwrite symlink or non-regular cached handle: " + dest)
		}
		s, ok := st.Sys().(*syscall.Stat_t)
		if !ok || s.Uid != uint32(os.Geteuid()) || s.Nlink != 1 {
			return "", hintErr("refusing to overwrite foreign or hardlinked cached handle: " + dest)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	tmpID, err := randomID()
	if err != nil {
		return "", err
	}
	tmpPath := filepath.Join(dir, "."+sid+"-"+tmpID+".tmp")
	f, err := newPrivate(tmpPath)
	if err != nil {
		return "", err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := json.NewEncoder(f).Encode(handle{
		Version:          1,
		ClusterID:        p.ClusterID,
		ManagementOrigin: p.ManagementOrigin,
		DataOrigin:       p.DataOrigin,
		SandboxID:        sid,
		Token:            token,
	}); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return "", err
	}
	cleanup = false
	if parent, err := os.Open(dir); err == nil {
		_ = parent.Sync()
		_ = parent.Close()
	}
	return dest, nil
}

// removeCachedHandle cleanly removes $XDG_STATE_HOME/cellglen/handles/<sid>.json
// after confirmed sandbox deletion. Never follows symlinks or fails deletion.
func removeCachedHandle(sid string) {
	dest, err := cachedHandlePath(sid)
	if err != nil {
		return
	}
	if verifyPrivateDirAncestors(filepath.Dir(dest)) != nil {
		return
	}
	st, err := os.Lstat(dest)
	if err != nil || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok || s.Uid != uint32(os.Geteuid()) {
		return
	}
	_ = os.Remove(dest)
}

// resolveDataHandlePath uses explicit --handle when provided, or falls back to
// the private cached handle $XDG_STATE_HOME/cellglen/handles/<sid>.json.
func resolveDataHandlePath(explicit, sid string) (path string, fromCache bool, err error) {
	if explicit != "" {
		return explicit, false, nil
	}
	cached, err := cachedHandlePath(sid)
	if err != nil {
		return "", true, err
	}
	return cached, true, nil
}

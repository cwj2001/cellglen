// Package helperpolicy owns the fixed root policy lock and drained atomic updates.
package helperpolicy

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

const inputLimit = 512 << 10

func open(path string, flags int, mode uint32) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("canonical absolute policy authority required")
	}
	root, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	fd, err := unix.Openat2(int(root.Fd()), strings.TrimPrefix(path, "/"), &unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC | unix.O_NOFOLLOW), Mode: uint64(mode), Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func protected(file *os.File, directory bool) (uint32, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &st); err != nil {
		return 0, err
	}
	kind := uint32(unix.S_IFREG)
	if directory {
		kind = unix.S_IFDIR
	}
	if st.Uid != 0 || st.Mode&unix.S_IFMT != kind || st.Mode&0022 != 0 {
		return 0, errors.New("policy authority must be root-owned and not writable by others")
	}
	return st.Mode, nil
}

// Lock excludes policy publication from helper operations. It never waits.
func Lock(path string, exclusive bool) (*os.File, error) {
	file, err := open(path+".lock", unix.O_CREAT|unix.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	mode, err := protected(file, false)
	if err == nil && mode&07777 != 0600 {
		err = file.Chmod(0600)
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	operation := unix.LOCK_SH
	if exclusive {
		operation = unix.LOCK_EX
	}
	if err = unix.Flock(int(file.Fd()), operation|unix.LOCK_NB); err != nil {
		file.Close()
		return nil, errors.New("root policy authority busy")
	}
	return file, nil
}

func bounded(input io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(input, inputLimit+1))
	if err != nil || len(data) > inputLimit {
		return nil, errors.New("root policy input exceeds bound")
	}
	return data, nil
}

// Replace publishes validated policy from a root-only administrator entrypoint.
// Initial additionally permits an absent/legacy policy, never retained slot records.
// Both old and proposed state directories must be drained under the fixed lock.
func Replace(path string, input io.Reader, initial bool) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return errors.New("real UID and effective UID 0 required")
	}
	data, err := bounded(input)
	if err != nil {
		return err
	}
	proposed, err := firecracker.DecodeJailConfig(data)
	if err != nil {
		return err
	}
	lock, err := Lock(path, true)
	if err != nil {
		return err
	}
	defer lock.Close()
	directory := filepath.Dir(path)
	pinned, err := open(directory, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer pinned.Close()
	if _, err := protected(pinned, true); err != nil {
		return err
	}
	previous, err := readPolicy(path)
	origin := previous
	if err != nil {
		if !initial || !errors.Is(err, os.ErrNotExist) {
			return err
		}
		// A missing current file is not proof that this was never installed.
		// Preserve the predecessor as custody evidence, without overwriting it.
		origin, err = readPolicy(path + ".previous")
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	oldState := ""
	if origin != nil {
		if initial {
			var legacy struct {
				StateDir string `json:"stateDir"`
			}
			if json.Unmarshal(origin, &legacy) != nil || !filepath.IsAbs(legacy.StateDir) || filepath.Clean(legacy.StateDir) != legacy.StateDir {
				return errors.New("previous state authority cannot be established")
			}
			oldState = legacy.StateDir
		} else {
			old, err := firecracker.DecodeJailConfig(origin)
			if err != nil {
				return errors.New("current policy invalid; drained bootstrap requires --initial")
			}
			oldState = old.StateDir
		}
	}
	if oldState != "" {
		if err := drained(oldState); err != nil {
			return err
		}
	}
	if proposed.StateDir != oldState {
		if err := drained(proposed.StateDir); err != nil {
			return err
		}
	}
	return publish(pinned, path, previous, data)
}

func readPolicy(path string) ([]byte, error) {
	file, err := open(path, unix.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if _, err := protected(file, false); err != nil {
		return nil, err
	}
	return bounded(file)
}

func drained(stateDir string) error {
	directory, err := open(stateDir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer directory.Close()
	if _, err := protected(directory, true); err != nil {
		return err
	}
	slots, err := open(filepath.Join(stateDir, "slots"), unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer slots.Close()
	if _, err := protected(slots, true); err != nil {
		return err
	}
	return recordsAbsent(slots)
}

func recordsAbsent(slots *os.File) error {
	entries, err := slots.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".lock") {
			return errors.New("policy replacement requires no helper slot records")
		}
	}
	return nil
}

func publish(pinned *os.File, path string, previous, data []byte) error {
	directory := filepath.Dir(path)
	write := func(target string, body []byte) error {
		file, err := os.CreateTemp(directory, ".cellglen-policy-")
		if err != nil {
			return err
		}
		name := file.Name()
		defer os.Remove(name)
		if err = file.Chmod(0644); err == nil {
			_, err = file.Write(body)
		}
		if err == nil {
			err = file.Sync()
		}
		err = errors.Join(err, file.Close())
		if err != nil {
			return err
		}
		if err := unix.Renameat(int(pinned.Fd()), filepath.Base(name), int(pinned.Fd()), filepath.Base(target)); err != nil {
			return err
		}
		return pinned.Sync()
	}
	if previous != nil {
		if err := write(path+".previous", previous); err != nil {
			return err
		}
	}
	return write(path, data)
}

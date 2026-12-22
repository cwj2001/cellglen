// Package helperpolicy owns the fixed root policy lock and atomic updates.
package helperpolicy

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/cwj2001/cellglen/internal/egress"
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
// Bootstrap, structural changes and narrower ceilings require drained state
// under the fixed lock; live updates retain the existing slot custody.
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
	hosts, err := HostInventory(proposed)
	if err != nil {
		return err
	}
	topology, err := proposed.NetworkTopology(1, hosts)
	if err != nil {
		return err
	}
	if err := egress.ValidateTopologyCeiling(proposed.Egress, topology); err != nil {
		return err
	}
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
	var old firecracker.JailConfig
	var oldState string
	needsDrain := initial
	switch {
	case !initial:
		old, err = firecracker.DecodeJailConfig(origin)
		if err != nil {
			return errors.New("current policy invalid; drained bootstrap requires --initial")
		}
		oldState = old.StateDir
		needsDrain = requiresDrain(old, proposed)
	case origin != nil:
		var legacy struct {
			StateDir string `json:"stateDir"`
		}
		if json.Unmarshal(origin, &legacy) != nil || legacy.StateDir == "/" || !filepath.IsAbs(legacy.StateDir) || filepath.Clean(legacy.StateDir) != legacy.StateDir {
			return errors.New("previous state authority cannot be established")
		}
		oldState = legacy.StateDir
	}
	if needsDrain {
		if oldState != "" && oldState != proposed.StateDir {
			if err := drained(oldState); err != nil {
				return err
			}
		}
		err = drained(proposed.StateDir)
	} else {
		// Live publication still requires protected state authority, but
		// leaves the records and locks that establish slot custody alone.
		var slots *os.File
		slots, err = openStateSlots(proposed.StateDir)
		if slots != nil {
			slots.Close()
		}
	}
	if err != nil {
		return err
	}
	return publishPolicy(pinned, path, previous, data, old, proposed)
}

// HostInventory supplies the local projection for publication and transition
// checks. It is never installation authority: both custody digests must match
// the privileged helper, which observes its own locked inventory at net-up.
func HostInventory(c firecracker.JailConfig) ([]netip.Addr, error) {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	hosts := make([]netip.Addr, 0, min(len(addresses), egress.MaxRules))
	slots := netip.MustParsePrefix("10.200.0.0/16")
	for _, address := range addresses {
		ip, ok := address.(*net.IPNet)
		if !ok {
			return nil, errors.New("invalid host interface address")
		}
		a, ok := netip.AddrFromSlice(ip.IP)
		if !ok {
			return nil, errors.New("invalid host IP")
		}
		a = a.Unmap()
		// These slot addresses already have node-wide guards. Don't charge
		// every active guest against the host inventory budget.
		if slots.Contains(a) || a.IsLinkLocalUnicast() || c.NetworkIPv6 != nil && c.NetworkIPv6.UplinkPrefix.Contains(a) {
			continue
		}
		hosts = append(hosts, a)
	}
	if len(hosts) > egress.MaxRules {
		return nil, errors.New("host address inventory outside bounds")
	}
	return hosts, nil
}

func requiresDrain(old, proposed firecracker.JailConfig) bool {
	return !SameAuthority(old, proposed) || proposed.Slots < old.Slots ||
		proposed.MaxCaptureMiB < old.MaxCaptureMiB || !ceilingCovers(proposed.Egress, old.Egress)
}

// SameAuthority excludes every change that would reinterpret an existing slot.
func SameAuthority(old, proposed firecracker.JailConfig) bool {
	sameIPv6 := old.NetworkIPv6 == proposed.NetworkIPv6 ||
		old.NetworkIPv6 != nil && proposed.NetworkIPv6 != nil && *old.NetworkIPv6 == *proposed.NetworkIPv6
	return old.UIDBase == proposed.UIDBase && old.NodeUID == proposed.NodeUID &&
		old.Home == proposed.Home && old.Firecracker == proposed.Firecracker &&
		old.Kernel == proposed.Kernel && old.CgroupRoot == proposed.CgroupRoot &&
		old.StateDir == proposed.StateDir && sameIPv6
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

// openStateSlots pins the protected slot directory, if it exists.
func openStateSlots(stateDir string) (*os.File, error) {
	directory, err := open(stateDir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	if _, err := protected(directory, true); err != nil {
		return nil, err
	}
	fd, err := unix.Openat(int(directory.Fd()), "slots", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	slots := os.NewFile(uintptr(fd), filepath.Join(stateDir, "slots"))
	if _, err := protected(slots, true); err != nil {
		slots.Close()
		return nil, err
	}
	return slots, nil
}

func drained(stateDir string) error {
	slots, err := openStateSlots(stateDir)
	if err != nil || slots == nil {
		return err
	}
	defer slots.Close()
	return recordsAbsent(slots)
}

func recordsAbsent(slots *os.File) error {
	for {
		entries, err := slots.ReadDir(64)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".lock") {
				return errors.New("policy replacement requires no helper slot records")
			}
			// Lock files persist after their last user. Only an unlocked file
			// is drain evidence; the exclusive policy lock prevents new users.
			fd, err := unix.Openat(int(slots.Fd()), entry.Name(), unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
			if err != nil {
				return err
			}
			err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
			closeErr := unix.Close(fd)
			if errors.Is(err, unix.EWOULDBLOCK) {
				return errors.New("policy replacement requires no active helper slot locks")
			}
			if err := errors.Join(err, closeErr); err != nil {
				return err
			}
		}
	}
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

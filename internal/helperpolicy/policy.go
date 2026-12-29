// Package helperpolicy owns the fixed root policy lock and atomic updates.
package helperpolicy

import (
	"encoding/json"
	"errors"
	"fmt"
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

// Transition describes how a policy candidate can be published.
type Transition string

const (
	Live          Transition = "live"
	DrainRequired Transition = "drain-required"
	Rejected      Transition = "rejected"
)

var (
	errSlotRecords = errors.New("policy replacement requires no helper slot records")
	errSlotLocks   = errors.New("policy replacement requires no active helper slot locks")
)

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

// Preserve the fixed helper diagnostic while allowing callers to distinguish
// contention from other flock failures without parsing OS error strings.
type policyLockError struct{ cause error }

func (e policyLockError) Error() string { return "root policy authority busy" }
func (e policyLockError) Unwrap() error { return e.cause }

// Lock excludes policy publication from helper operations. It never waits.
func Lock(path string, exclusive bool) (*os.File, error) {
	return lockPolicy(path, exclusive, false)
}

func lockPolicy(path string, exclusive, inspect bool) (*os.File, error) {
	flags, createMode := unix.O_CREAT|unix.O_RDWR, uint32(0600)
	if inspect {
		flags, createMode = unix.O_RDONLY|unix.O_NONBLOCK, 0
	}
	file, err := open(path+".lock", flags, createMode)
	if err != nil {
		return nil, err
	}
	mode, err := protected(file, false)
	if err == nil && !inspect && mode&07777 != 0600 {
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
		return nil, policyLockError{err}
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
	update, err := BeginUpdate(path)
	if err != nil {
		return err
	}
	defer update.Close()
	publish, err := update.Prepare(input, initial)
	if err != nil {
		return err
	}
	return publish()
}

// Update pins the policy directory and excludes helper operations, including
// boot-prepare, until all dependent host settings have been published.
type Update struct {
	path      string
	lock, dir *os.File
}

func BeginUpdate(path string) (*Update, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return nil, errors.New("real UID and effective UID 0 required")
	}
	lock, err := Lock(path, true)
	if err != nil {
		return nil, err
	}
	dir, err := openPolicyDirectory(path)
	if err != nil {
		lock.Close()
		return nil, err
	}
	return &Update{path: path, lock: lock, dir: dir}, nil
}

func (u *Update) Close() error {
	return errors.Join(u.dir.Close(), u.lock.Close())
}

// Prepare checks custody before the caller makes live changes. The returned
// publication must run at most once and before closing the update.
func (u *Update) Prepare(input io.Reader, initial bool) (func() error, error) {
	data, err := bounded(input)
	if err != nil {
		return nil, err
	}
	proposed, err := firecracker.DecodeJailConfig(data)
	if err != nil {
		return nil, err
	}
	check, err := assessReplacement(u.path, proposed, initial, unix.O_RDWR)
	if err != nil {
		if check.drain != "" {
			return nil, fmt.Errorf("%s; drain the node before retrying: %w", check.drain, err)
		}
		return nil, err
	}
	return func() error {
		return publishPolicy(u.dir, u.path, check.previous, data, check.old, proposed)
	}, nil
}

// Plan checks a decoded candidate against the same custody and transition
// rules as Replace. It shares the policy lock with helper operations without
// creating or tightening it, and makes no policy or host networking changes.
// Drain status is a snapshot; Replace rechecks it under an exclusive lock.
// Live changes to vmmOOMScoreAdj, networkRateLimit, driveRateLimit and
// networkConnLimit are prospective: publication does not rewrite running
// VMMs or installed filters. Drain first for immediate fleet-wide enforcement.
func Plan(path string, proposed firecracker.JailConfig, initial bool) (Transition, string, error) {
	pinned, err := openPolicyDirectory(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return Rejected, "", fmt.Errorf("inspect policy directory: %w", err)
	}
	if pinned != nil {
		defer pinned.Close()
	}
	lock, err := lockPolicy(path, false, true)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return Rejected, "", fmt.Errorf("inspect policy lock: %w", err)
	}
	if lock != nil {
		defer lock.Close()
	}
	check, err := assessReplacement(path, proposed, initial, unix.O_RDONLY)
	if err != nil {
		if errors.Is(err, errSlotRecords) || errors.Is(err, errSlotLocks) {
			return DrainRequired, check.drain, err
		}
		return Rejected, "", err
	}
	if needsLegacyAudit(path, check.old, proposed) {
		dir, err := openLegacyAuditToPin(check.old.StateDir)
		if err != nil {
			return Rejected, "", fmt.Errorf("inspect legacy slot audit profile: %w", err)
		}
		if dir != nil {
			dir.Close()
		}
	}
	if lock == nil {
		// A fresh host has no lock to take. Reject a snapshot that may have
		// raced creation of the persistent lock rather than creating it here.
		f, err := open(path+".lock", unix.O_PATH, 0)
		if f != nil {
			f.Close()
			return Rejected, "", errors.New("policy lock appeared during inspection; retry the dry-run")
		}
		if !errors.Is(err, os.ErrNotExist) {
			return Rejected, "", fmt.Errorf("recheck policy lock: %w", err)
		}
	}
	if check.drain != "" {
		return DrainRequired, check.drain, nil
	}
	return Live, "preserves helper slot authority and existing egress grants; changes are prospective: vmmOOMScoreAdj and device limits apply on launch or restore, drive limits also on live switches, and networkConnLimit on net-up or full net-update; drain first for immediate enforcement", nil
}

func openPolicyDirectory(path string) (*os.File, error) {
	dir, err := open(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	if _, err := protected(dir, true); err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

type replacementCheck struct {
	previous []byte
	old      firecracker.JailConfig
	drain    string
}

func assessReplacement(path string, proposed firecracker.JailConfig, initial bool, slotLockAccess int) (replacementCheck, error) {
	var check replacementCheck
	hosts, err := HostInventory(proposed)
	if err != nil {
		return check, err
	}
	topology, err := proposed.NetworkTopology(1, hosts)
	if err != nil {
		return check, err
	}
	if err := egress.ValidateTopologyCeiling(proposed.Egress, topology); err != nil {
		return check, err
	}
	check.previous, err = readPolicy(path)
	origin := check.previous
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return check, fmt.Errorf("read current policy: %w", err)
		}
		if !initial {
			return check, errors.New("current policy missing; drained bootstrap requires --initial")
		}
		// A missing current file is not proof that this was never installed.
		// Preserve the predecessor as custody evidence, without overwriting it.
		origin, err = readPolicy(path + ".previous")
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return check, fmt.Errorf("read previous policy: %w", err)
		}
	}
	var oldState string
	if initial {
		check.drain = "--initial requires drained helper state"
		if origin != nil {
			var legacy struct {
				StateDir string `json:"stateDir"`
			}
			if json.Unmarshal(origin, &legacy) != nil || legacy.StateDir == "/" || !filepath.IsAbs(legacy.StateDir) || filepath.Clean(legacy.StateDir) != legacy.StateDir {
				return check, errors.New("previous state authority cannot be established")
			}
			oldState = legacy.StateDir
		}
	} else {
		check.old, err = firecracker.DecodeJailConfig(origin)
		if err != nil {
			return check, errors.New("current policy invalid; drained bootstrap requires --initial")
		}
		oldState = check.old.StateDir
		check.drain = drainReason(check.old, proposed)
	}
	if check.drain != "" {
		if oldState != "" && oldState != proposed.StateDir {
			if err := drained(oldState, slotLockAccess); err != nil {
				return check, fmt.Errorf("previous helper state: %w", err)
			}
		}
		if err := drained(proposed.StateDir, slotLockAccess); err != nil {
			return check, fmt.Errorf("proposed helper state: %w", err)
		}
	} else {
		// Live publication still requires protected state authority, but
		// leaves the records and locks that establish slot custody alone.
		slots, err := openStateSlots(proposed.StateDir)
		if err != nil {
			return check, fmt.Errorf("proposed helper state: %w", err)
		}
		if slots != nil {
			slots.Close()
		}
	}
	return check, nil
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
	return drainReason(old, proposed) != ""
}

func drainReason(old, proposed firecracker.JailConfig) string {
	// VMMOOMScoreAdj is prospective: the jailer sets it at each launch.
	// Changing it neither mutates a running VMM nor reinterprets slot custody.
	ceiling := proposed.Egress
	if proposed.AllowCredentialBroker != nil {
		ceiling.AllowCredentialBroker = proposed.AllowCredentialBroker
	}
	switch {
	case !SameAuthority(old, proposed):
		return "helper slot authority changes"
	case proposed.Slots < old.Slots:
		return "helper slot limit decreases"
	case proposed.MaxCaptureMiB < old.MaxCaptureMiB:
		return "helper capture limit decreases"
	case proposed.AllowCredentialBroker != nil && !*proposed.AllowCredentialBroker &&
		(old.AllowCredentialBroker == nil || *old.AllowCredentialBroker):
		return "helper dynamic credential broker disabled"
	case len(proposed.CredentialBrokerPorts) > 0 &&
		(len(old.CredentialBrokerPorts) == 0 || !includes(proposed.CredentialBrokerPorts, old.CredentialBrokerPorts)):
		return "helper credential broker port bounds narrow"
	case !ceilingCovers(ceiling, old.Egress):
		return "helper egress ceiling narrows"
	default:
		return ""
	}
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
	file, err := open(path, unix.O_RDONLY|unix.O_NONBLOCK, 0)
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

func drained(stateDir string, slotLockAccess int) error {
	slots, err := openStateSlots(stateDir)
	if err != nil || slots == nil {
		return err
	}
	defer slots.Close()
	return recordsAbsent(slots, slotLockAccess)
}

func recordsAbsent(slots *os.File, slotLockAccess int) error {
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
				return errSlotRecords
			}
			// Lock files persist after their last user. Linux flock can probe
			// for other holders even on Plan's read-only descriptor.
			fd, err := unix.Openat(int(slots.Fd()), entry.Name(), slotLockAccess|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
			if err != nil {
				return err
			}
			err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
			closeErr := unix.Close(fd)
			if errors.Is(err, unix.EWOULDBLOCK) {
				return errSlotLocks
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

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unsafe"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

var jailConfigPath = firecracker.JailConfigPath                 // overridden only by tests/linker in a test binary
var protectedHardlinksPath = "/proc/sys/fs/protected_hardlinks" // overridden only by tests
var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

// authority pins every trusted directory once. No caller path is ever resolved
// with root authority; all descendant lookups reject symlinks at every step.
type authority struct {
	config                                          firecracker.JailConfig
	home, state, slots, vms, cgroup, binary, kernel *os.File
	gid                                             int
	bootID                                          string
}

var current *authority

func beneath(dir *os.File, name string, flags int, mode uint32) (*os.File, error) {
	fd, err := unix.Openat2(int(dir.Fd()), name, &unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC | unix.O_NOFOLLOW), Mode: uint64(mode), Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}
func absolute(path string, flags int) (*os.File, error) {
	root, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return beneath(root, strings.TrimPrefix(path, "/"), flags, 0)
}
func statFile(f *os.File) (unix.Stat_t, error) {
	var st unix.Stat_t
	err := unix.Fstat(int(f.Fd()), &st)
	return st, err
}

// setOwnerMode never resolves a path again after validation.
func setOwnerMode(f *os.File, uid, gid int, mode os.FileMode) error {
	if err := f.Chown(uid, gid); err != nil {
		return err
	}
	return f.Chmod(mode)
}
func rootFile(f *os.File, directory bool) error {
	st, err := statFile(f)
	if err != nil {
		return err
	}
	kind := uint32(unix.S_IFREG)
	if directory {
		kind = unix.S_IFDIR
	}
	if st.Uid != 0 || st.Mode&unix.S_IFMT != kind || st.Mode&0022 != 0 {
		return errors.New("authority must be root-owned and not writable by others")
	}
	return nil
}
func nodeIDs(c firecracker.JailConfig) (int, int, error) {
	uid, e := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, g := strconv.Atoi(os.Getenv("SUDO_GID"))
	if e != nil || g != nil || uid != c.NodeUID || gid <= 0 {
		return 0, 0, errors.New("invoking SUDO_UID must equal configured nodeUID")
	}
	return uid, gid, nil
}

func validateStateMount(flags int64) error {
	const required = unix.ST_NOSUID | unix.ST_NOEXEC
	if flags&required != required {
		return errors.New("stateDir must be on a nosuid,noexec mount")
	}
	return nil
}

func requireProtectedHardlinks() error {
	value, err := os.ReadFile(protectedHardlinksPath)
	if err != nil {
		return fmt.Errorf("read fs.protected_hardlinks: %w", err)
	}
	if strings.TrimSpace(string(value)) != "1" {
		return errors.New("fs.protected_hardlinks must equal 1")
	}
	return nil
}
func openAuthority() (_ *authority, err error) {
	c, err := firecracker.LoadJailConfig(jailConfigPath)
	if err != nil {
		return nil, err
	}
	_, gid, err := nodeIDs(c)
	if err != nil {
		return nil, err
	}
	boot, err := hostBootID()
	if err != nil {
		return nil, err
	}
	if err = requireProtectedHardlinks(); err != nil {
		return nil, err
	}
	h := &authority{config: c, gid: gid, bootID: boot}
	defer func() {
		if err != nil {
			h.close()
		}
	}()
	if h.state, err = absolute(c.StateDir, unix.O_RDONLY|unix.O_DIRECTORY); err != nil {
		return nil, err
	}
	if err = rootFile(h.state, true); err != nil {
		return nil, err
	}
	var stateFS unix.Statfs_t
	if err = unix.Fstatfs(int(h.state.Fd()), &stateFS); err != nil {
		return nil, err
	}
	if err = validateStateMount(stateFS.Flags); err != nil {
		return nil, err
	}
	st, err := statFile(h.state)
	if err != nil {
		return nil, err
	}
	if st.Mode&0077&^0011 != 0 {
		return nil, errors.New("stateDir must be mode 0711 or stricter")
	}
	if h.home, err = absolute(c.Home, unix.O_RDONLY|unix.O_DIRECTORY); err != nil {
		return nil, err
	}
	st, err = statFile(h.home)
	if err != nil {
		return nil, err
	}
	if int(st.Uid) != c.NodeUID {
		return nil, errors.New("home must be node-owned")
	}
	if h.binary, err = absolute(c.Firecracker, unix.O_RDONLY); err != nil {
		return nil, err
	}
	if err = rootFile(h.binary, false); err != nil {
		return nil, err
	}
	if h.kernel, err = absolute(c.Kernel, unix.O_RDONLY); err != nil {
		return nil, err
	}
	if err = rootFile(h.kernel, false); err != nil {
		return nil, err
	}
	if h.cgroup, err = absolute(c.CgroupRoot, unix.O_RDONLY|unix.O_DIRECTORY); err != nil {
		return nil, err
	}
	for _, d := range []struct {
		name   string
		mode   uint32
		target **os.File
	}{{"slots", 0700, &h.slots}, {"vms", 0711, &h.vms}} {
		if e := unix.Mkdirat(int(h.state.Fd()), d.name, d.mode); e != nil && !errors.Is(e, unix.EEXIST) {
			return nil, e
		}
		if *d.target, err = beneath(h.state, d.name, unix.O_RDONLY|unix.O_DIRECTORY, 0); err != nil {
			return nil, err
		}
		if err = rootFile(*d.target, true); err != nil {
			return nil, err
		}
		st, e := statFile(*d.target)
		if e != nil {
			return nil, e
		}
		if st.Mode&0777&^d.mode != 0 {
			return nil, errors.New("helper state directory permissions are too broad")
		}
	}
	return h, nil
}
func (h *authority) close() {
	for _, f := range []*os.File{h.home, h.state, h.slots, h.vms, h.cgroup, h.binary, h.kernel} {
		if f != nil {
			f.Close()
		}
	}
}

type state struct {
	ID                    string                         `json:"id"`
	Index                 int                            `json:"slot"`
	Proxy                 firecracker.RunIdentity        `json:"proxy"`
	VMM                   firecracker.RunIdentity        `json:"vmm"`
	Policy                *egress.Captured               `json:"policy,omitempty"`
	Restore               bool                           `json:"restore,omitempty"`
	Receipt               firecracker.NetworkReceipt     `json:"receipt"`
	HostStoragePorts      []uint16                       `json:"hostStoragePorts,omitempty"`
	CredentialBrokerPorts []uint16                       `json:"credentialBrokerPorts,omitempty"`
	PublishedTCP          []uint16                       `json:"publishedTCP,omitempty"`
	Audit                 firecracker.RunIdentity        `json:"audit"`
	SpawnConfiguration    firecracker.SpawnConfiguration `json:"spawnConfiguration"`
	SnapshotID            string                         `json:"snapshotID,omitempty"`
	ExecutionStarted      bool                           `json:"executionStarted,omitempty"`
	DomainLeases          *domainLeaseJournal            `json:"domainLeases,omitempty"`
}

func stateName(n int) string { return strconv.Itoa(n) + ".json" }
func load(n int) (state, error) {
	var s state
	f, err := beneath(current.slots, stateName(n), unix.O_RDONLY, 0)
	if err != nil {
		return s, err
	}
	defer f.Close()
	if err = rootFile(f, false); err != nil {
		return s, err
	}
	err = json.NewDecoder(f).Decode(&s)
	if err == nil && (!identifier.MatchString(s.ID) || s.Index != n) {
		err = errors.New("invalid slot record")
	}
	if err == nil {
		err = receiptBootMatches(s, current.bootID)
	}
	return s, err
}
func save(s state) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	name := stateName(s.Index) + ".tmp"
	// slots is root-only and the slot lock excludes a second writer.
	if err = unix.Unlinkat(int(current.slots.Fd()), name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	f, err := beneath(current.slots, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.Write(b); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = unix.Renameat(int(current.slots.Fd()), name, int(current.slots.Fd()), stateName(s.Index)); err != nil {
		return err
	}
	return current.slots.Sync()
}

// Slot locks isolate effects; this short reservation lock also makes the
// identifier unique across slots so status-by-id cannot overlook a live run.
func reserveSlot(s state) error {
	lock, err := beneath(current.slots, "ids.lock", unix.O_CREAT|unix.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	if _, err = load(s.Index); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return errors.New("slot already reserved")
		}
		return err
	}
	entries, err := current.slotEntries()
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		n, e := strconv.Atoi(strings.TrimSuffix(entry.Name(), ".json"))
		if e != nil {
			return e
		}
		existing, e := load(n)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		if existing.ID == s.ID {
			return errors.New("id already owns a slot")
		}
	}
	return save(s)
}
func slotLock(n int) (*os.File, error) {
	if _, err := current.config.VMMUID(n); err != nil {
		return nil, err
	}
	f, err := beneath(current.slots, strconv.Itoa(n)+".lock", unix.O_CREAT|unix.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
func recordFor(id string, n int) (state, error) {
	s, err := load(n)
	if err != nil {
		return s, err
	}
	if s.ID != id {
		return s, errors.New("slot belongs to another id")
	}
	return s, nil
}
func live(r firecracker.RunIdentity) (bool, error) {
	if r.PID == 0 {
		return false, nil
	}
	actual, alive, err := firecracker.ProcessIdentity(r.PID)
	return alive && actual == r, err
}
func requireDead(s state) error {
	alive, err := live(s.VMM)
	if err != nil {
		return err
	}
	if alive {
		return errors.New("VMM is still live")
	}
	return nil
}

// withID finds custody, takes the same lock as spawn/net-up, then reloads: a
// concurrent net-down/reassignment must never turn an observation into authority.
func withID(id string, slot int, fn func(state) error) error {
	if !identifier.MatchString(id) {
		return errors.New("invalid id")
	}
	if slot != 0 {
		l, err := slotLock(slot)
		if err != nil {
			return err
		}
		defer l.Close()
		s, err := recordFor(id, slot)
		if err != nil {
			return err
		}
		return fn(s)
	}
	entries, err := current.slotEntries()
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSuffix(e.Name(), ".json"))
		if err != nil {
			return err
		}
		s, err := load(n)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if s.ID != id {
			continue
		}
		l, err := slotLock(n)
		if err != nil {
			return err
		}
		defer l.Close()
		s, err = recordFor(id, n)
		if err != nil {
			return err
		}
		return fn(s)
	}
	return os.ErrNotExist
}
func input(name string, restore bool) (*os.File, error) {
	f, err := beneath(current.home, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := statFile(f)
	if err == nil && (st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || int(st.Uid) != current.config.NodeUID || (restore && st.Mode&0022 != 0)) {
		err = errors.New("input must be node-owned single-link regular file; restore must not be writable by others")
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
func placementFD(name string) (*os.File, error) {
	if name == "" {
		name = "."
	}
	if filepath.IsAbs(name) || filepath.Clean(name) != name {
		return nil, errors.New("invalid relative cgroup name")
	}
	for _, part := range strings.Split(name, "/") {
		if part == ".." {
			return nil, errors.New("invalid relative cgroup name")
		}
	}
	f, err := beneath(current.cgroup, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	var fs unix.Statfs_t
	if err = unix.Fstatfs(int(f.Fd()), &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		f.Close()
		return nil, errors.New("placement is not cgroup v2")
	}
	return f, nil
}
func newVM(id string) (*os.File, error) {
	if !identifier.MatchString(id) {
		return nil, errors.New("invalid id")
	}
	if err := unix.Mkdirat(int(current.vms.Fd()), id, 0711); err != nil {
		return nil, err
	}
	return beneath(current.vms, id, unix.O_RDONLY|unix.O_DIRECTORY, 0)
}
func clean(s state) error {
	if err := requireDead(s); err != nil {
		return err
	}
	// Go's RemoveAll uses openat(O_NOFOLLOW|O_DIRECTORY), readdir and unlinkat
	// recursively (src/os/removeall_at.go); the only ancestor is our pinned FD.
	return os.RemoveAll(fmt.Sprintf("/proc/self/fd/%d/%s", current.vms.Fd(), s.ID))
}

// Only an unnamed root-owned socketpair with a root peer authorizes internal
// children. Connecting to an unrelated named root service is not authority.
func childRequest(v any) error {
	f := os.NewFile(3, "parent")
	defer f.Close()
	return readChildRequest(f, v)
}
func readChildRequest(f *os.File, v any) error {
	fd := int(f.Fd())
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || cred.Uid != 0 {
		return errors.New("internal child requires root peer")
	}
	st, err := statFile(f)
	if err != nil || st.Uid != 0 {
		return errors.New("internal child requires root-owned socket")
	}
	if !unnamedSocketEnd(fd, unix.SYS_GETSOCKNAME) || !unnamedSocketEnd(fd, unix.SYS_GETPEERNAME) {
		return errors.New("internal child requires unnamed socketpair")
	}
	return json.NewDecoder(io.LimitReader(f, 65536)).Decode(v)
}

func unnamedSocketEnd(fd int, call uintptr) bool {
	// x/sys maps both an unnamed socket and the empty abstract name to "@";
	// retain the kernel's address length to distinguish a real socketpair.
	var address unix.RawSockaddrAny
	length := uint32(unix.SizeofSockaddrAny)
	_, _, err := unix.Syscall(call, uintptr(fd), uintptr(unsafe.Pointer(&address)), uintptr(unsafe.Pointer(&length)))
	return err == 0 && length == 2 && address.Addr.Family == unix.AF_UNIX
}

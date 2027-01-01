package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/cwj2001/cellglen/internal/dirsync"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/helperpolicy"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

var jailConfigPath = firecracker.JailConfigPath                 // overridden only by tests/linker in a test binary
var protectedHardlinksPath = "/proc/sys/fs/protected_hardlinks" // overridden only by tests
var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

// authority pins every trusted directory once. No caller path is ever resolved
// with root authority; all descendant lookups reject symlinks at every step.
//
// All concurrency primitives and caches on authority are zero-value usable so
// existing test fixtures constructing literal &authority{...} keep working.
type authority struct {
	config                                          firecracker.JailConfig
	legacyAudit                                     *firecracker.EgressAuditConfig
	home, state, slots, vms, cgroup, binary, kernel *os.File
	gid                                             int
	bootID                                          string
	jailNS                                          jailNamespaces // borrowed from the daemon, including across policy reloads
	slotsTmpfs                                      bool
	slotSync                                        dirsync.Barrier

	// reaper is non-nil only in resident daemon mode; CLI invocations exit
	// promptly so detached VMM/proxy children reparent to PID 1 automatically.
	reaper *pidfdReaper

	// Daemon-only. Old authorities keep their slots FD until their last
	// teardown finishes, even though the queue spans policy generations.
	teardown    *asyncTeardown
	teardownWG  sync.WaitGroup
	telemetry   *daemonTelemetry
	netnsPool   *netnsPool
	hostIPCache *hostIPCache

	// Immutable after publication. Daemon boot is dispatched only while the
	// validated generation is pinned under the per-RPC shared policy lock.
	policyHeld bool

	hostNATReady    atomic.Bool
	hostProjection  hostNATCache
	hostLocalMu     sync.Mutex
	hostLocalChains map[int]bool

	digestMu    sync.Mutex
	digestCache map[int]verifiedDigestEntry
	digestDumps atomic.Uint64

	// slotFileCheck defaults to rootFile when nil. Overridden only in
	// unprivileged unit tests of the daemon/slotIndex layer.
	slotFileCheck func(*os.File, bool) error

	closeCapture func(*os.File) error // nil uses File.Close; tests inject delayed writeback errors

	// Always root:root in the helper. Unprivileged socket tests use their
	// own credentials to exercise the same inode checks and handoff.
	bootOwner  bootSocketOwner
	handoffAPI func(*os.File, int, int) error // nil uses handoffBootSocket; test seam for the last handoff

	// Nil in production: verify installed policy and bind in the slot netns.
	inspectNet  func(state) ([]netip.Addr, egress.RulesetPlan, error)
	openAuditFD func(slot int, group uint16) (*os.File, error)
	netOps      *netOps

	// In-process locks layered BEFORE kernel flock(2) so contending daemon
	// goroutines park in the Go scheduler instead of pinning OS threads while
	// preserving cross-process flock serialization with CLI / policy-apply.
	//
	// Strict lock order:
	//   helperpolicy.Lock -> lockSlot/tryLockSlot -> leaf locks
	//   (idsMu, hostNFTMu, hostIFMu, asyncTeardown.mu, netnsPool.mu)
	locksMu   sync.Mutex
	slotLocks map[int]*sync.Mutex
	idsMu     sync.Mutex
	hostNFTMu sync.RWMutex
	hostIFMu  sync.RWMutex

	// O(1) in-memory slot index kept synchronized with external mutations via
	// an inotify watch on the pinned slots/ directory FD.
	idxMu          sync.Mutex
	idxInit        bool
	idxInotifyOpen bool
	idxInotifyFD   int
	idxByID        map[string]int
	idxBySlot      map[int]string
	idxStamps      map[int]slotFileStamp
	idxReloads     uint64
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

// A pathname socket can only be opened with O_PATH. Use the pinned inode
// for both operations, including on kernels predating fchmodat2.
func setSocketOwnerMode(f *os.File, uid, gid int, mode os.FileMode) error {
	if err := unix.Fchownat(int(f.Fd()), "", uid, gid, unix.AT_EMPTY_PATH); err != nil {
		return err
	}
	return os.Chmod(fdPath(int(f.Fd())), mode)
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

func resolveNodePrimaryGID(nodeUID int, homeStat unix.Stat_t) int {
	if u, err := user.LookupId(strconv.Itoa(nodeUID)); err == nil {
		if gid, err := strconv.Atoi(u.Gid); err == nil && gid > 0 {
			return gid
		}
	}
	if homeStat.Gid > 0 {
		return int(homeStat.Gid)
	}
	return nodeUID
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

func openAuthority() (*authority, error) {
	return openAuthorityMode(true, nil)
}

func openAuthorityMode(requireSudoEnv bool, reaper *pidfdReaper) (_ *authority, err error) {
	c, err := firecracker.LoadJailConfig(jailConfigPath)
	if err != nil {
		return nil, err
	}
	var gid int
	if requireSudoEnv {
		_, gid, err = nodeIDs(c)
		if err != nil {
			return nil, err
		}
	}
	boot, err := hostBootID()
	if err != nil {
		return nil, err
	}
	if err = requireProtectedHardlinks(); err != nil {
		return nil, err
	}
	h := &authority{config: c, gid: gid, bootID: boot, reaper: reaper}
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
	if h.legacyAudit, err = helperpolicy.LegacyAudit(c.StateDir); err != nil {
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
	if !requireSudoEnv {
		h.gid = resolveNodePrimaryGID(c.NodeUID, st)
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
	// A separate mount at slots/ can have different durability from StateDir.
	h.slotsTmpfs = slotsOnTmpfs(h.slots)
	return h, nil
}

func slotsOnTmpfs(slots *os.File) bool {
	var fs unix.Statfs_t
	return unix.Fstatfs(int(slots.Fd()), &fs) == nil && fs.Type == unix.TMPFS_MAGIC
}
func (h *authority) closeInotifyLocked() {
	if h.idxInotifyOpen {
		_ = unix.Close(h.idxInotifyFD)
		h.idxInotifyOpen = false
		h.idxInotifyFD = 0
	}
}

func (h *authority) openInotifyLocked() {
	if h.idxInotifyOpen || h.slots == nil {
		return
	}
	ifd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		return
	}
	const watchMask = unix.IN_CREATE | unix.IN_DELETE | unix.IN_MOVED_TO | unix.IN_MOVED_FROM | unix.IN_CLOSE_WRITE
	if _, err := unix.InotifyAddWatch(ifd, fmt.Sprintf("/proc/self/fd/%d", h.slots.Fd()), watchMask); err == nil {
		h.idxInotifyFD = ifd
		h.idxInotifyOpen = true
	} else {
		_ = unix.Close(ifd)
	}
}

func (h *authority) close() {
	if h == nil {
		return
	}
	h.netnsPool.Close()
	h.teardownWG.Wait()
	h.hostIPCache.Close()
	h.digestMu.Lock()
	h.digestCache = nil
	h.digestMu.Unlock()
	h.idxMu.Lock()
	h.closeInotifyLocked()
	h.resetSlotIndexLocked()
	h.idxMu.Unlock()
	for _, f := range []*os.File{h.home, h.state, h.slots, h.vms, h.cgroup, h.binary, h.kernel} {
		if f != nil {
			f.Close()
		}
	}
}

func (h *authority) checkSlotFile(f *os.File) error {
	if h != nil && h.slotFileCheck != nil {
		return h.slotFileCheck(f, false)
	}
	return rootFile(f, false)
}

func (h *authority) getSlotMutex(n int) *sync.Mutex {
	h.locksMu.Lock()
	defer h.locksMu.Unlock()
	if h.slotLocks == nil {
		h.slotLocks = make(map[int]*sync.Mutex)
	}
	mu := h.slotLocks[n]
	if mu == nil {
		mu = &sync.Mutex{}
		h.slotLocks[n] = mu
	}
	return mu
}

// withHostNFTLock coordinates host-namespace cellglen_vmm table reads (LOCK_SH)
// and mutations (LOCK_EX) so concurrent net-up/net-down/net-update helpers do
// not hit nf_tables netlink generation mismatch / NLM_F_DUMP_INTR errors.
// Acquired inside lockSlot(n) or during initialization. Writers update the
// hostLocalMu-protected restart inventory before releasing the kernel lock.
func (h *authority) withHostNFTLock(how int, fn func() error) error {
	if h != nil && h.slots != nil {
		if how == unix.LOCK_SH {
			h.hostNFTMu.RLock()
			defer h.hostNFTMu.RUnlock()
		} else {
			h.hostNFTMu.Lock()
			defer h.hostNFTMu.Unlock()
		}
		lock, err := beneath(h.slots, "host-nft.lock", unix.O_CREAT|unix.O_RDWR, 0600)
		if err != nil {
			return err
		}
		defer lock.Close()
		if err = unix.Flock(int(lock.Fd()), how); err != nil {
			return err
		}
	}
	return fn()
}

// withHostIFLock coordinates host-namespace interface/address netlink dumps
// (LOCK_SH) against host-side slot veth add/del mutations (LOCK_EX) so
// concurrent net-up/net-down waves do not trigger kernel NLM_F_DUMP_INTR
// interrupts in hostAddresses(). Strict leaf lock: never acquires another lock.
func (h *authority) withHostIFLock(how int, fn func() error) error {
	if h != nil && h.slots != nil {
		if how == unix.LOCK_SH {
			h.hostIFMu.RLock()
			defer h.hostIFMu.RUnlock()
		} else {
			h.hostIFMu.Lock()
			defer h.hostIFMu.Unlock()
		}
		lock, err := beneath(h.slots, "host-if.lock", unix.O_CREAT|unix.O_RDWR, 0600)
		if err != nil {
			return err
		}
		defer lock.Close()
		if err = unix.Flock(int(lock.Fd()), how); err != nil {
			return err
		}
	}
	return fn()
}

// Persist the opened executable, not a path that can be replaced between
// spawn, paused preparation and claim.
type binaryIdentity struct {
	Dev, Ino          uint64
	Size              int64
	MtimSec, MtimNsec int64
	CtimSec, CtimNsec int64
}

func (h *authority) binaryIdentity() (binaryIdentity, error) {
	st, err := statOpenRegularFile(h.binary)
	if err != nil {
		return binaryIdentity{}, err
	}
	return binaryIdentity{
		Dev: st.dev, Ino: st.ino, Size: st.size,
		MtimSec: st.mtim.Sec, MtimNsec: st.mtim.Nsec,
		CtimSec: st.ctim.Sec, CtimNsec: st.ctim.Nsec,
	}, nil
}

type state struct {
	ID                      string                         `json:"id"`
	Index                   int                            `json:"slot"`
	Proxy                   firecracker.RunIdentity        `json:"proxy"`
	VMM                     firecracker.RunIdentity        `json:"vmm"`
	SerialAppend            bool                           `json:"serialAppend,omitempty"`
	Policy                  *egress.Captured               `json:"policy,omitempty"`
	NetworkIPv6             *firecracker.RoutedIPv6        `json:"networkIPv6,omitempty"`
	Restore                 bool                           `json:"restore,omitempty"`
	AirGapped               bool                           `json:"airGapped,omitempty"`
	Receipt                 firecracker.NetworkReceipt     `json:"receipt"`
	EnforcementDigestFormat string                         `json:"enforcementDigestFormat,omitempty"`
	HostStoragePorts        []uint16                       `json:"hostStoragePorts,omitempty"`
	CredentialBrokerPorts   []uint16                       `json:"credentialBrokerPorts,omitempty"`
	PublishedTCP            []uint16                       `json:"publishedTCP,omitempty"`
	PublishedTCPRanges      []egress.PortRange             `json:"publishedTCPRanges,omitempty"`
	Audit                   firecracker.RunIdentity        `json:"audit"`
	EgressAudit             *firecracker.EgressAuditConfig `json:"egressAudit,omitempty"`
	MaxDomainSetElements    uint32                         `json:"maxDomainSetElements,omitempty"`
	ConnLimit               *egress.ConnLimit              `json:"connLimit,omitempty"`
	RequestedConnLimit      *egress.ConnLimit              `json:"requestedConnLimit,omitempty"`
	SpawnConfiguration      firecracker.SpawnConfiguration `json:"spawnConfiguration"`
	SnapshotID              string                         `json:"snapshotID,omitempty"`
	UFFD                    bool                           `json:"uffd,omitempty"`
	Pager                   firecracker.RunIdentity        `json:"pager,omitzero"`
	ExecutionStarted        bool                           `json:"executionStarted,omitempty"`
	StandbyState            string                         `json:"standbyState,omitempty"`
	ClaimAttempted          bool                           `json:"claimAttempted,omitempty"`
	NetworkClaiming         bool                           `json:"networkClaiming,omitempty"`
	NetworkClaimed          bool                           `json:"networkClaimed,omitempty"`
	BinaryStamp             *binaryIdentity                `json:"binaryStamp,omitempty"`
	DriveFastRefillBytes    bool                           `json:"driveFastRefillBytes,omitempty"`
	DriveFastRefillOps      bool                           `json:"driveFastRefillOps,omitempty"`
	DomainLeases            *domainLeaseJournal            `json:"domainLeases,omitempty"`
	PendingNetwork          *networkUpdateIntent           `json:"pendingNetwork,omitempty"`
}

// The NFLOG group and rate are part of the installed plan digest. Tuning
// defaults must not orphan a live reader or invalidate its receipt.
func (s state) withInstalledAudit(c firecracker.JailConfig) firecracker.JailConfig {
	if s.EgressAudit != nil {
		c.EgressAudit = s.EgressAudit
	}
	return c
}

func stateName(n int) string { return strconv.Itoa(n) + ".json" }

// Slot limits are optional by omission, but a recorded declaration must be
// valid. Decode through a value so an explicit null cannot erase the limit.
type slotConnLimit struct{ value *egress.ConnLimit }

func (l *slotConnLimit) UnmarshalJSON(data []byte) error {
	if l.value != nil {
		return errors.New("duplicate slot connection limit")
	}
	var limit egress.ConnLimit
	if err := json.Unmarshal(data, &limit); err != nil {
		return err
	}
	if err := limit.Validate(); err != nil {
		return err
	}
	l.value = &limit
	return nil
}

// Use a value decoder so omission leaves the zero configuration, while an
// explicit null or duplicate cannot erase a recorded declaration.
type slotSpawnConfiguration struct {
	value   firecracker.SpawnConfiguration
	present bool
}

func (c *slotSpawnConfiguration) UnmarshalJSON(data []byte) error {
	if c.present {
		return errors.New("duplicate slot spawn configuration")
	}
	v, err := firecracker.DecodeSpawnConfiguration(data)
	if err != nil {
		return fmt.Errorf("invalid slot spawn configuration: %w", err)
	}
	if v.RequestedConnLimit != nil {
		return errors.New("rewind connection request must be recorded on the slot")
	}
	c.value, c.present = v, true
	return nil
}

func validateInstalledConnLimit(l *egress.ConnLimit) error {
	if l != nil && l.NewConnsPerSecond != 0 && l.NewConnsBurst == 0 {
		return errors.New("missing installed connection limit burst")
	}
	return nil
}

type slotFileStamp struct {
	absent     bool
	dev, ino   uint64
	size       int64
	mtim, ctim unix.Timespec
}

func slotStamp(st unix.Stat_t) slotFileStamp {
	return slotFileStamp{dev: uint64(st.Dev), ino: st.Ino, size: st.Size, mtim: st.Mtim, ctim: st.Ctim}
}

// load settles interrupted namespace transactions under the slot lock.
// Index scans and teardown use loadSlot: they must neither issue receipts
// without the lock nor depend on a working nft backend for process custody.
func (h *authority) load(n int) (state, error) {
	s, err := h.loadSlot(n, nil)
	if err == nil && s.PendingNetwork != nil {
		err = h.recoverNetworkUpdate(&s)
	}
	return s, err
}

func (h *authority) loadSlot(n int, stamp *slotFileStamp) (state, error) {
	var s state
	f, err := beneath(h.slots, stateName(n), unix.O_RDONLY, 0)
	if err != nil {
		return s, err
	}
	defer f.Close()
	if err = h.checkSlotFile(f); err != nil {
		return s, err
	}
	if stamp != nil {
		st, err := statFile(f)
		if err != nil {
			return s, err
		}
		*stamp = slotStamp(st)
	}
	var wire struct {
		*state
		ConnLimit          slotConnLimit          `json:"connLimit"`
		RequestedConnLimit slotConnLimit          `json:"requestedConnLimit"`
		SpawnConfiguration slotSpawnConfiguration `json:"spawnConfiguration"`
	}
	wire.state = &s
	if err := json.NewDecoder(f).Decode(&wire); err != nil {
		return state{}, err
	}
	s.ConnLimit, s.RequestedConnLimit = wire.ConnLimit.value, wire.RequestedConnLimit.value
	s.SpawnConfiguration = wire.SpawnConfiguration.value
	if err := validateInstalledConnLimit(s.ConnLimit); err != nil {
		return state{}, err
	}
	if s.PendingNetwork != nil {
		if err := s.PendingNetwork.validate(s); err != nil {
			return state{}, err
		}
	}
	if s.Policy != nil && s.EgressAudit == nil {
		s.EgressAudit = h.legacyAudit
	}
	switch s.StandbyState {
	case "", firecracker.StandbyPrepared, firecracker.StandbyClaiming:
	default:
		return s, errors.New("invalid slot standby state")
	}
	if !identifier.MatchString(s.ID) || s.Index != n || s.UFFD && !firecracker.ValidSnapshotID(s.SnapshotID) {
		return s, errors.New("invalid slot record")
	}
	if _, err := netlinkDigestFormat(s.EnforcementDigestFormat); err != nil {
		return s, err
	}
	return s, receiptBootMatches(s, h.bootID)
}

// Boot-fenced tmpfs state cannot survive a reboot. Keep publication atomic
// there, but only wait for stable storage on persistent filesystems.
func (h *authority) syncSlot(f *os.File) error {
	if h.slotsTmpfs {
		return nil
	}
	return f.Sync()
}

func (h *authority) syncSlotDir() error {
	if h.slotsTmpfs {
		return nil
	}
	return h.slotSync.Sync(h.slots.Sync)
}

func (h *authority) save(s state) error {
	return h.writeSlotState(s, false)
}

func (h *authority) reserveSlot(s state) error {
	return h.writeSlotState(s, true)
}

// The caller holds the per-slot lock throughout. Only the uniqueness check
// and publication of a reservation need the cross-slot ID locks.
func (h *authority) writeSlotState(s state, reserve bool) (err error) {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	dir := int(h.slots.Fd())
	tmp := stateName(s.Index) + ".tmp"
	if err = unix.Unlinkat(dir, tmp, 0); err != nil && err != unix.ENOENT {
		return err
	}
	f, err := beneath(h.slots, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			if e := unix.Unlinkat(dir, tmp, 0); e != nil && e != unix.ENOENT {
				err = errors.Join(err, e)
			}
		}
	}()
	var st unix.Stat_t
	if _, err = f.Write(b); err == nil {
		err = h.syncSlot(f)
	}
	if err == nil {
		st, err = statFile(f)
	}
	// Close before rename so IN_CLOSE_WRITE belongs to the temporary file.
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if reserve {
		err = h.publishReservation(s, tmp, slotStamp(st))
	} else {
		err = h.publishSlot(s, tmp, slotStamp(st))
	}
	if err != nil {
		return err
	}
	published = true
	return h.syncSlotDir()
}

func (h *authority) publishSlot(s state, tmp string, stamp slotFileStamp) error {
	// Don't let a concurrent lookup consume the event before its stamp.
	h.idxMu.Lock()
	defer h.idxMu.Unlock()
	dir, name := int(h.slots.Fd()), stateName(s.Index)
	if err := unix.Renameat(dir, tmp, dir, name); err != nil {
		return err
	}
	if h.idxInit {
		// Linux rename can advance ctime. Keep the written inode, size and
		// mtime from the pinned file, updating only that publication time.
		var st unix.Stat_t
		if unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil {
			stamp.ctim = st.Ctim
		}
		h.noteSlotSaved(s.Index, s.ID, stamp)
	}
	return nil
}

func (h *authority) unlinkSlotState(n int) error {
	h.idxMu.Lock()
	defer h.idxMu.Unlock()
	if err := unix.Unlinkat(int(h.slots.Fd()), stateName(n), 0); err != nil {
		return err
	}
	if h.idxInit {
		h.noteSlotRemoved(n)
	}
	return nil
}

// Both index updates run under idxMu, including during a rescan.
func (h *authority) noteSlotSaved(slot int, id string, stamp slotFileStamp) {
	if oldID, ok := h.idxBySlot[slot]; ok && oldID != id && h.idxByID[oldID] == slot {
		delete(h.idxByID, oldID)
	}
	h.idxBySlot[slot] = id
	h.idxByID[id] = slot
	h.idxStamps[slot] = stamp
}

func (h *authority) noteSlotRemoved(slot int) {
	if oldID, ok := h.idxBySlot[slot]; ok {
		if h.idxByID[oldID] == slot {
			delete(h.idxByID, oldID)
		}
		delete(h.idxBySlot, slot)
	}
	h.idxStamps[slot] = slotFileStamp{absent: true}
}

func (h *authority) refreshSlotIndex(slot int) {
	h.idxMu.Lock()
	defer h.idxMu.Unlock()
	if !h.idxInit {
		return
	}
	_ = h.refreshSlotIndexEntryLocked(slot)
}

func (h *authority) resetSlotIndexLocked() {
	h.idxInit = false
	h.idxByID = nil
	h.idxBySlot = nil
	h.idxStamps = nil
}

func (h *authority) rescanSlotIndexLocked() error {
	h.resetSlotIndexLocked()
	entries, err := h.slotEntries()
	if err != nil {
		return err
	}
	h.idxByID = make(map[string]int, len(entries))
	h.idxBySlot = make(map[int]string, len(entries))
	h.idxStamps = make(map[int]slotFileStamp, len(entries))
	for _, entry := range entries {
		name, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok {
			continue
		}
		n, err := strconv.Atoi(name)
		if err != nil {
			h.resetSlotIndexLocked()
			return err
		}
		if err := h.refreshSlotIndexEntryLocked(n); err != nil {
			return err
		}
	}
	h.idxInit = true
	return nil
}

func (h *authority) refreshSlotIndexEntryLocked(slot int) error {
	var stamp slotFileStamp
	h.idxReloads++
	s, err := h.loadSlot(slot, &stamp)
	if errors.Is(err, os.ErrNotExist) {
		h.noteSlotRemoved(slot)
		return nil
	}
	if err != nil {
		// Invalidate index so subsequent calls never mask a persistent error.
		h.resetSlotIndexLocked()
		return err
	}
	h.noteSlotSaved(slot, s.ID, stamp)
	return nil
}

func (h *authority) expectedSlotEventLocked(slot int, mask uint32) bool {
	stamp, ok := h.idxStamps[slot]
	if !ok || !(mask == unix.IN_MOVED_TO && !stamp.absent || mask == unix.IN_DELETE && stamp.absent) {
		return false
	}
	var st unix.Stat_t
	err := unix.Fstatat(int(h.slots.Fd()), stateName(slot), &st, unix.AT_SYMLINK_NOFOLLOW)
	if stamp.absent {
		return err == unix.ENOENT
	}
	return err == nil && stamp == slotStamp(st)
}

func (h *authority) drainInotifyLocked() {
	if !h.idxInotifyOpen {
		return
	}
	var buf [4096]byte
	for {
		_, err := unix.Read(h.idxInotifyFD, buf[:])
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
			return
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		h.closeInotifyLocked()
		return
	}
}

// Refresh only changed files, using a full rescan on overflow or watch loss.
// A mixed mask is never just our own atomic publication or deletion.
func (h *authority) syncSlotIndexLocked() error {
	if h.slots == nil {
		return errors.New("slots authority unavailable")
	}
	if !h.idxInotifyOpen {
		h.openInotifyLocked()
		return h.rescanSlotIndexLocked()
	}
	if !h.idxInit {
		h.drainInotifyLocked()
		return h.rescanSlotIndexLocked()
	}
	var buf [4096]byte
	var changed map[int]uint32
	needRescan := false
	for {
		n, err := unix.Read(h.idxInotifyFD, buf[:])
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
			break
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n < unix.SizeofInotifyEvent {
			h.closeInotifyLocked()
			needRescan = true
			break
		}
		for off := 0; off+unix.SizeofInotifyEvent <= n; {
			// struct inotify_event layout (Linux ABI): wd(0..4), mask(4..8), cookie(8..12), len(12..16).
			mask := binary.NativeEndian.Uint32(buf[off+4 : off+8])
			nameLen := binary.NativeEndian.Uint32(buf[off+12 : off+16])
			if mask&(unix.IN_IGNORED|unix.IN_UNMOUNT) != 0 {
				h.closeInotifyLocked()
				needRescan = true
			} else if mask&unix.IN_Q_OVERFLOW != 0 {
				needRescan = true
			}
			nameStart := off + unix.SizeofInotifyEvent
			if uint64(nameLen) > uint64(n-nameStart) {
				h.closeInotifyLocked()
				needRescan = true
				break
			}
			nameEnd := nameStart + int(nameLen)
			if !needRescan && nameLen > 0 {
				rawName := buf[nameStart:nameEnd]
				if idx := bytes.IndexByte(rawName, 0); idx >= 0 {
					rawName = rawName[:idx]
				}
				name := string(rawName)
				if strings.HasSuffix(name, ".json") {
					slotNum, convErr := strconv.Atoi(strings.TrimSuffix(name, ".json"))
					if convErr != nil {
						needRescan = true
					} else {
						if changed == nil {
							changed = make(map[int]uint32, 4)
						}
						changed[slotNum] |= mask
					}
				}
			}
			off = nameEnd
		}
		if !h.idxInotifyOpen {
			break
		}
	}
	if needRescan {
		return h.rescanSlotIndexLocked()
	}
	for slotNum, mask := range changed {
		if h.expectedSlotEventLocked(slotNum, mask) {
			continue
		}
		if err := h.refreshSlotIndexEntryLocked(slotNum); err != nil {
			return err
		}
	}
	return nil
}

func (h *authority) lookupSlotByID(id string) (int, bool, error) {
	h.idxMu.Lock()
	defer h.idxMu.Unlock()
	if err := h.syncSlotIndexLocked(); err != nil {
		return 0, false, err
	}
	slot, ok := h.idxByID[id]
	return slot, ok, nil
}

// Slot locks isolate effects; this short reservation lock also makes the
// identifier unique across slots so status-by-id cannot overlook a live run.
func (h *authority) publishReservation(s state, tmp string, stamp slotFileStamp) error {
	h.idsMu.Lock()
	defer h.idsMu.Unlock()
	lock, err := beneath(h.slots, "ids.lock", unix.O_CREAT|unix.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	var st unix.Stat_t
	if err = unix.Fstatat(int(h.slots.Fd()), stateName(s.Index), &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return errors.New("slot already reserved")
	} else if err != unix.ENOENT {
		return err
	}
	// Check uniqueness across all slots in O(1) via the inotify-synchronized index,
	// verifying any candidate hit directly against disk before refusing.
	existingSlot, found, err := h.lookupSlotByID(s.ID)
	if err != nil {
		return err
	}
	if found {
		existing, e := h.loadSlot(existingSlot, nil)
		if e == nil && existing.ID == s.ID {
			return errors.New("id already owns a slot")
		}
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
		// Stale index entry (slot raced with concurrent net-down/reassignment): refresh.
		h.refreshSlotIndex(existingSlot)
	}
	return h.publishSlot(s, tmp, stamp)
}

func (h *authority) lockSlot(n int) (func(), error) {
	unlock, _, err := h.acquireSlotLock(n, false)
	return unlock, err
}

func (h *authority) tryLockSlot(n int) (func(), bool, error) {
	return h.acquireSlotLock(n, true)
}

func (h *authority) acquireSlotLock(n int, nonblock bool) (func(), bool, error) {
	if _, err := h.config.VMMUID(n); err != nil {
		return nil, false, err
	}
	mu := h.getSlotMutex(n)
	how := unix.LOCK_EX
	if nonblock {
		if !mu.TryLock() {
			return nil, false, nil
		}
		how |= unix.LOCK_NB
	} else {
		mu.Lock()
	}
	f, err := beneath(h.slots, strconv.Itoa(n)+".lock", unix.O_CREAT|unix.O_RDWR, 0600)
	if err != nil {
		mu.Unlock()
		return nil, false, err
	}
	if err = unix.Flock(int(f.Fd()), how); err != nil {
		f.Close()
		mu.Unlock()
		if nonblock && (errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN)) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return sync.OnceFunc(func() {
		_ = f.Close()
		mu.Unlock()
	}), true, nil
}

func (h *authority) recordFor(id string, n int) (state, error) {
	s, err := h.custodyFor(id, n)
	if err == nil && s.PendingNetwork != nil {
		err = h.recoverNetworkUpdate(&s)
	}
	return s, err
}

func (h *authority) custodyFor(id string, n int) (state, error) {
	s, err := h.loadSlot(n, nil)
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
func (h *authority) withID(id string, slot int, fn func(state) error) error {
	return h.withCustody(id, slot, func(s state) error {
		if s.PendingNetwork != nil {
			if err := h.recoverNetworkUpdate(&s); err != nil {
				return err
			}
		}
		return fn(s)
	})
}

func (h *authority) withCustody(id string, slot int, fn func(state) error) error {
	if !identifier.MatchString(id) {
		return errors.New("invalid id")
	}
	if slot != 0 {
		unlock, err := h.lockSlot(slot)
		if err != nil {
			return err
		}
		defer unlock()
		s, err := h.custodyFor(id, slot)
		if err != nil {
			return err
		}
		return fn(s)
	}
	for range 2 {
		n, found, err := h.lookupSlotByID(id)
		if err != nil {
			return err
		}
		if !found {
			return os.ErrNotExist
		}
		unlock, err := h.lockSlot(n)
		if err != nil {
			return err
		}
		s, err := h.custodyFor(id, n)
		if err != nil {
			unlock()
			if errors.Is(err, os.ErrNotExist) || err.Error() == "slot belongs to another id" {
				// Index raced with a concurrent teardown/reassignment; resync slot once.
				h.refreshSlotIndex(n)
				continue
			}
			return err
		}
		defer unlock()
		return fn(s)
	}
	return os.ErrNotExist
}

func (h *authority) input(dir *os.File, name string, restore bool) (*os.File, error) {
	f, err := beneath(dir, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := statFile(f)
	if err == nil && (st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || int(st.Uid) != h.config.NodeUID || (restore && st.Mode&0022 != 0)) {
		err = errors.New("input must be node-owned single-link regular file; restore must not be writable by others")
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Pin and inspect the image before reopening it for metadata changes. The node
// can supply paths on a different filesystem but cannot pass a symlink, device,
// or any inode not already owned by the authenticated NodeUID.
func (h *authority) openVolumeImage(path string, slotUID int) (*os.File, error) {
	pin, err := absolute(path, unix.O_PATH)
	if err != nil {
		return nil, err
	}
	defer pin.Close()
	st, err := statFile(pin)
	if err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || int(st.Uid) != h.config.NodeUID || st.Nlink != 1 || st.Size < 512 || st.Size%512 != 0 {
		return nil, errors.New("volume image must be a node-owned, single-link regular file of whole sectors")
	}
	f, err := os.Open(fdPath(int(pin.Fd())))
	if err != nil {
		return nil, err
	}
	if err := setOwnerMode(f, h.config.NodeUID, slotUID, 0660); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Shared images may have multiple links. Never change their owner or mode.
func (h *authority) openReadOnlyImage(path string) (*os.File, error) {
	pin, err := absolute(path, unix.O_PATH)
	if err != nil {
		return nil, err
	}
	defer pin.Close()
	st, err := statFile(pin)
	if err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || (st.Uid != 0 && int(st.Uid) != h.config.NodeUID) ||
		st.Mode&0222 != 0 || st.Mode&0004 == 0 || st.Size < 512 || st.Size%512 != 0 {
		return nil, errors.New("shared image must be a root- or node-owned, read-only, world-readable regular file of whole sectors")
	}
	return os.Open(fdPath(int(pin.Fd())))
}

// Resolve the disk and optional listeners relative to the same VM inode,
// even if the node renames the directory during spawn.
func (h *authority) spawnInputs(s spawnSpec) (disk, snapState, backend, sharedFS *os.File, err error) {
	vm, err := beneath(h.home, "vms/"+s.ID, unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	defer vm.Close()
	disk, err = h.input(vm, "rootfs.ext4", false)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if s.Configuration.SharedFSSock != "" {
		sharedFS, err = h.vmSocket(vm, firecracker.SharedFSSocketName)
		if err != nil {
			disk.Close()
			return nil, nil, nil, nil, err
		}
	}
	if s.Snapshot != "" {
		snapState, backend, err = h.restoreInputs(vm, s.Snapshot, s.UFFD)
		if err != nil {
			disk.Close()
			if sharedFS != nil {
				sharedFS.Close()
			}
			return nil, nil, nil, nil, err
		}
	}
	return disk, snapState, backend, sharedFS, nil
}

// Pin exactly one RAM source. In particular a diff restore has no memory
// file, and a base restore over UFFD must not expose that file to the VMM.
func (h *authority) restoreInputs(vm *os.File, snapshot string, uffd bool) (snapState, backend *os.File, err error) {
	dir, err := beneath(h.home, "snapshots/"+snapshot, unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, nil, err
	}
	defer dir.Close()
	snapState, err = h.input(dir, "snapshot.state", true)
	if err != nil {
		return nil, nil, err
	}
	if uffd {
		backend, err = h.vmSocket(vm, firecracker.UFFDSocketName)
	} else {
		backend, err = h.input(dir, "snapshot.mem", true)
	}
	if err != nil {
		snapState.Close()
		return nil, nil, err
	}
	return snapState, backend, nil
}

// The name is a helper constant, never a host path from the spawn request.
func (h *authority) vmSocket(vm *os.File, name string) (*os.File, error) {
	dir, err := statFile(vm)
	if err != nil {
		return nil, err
	}
	sock, err := beneath(vm, name, unix.O_PATH, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	st, err := statFile(sock)
	if err == nil {
		err = firecracker.ValidateVMSocket(&dir, &st, h.config.NodeUID)
	}
	if err != nil {
		sock.Close()
		return nil, err
	}
	return sock, nil
}

func (h *authority) placementFD(name string) (*os.File, error) {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(h.cgroup.Fd()), &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return nil, errors.New("placement is not cgroup v2")
	}
	return h.openPlacement(name, 0)
}

const defaultCgroupLeaf = "vmm-default"

func (h *authority) openPlacement(name string, owner uint32) (*os.File, error) {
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
	if name == "." {
		kind, err := openPlacementEntry(h.cgroup, "cgroup.type", unix.O_PATH)
		// The true hierarchy root has no cgroup.type and is exempt from
		// the no-internal-process rule, even when distributing controllers.
		if err != unix.ENOENT {
			if err != nil {
				return nil, err
			}
			kind.Close()
			enabled, err := readPlacementControl(h.cgroup, "cgroup.subtree_control")
			if err != nil {
				return nil, err
			}
			if len(enabled) != 0 {
				return h.openDefaultPlacement(owner)
			}
		}
	}
	return openPlacementEntry(h.cgroup, name, unix.O_RDONLY|unix.O_DIRECTORY)
}

func (h *authority) openDefaultPlacement(owner uint32) (_ *os.File, err error) {
	// The shared leaf inherits the workload CPU and memory ceilings.
	mkdirErr := unix.Mkdirat(int(h.cgroup.Fd()), defaultCgroupLeaf, 0755)
	if mkdirErr != nil && mkdirErr != unix.EEXIST {
		return nil, fmt.Errorf("create default placement cgroup: %w", mkdirErr)
	}
	leaf, err := openPlacementEntry(h.cgroup, defaultCgroupLeaf, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			leaf.Close()
		}
	}()
	st, err := statFile(leaf)
	if err != nil {
		return nil, err
	}
	if st.Uid != owner || st.Mode&0022 != 0 {
		return nil, fmt.Errorf("%s must be owned by UID %d and not writable by others", defaultCgroupLeaf, owner)
	}
	if mkdirErr == nil {
		// A helper started with UMask=0077 must still publish a traversable leaf.
		if err := unix.Fchmod(int(leaf.Fd()), 0755); err != nil {
			return nil, fmt.Errorf("set default placement cgroup mode: %w", err)
		}
		return leaf, nil
	}
	kind, err := readPlacementControl(leaf, "cgroup.type")
	if err != nil {
		return nil, err
	}
	if string(kind) != "domain" {
		return nil, fmt.Errorf("%s must be a domain cgroup", defaultCgroupLeaf)
	}
	enabled, err := readPlacementControl(leaf, "cgroup.subtree_control")
	if err != nil {
		return nil, err
	}
	if len(enabled) != 0 {
		return nil, fmt.Errorf("%s must not delegate subtree controllers", defaultCgroupLeaf)
	}
	return leaf, nil
}

func readPlacementControl(dir *os.File, name string) ([]byte, error) {
	control, err := openPlacementEntry(dir, name, unix.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return nil, err
	}
	defer control.Close()
	b, err := io.ReadAll(io.LimitReader(control, 4096))
	return bytes.TrimSpace(b), err
}

func openPlacementEntry(dir *os.File, name string, flags int) (*os.File, error) {
	// Stay on the verified cgroup2 mount, including when reusing a leaf.
	fd, err := unix.Openat2(int(dir.Fd()), name, &unix.OpenHow{
		Flags:   uint64(flags | unix.O_CLOEXEC),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (h *authority) newVM(id string) (*os.File, error) {
	if !identifier.MatchString(id) {
		return nil, errors.New("invalid id")
	}
	if err := unix.Mkdirat(int(h.vms.Fd()), id, 0711); err != nil {
		return nil, err
	}
	f, err := beneath(h.vms, id, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		err = errors.Join(err, unix.Unlinkat(int(h.vms.Fd()), id, unix.AT_REMOVEDIR))
	}
	return f, err
}

// Kill retains the jail and slot (e.g. for rewind), but must retire the old
// per-run memory backend marker. Clean removes the entire dead jail.
func (h *authority) removeLegacyMemoryMarker(id string) error {
	vm, err := beneath(h.vms, id, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer vm.Close()
	if err := unix.Unlinkat(int(vm.Fd()), "shared-memfd", 0); !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

func (s *state) killLegacyProxy() error {
	if s.Proxy.PID <= 0 {
		return nil
	}
	return firecracker.KillIdentity(s.Proxy)
}

func (h *authority) removeDeadJail(s state) error {
	if err := requireDead(s); err != nil {
		return err
	}
	if err := s.killLegacyProxy(); err != nil {
		return err
	}
	// Go's RemoveAll uses openat(O_NOFOLLOW|O_DIRECTORY), readdir and unlinkat
	// recursively (src/os/removeall_at.go); the only ancestor is our pinned FD.
	return os.RemoveAll(fmt.Sprintf("/proc/self/fd/%d/%s", h.vms.Fd(), s.ID))
}

func (h *authority) clean(s state) error {
	if !s.AirGapped {
		return h.removeDeadJail(s) // net-down still owns the networked slot.
	}
	return h.releaseAirGappedSlot(s, true)
}

func (h *authority) releaseAirGappedSlot(s state, createdJail bool) (err error) {
	if t := h.telemetry; t != nil {
		t.teardown.Add(1)
		defer func() {
			if err != nil {
				t.teardownErrors.Add(1)
			}
		}()
	}
	if createdJail {
		if err := h.removeDeadJail(s); err != nil {
			return err
		}
	}
	if err := h.unlinkSlotState(s.Index); err != nil {
		return err
	}
	return h.syncSlotDir()
}

func (h *authority) slotEntries() ([]os.DirEntry, error) {
	if h.state != nil {
		f, err := beneath(h.state, "slots", unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return f.ReadDir(-1)
	}
	if h.slots == nil {
		return nil, errors.New("slots authority unavailable")
	}
	f, err := beneath(h.slots, ".", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.ReadDir(-1)
}

// Package-level wrappers preserving existing test hooks on global `current`.
func load(n int) (state, error)                 { return current.load(n) }
func save(s state) error                        { return current.save(s) }
func reserveSlot(s state) error                 { return current.reserveSlot(s) }
func recordFor(id string, n int) (state, error) { return current.recordFor(id, n) }
func withID(id string, slot int, fn func(state) error) error {
	return current.withID(id, slot, fn)
}
func input(name string, restore bool) (*os.File, error) {
	return current.input(current.home, name, restore)
}
func placementFD(name string) (*os.File, error)      { return current.placementFD(name) }
func newVM(id string) (*os.File, error)              { return current.newVM(id) }
func clean(s state) error                            { return current.clean(s) }
func withHostNFTLock(how int, fn func() error) error { return current.withHostNFTLock(how, fn) }
func withHostIFLock(how int, fn func() error) error  { return current.withHostIFLock(how, fn) }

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

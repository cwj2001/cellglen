// Package firecracker owns Firecracker processes and their local state.
// Every VMM runs jailed by vmm-helper; inside its root the paths are constant
// (see Jail* below), so snapshots are independent of host layout.
package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/qos"
	"golang.org/x/sys/unix"
)

type VM struct {
	ID  string
	Dir string
}
type Machine struct {
	VCPUs          int
	MemoryMiB      int
	VolumeSlots    int
	VolumePaths    []string
	Balloon        *BalloonConfig
	ReadOnlyDrives []string
	Vsock          *VsockConfig
	SharedFSSock   string
}
type Network struct {
	// Slot with no Namespace and a Vsock device requests an air-gapped VM.
	// Legacy networked VMs derive their slot from Namespace.
	Slot      int
	Namespace string
	TapName   string
	GuestMAC  string
}

// Placement names a child beneath the operator-configured cgroupRoot.
// An empty name uses that root or its default leaf when controllers are delegated.
type Placement struct{ Name string }
type RunIdentity struct {
	PID        int
	StartTicks uint64
}

func (r RunIdentity) appendBirthFlags(args []string) []string {
	return append(args, "--pid", strconv.Itoa(r.PID), "--start-ticks", strconv.FormatUint(r.StartTicks, 10))
}

type Status struct {
	Run       RunIdentity `json:"run"`
	Alive     bool        `json:"alive"`
	Slot      int         `json:"slot"`
	UFFD      bool        `json:"uffd"`
	Pager     RunIdentity `json:"pager,omitzero"`
	AirGapped bool        `json:"airGapped,omitempty"`
}

const (
	StandbyPrepared = "prepared"
	StandbyClaiming = "claiming"
)

type ListEntry struct {
	ID               string      `json:"id"`
	Slot             int         `json:"slot"`
	Run              RunIdentity `json:"run"`
	Alive            bool        `json:"alive"`
	UFFD             bool        `json:"uffd"`
	Pager            RunIdentity `json:"pager,omitzero"`
	Namespace        string      `json:"namespace"`
	ExecutionStarted bool        `json:"executionStarted"`
	StandbyState     string      `json:"standbyState"`
}

type Snapshot struct {
	Mem, State     string
	VolumeSlots    int
	VolumePaths    []string
	ReadOnlyDrives []string
	Vsock          *VsockConfig // Stage the socket for handoff; snapshot/load restores the device.
	SharedFSSock   string       // The snapshot must contain the matching slot's vsock device.
	Rewind         bool         // Replace the dead monitor without relinquishing its helper slot.
}

func (s Snapshot) spawnConfiguration() SpawnConfiguration {
	return SpawnConfiguration{
		VolumeSlots: s.VolumeSlots, VolumePaths: s.VolumePaths,
		ReadOnlyDrives: s.ReadOnlyDrives, Vsock: s.Vsock, SharedFSSock: s.SharedFSSock,
	}
}

// Paths as seen by the jailed VMM. Host paths never reach the Firecracker API.
const (
	JailBinary = "/firecracker"
	JailKernel = "/kernel"
	JailDisk   = "/rootfs.ext4"
	jailMem    = "/restore/snapshot.mem"
	jailState  = "/restore/snapshot.state"
	jailOut    = "/out"
)

type Driver struct {
	Root, Helper string
	HelperSocket string
	DiskLimits   RootfsLimits
	rootfs       RootfsCache

	uffdMu       sync.Mutex
	uffdHandlers map[string]*UFFDHandler

	// Defaults to LoadJailConfig; tests can supply a non-root fixture.
	loadAPIJailConfig func(string) (JailConfig, error)
}

var validID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
var validTemplateSnapshotID = regexp.MustCompile(`^template-[0-9a-f]{64}$`)

// IsTemplateSnapshotID accepts only a canonical pristine template digest.
func IsTemplateSnapshotID(id string) bool {
	return validTemplateSnapshotID.MatchString(id)
}

// ValidSnapshotID accepts ordinary capture IDs and the full canonical pristine
// template digest. The template exception is not a native VM/sandbox ID rule.
func ValidSnapshotID(id string) bool {
	return validID.MatchString(id) || IsTemplateSnapshotID(id)
}

func (d *Driver) vm(id string) (VM, error) {
	if !validID.MatchString(id) {
		return VM{}, fmt.Errorf("invalid VM id %q", id)
	}
	if !filepath.IsAbs(d.Root) {
		return VM{}, errors.New("Firecracker root must be absolute")
	}
	return VM{id, filepath.Join(d.Root, "vms", id)}, nil
}

type startOptions struct {
	configuration SpawnConfiguration
	snapshotID    string
	uffd, rewind  bool
	standby       bool
}

type standbySpawnACKKey struct{}

// WithStandbySpawnACKContext bounds standby spawn transmission and receipt
// independently of foreground preemption. Other helper verbs use ctx.
func WithStandbySpawnACKContext(ctx, ackCtx context.Context) context.Context {
	return context.WithValue(ctx, standbySpawnACKKey{}, ackCtx)
}

// A path is not an image identity. Include ctime even when the caller restores
// the original mtime, and never follow a symlink to obtain a cache key.
type rootfsStamp struct {
	dev, ino     uint64
	size         int64
	mtime, ctime unix.Timespec
	mode         uint32
}

func imageStamp(st *unix.Stat_t) rootfsStamp {
	return rootfsStamp{st.Dev, st.Ino, st.Size, st.Mtim, st.Ctim, st.Mode}
}

// VerifiedRootfs binds the result of an inspection to the exact input inode.
// Its zero value permits a plain copy but can never seed a quota cache.
type VerifiedRootfs struct {
	stamp    rootfsStamp
	geometry RootfsGeometry
}

func (v VerifiedRootfs) Geometry() RootfsGeometry { return v.geometry }

// RootfsCache keeps template admissions separate from the churn of per-VM
// disks. Its zero value is ready for use. Limits are never cached.
type RootfsCache struct {
	mu      sync.Mutex
	entries map[rootfsStamp]RootfsGeometry
}

func (c *RootfsCache) remember(stamp rootfsStamp, g RootfsGeometry) {
	const maxEntries = 1024
	if c.entries == nil {
		c.entries = make(map[rootfsStamp]RootfsGeometry)
	} else if len(c.entries) >= maxEntries {
		for key := range c.entries {
			delete(c.entries, key)
			break
		}
	}
	c.entries[stamp] = g
}

// Verify checks the current admission limits even on an exact stamp hit.
func (c *RootfsCache) Verify(path string, expected int64, limits RootfsLimits) (VerifiedRootfs, error) {
	if !filepath.IsAbs(path) {
		return VerifiedRootfs{}, errors.New("Firecracker rootfs path must be absolute")
	}
	if expected < 0 || limits.MaxDiskBytes < 0 || limits.MaxInodes < 0 {
		return VerifiedRootfs{}, errors.New("invalid Firecracker rootfs quota bounds")
	}
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return VerifiedRootfs{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return VerifiedRootfs{}, errors.New("Firecracker rootfs is not a valid regular ext4 image")
	}
	stamp := imageStamp(&st)
	c.mu.Lock()
	defer c.mu.Unlock()
	g, ok := c.entries[stamp]
	if !ok {
		var err error
		g, err = ValidateRootfsQuota(path, expected, limits.MaxDiskBytes, limits.MaxInodes)
		if err != nil {
			return VerifiedRootfs{}, err
		}
		if err = unix.Lstat(path, &st); err != nil || imageStamp(&st) != stamp {
			return VerifiedRootfs{}, errors.New("Firecracker rootfs changed during geometry inspection")
		}
		c.remember(stamp, g)
	} else if expected > 0 && g.RawBytes != expected {
		return VerifiedRootfs{}, errors.New("Firecracker rootfs raw device length does not match diskSizeMB")
	} else if max := limits.MaxDiskBytes; max > 0 && (g.RawBytes > max || g.FilesystemBytes > max) {
		return VerifiedRootfs{}, fmt.Errorf("Firecracker rootfs size %d exceeds sandbox disk limit %d", g.RawBytes, max)
	} else if max := limits.MaxInodes; max > 0 && g.InodesCount > uint64(max) {
		return VerifiedRootfs{}, fmt.Errorf("Firecracker rootfs ext4 inode count %d exceeds sandbox inode limit %d", g.InodesCount, max)
	}
	return VerifiedRootfs{stamp, g}, nil
}

// Clone creates a new private inode, propagating geometry only from a verified,
// unchanged source descriptor to the descriptor we exclusively created.
func (c *RootfsCache) Clone(ctx context.Context, src, dst string, mode os.FileMode, verified VerifiedRootfs) error {
	return c.clone(ctx, src, dst, mode, verified, unix.IoctlFileClone)
}

func (c *RootfsCache) clone(ctx context.Context, src, dst string, mode os.FileMode, verified VerifiedRootfs, clone func(int, int) error) (err error) {
	if err = ctx.Err(); err != nil {
		return err
	}
	in, err := os.OpenFile(src, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	var before, after, target unix.Stat_t
	if err = unix.Fstat(int(in.Fd()), &before); err != nil {
		return err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG {
		return errors.New("Firecracker clone source is not a regular file")
	}
	checked := verified.geometry.RawBytes != 0
	if checked && verified.stamp != imageStamp(&before) {
		return errors.New("Firecracker rootfs changed before clone")
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer func() {
		// On failure only unlink the inode we created, not a replacement.
		if err != nil {
			_ = unix.Fstat(int(out.Fd()), &target)
		}
		if closeErr := out.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			var current unix.Stat_t
			if unix.Lstat(dst, &current) == nil && current.Dev == target.Dev && current.Ino == target.Ino {
				_ = os.Remove(dst)
			}
		} else if checked {
			c.mu.Lock()
			c.remember(imageStamp(&target), verified.geometry)
			c.mu.Unlock()
		}
	}()
	if before.Size > 0 {
		switch err = clone(int(out.Fd()), int(in.Fd())); err {
		case unix.EOPNOTSUPP, unix.EXDEV, unix.ENOTTY, unix.EINVAL:
			err = copySparseFile(ctx, in, out, before.Size)
		}
		if err != nil {
			return err
		}
	}
	if err = unix.Fstat(int(in.Fd()), &after); err != nil {
		return err
	}
	if imageStamp(&after) != imageStamp(&before) {
		return errors.New("Firecracker clone source changed during copy")
	}
	if mode != 0600 {
		if err = out.Chmod(mode); err != nil {
			return err
		}
	}
	if err = unix.Fstat(int(out.Fd()), &target); err != nil {
		return err
	}
	if target.Size != before.Size {
		return errors.New("Firecracker cloned disk length mismatch")
	}
	if err = unix.Lstat(dst, &after); err != nil || imageStamp(&after) != imageStamp(&target) {
		return errors.New("Firecracker clone destination changed during copy")
	}
	return ctx.Err()
}

// Copy only data extents. Cross-filesystem copy_file_range can itself return
// EXDEV; use positional I/O then, without materializing holes or trailing EOF.
func copySparseFile(ctx context.Context, in, out *os.File, size int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := out.Truncate(0); err != nil {
		return err
	}
	if err := out.Truncate(size); err != nil {
		return err
	}
	src, dst := int(in.Fd()), int(out.Fd())
	var buf []byte
	for pos := int64(0); pos < size; {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := unix.Seek(src, pos, unix.SEEK_DATA)
		if err == unix.ENXIO {
			break
		}
		var hole int64
		if err == nil {
			hole, err = unix.Seek(src, data, unix.SEEK_HOLE)
		}
		if err == unix.EINVAL || err == unix.EOPNOTSUPP {
			// Filesystems without sparse seeks can still copy in bounded
			// chunks. Skip all-zero chunks rather than expanding large holes.
			return copySparseBlocks(ctx, in, out, pos, size)
		}
		if err != nil {
			return err
		}
		if data < pos || hole <= data || hole > size {
			return errors.New("invalid Firecracker sparse file layout")
		}
		for pos = data; pos < hole; {
			if err := ctx.Err(); err != nil {
				return err
			}
			if buf == nil {
				off := pos
				n, err := unix.CopyFileRange(src, &off, dst, &pos, int(min(hole-pos, 4<<20)), 0)
				switch err {
				case nil:
					if n == 0 {
						return io.ErrUnexpectedEOF
					}
					continue
				case unix.EINTR:
					continue
				case unix.EXDEV, unix.EOPNOTSUPP, unix.EINVAL, unix.ENOSYS, unix.ENOTTY:
					buf = make([]byte, min(size, 128<<10))
				default:
					return err
				}
			}
			chunk := buf[:min(int64(len(buf)), hole-pos)]
			if _, err := in.ReadAt(chunk, pos); err != nil {
				return err
			}
			if _, err := out.WriteAt(chunk, pos); err != nil {
				return err
			}
			pos += int64(len(chunk))
		}
	}
	return ctx.Err()
}

func copySparseBlocks(ctx context.Context, in, out *os.File, pos, size int64) error {
	var zero [64 << 10]byte
	buf := make([]byte, min(int64(len(zero)), size-pos))
	for pos < size {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk := buf[:min(int64(len(buf)), size-pos)]
		if _, err := in.ReadAt(chunk, pos); err != nil {
			return err
		}
		if !bytes.Equal(chunk, zero[:len(chunk)]) {
			if _, err := out.WriteAt(chunk, pos); err != nil {
				return err
			}
		}
		pos += int64(len(chunk))
	}
	return ctx.Err()
}

// CloneRootfs lets the worker hand off an admitted disk before either restore
// mode. start still checks the destination stamp and its own quota policy.
func (d *Driver) CloneRootfs(ctx context.Context, src, dst string, verified VerifiedRootfs) error {
	return d.rootfs.Clone(ctx, src, dst, 0600, verified)
}

// SpawnRejectionProof is the helper's error output when no child was started
// or it proved the exact child had terminated. Older helpers omit the proof.
const SpawnRejectionProof = "spawn: no live child\n"

// ClaimRejectionProof is returned only after the helper has killed the
// caller's exact prepared birth without ever dispatching a resume.
const ClaimRejectionProof = "claim-resume: rejected before resume, VMM exited\n"

type claimRejectedError struct{ error }

func (e *claimRejectedError) Unwrap() error { return e.error }

// ClaimRejected is positive evidence of pre-resume rejection. No other
// error permits replay, and the caller must still retire the standby.
func ClaimRejected(err error) bool {
	var rejected *claimRejectedError
	return errors.As(err, &rejected)
}

type claimNotDispatchedError struct{ error }

func (e *claimNotDispatchedError) Unwrap() error { return e.error }

// ClaimNotDispatched reports that the helper never received claim-resume.
// The caller can retire the paused birth, but this does not permit replay.
func ClaimNotDispatched(err error) bool {
	var undispatched *claimNotDispatchedError
	return errors.As(err, &undispatched)
}

type spawnACKLostError struct{ cause error }

func (e *spawnACKLostError) Error() string { return "Firecracker spawn ACK lost: " + e.cause.Error() }
func (e *spawnACKLostError) Unwrap() error { return e.cause }

// SpawnACKLost reports that a spawn may have run without a trusted birth or
// a positive rejection. Its caller must not roll back using only the slot.
func SpawnACKLost(err error) bool {
	var lost *spawnACKLostError
	return errors.As(err, &lost)
}

type effectiveQoSKey struct{}

// WithEffectiveQoS binds the immutable launch budget to one execution, not
// to the shared driver, template, or snapshot.
func WithEffectiveQoS(ctx context.Context, q qos.WorkloadQoS) context.Context {
	if q == (qos.WorkloadQoS{}) && ctx.Value(effectiveQoSKey{}) == nil {
		return ctx
	}
	return context.WithValue(ctx, effectiveQoSKey{}, q)
}

func EffectiveQoS(ctx context.Context) qos.WorkloadQoS {
	q, _ := ctx.Value(effectiveQoSKey{}).(qos.WorkloadQoS)
	return q
}

// start materializes the per-VM disk and has the helper spawn the jailed VMM.
func (d *Driver) start(ctx context.Context, id, rootfs string, n Network, p Placement, opts startOptions) (RunIdentity, error) {
	q := EffectiveQoS(ctx)
	opts.configuration.DriveRateLimit, opts.configuration.NetworkRateLimit = q.DriveRateLimit, q.NetworkRateLimit
	airGapped := n.Slot != 0 && n.Namespace == "" && opts.configuration.Vsock != nil
	if opts.rewind && !airGapped {
		opts.configuration.RequestedConnLimit = q.NetworkConnLimit
	}
	if err := opts.configuration.Validate(opts.snapshotID != "", 1<<31-1); err != nil {
		return RunIdentity{}, err
	}
	v, err := d.vm(id)
	if err != nil {
		return RunIdentity{}, err
	}
	if !filepath.IsAbs(rootfs) || !filepath.IsAbs(d.Helper) {
		return RunIdentity{}, errors.New("helper and rootfs must be absolute")
	}
	index := n.Slot
	if airGapped {
		if index < 1 || index > 32767 {
			return RunIdentity{}, errors.New("invalid air-gapped network slot")
		}
	} else {
		index, err = strconv.Atoi(strings.TrimPrefix(n.Namespace, "cgvm-"))
		if err != nil || n.Namespace != fmt.Sprintf("cgvm-%d", index) || index < 1 || index > 32767 {
			return RunIdentity{}, errors.New("invalid network namespace")
		}
	}
	if err := opts.configuration.ValidateVsockPlacement(d.Root, id, index, airGapped); err != nil {
		return RunIdentity{}, err
	}
	var verified VerifiedRootfs
	if d.DiskLimits.MaxDiskBytes > 0 || d.DiskLimits.MaxInodes > 0 {
		verified, err = d.rootfs.Verify(rootfs, 0, d.DiskLimits)
		if err != nil {
			return RunIdentity{}, err
		}
	}
	if err = os.MkdirAll(filepath.Dir(v.Dir), 0700); err != nil {
		return RunIdentity{}, err
	}
	if err = os.MkdirAll(v.Dir, 0700); err != nil {
		return RunIdentity{}, err
	}
	target := filepath.Join(v.Dir, "rootfs.ext4")
	if rootfs != target {
		if err = d.CloneRootfs(ctx, rootfs, target, verified); err != nil {
			return RunIdentity{}, fmt.Errorf("reflink rootfs: %w", err)
		}
	} else if verified.stamp.mode&07777 != 0600 {
		// chmod, even with the same mode, invalidates ctime.
		if err = os.Chmod(target, 0600); err != nil {
			return RunIdentity{}, err
		}
	}
	args := []string{"spawn", "--id", id, "--slot", strconv.Itoa(index)}
	if airGapped {
		args = append(args, "--no-nic")
	}
	mode := "cold"
	if opts.snapshotID != "" {
		mode = "load"
		if opts.standby {
			mode = "standby"
		}
		args = append(args, "--snapshot", opts.snapshotID)
		if opts.rewind {
			args = append(args, "--rewind")
		}
		if opts.uffd {
			args = append(args, "--uffd")
		}
	}
	if p.Name != "" {
		args = append(args, "--group", p.Name)
	}
	payload, err := json.Marshal(opts.configuration)
	if err != nil {
		return RunIdentity{}, err
	}
	var ackCtx context.Context
	if opts.standby {
		ackCtx, _ = ctx.Value(standbySpawnACKKey{}).(context.Context)
	}
	out, err := d.helperInputWithACK(ctx, ackCtx, payload, args...)
	if err != nil {
		return RunIdentity{}, err
	}
	var r RunIdentity
	if err = json.Unmarshal(out, &r); err != nil {
		return RunIdentity{}, &spawnACKLostError{err}
	}
	if r.PID <= 1 || r.StartTicks == 0 {
		return RunIdentity{}, &spawnACKLostError{errors.New("invalid helper spawn identity")}
	}
	// The monitor socket remains root-only until root performs the first guest
	// execution under current-policy authorization and hands the socket over.
	args = append(args[:0], "boot", "--id", id, "--slot", strconv.Itoa(index), "--mode", mode)
	if opts.standby {
		if err = ctx.Err(); err != nil {
			return r, err
		}
		args = r.appendBirthFlags(args)
	}
	_, err = d.helper(ctx, args...)
	return r, err
}
func stderr(err error) string {
	var e *exec.ExitError
	if errors.As(err, &e) {
		return string(e.Stderr)
	}
	return ""
}
func (d *Driver) Boot(ctx context.Context, id string, m Machine, rootfs string, n Network, p Placement, args string) (r RunIdentity, err error) {
	return d.start(ctx, id, rootfs, n, p, startOptions{configuration: SpawnConfiguration{
		VCPUs: m.VCPUs, MemoryMiB: m.MemoryMiB, BootArgs: args, VolumeSlots: m.VolumeSlots, Balloon: m.Balloon,
		VolumePaths: m.VolumePaths, ReadOnlyDrives: m.ReadOnlyDrives, Vsock: m.Vsock, SharedFSSock: m.SharedFSSock,
	}})
}
func (d *Driver) Restore(ctx context.Context, id string, s Snapshot, rootfs string, n Network, p Placement) (RunIdentity, error) {
	return d.restoreFile(ctx, id, s, rootfs, n, p, false)
}

// PrepareStandby leaves a file-backed template paused in helper custody.
// As with Restore, a boot error after spawn still returns the exact birth.
func (d *Driver) PrepareStandby(ctx context.Context, id string, s Snapshot, rootfs string, n Network, p Placement) (RunIdentity, error) {
	return d.restoreFile(ctx, id, s, rootfs, n, p, true)
}

func (d *Driver) restoreFile(ctx context.Context, id string, s Snapshot, rootfs string, n Network, p Placement, standby bool) (RunIdentity, error) {
	if !filepath.IsAbs(s.Mem) || !filepath.IsAbs(s.State) {
		return RunIdentity{}, errors.New("snapshot paths must be absolute")
	}
	snapshot, err := d.snapshotID(s)
	if err != nil {
		return RunIdentity{}, err
	}
	if standby {
		airGapped := n.Slot >= 1 && n.Namespace == "" && s.Vsock != nil
		networked := n.Slot == 0 && n.Namespace != "" && s.Vsock == nil
		if s.Rewind || !IsTemplateSnapshotID(snapshot) || (!airGapped && !networked) || s.SharedFSSock != "" || len(s.VolumePaths) != 0 {
			return RunIdentity{}, errors.New("standby requires a fresh template with matching network mode and without attached volumes or sharedfs")
		}
	}
	return d.start(ctx, id, rootfs, n, p, startOptions{
		snapshotID: snapshot, rewind: s.Rewind, standby: standby, configuration: s.spawnConfiguration(),
	})
}

func validStandbyBirth(id string, slot int, run RunIdentity) bool {
	return validID.MatchString(id) && slot >= 1 && slot <= 32767 && run.PID > 1 && run.StartTicks != 0
}

// ClaimStandby consumes one prepared birth. An error without ClaimRejected or
// ClaimNotDispatched leaves execution uncertain.
func (d *Driver) ClaimStandby(ctx context.Context, id string, slot int, run RunIdentity, cfg ClaimConfiguration) error {
	if !validStandbyBirth(id, slot, run) {
		return &claimNotDispatchedError{errors.New("invalid standby birth")}
	}
	if err := cfg.validate(); err != nil {
		return &claimNotDispatchedError{err}
	}
	input, err := json.Marshal(cfg)
	if err != nil {
		return &claimNotDispatchedError{err}
	}
	args := run.appendBirthFlags([]string{"claim-resume", "--id", id, "--slot", strconv.Itoa(slot)})
	_, err = d.helperInput(ctx, input, args...)
	return err
}

// ClaimStandbyNetwork replaces the anonymous policy of an exact paused birth.
// It does not resume the VMM.
func (d *Driver) ClaimStandbyNetwork(ctx context.Context, id string, slot int, run RunIdentity, plan NetworkPlan) (NetworkResult, error) {
	if !validStandbyBirth(id, slot, run) {
		return NetworkResult{}, errors.New("invalid standby birth")
	}
	input, err := json.Marshal(plan)
	if err != nil || len(input) > NetworkInputLimit {
		return NetworkResult{}, errors.New("invalid network helper input")
	}
	args := run.appendBirthFlags([]string{"net-claim", "--id", id, "--slot", strconv.Itoa(slot)})
	var out []byte
	err = networkMutations.run(ctx, args[0], func() error {
		var err error
		out, err = d.helperInput(ctx, input, args...)
		return err
	})
	if err != nil {
		return NetworkResult{}, err
	}
	result, err := decodeNetworkResult(out, slot, plan.Policy, "claimed")
	if err != nil {
		return NetworkResult{}, err
	}
	if result.Receipt.Generation != 1 {
		return NetworkResult{}, errors.New("invalid claimed network receipt generation")
	}
	return result, nil
}

// RestoreWithUFFD uses the caller's listener as the only RAM source. Mem
// may be omitted for a diff; only the snapshot ID and mode go to root.
func (d *Driver) RestoreWithUFFD(ctx context.Context, id string, s Snapshot, rootfs string, n Network, p Placement, uffdSock string) (RunIdentity, error) {
	snapshot, err := d.snapshotID(s)
	if err != nil {
		return RunIdentity{}, err
	}
	expected, err := d.UFFDSocketPath(id)
	if err != nil {
		return RunIdentity{}, err
	}
	if uffdSock != expected || filepath.Clean(d.Root) != d.Root {
		return RunIdentity{}, errors.New("UFFD socket must be the VM's canonical uffd.sock")
	}
	if err := checkUFFDSocket(filepath.Dir(expected), os.Geteuid()); err != nil {
		return RunIdentity{}, fmt.Errorf("check UFFD socket: %w", err)
	}
	return d.start(ctx, id, rootfs, n, p, startOptions{
		snapshotID: snapshot, uffd: true, rewind: s.Rewind, configuration: s.spawnConfiguration(),
	})
}
func (d *Driver) Pause(ctx context.Context, id string) error {
	return d.api(ctx, id, "PATCH", "/vm", map[string]string{"state": "Paused"})
}
func (d *Driver) Resume(ctx context.Context, id string) error {
	if _, err := d.vm(id); err != nil {
		return err
	}
	_, err := d.helper(ctx, "resume", "--id", id)
	return err
}

// CreateSnapshot has the jailed VMM write a Full snapshot into its private
// output directory, then the helper adopts the files into dest (node-owned,
// existing). The VMM never gets write access outside its jail.
func (d *Driver) CreateSnapshot(ctx context.Context, id, dest string) error {
	return d.createSnapshot(ctx, id, dest, "Full", false)
}

// CreateDiffSnapshot creates a Diff snapshot and adopts it into dest under
// the same jail and destination rules as CreateSnapshot.
func (d *Driver) CreateDiffSnapshot(ctx context.Context, id, dest string) error {
	return d.createSnapshot(ctx, id, dest, "Diff", false)
}

// CreateEphemeralSnapshot stages a Full for immediate encoding. The caller
// must durably publish the encoded payloads, not the adopted staging files.
func (d *Driver) CreateEphemeralSnapshot(ctx context.Context, id, dest string) error {
	return d.createSnapshot(ctx, id, dest, "Full", true)
}

// CreateEphemeralDiffSnapshot stages a Diff under the same durability contract.
func (d *Driver) CreateEphemeralDiffSnapshot(ctx context.Context, id, dest string) error {
	return d.createSnapshot(ctx, id, dest, "Diff", true)
}

func (d *Driver) createSnapshot(ctx context.Context, id, dest, snapshotType string, ephemeral bool) error {
	if _, err := d.vm(id); err != nil {
		return err
	}
	snapshot, err := d.snapshotDirID(dest)
	if err != nil {
		return err
	}
	if err = d.api(ctx, id, "PUT", "/snapshot/create", map[string]any{
		"snapshot_type":       snapshotType,
		"snapshot_path":       jailOut + "/snapshot.state",
		"mem_file_path":       jailOut + "/snapshot.mem",
		"sync_snapshot_files": snapshotType != "Diff",
	}); err != nil {
		return err
	}
	args := []string{"adopt", "--id", id, "--snapshot", snapshot}
	if ephemeral {
		args = append(args, "--ephemeral")
	}
	_, err = d.helper(ctx, args...)
	return err
}

// State reports the VMM's own instance state ("Running", "Paused", ...). It is
// an observation of the last completed transition, never an ACK for one.
func (d *Driver) State(ctx context.Context, id string) (string, error) {
	out, err := d.call(ctx, id, "GET", "/", nil, 200)
	if err != nil {
		return "", err
	}
	var info struct {
		ID    string `json:"id"`
		State string `json:"state"`
	}
	if json.Unmarshal(out, &info) != nil || info.ID != id || info.State == "" {
		return "", errors.New("Firecracker instance info is invalid")
	}
	return info.State, nil
}

func (d *Driver) jailConfig() (JailConfig, error) {
	load := d.loadAPIJailConfig
	if load == nil {
		load = LoadJailConfig
	}
	return load(JailConfigPath)
}

func (d *Driver) api(ctx context.Context, id, method, path string, body any) error {
	_, err := d.call(ctx, id, method, path, body, 204)
	return err
}
func (d *Driver) call(ctx context.Context, id, method, path string, body any, want int) ([]byte, error) {
	if path == "/actions" || path == "/snapshot/load" {
		return nil, errors.New("first guest execution is helper-owned")
	}
	if _, err := d.vm(id); err != nil {
		return nil, err
	}
	config, err := d.jailConfig()
	if err != nil {
		return nil, err
	}
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(b)
	}
	// sun_path is 108 bytes; deep Homes plus SID-length VM ids exceed it. Dial
	// through a directory descriptor so the socket path length is constant.
	dirfd, err := unix.Open(filepath.Join(config.StateDir, "vms", id, "root", "run"), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dirfd)
	sock := fmt.Sprintf("/proc/self/fd/%d/api.sock", dirfd)
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, method, "http://firecracker"+path, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Transport: transport, Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if resp.StatusCode != want {
		return nil, fmt.Errorf("Firecracker %s %s: %s: %s", method, path, resp.Status, out)
	}
	return out, nil
}

// Reaping between open and read of /proc/<pid>/stat can return ESRCH.
func isProcStatGone(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH)
}

// ProcessIdentity reads the kernel process start time, preventing PID reuse errors.
func ProcessIdentity(pid int) (RunIdentity, bool, error) {
	// Pin the group before reading its identity. Reading stat first could pair
	// an exited group's start ticks with a recycled PID's live pidfd.
	fd, err := unix.PidfdOpen(pid, 0)
	if errors.Is(err, unix.ESRCH) {
		return RunIdentity{}, false, nil
	}
	if err != nil {
		return RunIdentity{}, false, err
	}
	defer unix.Close(fd)
	return pinnedProcessIdentity(pid, fd)
}

func pinnedProcessIdentity(pid, fd int) (RunIdentity, bool, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if isProcStatGone(err) {
		return RunIdentity{}, false, nil
	}
	if err != nil {
		return RunIdentity{}, false, err
	}
	end := strings.LastIndexByte(string(b), ')')
	if end < 0 {
		return RunIdentity{}, false, errors.New("malformed proc stat")
	}
	fields := strings.Fields(string(b[end+1:]))
	if len(fields) < 20 {
		return RunIdentity{}, false, errors.New("short proc stat")
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return RunIdentity{}, false, err
	}
	identity := RunIdentity{pid, ticks}
	// A zombie group leader can still have live worker threads. pidfd POLLIN
	// becomes ready only after the entire thread group has exited. If the PID
	// was recycled during the stat read, the pinned original group has exited
	// and this fd is readable. Never report its replacement as live.
	exited, err := pollGroupExit(fd, 0)
	return identity, !exited, err
}

// Status includes the root-recorded paging custody of the current run.
func (d *Driver) Status(ctx context.Context, id string) (Status, error) {
	s, err := d.statusSlot(ctx, id, 0)
	if err != nil && ctx.Err() != nil {
		return Status{}, ctx.Err()
	}
	return s, err
}

// StatusSlot takes the helper's exact slot lock even when the ID index has
// no entry yet. Zero must never silently select an unlocked index lookup.
func (d *Driver) StatusSlot(ctx context.Context, id string, slot int) (Status, error) {
	if slot < 1 || slot > 32767 {
		return Status{}, errors.New("invalid status slot")
	}
	return d.statusSlot(ctx, id, slot)
}

func (d *Driver) statusSlot(ctx context.Context, id string, slot int) (Status, error) {
	var s Status
	if _, err := d.vm(id); err != nil {
		return s, err
	}
	args := []string{"status", "--id", id}
	if slot > 0 {
		args = append(args, "--slot", strconv.Itoa(slot))
	}
	out, err := d.helper(ctx, args...)
	if err != nil {
		return s, err
	}
	if err = json.Unmarshal(out, &s); err != nil {
		return s, err
	}
	if slot > 0 && s.Slot != 0 && s.Slot != slot {
		return s, errors.New("invalid helper slot status")
	}
	return s, nil
}
func (d *Driver) Alive(id string) (RunIdentity, bool, error) {
	return d.AliveContext(context.Background(), id)
}

// AliveContext bounds the helper status lookup by the caller's proof lifetime.
func (d *Driver) AliveContext(ctx context.Context, id string) (RunIdentity, bool, error) {
	s, err := d.Status(ctx, id)
	return s.Run, s.Alive, err
}

// KillUFFDRun fences only the observed run. The helper checks both identity
// fields under the slot lock. Normal removal still owns disk/network cleanup.
func (d *Driver) KillUFFDRun(ctx context.Context, id string, slot int, run RunIdentity) error {
	if !validID.MatchString(id) || slot < 1 || slot > 32767 || run.PID <= 0 || run.StartTicks == 0 {
		return errors.New("invalid UFFD run identity")
	}
	_, err := d.helper(ctx, "kill", "--id", id, "--slot", strconv.Itoa(slot),
		"--pid", strconv.Itoa(run.PID), "--start-ticks", strconv.FormatUint(run.StartTicks, 10))
	return err
}

func validDeadSlotIdentity(id string, slot int, run RunIdentity) bool {
	return validID.MatchString(id) && slot >= 1 && slot <= 32767 &&
		(run == (RunIdentity{}) || run.PID > 1 && run.StartTicks != 0)
}

// CleanDeadSlot only retires the observed, dead air-gapped slot.
func (d *Driver) CleanDeadSlot(ctx context.Context, id string, slot int, run RunIdentity) error {
	if !validDeadSlotIdentity(id, slot, run) {
		return errors.New("invalid dead slot identity")
	}
	args := run.appendBirthFlags([]string{"clean", "--id", id, "--slot", strconv.Itoa(slot)})
	_, err := d.helper(ctx, args...)
	return err
}

// DownDeadNetwork only retires the observed, dead networked slot. Zero birth
// flags require the helper to prove that the reservation never had a VMM.
func (d *Driver) DownDeadNetwork(ctx context.Context, id string, slot int, run RunIdentity) error {
	if !validDeadSlotIdentity(id, slot, run) {
		return errors.New("invalid dead slot identity")
	}
	var birthFlags [4]string
	_, err := invokeNetwork(WithHelperSocket(ctx, d.HelperSocket), d.Helper, id, slot, "net-down", nil, run.appendBirthFlags(birthFlags[:0])...)
	return err
}

// StopForRewind waits for the exact slot's VMM to exit but leaves its root
// jail and slot in custody. The replacement spawn removes the dead jail under
// the slot lock; normal KillSlot remains the rollback path.
func (d *Driver) StopForRewind(ctx context.Context, id string, slot int) error {
	if !validID.MatchString(id) || slot < 1 || slot > 32767 {
		return errors.New("invalid rewind slot")
	}
	if _, err := d.helper(ctx, "kill", "--id", id, "--slot", strconv.Itoa(slot)); err != nil {
		return err
	}
	return d.CloseUFFD(id)
}

func (d *Driver) Kill(ctx context.Context, id string) error {
	return d.killWithSlot(ctx, id, 0)
}
func (d *Driver) KillSlot(ctx context.Context, id string, slot int) error {
	if slot < 1 || slot > 32767 {
		return d.killWithSlot(ctx, id, 0)
	}
	return d.killWithSlot(ctx, id, slot)
}
func (d *Driver) killWithSlot(ctx context.Context, id string, slot int) (err error) {
	v, err := d.vm(id)
	if err != nil {
		return err
	}
	s, err := d.statusSlot(ctx, id, slot)
	if err != nil {
		return err
	}
	if s.Slot != 0 {
		if _, err = d.helper(ctx, "kill", "--id", id, "--slot", strconv.Itoa(s.Slot)); err != nil {
			return err
		}
	}
	// A failed status or kill is not proof of absence. Keep paging until
	// the helper has confirmed that the guest can no longer fault.
	if uffdErr := d.CloseUFFD(id); uffdErr != nil {
		defer func() { err = errors.Join(err, uffdErr) }()
	}
	// The node owns the disk directory. Remove it while the root slot
	// still reserves this VM ID; air-gapped clean releases both.
	if err = os.RemoveAll(v.Dir); err != nil {
		return err
	}
	if s.Slot != 0 {
		_, err = d.helper(ctx, "clean", "--id", id, "--slot", strconv.Itoa(s.Slot))
	}
	return err
}

// Inventory is recovery evidence. A missing disposition is not evidence
// that a VM never ran. This contract does not apply to legacy slot files.
func (e *ListEntry) UnmarshalJSON(data []byte) error {
	fields, err := objectFields(data, "id", "slot", "run", "alive", "uffd", "pager", "namespace", "executionStarted", "standbyState")
	if err != nil {
		return err
	}
	if fields["executionStarted"] == nil || fields["standbyState"] == nil {
		return errors.New("missing helper execution disposition")
	}
	for _, key := range []string{"run", "pager"} {
		if raw, ok := fields[key]; ok {
			if _, err := objectFields(raw, "PID", "StartTicks"); err != nil {
				return fmt.Errorf("invalid helper %s identity: %w", key, err)
			}
		}
	}
	type wire ListEntry
	var entry wire
	if err := json.Unmarshal(data, &entry); err != nil {
		return err
	}
	switch entry.StandbyState {
	case "":
	case StandbyPrepared, StandbyClaiming:
		if entry.ExecutionStarted {
			return errors.New("helper reported execution on a standby")
		}
	default:
		return errors.New("invalid helper standby state")
	}
	*e = ListEntry(entry)
	return nil
}

// ListEntries retains slot and process identities for recovery decisions.
func (d *Driver) ListEntries(ctx context.Context) ([]ListEntry, error) {
	out, err := d.helper(ctx, "list")
	if err != nil {
		return nil, err
	}
	var entries []ListEntry
	if err = json.Unmarshal(out, &entries); err != nil {
		return nil, err
	}
	if entries == nil {
		return nil, errors.New("missing helper inventory")
	}
	return entries, nil
}

func (d *Driver) List() ([]string, error) {
	entries, err := d.ListEntries(context.Background())
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.Alive {
			ids = append(ids, e.ID)
		}
	}
	return ids, nil
}
func (d *Driver) helper(ctx context.Context, args ...string) ([]byte, error) {
	return d.helperInput(ctx, nil, args...)
}

func (d *Driver) helperInput(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	return d.helperInputWithACK(ctx, nil, input, args...)
}

func (d *Driver) helperInputWithACK(ctx, ackCtx context.Context, input []byte, args ...string) ([]byte, error) {
	spawn := len(args) > 0 && args[0] == "spawn"
	claimResume := len(args) > 0 && args[0] == "claim-resume"
	netClaim := len(args) > 0 && args[0] == "net-claim"
	claim := claimResume || netClaim
	if len(args) > 0 {
		// Keep net-claim's mutation permits through the bounded daemon reply.
		res, used, dispatched, err := callHelperDaemonWithACK(WithHelperSocket(ctx, d.HelperSocket), d.Helper, args[0], args[1:], input, netClaim, ackCtx)
		if used {
			if res.FD != nil {
				_ = res.FD.Close()
			}
			if err != nil {
				var rejection *HelperDaemonError
				if spawn && dispatched && (!errors.As(err, &rejection) || string(res.Output) != SpawnRejectionProof) {
					err = &spawnACKLostError{err}
				}
				if claimResume && !dispatched {
					err = &claimNotDispatchedError{err}
				} else if claim && dispatched && errors.As(err, &rejection) && string(res.Output) == ClaimRejectionProof {
					err = &claimRejectedError{err}
				}
				return nil, err
			}
			return res.Output, nil
		}
	}
	guardACK := ackCtx != nil
	if !guardACK {
		ackCtx = ctx
	}
	command := exec.CommandContext(ackCtx, "sudo", append([]string{"-n", d.Helper}, args...)...)
	if len(args) > 0 && (spawn || claim || args[0] == "boot" || args[0] == "status") && ackCtx.Done() != nil {
		// A cancelled sudo process may leave a descendant holding the output
		// pipes. Bound the wait for those pipes as well as the process itself.
		command.WaitDelay = time.Second
	}
	if input != nil {
		command.Stdin = bytes.NewReader(input)
	}
	if guardACK {
		if err := ctx.Err(); err != nil {
			if claimResume {
				err = &claimNotDispatchedError{err}
			}
			return nil, err
		}
	}
	out, err := command.Output()
	if err != nil {
		cause := fmt.Errorf("vmm-helper: %w (%s)", err, stderr(err))
		var exit *exec.ExitError
		if spawn && command.Process != nil && (!errors.As(err, &exit) || exit.ExitCode() != 1 || string(out) != SpawnRejectionProof) {
			cause = &spawnACKLostError{cause}
		}
		if claimResume && command.Process == nil {
			cause = &claimNotDispatchedError{cause}
		} else if claim && errors.As(err, &exit) && exit.ExitCode() == 1 && string(out) == ClaimRejectionProof {
			cause = &claimRejectedError{cause}
		}
		return nil, cause
	}
	return out, nil
}
func (d *Driver) snapshotDirID(dir string) (string, error) {
	id := filepath.Base(dir)
	if !ValidSnapshotID(id) || dir != filepath.Join(d.Root, "snapshots", id) {
		return "", errors.New("snapshot must be directly beneath Home/snapshots")
	}
	return id, nil
}
func (d *Driver) snapshotID(s Snapshot) (string, error) {
	dir := filepath.Dir(s.State)
	id, err := d.snapshotDirID(dir)
	if err != nil || s.State != filepath.Join(dir, "snapshot.state") || s.Mem != "" && s.Mem != filepath.Join(dir, "snapshot.mem") {
		return "", errors.New("invalid snapshot input layout")
	}
	return id, nil
}

// KillIdentity is shared with the privileged helper. It never signals a recycled PID.
func KillIdentity(r RunIdentity) error {
	fd, err := unix.PidfdOpen(r.PID, 0)
	if errors.Is(err, unix.ESRCH) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	current, alive, err := pinnedProcessIdentity(r.PID, fd)
	if err != nil {
		return err
	}
	if !alive || current != r {
		return nil
	}
	if err = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	exited, err := pollGroupExit(fd, 10*time.Second)
	if err != nil {
		return err
	}
	if !exited {
		return errors.New("process did not exit after SIGKILL")
	}
	return nil
}

// pollGroupExit reports whether the pidfd's whole thread group has exited
// within timeout. poll(2) is never restarted after a signal handler runs, and
// the Go runtime signals its own threads (SIGURG preemption). Retry ordinary
// interruptions, but bound retries after the deadline to retain uncertainty
// rather than hang forever during a sustained signal storm.
func pollGroupExit(fd int, timeout time.Duration) (bool, error) {
	return pollGroupExitWith(fd, timeout, unix.Poll)
}

func pollGroupExitWith(fd int, timeout time.Duration, poll func([]unix.PollFd, int) (int, error)) (bool, error) {
	deadline := time.Now().Add(timeout)
	lateInterruptions := 0
	for {
		remaining := time.Until(deadline)
		if remaining < 0 {
			remaining = 0
		}
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		_, err := poll(p, int(remaining.Milliseconds()))
		if errors.Is(err, unix.EINTR) {
			if remaining == 0 {
				lateInterruptions++
				if lateInterruptions >= 1000 {
					return false, err
				}
			}
			continue
		}
		if err != nil {
			return false, err
		}
		return p[0].Revents != 0, nil
	}
}

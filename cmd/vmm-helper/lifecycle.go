package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cwj2001/cellglen/internal/helperpolicy"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

// Only the daemon has an authenticated caller PID. In CLI mode the direct
// parent may be sudo, not the owner of the UFFD listener.
type spawnPeerPIDKey struct{}

type spawnSpec struct {
	ID                      string
	Index                   int
	Snapshot, Cgroup        string
	UFFD, AirGapped, Rewind bool
	Pager                   firecracker.RunIdentity
	Configuration           firecracker.SpawnConfiguration
	// Non-nil only from withID, after reloading under the same slot lock.
	lockedRecord *state
}

func (h *authority) recordSpawn(s *state, spec spawnSpec, run firecracker.RunIdentity) error {
	stamp, err := h.binaryIdentity()
	if err != nil {
		return err
	}
	s.BinaryStamp = &stamp
	s.StandbyState = ""
	s.ClaimAttempted = false
	s.NetworkClaiming, s.NetworkClaimed = false, false
	s.SpawnConfiguration = spec.Configuration
	if spec.Rewind && !spec.AirGapped {
		// The running filter keeps its installed limit until a full replacement.
		s.RequestedConnLimit = spec.Configuration.RequestedConnLimit
	}
	s.SpawnConfiguration.RequestedConnLimit = nil
	s.SnapshotID = spec.Snapshot
	s.UFFD = spec.UFFD
	s.Pager = spec.Pager
	s.ExecutionStarted = false
	s.DriveFastRefillBytes, s.DriveFastRefillOps = false, false
	s.VMM = run
	s.SerialAppend = true
	return nil
}

type captureFile struct {
	Device, Inode uint64
	Size          int64
}

func (h *authority) copiedCaptureExists(dest *os.File, name string, want captureFile) (bool, error) {
	f, err := beneath(dest, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	st, err := statFile(f)
	if err != nil {
		return false, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || int(st.Uid) != h.config.NodeUID || uint64(st.Dev) != want.Device || st.Ino != want.Inode || st.Size != want.Size {
		return false, os.ErrExist
	}
	return true, nil
}

// All data allocation runs without root credentials, into node-owned temporary
// inodes. A single child copies exactly the files still pending publication.
func (h *authority) prepareCaptureCopies(peerGID int, dest *os.File, pairs []captureCopyPair, copyContents captureCopyFunc) error {
	for i := range pairs {
		pair := &pairs[i]
		if err := captureUnchanged(pair.source, pair.checked); err != nil {
			return err
		}
		tmp, err := os.CreateTemp(fdPath(int(dest.Fd())), ".vmm-capture-")
		if err != nil {
			return err
		}
		pair.target = tmp
		if err = tmp.Chown(h.config.NodeUID, peerGID); err != nil {
			return err
		}
	}
	return copyContents(peerGID, pairs)
}

func discardCaptureCopies(dest *os.File, pairs []captureCopyPair) {
	for _, pair := range pairs {
		if pair.target != nil {
			_ = unix.Unlinkat(int(dest.Fd()), filepath.Base(pair.target.Name()), 0)
			pair.target.Close()
		}
	}
}

func (h *authority) publishCapture(dest *os.File, name string, pair *captureCopyPair, ephemeral bool, record func(captureFile) error) error {
	if err := captureUnchanged(pair.source, pair.checked); err != nil {
		return err
	}
	tmp := pair.target
	if err := tmp.Chmod(firecracker.RestoreInputMode); err != nil {
		return err
	}
	if !ephemeral {
		if err := tmp.Sync(); err != nil {
			return err
		}
	}
	st, err := statFile(tmp)
	if err != nil {
		return err
	}
	if st.Size != pair.checked.Size {
		return errors.New("copied capture has unexpected size")
	}
	// Pin the exact inode through publication without keeping the writer
	// open. A failed writer close must leave no proof that replay can accept.
	pin, err := unix.Open(fdPath(int(tmp.Fd())), unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(pin)
	identity := captureFile{Device: uint64(st.Dev), Inode: st.Ino, Size: pair.checked.Size}
	tmpName := filepath.Base(tmp.Name())
	closeCapture := h.closeCapture
	if closeCapture == nil {
		closeCapture = (*os.File).Close
	}
	pair.target = nil // We now own cleanup, including a failed close.
	if err = closeCapture(tmp); err == nil {
		err = record(identity)
	}
	if err == nil {
		err = unix.Renameat2(int(dest.Fd()), tmpName, int(dest.Fd()), name, unix.RENAME_NOREPLACE)
	}
	if err != nil {
		return errors.Join(err, unix.Unlinkat(int(dest.Fd()), tmpName, 0))
	}
	ok, err := h.copiedCaptureExists(dest, name, identity)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("published capture disappeared")
	}
	if !ephemeral {
		return dest.Sync()
	}
	return nil
}

func copiedCaptureExists(dest *os.File, name string, want captureFile) (bool, error) {
	return current.copiedCaptureExists(dest, name, want)
}

func copyCapture(source, dest *os.File, name string, checked captureStamp, record func(captureFile) error) error {
	h := current
	limit, err := h.config.CaptureLimitBytes()
	if err != nil {
		return err
	}
	if checked.Size < 0 || checked.Size > limit {
		return errors.New("capture exceeds configured maxCaptureMiB")
	}
	pairs := []captureCopyPair{{source: source, checked: checked}}
	defer discardCaptureCopies(dest, pairs)
	if err = h.prepareCaptureCopies(h.gid, dest, pairs, h.copyCaptureContents); err != nil {
		return err
	}
	return h.publishCapture(dest, name, &pairs[0], false, record)
}

func requestSocket() (*os.File, *os.File, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	return os.NewFile(uintptr(fds[0]), "parent"), os.NewFile(uintptr(fds[1]), "child"), nil
}
func mkdir(dir *os.File, name string, mode uint32, uid, gid int) (*os.File, error) {
	if err := unix.Mkdirat(int(dir.Fd()), name, mode); err != nil {
		return nil, err
	}
	f, err := beneath(dir, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	if uid != 0 {
		err = f.Chown(uid, gid)
	}
	if err == nil {
		err = f.Chmod(os.FileMode(mode))
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func validateJailerStat(dir, file unix.Stat_t, owner uint32) bool {
	return dir.Uid == owner && dir.Mode&unix.S_IFMT == unix.S_IFDIR && dir.Mode&0022 == 0 &&
		file.Uid == owner && file.Mode&unix.S_IFMT == unix.S_IFREG &&
		file.Mode&0100 != 0 && file.Mode&06022 == 0
}

// A missing or untrusted optional jailer always selects the built-in Go jail.
// Pin both lookups: even a rename of an ancestor can't change what we execute.
func resolveJailerBinary(exe string, owner uint32, configured string) *os.File {
	path := configured
	if override := os.Getenv("CELLGLEN_VMM_JAILER_PATH"); override != "" {
		path = override
	}
	if path == "" {
		path = filepath.Join(filepath.Dir(exe), "vmm-jailer")
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil
	}
	parent, name := filepath.Split(path)
	dir, err := absolute(parent+".", unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return nil
	}
	defer dir.Close()
	ds, err := statFile(dir)
	if err != nil {
		return nil
	}
	f, err := beneath(dir, name, unix.O_PATH, 0)
	if err != nil {
		return nil
	}
	st, err := statFile(f)
	if err != nil || !validateJailerStat(ds, st, owner) {
		f.Close()
		return nil
	}
	return f
}

func jailCommand(exe string, jailer *os.File, files []*os.File) *exec.Cmd {
	if jailer == nil {
		c := exec.Command(exe, "jail")
		c.ExtraFiles = files
		return c
	}
	// Append the pin after the request and mount fds so their numbers don't
	// change. The jailer's close_range marks it CLOEXEC before Firecracker.
	c := exec.Command(fdPath(3 + len(files)))
	c.ExtraFiles = append(files, jailer)
	c.Env = []string{"PATH=/"}
	return c
}

// VMMJ v2: 68-byte big-endian header (magic, version byte, zero reserved byte,
// ID length, uint32 flags, path length, UID, 12 descriptors), then raw ID and
// root path bytes. Optional fields follow in order: placeholders, volume
// images, RO drives, sharedfs socket, OOM score adjustment. See cmd/vmm-jailer/main.c.
const (
	jailVersion    = 2
	jailHeaderSize = 68

	jailFlagUFFD        uint32 = 1 << 0
	jailFlagMemoryMerge uint32 = 1 << 1
	jailFlagVolumes     uint32 = 1 << 2
	jailFlagAirGapped   uint32 = 1 << 3
	jailFlagVsock       uint32 = 1 << 4
	jailFlagRODrives    uint32 = 1 << 5
	jailFlagDevDir      uint32 = 1 << 6
	jailFlagSharedFS    uint32 = 1 << 7
	jailFlagOOMScoreAdj uint32 = 1 << 8
)

// jailerMemoryMerge reports the operator opt-in to process-wide KSM.
func jailerMemoryMerge(configured bool) bool {
	if v := os.Getenv("CELLGLEN_VMM_JAILER_MEMORY_MERGE"); v != "" {
		return v == "1" || strings.EqualFold(v, "true")
	}
	return configured
}

func encodeJailSpecBinary(s jailSpec, memoryMerge bool, oomScoreAdj *int) ([]byte, error) {
	if !identifier.MatchString(s.ID) || !filepath.IsAbs(s.RootPath) ||
		len(s.RootPath) >= unix.PathMax || strings.IndexByte(s.RootPath, 0) >= 0 {
		return nil, errors.New("invalid jail id or root path")
	}
	if s.UID <= 0 || uint64(s.UID) >= math.MaxUint32 {
		return nil, errors.New("invalid jail uid")
	}
	if err := s.validateDescriptors(); err != nil {
		return nil, err
	}
	size := jailHeaderSize + len(s.ID) + len(s.RootPath)
	if s.Placeholders[0] != 0 {
		size += 8 * len(s.Placeholders)
	}
	if s.ReadOnlyDrives[0] != 0 {
		size += 4 * len(s.ReadOnlyDrives)
	} else if s.ReadOnlyDrives[1] != 0 {
		return nil, errors.New("missing first read-only drive")
	}
	if s.SharedFSSock != 0 {
		size += 4
	}
	if oomScoreAdj != nil {
		if *oomScoreAdj < 0 || *oomScoreAdj > 1000 {
			return nil, errors.New("invalid jail oom_score_adj")
		}
		size += 4
	}
	buf := make([]byte, jailHeaderSize, size)
	copy(buf, "VMMJ")
	buf[4] = jailVersion
	var flags uint32
	if s.UFFD {
		flags |= jailFlagUFFD
	}
	if memoryMerge {
		flags |= jailFlagMemoryMerge
	}
	if s.AirGapped {
		flags |= jailFlagAirGapped
	}
	if s.Vsock {
		flags |= jailFlagVsock
	}
	if s.DevDir {
		flags |= jailFlagDevDir
	}
	binary.BigEndian.PutUint16(buf[6:], uint16(len(s.ID)))
	binary.BigEndian.PutUint32(buf[12:], uint32(len(s.RootPath)))
	binary.BigEndian.PutUint32(buf[16:], uint32(s.UID))
	fds := [...]int{s.Root, s.Out, s.Disk, s.Binary, s.Kernel, s.Backend, s.State, s.NetNS,
		s.Devices[0], s.Devices[1], s.Devices[2], s.Devices[3]}
	for i, fd := range fds {
		binary.BigEndian.PutUint32(buf[20+4*i:], uint32(fd))
	}
	buf = append(buf, s.ID...)
	buf = append(buf, s.RootPath...)
	if s.Placeholders[0] != 0 {
		flags |= jailFlagVolumes
		for _, fds := range [2][firecracker.MaxVolumeSlots]int{s.Placeholders, s.VolumeImages} {
			for _, fd := range fds {
				if fd != 0 && (fd < 4 || fd > math.MaxInt32) {
					return nil, errors.New("invalid inherited volume fd")
				}
				buf = binary.BigEndian.AppendUint32(buf, uint32(fd))
			}
		}
	}
	if s.ReadOnlyDrives[0] != 0 {
		flags |= jailFlagRODrives
		for _, fd := range s.ReadOnlyDrives {
			if fd != 0 && (fd < 4 || fd > math.MaxInt32) {
				return nil, errors.New("invalid inherited read-only drive fd")
			}
			buf = binary.BigEndian.AppendUint32(buf, uint32(fd))
		}
	}
	if s.SharedFSSock != 0 {
		flags |= jailFlagSharedFS
		buf = binary.BigEndian.AppendUint32(buf, uint32(s.SharedFSSock))
	}
	if oomScoreAdj != nil {
		flags |= jailFlagOOMScoreAdj
		buf = binary.BigEndian.AppendUint32(buf, uint32(*oomScoreAdj))
	}
	binary.BigEndian.PutUint32(buf[8:], flags)
	return buf, nil
}

// An error after a child was started is not a rejection unless this helper
// positively proved that child exited. Neither transport should add proof to it.
type unprovenSpawnError struct{ error }

func (e *unprovenSpawnError) Unwrap() error { return e.error }

// Unlike spawn, a claim needs positive evidence about a specific prepared
// birth. Neither a failure to dispatch nor a generic helper error qualifies.
type provenClaimRejection struct{ error }

func (e *provenClaimRejection) Unwrap() error { return e.error }

func rejectionOutput(verb string, err error) string {
	switch verb {
	case "spawn":
		var unproven *unprovenSpawnError
		if !errors.As(err, &unproven) {
			return firecracker.SpawnRejectionProof
		}
	case "net-claim", "claim-resume":
		if _, proven := err.(*provenClaimRejection); proven {
			return firecracker.ClaimRejectionProof
		}
	}
	return ""
}

// spawn runs under the slot lock. Only an explicit snapshot replacement
// may reuse the same sandbox's dead no-NIC reservation.
func (h *authority) spawn(peerGID int, s spawnSpec, out io.Writer) (result error) {
	mayBeLive := false
	defer func() {
		if result != nil && mayBeLive {
			result = &unprovenSpawnError{result}
		}
	}()
	if !identifier.MatchString(s.ID) || (s.Snapshot != "" && !firecracker.ValidSnapshotID(s.Snapshot)) {
		return errors.New("invalid id or snapshot")
	}
	if s.UFFD && s.Snapshot == "" {
		return errors.New("--uffd requires --snapshot")
	}
	if s.Rewind && (s.Snapshot == "" || s.Index < 1) {
		return errors.New("rewind requires snapshot and exact slot")
	}
	record := state{ID: s.ID, Index: s.Index, AirGapped: s.AirGapped, SpawnConfiguration: s.Configuration}
	if s.AirGapped {
		if err := authorizeAirGappedSlot(h.config, record); err != nil {
			return err
		}
	} else if err := s.Configuration.ValidateVsockPlacement(h.config.Home, s.ID, s.Index, false); err != nil {
		return err
	}
	newSlot := s.AirGapped && !s.Rewind
	if newSlot {
		// A no-NIC spawn acquires its own slot; networked VMs were
		// counted by net-up and rewinds retain the same reservation.
		if t := h.telemetry; t != nil {
			t.prepare.Add(1)
			defer t.finishPrepare(&result)
		}
		if _, err := h.loadSlot(s.Index, nil); err == nil {
			return errors.New("slot already reserved")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else {
		if s.lockedRecord != nil {
			record = *s.lockedRecord
		} else {
			previous, err := h.recordFor(s.ID, s.Index)
			if err != nil {
				return err
			}
			record = previous
		}
		if record.AirGapped != s.AirGapped || s.Rewind && (!record.ExecutionStarted || record.VMM.PID == 0) {
			return errors.New("spawn does not match prior slot custody")
		}
		if !s.Rewind && (record.StandbyState != "" || record.NetworkClaiming || record.NetworkClaimed || record.ClaimAttempted) {
			return errors.New("standby slot requires net-down before spawn")
		}
		if err := requireDead(record); err != nil {
			return err
		}
		if s.AirGapped {
			if err := authorizeAirGappedSlot(h.config, record); err != nil {
				return err
			}
		} else if err := h.inspectNetworkBeforeBoot(record); err != nil {
			return err
		}
		if record.Restore && s.Snapshot == "" {
			return errors.New("restore spawn requires its captured snapshot")
		}
	}
	if err := s.Configuration.Validate(s.Snapshot != "", h.config.MaxCaptureMiB); err != nil {
		return err
	}
	uid, err := h.config.VMMUID(s.Index)
	if err != nil {
		return err
	}
	disk, snapState, backend, sharedFS, err := h.spawnInputs(s)
	if err != nil {
		return err
	}
	defer disk.Close()
	if sharedFS != nil {
		defer sharedFS.Close()
	}
	if snapState != nil {
		defer snapState.Close()
		defer backend.Close()
	}
	cg, err := h.placementFD(s.Cgroup)
	if err != nil {
		return err
	}
	defer cg.Close()
	if s.Rewind {
		// Never unlink slot state between the old run and recordSpawn. Even
		// a failed replacement remains discoverable by ordinary kill/clean.
		if err = h.removeDeadJail(record); err != nil {
			return err
		}
	} else if newSlot {
		if err = h.reserveSlot(record); err != nil {
			return err
		}
	}
	createdJail := false
	defer func() {
		if result == nil || !newSlot || record.VMM.PID != 0 {
			return
		}
		// Before process custody exists, undo only this request's reservation
		// and jail. A preexisting tree was not created by this request.
		result = errors.Join(result, h.releaseAirGappedSlot(record, createdJail))
	}()
	vm, err := h.newVM(s.ID)
	if err != nil {
		return err
	}
	createdJail = true
	defer vm.Close()
	// The root itself stays root-owned: the node can traverse root/run, while
	// neither the node nor VMM can replace the tree used for future helper work.
	root, err := mkdir(vm, "root", 0711, 0, 0)
	if err != nil {
		return err
	}
	defer root.Close()
	outDir, err := mkdir(vm, "out", 0700, uid, uid)
	if err != nil {
		return err
	}
	defer outDir.Close()
	log, serial, err := openSpawnSerial(vm)
	if err != nil {
		return err
	}
	defer func() {
		if log != nil {
			log.Close()
		}
		if serial != nil {
			serial.Close()
		}
	}()
	if err = setOwnerMode(log, h.config.NodeUID, peerGID, 0600); err != nil {
		return err
	}
	// The VMM writes the disk through its slot group only: an owner could chmod
	// it setuid and the node could then execute it as the slot UID outside the jail.
	if err = setOwnerMode(disk, h.config.NodeUID, uid, 0660); err != nil {
		return err
	}
	netns := h.jailNS.emptyNet
	if !s.AirGapped {
		netns, err = absolute(netnsDir+"/"+namespace(s.Index), unix.O_RDONLY)
		if err != nil {
			return err
		}
		defer netns.Close()
	}
	parent, child, err := requestSocket()
	if err != nil {
		return err
	}
	defer parent.Close()
	defer child.Close()
	files := []*os.File{child}
	var mounts []*os.File
	defer func() {
		for _, f := range mounts {
			f.Close()
		}
	}()
	inheritMount := func(mount *os.File) int {
		mounts = append(mounts, mount)
		files = append(files, mount)
		return len(files) + 2
	}
	addMount := func(source *os.File, readOnly bool) (int, error) {
		mount, e := cloneMount(source, readOnly)
		if e != nil {
			return 0, e
		}
		return inheritMount(mount), nil
	}
	spec := jailSpec{
		ID: s.ID, RootPath: filepath.Join(h.config.StateDir, "vms", s.ID, "root"), UID: uid,
		AirGapped: s.AirGapped, Vsock: s.Configuration.Vsock != nil, NetNS: -1,
		OOMScoreAdj: h.config.EffectiveVMMOOMScoreAdj(),
	}
	for _, source := range []struct {
		f  *os.File
		ro bool
		fd *int
	}{{root, false, &spec.Root}, {outDir, false, &spec.Out}, {disk, false, &spec.Disk}, {h.binary, true, &spec.Binary}} {
		if *source.fd, err = addMount(source.f, source.ro); err != nil {
			return err
		}
	}
	if sharedFS != nil {
		// The slot needs connect permission, not ownership. Pass only the
		// detached mount of the pinned listener, not its host directory.
		if err = setSocketOwnerMode(sharedFS, h.config.NodeUID, uid, 0660); err != nil {
			return err
		}
		if spec.SharedFSSock, err = addMount(sharedFS, true); err != nil {
			return err
		}
	}
	if snapState == nil {
		if spec.Kernel, err = addMount(h.kernel, true); err != nil {
			return err
		}
	}
	if err := h.stageVolumeMounts(vm, s, uid, &spec, addMount); err != nil {
		return err
	}
	for i, path := range s.Configuration.ReadOnlyDrives {
		f, err := h.openReadOnlyImage(path)
		if err != nil {
			return err
		}
		spec.ReadOnlyDrives[i], err = addMount(f, true)
		f.Close()
		if err != nil {
			return err
		}
	}
	if netns != nil {
		files = append(files, netns)
		spec.NetNS = len(files) + 2
	}
	if err = h.jailNS.stageDevices(&spec, jailDevices, inheritMount); err != nil {
		return err
	}
	if snapState != nil {
		if err = ensureFileMode(snapState, firecracker.RestoreInputMode); err != nil {
			return err
		}
		if s.UFFD {
			// connect(2) checks write permission on the socket inode. Like
			// the disk, ownership and chmod authority stay with the node.
			err = setSocketOwnerMode(backend, h.config.NodeUID, uid, 0660)
		} else {
			err = ensureFileMode(backend, firecracker.RestoreInputMode)
		}
		if err != nil {
			return err
		}
		spec.UFFD = s.UFFD
		if spec.Backend, err = addMount(backend, true); err != nil {
			return err
		}
		if spec.State, err = addMount(snapState, true); err != nil {
			return err
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	jailer := resolveJailerBinary(exe, 0, h.config.JailerPath)
	var payload []byte
	if jailer != nil {
		defer jailer.Close()
		// The paired jailer must get the adjustment even for explicit zero.
		if payload, err = encodeJailSpecBinary(spec, jailerMemoryMerge(h.config.JailerMemoryMerge), &spec.OOMScoreAdj); err != nil {
			return err
		}
	}
	c := jailCommand(exe, jailer, files)
	c.Dir = "/"
	c.Stdout = log
	c.Stderr = log
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Cloneflags: spec.cloneFlags(), UseCgroupFD: true, CgroupFD: int(cg.Fd())}
	err = h.jailNS.start(c)
	_ = log.Close()
	log = nil
	if err != nil {
		return err
	}
	mayBeLive = true
	childPID := c.Process.Pid
	r, alive, err := firecracker.ProcessIdentity(childPID)
	if err != nil || !alive {
		// The direct child has not been reaped, so a successful pidfd
		// exit observation is proof; a failed observation is not.
		mayBeLive = err != nil
		_ = parent.Close()
		_ = c.Process.Kill()
		_ = c.Wait()
		return errors.Join(errors.New("VMM exited at spawn"), err)
	}
	// Custody is durable before the child is allowed to enter a namespace or
	// execute any VMM code. A failed reply leaves a discoverable recorded run.
	killChild := func() error {
		killErr := firecracker.KillIdentity(r)
		mayBeLive = killErr != nil
		return killErr
	}
	if err = h.recordSpawn(&record, s, r); err == nil {
		err = h.save(record)
	}
	if err != nil {
		_ = parent.Close()
		killErr := killChild()
		_ = c.Wait()
		return errors.Join(err, killErr)
	}
	if jailer == nil {
		err = json.NewEncoder(parent).Encode(spec)
	} else {
		_, err = parent.Write(payload)
		parent.Close() // EOF terminates the single binary request.
	}
	if err != nil {
		_ = parent.Close()
		killErr := killChild()
		_ = c.Wait()
		return errors.Join(err, killErr)
	}
	if h.reaper != nil {
		h.reaper.watch(detachedChild{pid: childPID, serial: serial})
		serial = nil // Reaper owns the descriptor until exit or daemon shutdown.
	}
	_ = c.Process.Release()
	ready := false
	defer func() {
		if !ready {
			result = errors.Join(result, killChild())
		}
	}()
	sock, err := waitAPISocket(root, r, time.Now().Add(10*time.Second))
	if err != nil {
		return err
	}
	defer sock.Close()
	if err = setSocketOwnerMode(sock, 0, 0, 0600); err != nil {
		return err
	}
	ready = true
	return json.NewEncoder(out).Encode(r)
}

func (h *authority) stageVolumeMounts(vm *os.File, s spawnSpec, uid int, spec *jailSpec, mount func(*os.File, bool) (int, error)) error {
	paths, load := s.Configuration.VolumePaths, s.Snapshot != ""
	for i := range s.Configuration.VolumeSlots {
		// A live detach can leave a hole before another drive. Its jailed
		// placeholder is a slot marker, never a host image to open.
		occupied := volumeSlotOccupied(paths, i)
		if occupied {
			f, err := h.openVolumeImage(paths[i], uid)
			if err != nil {
				return err
			}
			// Cold boots use the actual image at the same /volumes/volN
			// path that restores initially open against a placeholder.
			target := &spec.Placeholders[i]
			if load {
				target = &spec.VolumeImages[i]
			}
			*target, err = mount(f, false)
			f.Close()
			if err != nil {
				return err
			}
			if !load {
				continue
			}
		}
		f, err := beneath(vm, "placeholder-"+firecracker.VolumeDriveID(i), unix.O_RDWR|unix.O_CREAT|unix.O_EXCL, 0600)
		if err != nil {
			return err
		}
		// A private writable sector for every unprovisioned slot.
		if err = f.Truncate(512); err == nil {
			err = setOwnerMode(f, 0, uid, 0660)
		}
		if err == nil {
			spec.Placeholders[i], err = mount(f, false)
		}
		if err == nil && load && !occupied {
			// A previously restored guest can snapshot a drive after PATCH
			// changed its path to /attachments/volN. Keep that path mapped
			// even if this restore does not attach a volume to that slot.
			spec.VolumeImages[i], err = mount(f, false)
		}
		f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// ensureFileMode skips Chmod when the file already has mode so concurrent
// restores sharing an immutable template snapshot never bump its ctime.
func ensureFileMode(f *os.File, mode os.FileMode) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return err
	}
	if os.FileMode(st.Mode)&07777 == mode {
		return nil
	}
	return f.Chmod(mode)
}

func spawn(s spawnSpec) error {
	return current.spawn(current.gid, s, os.Stdout)
}

func (h *authority) adopt(peerGID int, s state, snapshot string, ephemeral bool) error {
	if s.StandbyState != "" {
		return errors.New("cannot adopt a snapshot from a standby")
	}
	if !firecracker.ValidSnapshotID(snapshot) {
		return errors.New("invalid snapshot")
	}
	uid, err := h.config.VMMUID(s.Index)
	if err != nil {
		return err
	}
	limit, err := h.config.CaptureLimitBytes()
	if err != nil {
		return err
	}
	vm, err := beneath(h.vms, s.ID, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer vm.Close()
	out, err := beneath(vm, "out", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer out.Close()
	dest, err := beneath(h.home, "snapshots/"+snapshot, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer dest.Close()
	st, err := statFile(dest)
	if err != nil {
		return err
	}
	if int(st.Uid) != h.config.NodeUID {
		return errors.New("destination must be node-owned")
	}
	if err = unix.Mkdirat(int(vm.Fd()), "staging", 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	stagingRoot, err := beneath(vm, "staging", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer stagingRoot.Close()
	if err = unix.Mkdirat(int(stagingRoot.Fd()), snapshot, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	staging, err := beneath(stagingRoot, snapshot, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer staging.Close()
	return h.adoptCapture(peerGID, uid, limit, snapshot, ephemeral, out, staging, dest, h.copyCaptureContents)
}

func (h *authority) adoptCapture(peerGID, slotUID int, limit int64, snapshot string, ephemeral bool, out, staging, dest *os.File, copyContents captureCopyFunc) error {
	type receipt struct {
		Snapshot  string
		Checked   map[string]captureStamp
		Done      map[string]bool
		Copied    map[string]captureFile
		Ephemeral bool `json:"ephemeral,omitempty"`
	}
	// Decode into a false mode so legacy receipts without the field stay durable.
	r := receipt{
		Snapshot: snapshot,
		Checked:  map[string]captureStamp{}, Done: map[string]bool{}, Copied: map[string]captureFile{},
	}
	rf, e := beneath(staging, "adoption.json", unix.O_RDONLY, 0)
	if e == nil {
		if e = errors.Join(json.NewDecoder(rf).Decode(&r), rf.Close()); e != nil {
			return e
		}
		if r.Snapshot != snapshot {
			return errors.New("capture already belongs to another snapshot")
		}
		if r.Ephemeral != ephemeral {
			return errors.New("capture adoption durability mode changed")
		}
	} else if errors.Is(e, unix.ENOENT) {
		r.Ephemeral = ephemeral
	} else {
		return e
	}
	persist := func() error {
		b, e := json.Marshal(r)
		if e != nil {
			return e
		}
		_ = unix.Unlinkat(int(staging.Fd()), "receipt.tmp", 0)
		f, e := beneath(staging, "receipt.tmp", unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		_, e = f.Write(b)
		if e == nil && !ephemeral {
			e = f.Sync()
		}
		if e = errors.Join(e, f.Close()); e != nil {
			return e
		}
		if e = unix.Renameat(int(staging.Fd()), "receipt.tmp", int(staging.Fd()), "adoption.json"); e != nil {
			return e
		}
		if !ephemeral {
			return staging.Sync()
		}
		return nil
	}
	names := [2]string{"snapshot.mem", "snapshot.state"}
	var sources [2]*os.File
	defer func() {
		for _, f := range sources {
			if f != nil {
				f.Close()
			}
		}
	}()
	var checked [2]captureStamp
	var delivered [2]bool
	// Seal and validate the pair before allocating either destination. Persist
	// the original checked sizes/mtimes so retries cannot rebase a growing source.
	for i, name := range names {
		if proof, ok := r.Copied[name]; ok {
			found, e := h.copiedCaptureExists(dest, name, proof)
			if e != nil {
				return e
			}
			if found {
				stamp, ok := r.Checked[name]
				if !ok {
					return errors.New("capture receipt has no checked size")
				}
				checked[i] = stamp
				delivered[i] = true
				continue
			}
		}
		if r.Done[name] {
			return errors.New("previously delivered capture disappeared")
		}
		f, e := beneath(staging, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
		if errors.Is(e, unix.ENOENT) {
			e = unix.Renameat2(int(out.Fd()), name, int(staging.Fd()), name, unix.RENAME_NOREPLACE)
			if e != nil {
				return e
			}
			f, e = beneath(staging, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
		}
		if e != nil {
			return e
		}
		sources[i] = f
		st, e := statFile(f)
		if e != nil {
			return e
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || int(st.Uid) != slotUID {
			return errors.New("capture output must be slot-owned single-link regular file")
		}
		stamp, exists := r.Checked[name]
		if exists {
			if e = captureUnchanged(f, stamp); e != nil {
				return e
			}
		} else {
			stamp = captureStampOf(st)
			r.Checked[name] = stamp
		}
		checked[i] = stamp
	}
	if err := captureBudget(checked, limit); err != nil {
		return err
	}
	if err := persist(); err != nil {
		return err
	}
	var pending [2]captureCopyPair
	pairs := pending[:0]
	for i, source := range sources {
		if source != nil {
			pairs = append(pairs, captureCopyPair{source: source, checked: checked[i]})
		}
	}
	defer discardCaptureCopies(dest, pairs)
	next := 0
	for i, name := range names {
		if r.Done[name] {
			continue
		}
		if !delivered[i] {
			if next == 0 {
				if err := h.prepareCaptureCopies(peerGID, dest, pairs, copyContents); err != nil {
					return err
				}
			}
			if err := h.publishCapture(dest, name, &pairs[next], ephemeral, func(proof captureFile) error {
				r.Copied[name] = proof
				return persist()
			}); err != nil {
				return err
			}
			next++
		} else if !ephemeral {
			if err := dest.Sync(); err != nil {
				return err
			}
		}
		if err := unix.Unlinkat(int(staging.Fd()), name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
		r.Done[name] = true
		if err := persist(); err != nil {
			return err
		}
	}
	return nil
}

func adopt(s state, snapshot string) error {
	return current.adopt(current.gid, s, snapshot, false)
}

func main() {
	if err := mainErr(); err != nil {
		if len(os.Args) > 1 {
			if proof := rejectionOutput(os.Args[1], err); proof != "" {
				_, _ = io.WriteString(os.Stdout, proof)
			}
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func mainErr() error {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "socket-check":
			return socketCheck(os.Args[2:])
		case "boot-prepare":
			return bootPrepare(os.Args[2:])
		case "policy-replace":
			// Administrative publication is absent from the node sudo target.
			return fmt.Errorf("unknown verb %q", os.Args[1])
		}
	}
	if os.Geteuid() != 0 {
		return errors.New("vmm-helper requires root")
	}
	unix.Umask(0022)
	if err := os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"); err != nil {
		return err
	}
	if len(os.Args) < 2 {
		return errors.New("verb required")
	}
	verb := os.Args[1]
	if verb == "daemon" {
		return runDaemon(os.Args[2:])
	}
	if verb == "net-audit" {
		parent := os.Getppid()
		if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGTERM), 0, 0, 0); err != nil {
			return err
		}
		if os.Getppid() != parent {
			return errors.New("audit caller exited")
		}
	}
	if verb == "jail" {
		var s jailSpec
		if err := childRequest(&s); err != nil {
			return err
		}
		if os.Getpid() != 1 {
			return errors.New("jail requires PID namespace")
		}
		return enterJail(s)
	}
	if verb == "capture-copy" {
		var s captureCopySpec
		if err := childRequest(&s); err != nil {
			return err
		}
		return runCaptureCopy(s)
	}
	if verb == "net-dns" {
		return dispatchDomainDNS(context.Background(), os.Args[2:], networkInput, os.Stdout, cliDNSAuthority)
	}
	policyLock, err := helperpolicy.Lock(jailConfigPath, false)
	if err != nil {
		return err
	}
	defer policyLock.Close()
	h, err := openAuthority()
	if err != nil {
		return err
	}
	defer func() {
		if h != nil {
			h.close()
		}
	}()
	current = h
	if verb == "net-up" {
		if err := h.refreshControlFilter(); err != nil {
			return err
		}
	}
	if verb == "net-audit" {
		id, slot, err := parseSlotArgs(verb, os.Args[2:])
		if err != nil {
			return err
		}
		spec, socket, err := h.prepareAudit(h.gid, id, slot)
		if err != nil {
			return err
		}
		defer socket.Close()
		// Retain only the exact namespace's netlink socket and inherited output
		// pipe. No root directory/cgroup/artifact authority reaches the reader.
		policyLock.Close()
		h.close()
		h = nil
		current = nil
		return runAuditReader(spec, int(socket.Fd()))
	}
	return h.dispatchVerb(context.Background(), h.gid, verb, os.Args[2:], networkInput, os.Stdout)
}

func (h *authority) dispatchVerb(ctx context.Context, peerGID int, verb string, args []string, readInput func() ([]byte, error), out io.Writer) error {
	switch verb {
	case "vol-attach":
		return h.runVolAttach(args)
	case "vol-detach":
		return h.runVolDetach(args)
	}
	f := flag.NewFlagSet(verb, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	id := f.String("id", "", "")
	slot := f.Int("slot", 0, "")
	snapshot := f.String("snapshot", "", "")
	ephemeral := f.Bool("ephemeral", false, "")
	uffd := f.Bool("uffd", false, "")
	noNIC := f.Bool("no-nic", false, "")
	rewind := f.Bool("rewind", false, "")
	var pid int
	var startTicks uint64
	if verb == "kill" || verb == "clean" || verb == "net-down" || verb == "boot" || verb == "net-claim" || verb == "claim-resume" {
		f.IntVar(&pid, "pid", 0, "")
		f.Uint64Var(&startTicks, "start-ticks", 0, "")
	}
	group := f.String("group", "", "")
	mode := f.String("mode", "", "")
	var guestPorts, legacyHostPorts stringsFlag
	f.Var(&guestPorts, "guest-port", "")
	f.Var(&legacyHostPorts, "host-port", "")
	if err := f.Parse(args); err != nil {
		return err
	}
	if len(f.Args()) != 0 {
		return errors.New("unexpected arguments")
	}
	invalidFlag, birthFlags := false, 0
	f.Visit(func(value *flag.Flag) {
		if value.Name == "pid" || value.Name == "start-ticks" {
			birthFlags++
		}
		if !helperFlagAllowed(verb, value.Name) {
			invalidFlag = true
		}
	})
	if invalidFlag {
		return errors.New("flag not supported by helper verb")
	}
	if verb != "list" && !identifier.MatchString(*id) {
		return errors.New("invalid id")
	}
	switch verb {
	case "net-audit-open":
		return errors.New("net-audit-open requires vmm-helper daemon")
	case "net-audit-rules":
		if *slot < 1 || *slot > 32767 {
			return errors.New("exact audit slot required")
		}
		resp, err := h.handleAuditRules(*id, *slot)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(resp)
	case "audit-counters":
		data, err := readInput()
		if err != nil {
			return err
		}
		receipt, err := auditCounterRequest(data)
		if err != nil {
			return err
		}
		result, err := h.readAuditCounters(*id, *slot, receipt)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	case "net-plan":
		data, err := readInput()
		if err != nil {
			return err
		}
		request, err := firecracker.DecodeNetworkRequest(data)
		if err != nil {
			return err
		}
		inventory, err := h.hostAddresses()
		if err != nil {
			return err
		}
		plan, err := prepareNetwork(h.config, *slot, request, inventory)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(plan)
	case "net-inspect":
		return h.withID(*id, *slot, func(s state) error {
			if err := h.inspectNetwork(s); err != nil {
				return err
			}
			return json.NewEncoder(out).Encode(s.Receipt)
		})
	case "net-up":
		if !identifier.MatchString(*id) {
			return errors.New("invalid id")
		}
		published, err := parsePublishedGuestPorts(guestPorts, legacyHostPorts)
		if err != nil {
			return err
		}
		data, err := readInput()
		if err != nil {
			return err
		}
		plan, err := firecracker.DecodeNetworkPlan(data)
		if err != nil {
			return err
		}
		unlock, err := h.lockSlot(*slot)
		if err != nil {
			return err
		}
		defer unlock()
		// Recovery may have observed an empty slot while this request was
		// waiting for the lock. Do not publish on behalf of a dead peer.
		if err := checkNetUpPeer(ctx, out); err != nil {
			return err
		}
		return h.up(*id, *slot, published, plan, out)
	case "net-update":
		if !identifier.MatchString(*id) {
			return errors.New("invalid id")
		}
		if *slot < 1 || *slot > 32767 {
			return errors.New("exact slot required")
		}
		data, err := readInput()
		if err != nil {
			return err
		}
		plan, err := firecracker.DecodeNetworkPlan(data)
		if err != nil {
			return err
		}
		unlock, err := h.lockSlot(*slot)
		if err != nil {
			return err
		}
		defer unlock()
		return h.updateNet(*id, *slot, plan, out)
	case "spawn":
		data, err := readInput()
		if err != nil {
			return err
		}
		configuration, err := firecracker.DecodeSpawnConfiguration(data)
		if err != nil {
			return err
		}
		if configuration.RequestedConnLimit != nil && (!*rewind || *noNIC || *snapshot == "") {
			return errors.New("requested connection limits in spawn require networked rewind")
		}
		if *rewind && *slot < 1 {
			return errors.New("rewind requires exact slot")
		}
		spec := spawnSpec{
			ID: *id, Snapshot: *snapshot, UFFD: *uffd,
			AirGapped: *noNIC, Rewind: *rewind, Cgroup: *group, Configuration: configuration,
		}
		if peerPID, ok := ctx.Value(spawnPeerPIDKey{}).(int); ok && spec.UFFD {
			var alive bool
			spec.Pager, alive, err = firecracker.ProcessIdentity(peerPID)
			if err != nil || !alive {
				return errors.Join(errors.New("UFFD pager process unavailable"), err)
			}
		}
		if spec.AirGapped {
			unlock, err := h.lockSlot(*slot)
			if err != nil {
				return err
			}
			defer unlock()
			spec.Index = *slot
			return h.spawn(peerGID, spec, out)
		}
		return h.withID(*id, *slot, func(s state) error {
			spec.Index, spec.lockedRecord = s.Index, &s
			return h.spawn(peerGID, spec, out)
		})
	case "boot":
		if *mode != "cold" && *mode != "load" && *mode != "standby" {
			return errors.New("boot mode must be cold, load or standby")
		}
		if (*mode == "standby" || birthFlags != 0) && (birthFlags != 2 || pid <= 1 || startTicks == 0) {
			return errors.New("incomplete boot birth")
		}
		run := firecracker.RunIdentity{PID: pid, StartTicks: startTicks}
		return h.withID(*id, *slot, func(s state) error { return h.boot(peerGID, s, *mode, run) })
	case "net-claim", "claim-resume":
		if birthFlags != 2 || *slot < 1 || pid <= 1 || startTicks == 0 {
			return errors.New("incomplete standby birth")
		}
		data, err := readInput()
		if err != nil {
			return err
		}
		run := firecracker.RunIdentity{PID: pid, StartTicks: startTicks}
		return h.withCustody(*id, *slot, func(s state) error {
			if verb == "net-claim" {
				return h.claimNetwork(s, run, data, out)
			}
			return h.claimResume(ctx, peerGID, s, run, data)
		})
	case "resume":
		return h.withID(*id, *slot, func(s state) error { return h.resume(ctx, s) })
	case "kill":
		guardedKill := birthFlags != 0
		if guardedKill && (*slot <= 0 || pid <= 0 || startTicks == 0) {
			return errors.New("incomplete UFFD kill identity")
		}
		return h.withCustody(*id, *slot, func(s state) error {
			if guardedKill && (!s.UFFD || s.VMM.PID != pid || s.VMM.StartTicks != startTicks) {
				return errors.New("UFFD run changed before kill")
			}
			if s.VMM.PID != 0 {
				if err := firecracker.KillIdentity(s.VMM); err != nil {
					return err
				}
			}
			return errors.Join(s.killLegacyProxy(), h.removeLegacyMemoryMarker(s.ID))
		})
	case "clean", "net-down":
		cleanup := h.clean
		if verb == "net-down" {
			cleanup = h.downRecord
		}
		if birthFlags == 0 {
			return h.withCustody(*id, *slot, cleanup)
		}
		if birthFlags != 2 || *slot < 1 || pid < 0 || pid == 1 || (pid == 0) != (startTicks == 0) {
			return errors.New("incomplete dead slot identity")
		}
		return h.withCustody(*id, *slot, func(s state) error {
			if s.VMM != (firecracker.RunIdentity{PID: pid, StartTicks: startTicks}) || s.AirGapped != (verb == "clean") {
				return errors.New("dead slot custody changed before cleanup")
			}
			if !s.AirGapped {
				// An ordinary kill already cleans the jail before net-down;
				// dead-only recovery must do so without dispatching a kill.
				if err := h.removeDeadJail(s); err != nil {
					return err
				}
				s.Proxy = firecracker.RunIdentity{}
			}
			return cleanup(s)
		})
	case "adopt":
		return h.withID(*id, *slot, func(s state) error { return h.adopt(peerGID, s, *snapshot, *ephemeral) })
	case "status":
		err := h.withCustody(*id, *slot, func(s state) error {
			alive, e := live(s.VMM)
			if e != nil {
				return e
			}
			return json.NewEncoder(out).Encode(firecracker.Status{Run: s.VMM, Alive: alive, Slot: s.Index, UFFD: s.UFFD, Pager: s.Pager, AirGapped: s.AirGapped})
		})
		if errors.Is(err, os.ErrNotExist) {
			return json.NewEncoder(out).Encode(firecracker.Status{})
		}
		return err
	case "list":
		entries, err := h.slotEntries()
		if err != nil {
			return err
		}
		records := make([]firecracker.ListEntry, 0, len(entries))
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			n, e := strconv.Atoi(strings.TrimSuffix(entry.Name(), ".json"))
			if e != nil {
				return e
			}
			unlock, e := h.lockSlot(n)
			if e != nil {
				return e
			}
			s, e := h.loadSlot(n, nil)
			if errors.Is(e, os.ErrNotExist) {
				unlock()
				continue
			}
			if e != nil {
				unlock()
				return e
			}
			alive, e := live(s.VMM)
			unlock()
			if e != nil {
				return e
			}
			entry := firecracker.ListEntry{
				ID: s.ID, Slot: n, Run: s.VMM, Alive: alive, UFFD: s.UFFD, Pager: s.Pager,
				ExecutionStarted: s.ExecutionStarted, StandbyState: s.StandbyState,
			}
			if !s.AirGapped {
				entry.Namespace = namespace(n)
			}
			records = append(records, entry)
		}
		return json.NewEncoder(out).Encode(records)
	}
	return fmt.Errorf("unknown verb %q", verb)
}

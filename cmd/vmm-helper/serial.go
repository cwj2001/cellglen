package main

import (
	"context"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"weak"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

const (
	serialLogName           = "serial.log"
	maxSerialLogBytes       = 1 << 20
	retainedSerialLogBytes  = 32 << 10
	serialMaintenancePeriod = 2 * time.Second
	serialMaintenanceBudget = 32
)

// The slot lock and root-owned directory keep these lookups on the same inode.
// Only the child needs append mode; the other FD remains usable for exit xattrs.
func openSpawnSerial(vm *os.File) (writer, metadata *os.File, err error) {
	writer, err = beneath(vm, serialLogName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_APPEND, 0600)
	if err != nil {
		return nil, nil, err
	}
	metadata, err = beneath(vm, serialLogName, unix.O_RDWR|unix.O_NOFOLLOW, 0)
	if err != nil {
		writer.Close()
		return nil, nil, err
	}
	return writer, metadata, nil
}

// Maintenance owns no wait status or child FD and works across daemon restarts.
func (d *daemonServer) maintainSerialLogs(ctx context.Context) {
	ticker := time.NewTicker(serialMaintenancePeriod)
	defer ticker.Stop()
	var maintenance serialLogMaintenance
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			maintenance.tick(ctx, d)
		}
	}
}

type serialSlot struct {
	stamp slotFileStamp
	seen  uint64
	id    string
	run   firecracker.RunIdentity
}

type serialLogMaintenance struct {
	entry  weak.Pointer[cachedAuthority] // generation identity, not a borrow
	bySlot map[int]serialSlot            // discovery hints, never authorization
	slots  []int
	scan   uint64
	next   int
	last   int // last probed slot number, even across rediscovery
}

// Snapshot slot numbers once per rotation. Gaps in the configured slot range
// cost no probes, and only the current batch stats records or their logs.
func (m *serialLogMaintenance) discover(ctx context.Context, h *authority) error {
	dir, err := beneath(h.slots, ".", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return err
	}
	m.scan++
	m.slots = m.slots[:0]
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		number, ok := strings.CutSuffix(name, ".json")
		if !ok || number == "" || number[0] < '1' || number[0] > '9' {
			continue
		}
		slot, err := strconv.Atoi(number)
		if err != nil || slot > h.config.Slots {
			continue
		}
		m.slots = append(m.slots, slot)
		if candidate, ok := m.bySlot[slot]; ok {
			candidate.seen = m.scan
			m.bySlot[slot] = candidate
		}
	}
	for slot, candidate := range m.bySlot {
		if candidate.seen != m.scan {
			delete(m.bySlot, slot)
		}
	}
	if m.bySlot == nil && len(m.slots) > 0 {
		m.bySlot = make(map[int]serialSlot, len(m.slots))
	}
	slices.Sort(m.slots)
	next, found := slices.BinarySearch(m.slots, m.last)
	if found {
		next++
	}
	if next == len(m.slots) {
		next = 0
	}
	m.next = next
	return nil
}

func (m *serialLogMaintenance) candidate(h *authority, slot int) serialSlot {
	var st unix.Stat_t
	if err := unix.Fstatat(int(h.slots.Fd()), stateName(slot), &st, unix.AT_SYMLINK_NOFOLLOW); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		delete(m.bySlot, slot)
		return serialSlot{}
	}
	if candidate, ok := m.bySlot[slot]; ok && candidate.stamp == slotStamp(st) {
		return candidate
	}
	// Only decode new/changed records, including changes by CLI helpers.
	// No slot or index lock is needed for this atomic state-file read.
	candidate := serialSlot{seen: m.scan}
	s, err := h.loadSlot(slot, &candidate.stamp)
	if err != nil {
		delete(m.bySlot, slot)
		return serialSlot{}
	}
	if s.SerialAppend && s.VMM.PID > 0 && !fctemplate.IsBuilderVMID(s.ID) {
		candidate.id, candidate.run = s.ID, s.VMM
	}
	m.bySlot[slot] = candidate
	return candidate
}

func (m *serialLogMaintenance) tick(ctx context.Context, d *daemonServer) {
	if ctx.Err() != nil {
		return
	}
	policyLock, err := d.lockPolicy(d.policyPath)
	if err != nil {
		return
	}
	entry, err := d.acquireAuthority()
	policyLock.Close()
	if err != nil {
		return
	}
	defer d.releaseAuthority(entry)

	h := entry.auth
	if h.slots == nil || h.vms == nil || ctx.Err() != nil {
		return
	}
	generation := weak.Make(entry)
	changed := generation != m.entry
	if changed {
		clear(m.bySlot)
	}
	if changed || m.next >= len(m.slots) {
		if err := m.discover(ctx, h); err != nil {
			return
		}
		m.entry = generation
	}

	end := min(m.next+serialMaintenanceBudget, len(m.slots))
	for m.next < end && ctx.Err() == nil {
		slot := m.slots[m.next]
		m.next++
		m.last = slot
		candidate := m.candidate(h, slot)
		if candidate.id == "" {
			continue
		}
		path := candidate.id + "/" + serialLogName
		// Defer locked custody checks and write access until there is
		// actually something to reclaim.
		probe, err := beneath(h.vms, path, unix.O_PATH, 0)
		if err != nil {
			continue
		}
		st, err := statFile(probe)
		probe.Close()
		if err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size <= maxSerialLogBytes {
			continue
		}

		serial, dead := d.pinSerialLog(entry, slot, candidate)
		if dead {
			// The same process identity can never become live again.
			candidate.id = ""
			m.bySlot[slot] = candidate
		}
		if serial != nil {
			_ = compactSerialLog(serial)
			serial.Close()
		}
	}
}

func (d *daemonServer) serialAuthorityCurrent(entry *cachedAuthority) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cached == entry
}

func (d *daemonServer) pinSerialLog(entry *cachedAuthority, slot int, candidate serialSlot) (serial *os.File, dead bool) {
	policyLock, err := d.lockPolicy(d.policyPath)
	if err != nil {
		return nil, false
	}
	defer policyLock.Close()
	stamp, err := statPolicyFile(d.policyPath)
	if err != nil || stamp != entry.stamp || !d.serialAuthorityCurrent(entry) {
		return nil, false
	}
	h := entry.auth
	unlock, locked, err := h.tryLockSlot(slot)
	if err != nil || !locked {
		return nil, false
	}
	defer unlock()
	s, err := h.loadSlot(slot, nil)
	if err != nil || !s.SerialAppend || s.ID != candidate.id || s.VMM != candidate.run || fctemplate.IsBuilderVMID(s.ID) {
		return nil, false
	}
	alive, err := live(s.VMM)
	if err != nil || !alive {
		return nil, err == nil
	}
	// Once pinned, cleanup/rewind cannot redirect this FD to a replacement
	// run. Discard the pin if a concurrent reload swapped the cached authority;
	// release both locks before compaction I/O.
	serial, err = beneath(h.vms, s.ID+"/"+serialLogName, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, false
	}
	if !d.serialAuthorityCurrent(entry) {
		serial.Close()
		return nil, false
	}
	return serial, false
}

func compactSerialLog(serial *os.File) error {
	st, err := statFile(serial)
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size <= maxSerialLogBytes {
		return err
	}
	fd := int(serial.Fd())
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return err
	}
	blockSize := int64(fs.Bsize)
	if blockSize <= 0 {
		return unix.EINVAL
	}
	cut := (st.Size - retainedSerialLogBytes) / blockSize * blockSize
	if cut <= 0 || cut >= st.Size {
		return nil
	}
	err = unix.Fallocate(fd, unix.FALLOC_FL_COLLAPSE_RANGE, 0, cut)
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) {
		// This is a lossy reset, not a tail rewrite. Truncation preserves the
		// inode (and exit xattr); O_APPEND keeps writes after it hole-free.
		return unix.Ftruncate(fd, 0)
	}
	return err
}

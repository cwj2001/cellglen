package worker

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type processCounters struct {
	start, user, system, guest uint64
	claimCPU                   int64
}
type cpuDomain struct {
	path                 string
	quota                int64
	usage                uint64
	excludeStartingGuest bool // enabled management-only domain; legacy zero preserves guest credit
}
type linuxSnapshot struct {
	at      time.Time
	busy    uint64
	domains []cpuDomain
	runs    map[string]processCounters
}
type linuxResourceReader struct {
	affinity        unix.CPUSet
	cpus            []int
	cgroup          string
	previous        *linuxSnapshot
	runtimeCPU      *RuntimeCPURoot
	runtimeCPUPaths []runtimeCPUAccountingPath
	memberships     map[string]sampledMembership // sampler-owned, like previous
	disk            *diskDomainMonitor
	stateFD         *os.File
}

func (r *linuxResourceReader) configureDiskMonitor(m *diskDomainMonitor) {
	r.disk = m
}

func (r *linuxResourceReader) configureStateDir(path string) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("pin node resource state directory: %w", err)
	}
	r.stateFD = os.NewFile(uintptr(fd), path)
	return nil
}

func (r *linuxResourceReader) closeStateDir() error {
	if r.stateFD == nil {
		return nil
	}
	return r.stateFD.Close()
}

func (r *linuxResourceReader) sampleStateDir(frame *resourceFrame) error {
	if r.stateFD == nil {
		return nil // bare readers also serve accounting tests without a ledger
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(r.stateFD.Fd()), &fs); err != nil {
		return errors.New("state filesystem observation unavailable")
	}
	unit := fs.Frsize
	if unit <= 0 {
		unit = fs.Bsize
	}
	if unit <= 0 || fs.Bavail > fs.Blocks || fs.Bavail > uint64(math.MaxInt64)/uint64(unit) ||
		fs.Files > math.MaxInt64 || fs.Files != 0 && fs.Ffree > fs.Files {
		return errors.New("invalid state filesystem counters")
	}
	frame.stateAvailBytes = int64(fs.Bavail * uint64(unit))
	frame.stateTotalInodes = int64(fs.Files)
	if fs.Files != 0 {
		frame.stateFreeInodes = int64(fs.Ffree)
	}
	frame.stateObserved = true
	return nil
}

func newLinuxResourceReader() (*linuxResourceReader, error) {
	r := &linuxResourceReader{}
	if err := unix.SchedGetaffinity(0, &r.affinity); err != nil {
		return nil, errors.New("cannot read node CPU affinity")
	}
	for cpu := range 1024 {
		if r.affinity.IsSet(cpu) {
			r.cpus = append(r.cpus, cpu)
		}
	}
	if len(r.cpus) == 0 {
		return nil, errors.New("node CPU affinity is empty")
	}
	path, err := processCgroup("self")
	if err != nil {
		return nil, err
	}
	r.cgroup = path
	status, err := os.ReadFile("/proc/self/status")
	if err != nil || !samePIDCoordinates(status, os.Getpid()) {
		return nil, errors.New("node resource admission requires matching procfs and active PID namespaces")
	}
	var fs unix.Statfs_t
	if unix.Statfs(r.cgroup, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return nil, errors.New("assigned node cgroup is not on cgroup v2")
	}
	member, err := cgroupHasThread(r.cgroup, uint32(os.Getpid()))
	if err != nil || !member {
		return nil, errors.New("cannot prove node leader membership in assigned cgroup")
	}
	// Fail before Ready on unsupported/unknown resource accounting; no fake zeros.
	if _, err = r.readMemoryEnvelopes(); err != nil {
		return nil, err
	}
	if _, err = r.readDomains(); err != nil {
		return nil, err
	}
	if _, err = r.readBusy(); err != nil {
		return nil, err
	}
	return r, nil
}
func processCgroup(pid string) (string, error) {
	return readProcessCgroup(pid, os.ReadFile)
}

func readProcessCgroup(pid string, readFile func(string) ([]byte, error)) (string, error) {
	b, err := readFile("/proc/" + pid + "/cgroup")
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
		return "", errNativeProcessExited
	}
	if err != nil {
		return "", errors.New("cannot read process cgroup membership")
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "0::/") {
			p := strings.TrimPrefix(line, "0::")
			if filepath.Clean(p) != p || strings.Contains(p, "..") {
				return "", errors.New("invalid unified cgroup membership")
			}
			return filepath.Join("/sys/fs/cgroup", p), nil
		}
	}
	return "", errors.New("node resource admission requires unified cgroup v2 accounting")
}

// NStgid lists IDs from the procfs mount's PID namespace through the active one.
// One matching entry proves that proc-derived PIDs and cgroup output agree.
func samePIDCoordinates(status []byte, pid int) bool {
	if pid <= 0 {
		return false
	}
	var buffer [20]byte
	expected := strconv.AppendInt(buffer[:0], int64(pid), 10)
	found := false
	for line := range bytes.SplitSeq(status, []byte{'\n'}) {
		if !bytes.HasPrefix(line, []byte("NStgid:")) {
			continue
		}
		fields := bytes.Fields(line)
		if found || len(fields) != 2 || !bytes.Equal(fields[1], expected) {
			return false
		}
		found = true
	}
	return found
}

// cgroup.threads reports exact task membership, including threaded hierarchies.
// Read it afresh at every proof cutpoint; cgroup.procs can aggregate a subtree.
func cgroupHasThread(group string, tid uint32) (bool, error) {
	members, err := os.ReadFile(filepath.Join(group, "cgroup.threads"))
	if err != nil {
		return false, errors.New("cannot read assigned cgroup thread membership")
	}
	var buffer [10]byte
	expected := strconv.AppendUint(buffer[:0], uint64(tid), 10)
	found := false
	for len(members) > 0 {
		line, rest, complete := bytes.Cut(members, []byte{'\n'})
		if !complete || len(line) == 0 {
			return false, errors.New("incomplete assigned cgroup thread membership")
		}
		for _, digit := range line {
			if digit < '0' || digit > '9' {
				return false, errors.New("malformed assigned cgroup thread membership")
			}
		}
		if bytes.Equal(line, expected) {
			found = true
		}
		members = rest
	}
	return found, nil
}
func readUintFile(path string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, errors.New("resource counter unavailable")
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, errors.New("invalid resource counter")
	}
	return v, nil
}

// A missing nonroot max file is unlimited only when the parent explicitly
// proves that controller is disabled for its children. Unknown is never idle.
func readCgroupLimit(path, controller, name string) (string, bool, error) {
	b, err := os.ReadFile(filepath.Join(path, name))
	if err == nil {
		return strings.TrimSpace(string(b)), false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", false, errors.New("cgroup limit unavailable")
	}
	if path == "/sys/fs/cgroup" {
		if _, err = os.ReadFile(filepath.Join(path, "cgroup.controllers")); err != nil {
			return "", false, errors.New("unified cgroup v2 root unavailable")
		}
		return "", true, nil
	}
	b, err = os.ReadFile(filepath.Join(filepath.Dir(path), "cgroup.subtree_control"))
	if err != nil {
		return "", false, errors.New("cgroup controller inheritance unavailable")
	}
	for _, enabled := range strings.Fields(string(b)) {
		if enabled == controller {
			return "", false, errors.New("enabled cgroup controller limit missing")
		}
	}
	return "", true, nil
}

func (r *linuxResourceReader) readMemoryEnvelopes() (memoryEnvelope, error) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return memoryEnvelope{}, errors.New("cannot read node memory counters")
	}
	return r.memoryEnvelopes(string(b))
}

func (r *linuxResourceReader) memoryEnvelopes(meminfo string) (memoryEnvelope, error) {
	m := memoryEnvelope{memory: -1, memoryTotal: -1}
	for line := range strings.SplitSeq(meminfo, "\n") {
		key, value, _ := strings.Cut(line, ":")
		if key != "MemAvailable" && key != "MemTotal" {
			continue
		}
		counter := &m.memory
		if key == "MemTotal" {
			counter = &m.memoryTotal
		}
		f := strings.Fields(value)
		if *counter != -1 || len(f) != 2 || f[1] != "kB" {
			return memoryEnvelope{}, errors.New("invalid memory counters")
		}
		v, err := strconv.ParseUint(f[0], 10, 63)
		if err != nil || v > math.MaxInt64/1024 {
			return memoryEnvelope{}, errors.New("invalid memory counters")
		}
		*counter = int64(v) * 1024
	}
	if m.memory < 0 || m.memoryTotal <= 0 || m.memory > m.memoryTotal {
		return memoryEnvelope{}, errors.New("missing or inconsistent node memory counters")
	}
	if r.runtimeCPUPaths != nil {
		for _, domain := range r.runtimeCPUPaths {
			if err := m.readCgroupMemory(domain.path, domain.dedicatedWorkload); err != nil {
				return memoryEnvelope{}, err
			}
		}
		return m, nil
	}
	for p := r.cgroup; ; p = filepath.Dir(p) {
		if err := m.readCgroupMemory(p, false); err != nil {
			return memoryEnvelope{}, err
		}
		if p == "/sys/fs/cgroup" {
			return m, nil
		}
		if !strings.HasPrefix(p, "/sys/fs/cgroup/") {
			return memoryEnvelope{}, errors.New("cgroup memory path escapes unified hierarchy")
		}
	}
}

func (m *memoryEnvelope) readCgroupMemory(path string, dedicated bool) error {
	text, inherited, err := readCgroupLimit(path, "memory", "memory.max")
	if err != nil || inherited || text == "max" {
		return err
	}
	limit, err := strconv.ParseUint(text, 10, 63)
	if err != nil || limit == 0 {
		return errors.New("invalid cgroup memory limit")
	}
	used, err := readUintFile(filepath.Join(path, "memory.current"))
	if err != nil {
		return err
	}
	if used > math.MaxInt64 {
		return errors.New("invalid cgroup memory usage")
	}
	m.applyLimit(int64(limit), int64(used), dedicated)
	return nil
}
func (r *linuxResourceReader) readDomains() ([]cpuDomain, error) {
	var result []cpuDomain
	for index, p := 0, r.cgroup; ; index++ {
		text, inherited, err := readCgroupLimit(p, "cpu", "cpu.max")
		if err != nil {
			return nil, err
		}
		if !inherited {
			f := strings.Fields(text)
			if len(f) != 2 {
				return nil, errors.New("invalid cgroup CPU quota")
			}
			if f[0] != "max" {
				q, e := strconv.ParseUint(f[0], 10, 64)
				period, e2 := strconv.ParseUint(f[1], 10, 64)
				if e != nil || e2 != nil || q == 0 || period == 0 || q > ((1<<63)-1)/1000 {
					return nil, errors.New("invalid cgroup CPU quota")
				}
				b, e := os.ReadFile(filepath.Join(p, "cpu.stat"))
				if e != nil {
					return nil, errors.New("cannot read cgroup CPU usage")
				}
				found := false
				var usage uint64
				for _, line := range strings.Split(string(b), "\n") {
					fields := strings.Fields(line)
					if len(fields) == 2 && fields[0] == "usage_usec" {
						usage, e = strconv.ParseUint(fields[1], 10, 64)
						found = e == nil
					}
				}
				if !found {
					return nil, errors.New("invalid cgroup CPU usage")
				}
				exclude := r.runtimeCPUPaths != nil && r.runtimeCPUPaths[index].excludeStartingGuest
				result = append(result, cpuDomain{path: p, quota: int64(q * 1000 / period), usage: usage, excludeStartingGuest: exclude})
			}
		}
		if r.runtimeCPUPaths != nil {
			if index+1 == len(r.runtimeCPUPaths) {
				break
			}
			p = r.runtimeCPUPaths[index+1].path
			continue
		}
		if p == "/sys/fs/cgroup" {
			break
		}
		if !strings.HasPrefix(p, "/sys/fs/cgroup/") {
			return nil, errors.New("cgroup CPU path escapes unified hierarchy")
		}
		p = filepath.Dir(p)
	}
	return result, nil
}
func (r *linuxResourceReader) readBusy() (uint64, error) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, errors.New("cannot read node CPU counters")
	}
	var sum uint64
	seen := 0
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 9 || !strings.HasPrefix(f[0], "cpu") || f[0] == "cpu" {
			continue
		}
		cpu, e := strconv.Atoi(strings.TrimPrefix(f[0], "cpu"))
		if e != nil || !r.affinity.IsSet(cpu) {
			continue
		}
		// Linux USER_HZ=100. guest/guest_nice are already included in user/nice.
		for _, i := range []int{1, 2, 3, 6, 7, 8} {
			v, e := strconv.ParseUint(f[i], 10, 64)
			if e != nil || v > ^uint64(0)-sum {
				return 0, errors.New("invalid host CPU counters")
			}
			sum += v
		}
		seen++
	}
	if seen != len(r.cpus) {
		return 0, errors.New("assigned CPU counters unavailable")
	}
	return sum, nil
}

// readProcessStartTicks validates only liveness and process start time from
// /proc/<pid>/stat. On Linux KVM, utime/stime go through task_cputime_adjusted()
// while guest_time is raw cputime_to_clock_t(t->gtime), so guest_time can
// legitimately exceed utime+stime by 1-2 ticks; identity checks must not fail
// on that guest CPU accounting skew.
func readProcessStartTicks(pid uint32) (uint64, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
		return 0, errNativeProcessExited
	}
	if err != nil {
		return 0, errors.New("accepted native run unavailable")
	}
	return parseProcessStartTicks(b)
}
func parseProcessStartTicks(b []byte) (uint64, error) {
	end := strings.LastIndexByte(string(b), ')')
	if end < 0 {
		return 0, errors.New("invalid native process counters")
	}
	f := strings.Fields(string(b[end+1:]))
	if len(f) < 20 {
		return 0, errors.New("accepted native run counters missing")
	}
	start, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return 0, errors.New("invalid native process counters")
	}
	if start == 0 {
		return 0, errors.New("inconsistent native process start ticks")
	}
	if f[0] == "Z" || f[0] == "X" {
		return start, errNativeProcessExited
	}
	return start, nil
}

// A zombie still has a start time. A different birth at the same PID is
// identity drift, not evidence that this launch failed solely due to exit.
func nativeProcessExited(id RunIdentity, ticks uint64, err error) bool {
	return err == errNativeProcessExited && (ticks == 0 || ticks == id.StartTicks)
}
func readProcessCounters(pid uint32) (processCounters, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return processCounters{}, errors.New("accepted native run unavailable")
	}
	return parseProcessCounters(b)
}
func parseProcessCounters(b []byte) (processCounters, error) {
	var c processCounters
	end := strings.LastIndexByte(string(b), ')')
	if end < 0 {
		return c, errors.New("invalid native process counters")
	}
	f := strings.Fields(string(b[end+1:]))
	if len(f) < 41 || f[0] == "Z" || f[0] == "X" {
		return c, errors.New("accepted native run exited or counters missing")
	}
	for _, field := range []struct {
		index int
		dst   *uint64
	}{{11, &c.user}, {12, &c.system}, {19, &c.start}, {40, &c.guest}} {
		v, e := strconv.ParseUint(f[field.index], 10, 64)
		if e != nil {
			return c, errors.New("invalid native process counters")
		}
		*field.dst = v
	}
	if c.start == 0 || c.user > ^uint64(0)-c.system {
		return c, errors.New("inconsistent native guest CPU counters")
	}
	return c, nil
}
func (r *linuxResourceReader) validate(id RunIdentity, executable string) (executableIdentity, error) {
	return r.validateRuntimeCPU(id, executable, nil)
}

// validateRuntimeCPU changes only membership proof for an original owned child;
// all native identity and affinity checks remain identical to the legacy path.
func (r *linuxResourceReader) validateRuntimeCPU(id RunIdentity, executable string, owned *RuntimeCPURun) (executableIdentity, error) {
	return r.validateRun(id, executable, owned, false)
}

func (r *linuxResourceReader) validateRun(id RunIdentity, executable string, owned *RuntimeCPURun, membershipCached bool) (executableIdentity, error) {
	var proof executableIdentity
	accepted, jailed := runUID(id.UID)
	if id.PID <= 1 || id.StartTicks == 0 || !accepted {
		return proof, nativeProofMismatch("native accepted run identity is invalid or foreign")
	}
	beforeStart, err := readProcessStartTicks(id.PID)
	if nativeProcessExited(id, beforeStart, err) {
		return proof, errNativeProcessExited
	}
	if err != nil && err != errNativeProcessExited {
		return proof, err
	}
	if beforeStart != id.StartTicks {
		return proof, nativeProofMismatch("native accepted run identity changed")
	}
	path := fmt.Sprintf("/proc/%d", id.PID)
	var st, expected, actual unix.Stat_t
	if err := unix.Stat(path, &st); err == unix.ENOENT || err == unix.ESRCH {
		return proof, errNativeProcessExited
	} else if err != nil {
		return proof, err
	}
	if st.Uid != id.UID {
		return proof, nativeProofMismatch("native accepted run UID mismatch")
	}
	if err := unix.Stat(executable, &expected); err != nil {
		return proof, err
	}
	if jailed {
		actual = expected
	} else if err := unix.Stat(path+"/exe", &actual); err != nil {
		if err == unix.ENOENT || err == unix.ESRCH {
			if ticks, e := readProcessStartTicks(id.PID); nativeProcessExited(id, ticks, e) {
				return proof, errNativeProcessExited
			}
		}
		return proof, err
	} else if expected.Dev != actual.Dev || expected.Ino != actual.Ino {
		return proof, nativeProofMismatch("native accepted run executable mismatch")
	}
	if owned == nil {
		member, err := cgroupHasThread(r.cgroup, id.PID)
		if err != nil {
			return proof, err
		}
		if !member {
			return proof, nativeProofMismatch("native accepted run outside assigned node cgroup")
		}
	} else if !membershipCached {
		if err := runtimeCPUValidateMembership(owned, id); err != nil {
			return proof, err
		}
	}
	var affinity unix.CPUSet
	if err := unix.SchedGetaffinity(int(id.PID), &affinity); err == unix.ESRCH {
		return proof, errNativeProcessExited
	} else if err != nil {
		return proof, err
	}
	if affinity != r.affinity {
		return proof, nativeProofMismatch("native accepted run CPU affinity differs from assigned node")
	}
	afterStart, err := readProcessStartTicks(id.PID)
	if nativeProcessExited(id, afterStart, err) {
		return proof, errNativeProcessExited
	}
	if err != nil && err != errNativeProcessExited {
		return proof, err
	}
	if afterStart != beforeStart {
		return proof, nativeProofMismatch("native accepted run changed during identity validation")
	}
	if owned != nil && !membershipCached {
		if err := runtimeCPUValidateMembership(owned, id); err != nil {
			return proof, err
		}
	}
	return executableIdentity{device: actual.Dev, inode: actual.Ino}, nil
}

func (r *linuxResourceReader) validateSelfScope() error {
	var affinity unix.CPUSet
	if unix.SchedGetaffinity(0, &affinity) != nil || affinity != r.affinity {
		return errors.New("assigned node CPU affinity changed")
	}
	cg, err := processCgroup("self")
	if err != nil || cg != r.cgroup {
		return errors.New("assigned node cgroup changed")
	}
	if r.runtimeCPU != nil {
		if err := r.validateRuntimeCPUAccounting(); err != nil {
			return errors.Join(ErrRuntimeCPUUnsupported, err)
		}
	}
	return nil
}

func (r *linuxResourceReader) readStartingCounters(frame *resourceFrame, runs map[string]*startingRun) map[string]processCounters {
	for sid, proof := range r.memberships {
		if runs[sid] != proof.registration {
			delete(r.memberships, sid)
		}
	}
	counters := make(map[string]processCounters, len(runs))
	for sid, run := range runs {
		// Use the monotonic clock, not the provider's CPU counter timestamp.
		// Never cache PID liveness, start ticks, UID, executable or affinity.
		var now time.Time
		cached := false
		if run.runtimeCPU != nil {
			now = time.Now()
			cached = r.memberships[sid].valid(run, now)
		}
		if _, err := r.validateRun(run.identity, run.executable, run.runtimeCPU, cached); err != nil {
			delete(r.memberships, sid)
			if errors.Is(err, errNativeProcessExited) {
				frame.guestCreditReason = "starting native run exited; no guest credit"
			} else {
				frame.reason = "starting native identity/scope unavailable; no guest credit"
			}
			continue
		}
		c, err := readProcessCounters(run.identity.PID)
		if err != nil || c.start != run.identity.StartTicks {
			delete(r.memberships, sid)
			if err != nil {
				frame.guestCreditReason = "starting native counters unavailable; no guest credit"
			} else {
				frame.reason = "starting native counters replaced; no guest credit"
			}
			continue
		}
		if run.runtimeCPU != nil && !cached {
			r.rememberMembership(sid, run, now)
		}
		c.claimCPU = run.claimCPU
		counters[sid] = c
	}
	return counters
}

func (r *linuxResourceReader) sample(now time.Time, runs map[string]*startingRun) resourceFrame {
	frame := resourceFrame{at: now, capacity: int64(len(r.cpus)) * 1000}
	invalid := func(reason string) resourceFrame { frame.err = errors.New(reason); r.previous = nil; return frame }
	if err := r.sampleStateDir(&frame); err != nil {
		return invalid(err.Error())
	}
	if err := r.validateSelfScope(); err != nil {
		frame.err, r.previous = err, nil
		return frame
	}
	memory, err := r.readMemoryEnvelopes()
	if err != nil {
		return invalid(err.Error())
	}
	frame.memoryEnvelope = memory
	if r.disk != nil {
		df, err := r.disk.sample()
		if err != nil {
			return invalid(err.Error())
		}
		frame.disk = df
	}
	// Read guests first so ramping starts are included in the later busy counters.
	counters := r.readStartingCounters(&frame, runs)
	busy, err := r.readBusy()
	if err != nil {
		return invalid(err.Error())
	}
	domains, err := r.readDomains()
	if err != nil {
		return invalid(err.Error())
	}
	for _, d := range domains {
		if d.quota < frame.capacity {
			frame.capacity = d.quota
		}
	}
	current := &linuxSnapshot{at: now, busy: busy, domains: domains, runs: counters}
	previous := r.previous
	r.previous = current
	return cpuHeadroom(frame, current, previous, int64(len(r.cpus))*1000)
}

// The sampler retains current as its next baseline. Never edit that snapshot,
// even when Finish races publication or a new claim reuses a departed SID.
func (frame resourceFrame) withoutDepartedRuns(starting, sampled map[string]*startingRun) resourceFrame {
	if frame.err != nil || frame.current == nil {
		return frame
	}
	var current *linuxSnapshot
	for sid := range frame.current.runs {
		if run := starting[sid]; run != nil && (sampled == nil || sampled[sid] == run) {
			continue
		}
		if current == nil {
			clone := *frame.current
			clone.runs = maps.Clone(clone.runs)
			current = &clone
		}
		delete(current.runs, sid)
	}
	if current == nil {
		return frame
	}
	return cpuHeadroom(frame, current, frame.previous, frame.physicalCapacity)
}

func cpuHeadroom(frame resourceFrame, current, previous *linuxSnapshot, physicalCapacity int64) resourceFrame {
	frame.current = current
	frame.previous = previous
	frame.physicalCapacity = physicalCapacity
	if previous == nil {
		frame.err = errors.New("awaiting first complete CPU observation")
		return frame
	}
	elapsed := current.at.Sub(previous.at).Nanoseconds()
	if elapsed <= 0 || elapsed > int64(time.Second) || current.busy < previous.busy || len(current.domains) != len(previous.domains) {
		frame.err = errors.New("CPU observation interval/counters reset or stale")
		return frame
	}
	var creditTicks uint64
	for sid, c := range current.runs {
		old, ok := previous.runs[sid]
		if !ok || c.claimCPU <= 0 {
			continue
		}
		if c.start != old.start || c.user < old.user || c.system < old.system || c.user-old.user > ^uint64(0)-(c.system-old.system) {
			frame.guestCreditReason = "invalid starting guest counters; no guest credit"
			continue
		}
		// utime already includes guest time. Credit VMM work only up to the
		// claim's whole USER_HZ ticks; any burst remains background load.
		procTicks := (c.user - old.user) + (c.system - old.system)
		hi, lo := bits.Mul64(uint64(c.claimCPU), uint64(elapsed))
		reservedTicks, _ := bits.Div64(hi, lo, 10_000_000*1000)
		credit := min(procTicks, reservedTicks)
		if credit > ^uint64(0)-creditTicks {
			frame.err = errors.New("starting guest CPU counters overflow")
			return frame
		}
		creditTicks += credit
	}
	hostTicks := current.busy - previous.busy
	if hostTicks > (^uint64(0)-uint64(elapsed)+1)/(10_000_000*1000) {
		frame.err = errors.New("host CPU counter delta overflow")
		return frame
	}
	maxCreditTicks := hostTicks
	for j, d := range current.domains {
		old := previous.domains[j]
		if d.path != old.path || d.quota != old.quota || d.excludeStartingGuest != old.excludeStartingGuest || d.usage < old.usage {
			frame.err = errors.New("cgroup quota/usage changed or reset")
			return frame
		}
		delta := d.usage - old.usage
		if delta > (^uint64(0)-uint64(elapsed)+1)/1_000_000 {
			frame.err = errors.New("cgroup CPU counter delta overflow")
			return frame
		}
		if !d.excludeStartingGuest {
			maxCreditTicks = min(maxCreditTicks, delta/10_000)
		}
	}
	if creditTicks > maxCreditTicks {
		// The sources can straddle a tick. Reject the entire credit even if
		// Finish removes a run before publication; keep the sampler's baseline.
		creditTicks = 0
		frame.guestCreditReason = "guest credit exceeds observed busy work"
		frame.current = nil
	}
	hostRate := ((hostTicks-creditTicks)*10_000_000*1000 + uint64(elapsed) - 1) / uint64(elapsed)
	if hostRate > (1<<63)-1 {
		frame.err = errors.New("host CPU rate overflow")
		return frame
	}
	frame.freeCPU = physicalCapacity - int64(hostRate)
	creditUS := creditTicks * 10_000
	for j, d := range current.domains {
		delta := d.usage - previous.domains[j].usage
		if !d.excludeStartingGuest {
			delta -= creditUS
		}
		rate := (delta*1_000_000 + uint64(elapsed) - 1) / uint64(elapsed)
		if rate > (1<<63)-1 {
			frame.err = errors.New("cgroup CPU rate overflow")
			return frame
		}
		free := d.quota - int64(rate)
		if free < frame.freeCPU {
			frame.freeCPU = free
		}
	}
	return frame
}

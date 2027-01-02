// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	processKeepAliveInterval = 5 * time.Second
	postExitPipeStallTimeout = 500 * time.Millisecond
	postExitPipePollInterval = 25 * time.Millisecond
	postExitPipeHardCap      = 5 * time.Second
	maxSubscriberQueueEvents = 4096
	maxSubscriberQueueBytes  = 4 << 20
)

var errSubscriberOverflow = newConnectError(connectResourceExhausted, "process subscriber queue overflow")

type eventSubscriber struct {
	mu          sync.Mutex
	cond        *sync.Cond
	queue       []ProcessEvent
	queuedBytes int
	primary     bool
	closed      bool
	overflowed  bool
}

func newEventSubscriber(primary bool) *eventSubscriber {
	sub := &eventSubscriber{primary: primary}
	sub.cond = sync.NewCond(&sub.mu)
	return sub
}

func eventBytes(ev ProcessEvent) int {
	if ev.Data == nil {
		return 0
	}
	return len(ev.Data.Stdout) + len(ev.Data.Stderr) + len(ev.Data.PTY)
}

func (s *eventSubscriber) Push(ev ProcessEvent) {
	n := eventBytes(ev)
	s.mu.Lock()
	defer s.mu.Unlock()
	for !s.closed && ev.End == nil && (len(s.queue) >= maxSubscriberQueueEvents || s.queuedBytes+n > maxSubscriberQueueBytes) {
		if !s.primary {
			s.overflowed = true
			s.closed = true
			s.queue = nil
			s.queuedBytes = 0
			s.cond.Broadcast()
			return
		}
		s.cond.Wait()
	}
	if !s.closed {
		s.queue = append(s.queue, ev)
		s.queuedBytes += n
		s.cond.Signal()
	}
}

func (s *eventSubscriber) Close() {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		s.cond.Broadcast()
	}
	s.mu.Unlock()
}

func (s *eventSubscriber) Next(ctx context.Context) (ProcessEvent, bool, error) {
	stopWatch := context.AfterFunc(ctx, func() {
		s.mu.Lock()
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	defer stopWatch()

	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.queue) == 0 && !s.closed && ctx.Err() == nil {
		s.cond.Wait()
	}
	if s.overflowed {
		return ProcessEvent{}, false, errSubscriberOverflow
	}
	if len(s.queue) > 0 {
		ev := s.queue[0]
		s.queue[0] = ProcessEvent{}
		s.queue = s.queue[1:]
		s.queuedBytes -= eventBytes(ev)
		if s.primary {
			s.cond.Broadcast()
		}
		return ev, true, nil
	}
	if ctx.Err() != nil {
		return ProcessEvent{}, false, ctx.Err()
	}
	return ProcessEvent{}, false, nil
}

type managedProcess struct {
	pid     uint32
	tag     *string
	config  *ProcessConfig
	isPTY   bool
	cmd     *exec.Cmd
	cancel  context.CancelFunc
	ownPgrp bool
	doneCh  chan struct{}

	stdinMu   sync.Mutex
	stdin     *os.File
	stdinOnce sync.Once
	ptyFile   *os.File

	subMu       sync.Mutex
	subscribers map[*eventSubscriber]struct{}
	finished    bool
	endEvent    *ProcessEndEvent
}

func (p *managedProcess) subscribe() (*eventSubscriber, *ProcessEndEvent) {
	p.subMu.Lock()
	defer p.subMu.Unlock()
	if p.finished {
		return nil, p.endEvent
	}
	sub := newEventSubscriber(false)
	p.subscribers[sub] = struct{}{}
	return sub, nil
}

func (p *managedProcess) unsubscribe(sub *eventSubscriber) {
	if sub == nil {
		return
	}
	p.subMu.Lock()
	delete(p.subscribers, sub)
	p.subMu.Unlock()
	sub.Close()
}

func (p *managedProcess) broadcast(ev ProcessEvent) {
	p.subMu.Lock()
	if p.finished || len(p.subscribers) == 0 {
		p.subMu.Unlock()
		return
	}
	subs := make([]*eventSubscriber, 0, len(p.subscribers))
	for sub := range p.subscribers {
		subs = append(subs, sub)
	}
	p.subMu.Unlock()
	// Pumps reuse their read buffers. Only retain a copy for Connect
	// streams, not for detached shells or bounded command captures.
	if d := ev.Data; d != nil {
		ev.Data = &ProcessDataEvent{Stdout: bytes.Clone(d.Stdout), Stderr: bytes.Clone(d.Stderr), PTY: bytes.Clone(d.PTY)}
	}
	for _, sub := range subs {
		sub.Push(ev)
	}
}

func (p *managedProcess) finish(end *ProcessEndEvent) {
	p.subMu.Lock()
	if p.finished {
		p.subMu.Unlock()
		return
	}
	p.finished = true
	p.endEvent = end
	subs := make([]*eventSubscriber, 0, len(p.subscribers))
	for sub := range p.subscribers {
		subs = append(subs, sub)
	}
	p.subscribers = nil
	p.subMu.Unlock()

	ev := ProcessEvent{End: end}
	for _, sub := range subs {
		sub.Push(ev)
		sub.Close()
	}
	close(p.doneCh)
}

func (p *managedProcess) writeInput(data []byte) error {
	p.stdinMu.Lock()
	defer p.stdinMu.Unlock()
	if p.isPTY {
		if p.ptyFile == nil {
			return newConnectError(connectFailedPrecondition, "PTY is closed")
		}
		_, err := p.ptyFile.Write(data)
		if err != nil {
			return newConnectError(connectFailedPrecondition, "failed to write PTY input")
		}
		return nil
	}
	if p.stdin == nil {
		return newConnectError(connectFailedPrecondition, "stdin is disabled or closed")
	}
	_, err := p.stdin.Write(data)
	if err != nil {
		return newConnectError(connectFailedPrecondition, "failed to write stdin")
	}
	return nil
}

func (p *managedProcess) closeStdin() error {
	p.stdinMu.Lock()
	defer p.stdinMu.Unlock()
	if p.isPTY {
		return newConnectError(connectFailedPrecondition, "cannot close stdin on PTY process")
	}
	if p.stdin == nil {
		return nil
	}
	err := p.closeStdinPipe(p.stdin)
	p.stdin = nil
	if err != nil {
		return newConnectError(connectInternal, "failed to close stdin")
	}
	return nil
}

func (p *managedProcess) closeStdinPipe(w *os.File) error {
	var err error
	p.stdinOnce.Do(func() { err = w.Close() })
	return err
}

func (p *managedProcess) resize(cols, rows uint32) error {
	p.stdinMu.Lock()
	defer p.stdinMu.Unlock()
	if !p.isPTY || p.ptyFile == nil {
		return newConnectError(connectFailedPrecondition, "process does not have a PTY")
	}
	if err := resizePTY(p.ptyFile, cols, rows); err != nil {
		return newConnectError(connectInternal, "failed to resize PTY")
	}
	return nil
}

func (p *managedProcess) sendSignal(sig syscall.Signal) error {
	target := int(p.pid)
	if (sig == syscall.SIGKILL || sig == syscall.SIGTERM) && p.ownPgrp {
		target = -target
	}
	err := unix.Kill(target, sig)
	if target < 0 && errors.Is(err, unix.ESRCH) {
		err = unix.Kill(int(p.pid), sig)
	}
	if errors.Is(err, unix.ESRCH) {
		return newConnectError(connectNotFound, "process not found")
	}
	if err != nil {
		return newConnectError(connectInternal, "failed to signal process")
	}
	return nil
}

type processManager struct {
	mu        sync.RWMutex
	spawnMu   sync.RWMutex
	reapWake  chan struct{}
	byPID     map[uint32]*managedProcess
	byTag     map[string]*managedProcess
	cgroups   *cgroupManager
	pipeDrain pipeDrainConfig
}

func newProcessManager(cg *cgroupManager) *processManager {
	return &processManager{
		reapWake: make(chan struct{}, 1),
		byPID:    make(map[uint32]*managedProcess),
		byTag:    make(map[string]*managedProcess),
		cgroups:  cg,
	}
}

func (pm *processManager) lookup(sel *ProcessSelector) (*managedProcess, error) {
	if sel == nil {
		return nil, newConnectError(connectInvalidArgument, "missing process selector")
	}
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	if sel.PID != nil {
		p, ok := pm.byPID[*sel.PID]
		if !ok {
			return nil, newConnectError(connectNotFound, "process not found")
		}
		return p, nil
	}
	if sel.Tag != nil && *sel.Tag != "" {
		p, ok := pm.byTag[*sel.Tag]
		if !ok {
			return nil, newConnectError(connectNotFound, "process not found")
		}
		return p, nil
	}
	return nil, newConnectError(connectInvalidArgument, "empty process selector")
}

func (pm *processManager) list() []*ProcessInfo {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	out := make([]*ProcessInfo, 0, len(pm.byPID))
	for _, p := range pm.byPID {
		out = append(out, &ProcessInfo{
			Config: p.config,
			PID:    p.pid,
			Tag:    p.tag,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

func (pm *processManager) remove(p *managedProcess) {
	pm.mu.Lock()
	if cur, ok := pm.byPID[p.pid]; ok && cur == p {
		delete(pm.byPID, p.pid)
	}
	if p.tag != nil && *p.tag != "" {
		if cur, ok := pm.byTag[*p.tag]; ok && cur == p {
			delete(pm.byTag, *p.tag)
		}
	}
	pm.mu.Unlock()

	// A PID reused after cmd.Wait but before pipe drain completed could
	// have been skipped as managed on its only SIGCHLD.
	select {
	case pm.reapWake <- struct{}{}:
	default:
	}
}

func (pm *processManager) shutdownAll() {
	pm.mu.RLock()
	procs := make([]*managedProcess, 0, len(pm.byPID))
	for _, p := range pm.byPID {
		procs = append(procs, p)
	}
	pm.mu.RUnlock()
	for _, p := range procs {
		if p.cancel != nil {
			p.cancel()
		}
		_ = p.sendSignal(syscall.SIGKILL)
	}
}

// reapOrphanedZombies reaps untracked orphaned grandchildren when envd runs as PID 1.
// Acquires spawnMu exclusively so a newly started child cannot be reaped before
// startProcess inserts its PID into byPID.
func (pm *processManager) reapOrphanedZombies(procRoot string) (needsRetry bool) {
	// Signals coalesce. Scan to quiescence, but bound retries if procfs
	// stays unreadable or the guest is continuously spawning children.
	for range 8 {
		var reaped, waitRetry bool
		scanRetry := pm.reapOrphanedZombiesIn(procRoot, func(pid int) {
			n, err := unix.Wait4(pid, nil, unix.WNOHANG, nil)
			if n > 0 {
				reaped = true
			} else if err != nil && err != unix.ECHILD && err != unix.ESRCH {
				waitRetry = true
			}
		})
		needsRetry = scanRetry || waitRetry
		if !reaped && !needsRetry {
			return false
		}
	}
	return needsRetry
}

func (pm *processManager) reapOrphanedZombiesIn(procRoot string, reapFn func(int)) (retry bool) {
	pm.spawnMu.Lock()
	defer pm.spawnMu.Unlock()

	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return true
	}
	parent := strconv.Itoa(os.Getpid())
	for _, e := range entries {
		pidNum, ok := parseUint32Strict(e.Name())
		if !ok || pidNum <= 1 {
			continue
		}
		pm.mu.RLock()
		_, managed := pm.byPID[pidNum]
		pm.mu.RUnlock()
		if managed {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(procRoot, e.Name(), "stat"))
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, unix.ESRCH) {
				retry = true
			}
			continue
		}
		idx := bytes.LastIndexByte(raw, ')')
		if idx < 0 || idx+2 >= len(raw) {
			retry = true
			continue
		}
		if raw[idx+2] != 'Z' {
			continue
		}
		fields := strings.Fields(string(raw[idx+2:]))
		if len(fields) < 2 {
			retry = true
		} else if fields[1] == parent {
			reapFn(int(pidNum))
		}
	}
	return retry
}

func buildProcessEnv(cfg *ProcessConfig, u UserInfo, defaults, brokerEnvs map[string]string, isPTY bool) []string {
	merged := cfg.Envs
	if !cfg.ClearEnv {
		merged = make(map[string]string, len(defaults)+len(cfg.Envs)+5)
		merged["PATH"] = os.Getenv("PATH")
		merged["HOME"] = u.HomeDir
		merged["USER"] = u.Username
		merged["LOGNAME"] = u.Username
		if isPTY {
			merged["TERM"] = "xterm-256color"
		}
		maps.Copy(merged, defaults)
		maps.Copy(merged, cfg.Envs)
	} else if brokerEnvs != nil {
		// This is a private launch-only copy, never the registered config.
		merged = brokerEnvs
		maps.Copy(merged, cfg.Envs)
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	// A non-nil empty slice prevents os/exec inheriting envd's environment.
	env := make([]string, 0, len(keys))
	for _, k := range keys {
		env = append(env, k+"="+merged[k])
	}
	return env
}

func lookupExecutableInPATH(name string, env []string) string {
	if strings.ContainsRune(name, '/') {
		return name
	}
	pathVal := ""
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			pathVal = v
		}
	}
	for _, dir := range filepath.SplitList(pathVal) {
		if dir == "" {
			dir = "."
		}
		candidate := filepath.Join(dir, name)
		info, err := os.Stat(candidate)
		if err == nil && !info.IsDir() && info.Mode().Perm()&0o111 != 0 {
			return candidate
		}
	}
	return name
}

type pipeDrainConfig struct {
	stallTimeout time.Duration
	pollInterval time.Duration
	hardCap      time.Duration
}

func (cfg pipeDrainConfig) withDefaults() pipeDrainConfig {
	if cfg.stallTimeout <= 0 {
		cfg.stallTimeout = postExitPipeStallTimeout
	}
	if cfg.pollInterval <= 0 {
		cfg.pollInterval = postExitPipePollInterval
	}
	cfg.pollInterval = min(cfg.pollInterval, cfg.stallTimeout)
	if cfg.hardCap <= 0 {
		cfg.hardCap = postExitPipeHardCap
	}
	return cfg
}

type pipeProgressTracker struct {
	start       time.Time
	bytesRead   atomic.Uint64
	lastReadOff atomic.Int64
}

func newPipeProgressTracker() *pipeProgressTracker {
	p := &pipeProgressTracker{start: time.Now()}
	p.lastReadOff.Store(-1)
	return p
}

func (p *pipeProgressTracker) record(n int) {
	if n > 0 {
		// Publish the timestamp before a snapshot can observe the new bytes.
		p.lastReadOff.Store(int64(time.Since(p.start)))
		p.bytesRead.Add(uint64(n))
	}
}

func (p *pipeProgressTracker) snapshot() (bytes uint64, lastReadAt time.Time, ok bool) {
	bytes = p.bytesRead.Load()
	off := p.lastReadOff.Load()
	if off < 0 {
		return bytes, time.Time{}, false
	}
	return bytes, p.start.Add(time.Duration(off)), true
}

type pipeDrainState struct {
	closed bool
	unread int
	hup    bool
}

func inspectPipeDrainState(f *os.File) pipeDrainState {
	if f == nil {
		return pipeDrainState{closed: true}
	}
	// File.Fd switches the pipe to blocking mode, so Close could no longer
	// interrupt a reader waiting on a leaked writer.
	rc, err := f.SyscallConn()
	if err != nil {
		return pipeDrainState{closed: true}
	}
	var st pipeDrainState
	err = rc.Control(func(fd uintptr) {
		// x/sys/unix names Linux's FIONREAD ioctl TIOCINQ.
		if n, err := unix.IoctlGetInt(int(fd), unix.TIOCINQ); err == nil && n > 0 {
			st.unread = n
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		for {
			n, err := unix.Poll(fds, 0)
			if err == unix.EINTR {
				continue
			}
			if err == nil && n > 0 {
				if fds[0].Revents&unix.POLLNVAL != 0 {
					st.closed = true
				} else if fds[0].Revents&unix.POLLHUP != 0 {
					st.hup = true
				}
			}
			return
		}
	})
	if err != nil {
		return pipeDrainState{closed: true}
	}
	return st
}

func waitForPipeDrain(ioDone <-chan struct{}, progress *pipeProgressTracker, cfg pipeDrainConfig, pipes ...*os.File) {
	select {
	case <-ioDone:
		return
	default:
	}

	cfg = cfg.withDefaults()
	drainStart := time.Now()
	lastActivity := drainStart
	lastBytes, _, _ := progress.snapshot()
	timer := time.NewTimer(cfg.stallTimeout)
	defer timer.Stop()

	var live []*os.File
	for {
		select {
		case <-ioDone:
			return
		case <-timer.C:
		}
		// Both may have become ready while this goroutine was descheduled.
		select {
		case <-ioDone:
			return
		default:
		}

		live = live[:0]
		openCount := 0
		hasUnread := false
		for _, f := range pipes {
			st := inspectPipeDrainState(f)
			if st.closed {
				continue
			}
			openCount++
			// HUP leaves only finite buffered data and EOF. Never close it,
			// or let its backlog mask a stalled writer on the other pipe.
			if st.hup {
				continue
			}
			live = append(live, f)
			hasUnread = hasUnread || st.unread > 0
		}
		if openCount == 0 {
			<-ioDone
			return
		}
		if len(live) == 0 {
			timer.Reset(cfg.pollInterval)
			continue
		}

		if curBytes, lastReadAt, ok := progress.snapshot(); curBytes > lastBytes {
			lastBytes = curBytes
			if ok && lastReadAt.After(lastActivity) {
				lastActivity = lastReadAt
			}
		}
		now := time.Now()
		if hasUnread {
			lastActivity = now
		}
		remaining := cfg.hardCap - now.Sub(drainStart)
		idle := now.Sub(lastActivity)
		hardCapReached := remaining <= 0
		stalled := !hasUnread && idle >= cfg.stallTimeout
		if hardCapReached || stalled {
			for _, f := range live {
				_ = f.Close()
			}
			if len(live) == openCount {
				<-ioDone
				return
			}
			timer.Reset(cfg.pollInterval)
			continue
		}

		wait := cfg.stallTimeout - idle
		if hasUnread || wait <= 0 {
			wait = cfg.pollInterval
		}
		timer.Reset(min(wait, remaining))
	}
}

type startProcessOpts struct {
	shells        *PTYSessionStore // Only HTTP shells opt in to replay.
	shellID       string
	capture       *commandCapture
	user          UserInfo
	defaultDirs   string
	defaultEnvs   map[string]string
	brokerEnvs    map[string]string // launch-only; never copied into the process's registered config
	req           *StartRequest
	procCtx       context.Context
	procCancel    context.CancelFunc
	ownPgrpCancel bool
}

// Post-start migration through cgroup.procs does not enforce pids.max.
// Retry only for unsupported placement on an unprotected host.
func (c *cgroupManager) allowCgroupFallback(err error) bool {
	var errno syscall.Errno
	if c.protected.Load() || !errors.As(err, &errno) {
		return false
	}
	switch errno {
	case unix.ENOSYS, unix.EINVAL, unix.EPERM, unix.EACCES, unix.EOPNOTSUPP, unix.ENOENT, unix.EBADF:
		return true
	}
	return false
}

func (pm *processManager) startProcess(opts startProcessOpts) (*managedProcess, *eventSubscriber, error) {
	req := opts.req
	if req == nil || req.Process == nil || req.Process.Cmd == "" {
		if opts.procCancel != nil {
			opts.procCancel()
		}
		return nil, nil, newConnectError(connectInvalidArgument, "missing process command")
	}
	cfg := req.Process
	isPTY := req.PTY != nil
	var session *PTYSession
	if opts.shells != nil {
		if err := opts.shells.reserve(opts.shellID); err != nil {
			opts.procCancel()
			return nil, nil, err
		}
		defer func() {
			if session == nil {
				opts.shells.release(opts.shellID)
			}
		}()
	}

	cwdRaw := ""
	if cfg.Cwd != nil {
		cwdRaw = *cfg.Cwd
	}
	cwd, err := resolvePath(cwdRaw, opts.defaultDirs, opts.user.HomeDir)
	if err != nil {
		if opts.procCancel != nil {
			opts.procCancel()
		}
		return nil, nil, newConnectError(connectInvalidArgument, "invalid cwd")
	}

	env := buildProcessEnv(cfg, opts.user, opts.defaultEnvs, opts.brokerEnvs, isPTY)
	exePath := cfg.Cmd
	if !cfg.ClearEnv {
		exePath = lookupExecutableInPATH(cfg.Cmd, env)
	}

	sysAttr := &syscall.SysProcAttr{}
	if os.Geteuid() == 0 {
		sysAttr.Credential = &syscall.Credential{
			Uid:    opts.user.UID,
			Gid:    opts.user.GID,
			Groups: opts.user.Groups,
		}
	}

	// Place non-_system processes into the appropriate workload cgroup so
	// /freeze pauses tenant workloads without affecting _system operations.
	isSystem := req.Tag != nil && *req.Tag == "_system"
	cgFD := -1
	cgDir := ""
	cgCleanup := func() {}
	if !isSystem && pm.cgroups != nil {
		kind := cgroupUser
		if isPTY {
			kind = cgroupPTY
		}
		cgFD, cgDir, cgCleanup, err = pm.cgroups.openCgroupFD(kind)
		if err != nil {
			if opts.procCancel != nil {
				opts.procCancel()
			}
			return nil, nil, newConnectError(connectInternal, "failed to open workload cgroup")
		}
		if cgFD >= 0 {
			sysAttr.UseCgroupFD = true
			sysAttr.CgroupFD = cgFD
		}
	}
	defer cgCleanup()

	var (
		ptyMaster *os.File
		ptySlave  *os.File
		stdinR    *os.File
		stdinW    *os.File
		stdoutR   *os.File
		stdoutW   *os.File
		stderrR   *os.File
		stderrW   *os.File
	)

	cleanupFDs := func() {
		if ptyMaster != nil {
			_ = ptyMaster.Close()
		}
		if ptySlave != nil {
			_ = ptySlave.Close()
		}
		if stdinR != nil {
			_ = stdinR.Close()
		}
		if stdinW != nil {
			_ = stdinW.Close()
		}
		if stdoutR != nil {
			_ = stdoutR.Close()
		}
		if stdoutW != nil {
			_ = stdoutW.Close()
		}
		if stderrR != nil {
			_ = stderrR.Close()
		}
		if stderrW != nil {
			_ = stderrW.Close()
		}
	}

	if isPTY {
		var cols, rows uint32
		if req.PTY.Size != nil {
			cols = req.PTY.Size.Cols
			rows = req.PTY.Size.Rows
		}
		ptyMaster, ptySlave, err = openPTY(cols, rows, opts.user)
		if err != nil {
			if opts.procCancel != nil {
				opts.procCancel()
			}
			return nil, nil, newConnectError(connectInternal, "failed to open PTY")
		}
		sysAttr.Setsid = true
		sysAttr.Setctty = true
		sysAttr.Ctty = 0
	} else {
		sysAttr.Setpgid = true
		enableStdin := req.Stdin == nil || *req.Stdin
		if enableStdin {
			stdinR, stdinW, err = os.Pipe()
			if err != nil {
				cleanupFDs()
				if opts.procCancel != nil {
					opts.procCancel()
				}
				return nil, nil, newConnectError(connectInternal, "failed to create stdin pipe")
			}
		}
		stdoutR, stdoutW, err = os.Pipe()
		if err != nil {
			cleanupFDs()
			if opts.procCancel != nil {
				opts.procCancel()
			}
			return nil, nil, newConnectError(connectInternal, "failed to create stdout pipe")
		}
		stderrR, stderrW, err = os.Pipe()
		if err != nil {
			cleanupFDs()
			if opts.procCancel != nil {
				opts.procCancel()
			}
			return nil, nil, newConnectError(connectInternal, "failed to create stderr pipe")
		}
	}

	buildCmd := func(useCgroup bool) *exec.Cmd {
		c := exec.Command(exePath, cfg.Args...)
		c.Dir = cwd
		c.Env = env
		attr := *sysAttr
		if !useCgroup {
			attr.UseCgroupFD = false
			attr.CgroupFD = 0
		}
		c.SysProcAttr = &attr
		if isPTY {
			c.Stdin = ptySlave
			c.Stdout = ptySlave
			c.Stderr = ptySlave
		} else {
			if stdinR != nil {
				c.Stdin = stdinR
			}
			c.Stdout = stdoutW
			c.Stderr = stderrW
		}
		return c
	}

	// Hold spawnMu.RLock across cmd.Start() and pm.byPID registration so the
	// PID-1 orphan zombie reaper cannot Wait4 a fast-exiting managed child
	// before it is registered in pm.byPID.
	pm.spawnMu.RLock()
	spawnLocked := true
	unlockSpawn := func() {
		if spawnLocked {
			spawnLocked = false
			pm.spawnMu.RUnlock()
		}
	}
	defer unlockSpawn()

	cmd := buildCmd(sysAttr.UseCgroupFD)
	if err := cmd.Start(); err != nil {
		if sysAttr.UseCgroupFD && pm.cgroups.allowCgroupFallback(err) {
			cmd = buildCmd(false)
			err = cmd.Start()
			if err == nil && cgDir != "" && cmd.Process != nil {
				_ = os.WriteFile(filepath.Join(cgDir, "cgroup.procs"), []byte(strconv.Itoa(cmd.Process.Pid)), 0o644)
			}
		}
		if err != nil {
			unlockSpawn()
			cleanupFDs()
			if opts.procCancel != nil {
				opts.procCancel()
			}
			if errors.Is(err, os.ErrNotExist) {
				return nil, nil, newConnectError(connectNotFound, "executable not found")
			}
			return nil, nil, newConnectError(connectInternal, "failed to start process")
		}
	}

	if ptySlave != nil {
		_ = ptySlave.Close()
		ptySlave = nil
	}
	if stdinR != nil {
		_ = stdinR.Close()
		stdinR = nil
	}
	if stdoutW != nil {
		_ = stdoutW.Close()
		stdoutW = nil
	}
	if stderrW != nil {
		_ = stderrW.Close()
		stderrW = nil
	}

	pid := uint32(cmd.Process.Pid)
	var tagCopy *string
	if req.Tag != nil && *req.Tag != "" {
		v := *req.Tag
		tagCopy = &v
	}
	cfgCopy := &ProcessConfig{
		Cmd:      cfg.Cmd,
		Args:     append([]string(nil), cfg.Args...),
		Cwd:      &cwd,
		ClearEnv: cfg.ClearEnv,
	}
	if len(cfg.Envs) > 0 {
		cfgCopy.Envs = make(map[string]string, len(cfg.Envs))
		for k, v := range cfg.Envs {
			cfgCopy.Envs[k] = v
		}
	}

	proc := &managedProcess{
		pid:         pid,
		tag:         tagCopy,
		config:      cfgCopy,
		isPTY:       isPTY,
		cmd:         cmd,
		stdin:       stdinW,
		ptyFile:     ptyMaster,
		cancel:      opts.procCancel,
		ownPgrp:     true,
		doneCh:      make(chan struct{}),
		subscribers: make(map[*eventSubscriber]struct{}),
	}
	var initialSub *eventSubscriber
	if opts.shells != nil {
		// Transfer the only PTY reader to the store. Closing the shell also
		// cancels the process group, even if the shell ignores SIGHUP.
		session, err = opts.shells.createReserved(opts.shellID, processPTY{ptyMaster, proc},
			WithPTYResize(proc.resize), WithPTYOnClose(func() error { opts.procCancel(); return nil }))
		if err != nil {
			opts.procCancel()
			_ = waitLimitedCommand(opts.procCtx, cmd)
			cleanupFDs()
			return nil, nil, err
		}
	} else if opts.capture == nil {
		initialSub = newEventSubscriber(true)
		proc.subscribers[initialSub] = struct{}{}
	}

	pm.mu.Lock()
	pm.byPID[pid] = proc
	if tagCopy != nil {
		pm.byTag[*tagCopy] = proc
	}
	pm.mu.Unlock()
	unlockSpawn()

	// Enforce process-level execution deadline or explicit cancellation.
	var stopCtxCancel func() bool
	if opts.procCtx != nil && opts.capture == nil && session == nil {
		stopCtxCancel = context.AfterFunc(opts.procCtx, func() {
			if proc.ownPgrp {
				if err := unix.Kill(-int(pid), syscall.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
					_ = unix.Kill(int(pid), syscall.SIGKILL)
				}
			} else {
				_ = unix.Kill(int(pid), syscall.SIGKILL)
			}
		})
	}

	var ioWG sync.WaitGroup
	var pipeProgress *pipeProgressTracker
	switch {
	case session != nil:
		// The store pump drains the master even with no HTTP reader.
	case isPTY:
		ioWG.Go(func() {
			_, _ = io.Copy(io.Discard, processPTY{ptyMaster, proc})
		})
	default:
		pipeProgress = newPipeProgressTracker()
		drain := func(pipe *os.File, stdout bool) {
			defer pipe.Close()
			buf := make([]byte, 32*1024)
			for {
				n, rErr := pipe.Read(buf)
				if n > 0 {
					pipeProgress.record(n)
					if opts.capture != nil {
						stream := opts.capture.stderr
						if stdout {
							stream = opts.capture.stdout
						}
						_, _ = stream.Write(buf[:n])
					}
					if stdout {
						proc.broadcast(ProcessEvent{Data: &ProcessDataEvent{Stdout: buf[:n]}})
					} else {
						proc.broadcast(ProcessEvent{Data: &ProcessDataEvent{Stderr: buf[:n]}})
					}
				}
				if rErr != nil {
					return
				}
			}
		}
		ioWG.Go(func() { drain(stdoutR, true) })
		ioWG.Go(func() { drain(stderrR, false) })
	}

	go func() {
		var waitErr error
		if opts.capture != nil || session != nil {
			waitErr = waitLimitedCommand(opts.procCtx, cmd)
		} else {
			waitErr = cmd.Wait()
		}
		if stdinW != nil {
			// A descendant can retain the read end and leave a Write
			// blocked under stdinMu. Close the pipe before taking the lock.
			_ = proc.closeStdinPipe(stdinW)
			proc.stdinMu.Lock()
			proc.stdin = nil
			proc.stdinMu.Unlock()
		}
		if stopCtxCancel != nil {
			stopCtxCancel()
		}
		if opts.procCancel != nil {
			opts.procCancel()
		}

		// Allow pipe/PTY readers to drain remaining buffered kernel bytes before EndEvent.
		var ioDone <-chan struct{}
		if session != nil {
			ioDone = session.Done()
		} else {
			done := make(chan struct{})
			ioDone = done
			go func() {
				ioWG.Wait()
				close(done)
			}()
		}
		if isPTY {
			select {
			case <-ioDone:
			case <-time.After(150 * time.Millisecond):
			}
			// A blocked input writer may hold stdinMu until the master closes.
			if session != nil {
				_ = session.FinishOutput()
			} else {
				_ = ptyMaster.Close()
			}
			proc.stdinMu.Lock()
			proc.ptyFile = nil
			proc.stdinMu.Unlock()
			<-ioDone
		} else {
			waitForPipeDrain(ioDone, pipeProgress, pm.pipeDrain, stdoutR, stderrR)
		}

		end := buildEndEvent(cmd.ProcessState, waitErr)
		pm.remove(proc)
		proc.finish(end)
	}()

	return proc, initialSub, nil
}

func buildEndEvent(ps *os.ProcessState, waitErr error) *ProcessEndEvent {
	end := &ProcessEndEvent{}
	if ps != nil {
		end.ExitCode = int32(ps.ExitCode())
		end.Exited = ps.Exited()
		end.Status = ps.String()
	}
	if waitErr != nil {
		msg := waitErr.Error()
		end.Error = &msg
		if ps == nil {
			end.ExitCode = -1
			end.Status = msg
		}
	} else if end.ExitCode != 0 {
		msg := fmt.Sprintf("exit status %d", end.ExitCode)
		end.Error = &msg
	}
	return end
}

// ExecuteWithLimits runs a synchronous command with the same user, environment,
// cgroup and PID-1 accounting as Start. Only this API ties lifetime to the
// request. Exit failures and timeouts still return the captured stream heads.
func (s *Server) ExecuteWithLimits(ctx context.Context, user UserInfo, cfg *ProcessConfig, limits OutputLimits) (*CommandOutputResult, error) {
	if limits.Timeout < 0 || limits.MaxStdoutBytes < 0 || limits.MaxStderrBytes < 0 ||
		limits.MaxStdoutBytes > DefaultMaxCommandOutputBytes || limits.MaxStderrBytes > DefaultMaxCommandOutputBytes {
		return nil, newConnectError(connectInvalidArgument, "invalid command limits")
	}
	var cancel context.CancelFunc
	if limits.Timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, limits.Timeout)
	} else {
		ctx, cancel = context.WithCancel(ctx)
	}
	defer cancel()
	stop := context.AfterFunc(s.shutdownCtx, cancel)
	defer stop()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	capture := newCommandCapture(limits)
	proc, _, err := s.procs.startProcess(startProcessOpts{
		user: user, defaultDirs: s.resolveBaseDir(user), defaultEnvs: s.copyDefaultEnvs(),
		req: &StartRequest{Process: cfg, Stdin: new(false)}, capture: capture, procCtx: ctx, procCancel: cancel,
	})
	if err != nil {
		return nil, err
	}
	<-proc.doneCh
	return capture.result(int(proc.endEvent.ExitCode), errors.Is(ctx.Err(), context.DeadlineExceeded)), nil
}

// MaxExecRequestBytes bounds the JSON body of POST /exec.
const MaxExecRequestBytes = 1 << 20

// ExecRequest is the JSON body for POST /exec.
type ExecRequest struct {
	Process        *ProcessConfig `json:"process"`
	MaxStdoutBytes int64          `json:"maxStdoutBytes"`
	MaxStderrBytes int64          `json:"maxStderrBytes"`
	TimeoutMs      int64          `json:"timeoutMs"`
}

func (s *Server) handleExec(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !s.authorizeHTTP(r, "") {
		writeJSONError(w, http.StatusUnauthorized, "invalid access token")
		return
	}
	u, err := s.resolveHTTPUser(r, "")
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, "unknown user")
		return
	}
	var req ExecRequest
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxExecRequestBytes))
	if err != nil || !decodeStrictJSON(body, &req) || req.TimeoutMs < 0 || req.TimeoutMs > int64((1<<63-1)/time.Millisecond) {
		writeJSONError(w, http.StatusBadRequest, "invalid exec request")
		return
	}
	result, err := s.ExecuteWithLimits(r.Context(), u, req.Process, OutputLimits{
		MaxStdoutBytes: req.MaxStdoutBytes, MaxStderrBytes: req.MaxStderrBytes, Timeout: time.Duration(req.TimeoutMs) * time.Millisecond,
	})
	if err != nil {
		writeProcessError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func writeProcessError(w http.ResponseWriter, err error) {
	var e *connectError
	if errors.As(err, &e) {
		writeJSONError(w, connectHTTPStatus(e.Code), e.Message)
		return
	}
	writeJSONError(w, http.StatusInternalServerError, "process unavailable")
}

// ---- ConnectRPC process.Process HTTP handlers ----

func (s *Server) handleProcessRPC(w http.ResponseWriter, r *http.Request, method string) {
	if r.Method != http.MethodPost {
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "POST required"))
		return
	}
	if !s.authorizeHTTP(r, "") {
		writeConnectUnaryError(w, newConnectError(connectUnauthenticated, "invalid access token"))
		return
	}
	u, err := s.resolveRPCUser(r)
	if err != nil {
		writeConnectUnaryError(w, newConnectError(connectUnauthenticated, "unknown user"))
		return
	}

	switch method {
	case "List":
		s.rpcProcessList(w, r)
	case "Start":
		s.rpcProcessStart(w, r, u)
	case "Connect":
		s.rpcProcessConnect(w, r)
	case "Update":
		s.rpcProcessUpdate(w, r)
	case "SendInput":
		s.rpcProcessSendInput(w, r)
	case "StreamInput":
		s.rpcProcessStreamInput(w, r)
	case "SendSignal":
		s.rpcProcessSendSignal(w, r)
	case "CloseStdin":
		s.rpcProcessCloseStdin(w, r)
	default:
		writeConnectUnaryError(w, newConnectError(connectUnimplemented, "unknown process RPC"))
	}
}

func (s *Server) rpcProcessList(w http.ResponseWriter, r *http.Request) {
	codec, err := parseUnaryCodec(r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	var req ListRequest
	if err := readConnectUnaryBody(r, codec, &req); err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	writeConnectUnaryResponse(w, codec, &ListResponse{Processes: s.procs.list()})
}

func (s *Server) rpcProcessStart(w http.ResponseWriter, r *http.Request, u UserInfo) {
	codec, err := parseStreamCodec(r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	streamTimeout, hasTimeout, err := parseConnectTimeout(r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	defer r.Body.Close()

	flags, payload, err := readConnectFrame(r.Body, r.Header.Get("Connect-Content-Encoding"))
	if err != nil || flags&connectFlagEndStream != 0 {
		sw := newConnectStreamWriter(w, codec)
		_ = sw.End(newConnectError(connectInvalidArgument, "invalid StartRequest frame"))
		return
	}
	var req StartRequest
	if err := decodeMessage(codec, payload, &req); err != nil {
		sw := newConnectStreamWriter(w, codec)
		_ = sw.End(err)
		return
	}

	// Process lifetime is governed by Start's Connect-Timeout-Ms (if set) or server
	// shutdown, NOT by the caller disconnecting/aborting the HTTP stream.
	// Give the process killer a small margin past the stream deadline so the
	// caller consistently observes deadline_exceeded before SIGKILL termination.
	var procCtx context.Context
	var procCancel context.CancelFunc
	if hasTimeout {
		procCtx, procCancel = context.WithTimeout(s.shutdownCtx, streamTimeout+50*time.Millisecond)
	} else {
		procCtx, procCancel = context.WithCancel(s.shutdownCtx)
	}

	var defaultEnvs, brokerEnvs map[string]string
	if req.Process != nil {
		if !req.Process.ClearEnv {
			defaultEnvs = s.copyDefaultEnvs()
		} else if r.Header.Get("X-Cellglen-Application-Env") == "broker-v1" && req.PTY == nil &&
			req.Tag != nil && (*req.Tag == "platform-application" || *req.Tag == "platform-readiness") {
			if user, pass, ok := r.BasicAuth(); ok && user == "root" && pass == "" && s.tokens.Equals(r.Header.Get(accessTokenHeader)) {
				brokerEnvs = s.copyBrokerEnvs()
			}
		}
	}

	proc, sub, err := s.procs.startProcess(startProcessOpts{
		user:        u,
		defaultDirs: s.resolveBaseDir(u),
		defaultEnvs: defaultEnvs,
		brokerEnvs:  brokerEnvs,
		req:         &req,
		procCtx:     procCtx,
		procCancel:  procCancel,
	})
	sw := newConnectStreamWriter(w, codec)
	if err != nil {
		_ = sw.End(err)
		return
	}
	defer proc.unsubscribe(sub)

	streamCtx := r.Context()
	var streamCancel context.CancelFunc
	if hasTimeout {
		streamCtx, streamCancel = context.WithTimeout(streamCtx, streamTimeout)
		defer streamCancel()
	}

	s.streamProcessEvents(streamCtx, sw, proc.pid, sub, nil)
}

func (s *Server) rpcProcessConnect(w http.ResponseWriter, r *http.Request) {
	codec, err := parseStreamCodec(r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	streamCtx, cancel, err := withConnectTimeout(r.Context(), r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	defer cancel()
	defer r.Body.Close()

	flags, payload, err := readConnectFrame(r.Body, r.Header.Get("Connect-Content-Encoding"))
	if err != nil || flags&connectFlagEndStream != 0 {
		sw := newConnectStreamWriter(w, codec)
		_ = sw.End(newConnectError(connectInvalidArgument, "invalid ConnectRequest frame"))
		return
	}
	var req ProcessSelectorRequest
	if err := decodeMessage(codec, payload, &req); err != nil {
		sw := newConnectStreamWriter(w, codec)
		_ = sw.End(err)
		return
	}
	proc, err := s.procs.lookup(req.Process)
	sw := newConnectStreamWriter(w, codec)
	if err != nil {
		_ = sw.End(err)
		return
	}
	sub, alreadyEnded := proc.subscribe()
	if sub != nil {
		defer proc.unsubscribe(sub)
	}
	s.streamProcessEvents(streamCtx, sw, proc.pid, sub, alreadyEnded)
}

func (s *Server) streamProcessEvents(ctx context.Context, sw *connectStreamWriter, pid uint32, sub *eventSubscriber, alreadyEnded *ProcessEndEvent) {
	if err := sw.Send(&ProcessStreamResponse{Event: &ProcessEvent{Start: &ProcessStartEvent{PID: pid}}}); err != nil {
		return
	}
	if alreadyEnded != nil {
		_ = sw.Send(&ProcessStreamResponse{Event: &ProcessEvent{End: alreadyEnded}})
		_ = sw.End(nil)
		return
	}

	keepAlive := time.NewTicker(processKeepAliveInterval)
	defer keepAlive.Stop()

	type nextResult struct {
		ev  ProcessEvent
		ok  bool
		err error
	}
	evCh := make(chan nextResult, 1)
	readCtx, cancelRead := context.WithCancel(ctx)
	defer cancelRead()

	go func() {
		defer close(evCh)
		for {
			ev, ok, err := sub.Next(readCtx)
			select {
			case evCh <- nextResult{ev: ev, ok: ok, err: err}:
			case <-readCtx.Done():
				return
			}
			if !ok || err != nil || ev.End != nil {
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				_ = sw.End(newConnectError(connectDeadlineExceeded, "process stream deadline exceeded"))
			}
			return
		case <-keepAlive.C:
			if err := sw.Send(&ProcessStreamResponse{Event: &ProcessEvent{KeepAlive: &KeepAliveEvent{}}}); err != nil {
				return
			}
		case res, open := <-evCh:
			if !open {
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					_ = sw.End(newConnectError(connectDeadlineExceeded, "process stream deadline exceeded"))
				}
				return
			}
			if res.err != nil {
				switch {
				case errors.Is(res.err, context.DeadlineExceeded):
					_ = sw.End(newConnectError(connectDeadlineExceeded, "process stream deadline exceeded"))
				case errors.Is(res.err, errSubscriberOverflow):
					_ = sw.End(res.err)
				}
				return
			}
			if !res.ok {
				_ = sw.End(nil)
				return
			}
			ev := res.ev
			if err := sw.Send(&ProcessStreamResponse{Event: &ev}); err != nil {
				return
			}
			if ev.End != nil {
				_ = sw.End(nil)
				return
			}
		}
	}
}

func (s *Server) rpcProcessUpdate(w http.ResponseWriter, r *http.Request) {
	codec, err := parseUnaryCodec(r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	var req UpdateRequest
	if err := readConnectUnaryBody(r, codec, &req); err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	proc, err := s.procs.lookup(req.Process)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	if req.PTY != nil && req.PTY.Size != nil {
		if err := proc.resize(req.PTY.Size.Cols, req.PTY.Size.Rows); err != nil {
			writeConnectUnaryError(w, err)
			return
		}
	}
	writeConnectUnaryResponse(w, codec, &EmptyMessage{})
}

func (s *Server) rpcProcessSendInput(w http.ResponseWriter, r *http.Request) {
	codec, err := parseUnaryCodec(r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	var req SendInputRequest
	if err := readConnectUnaryBody(r, codec, &req); err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	proc, err := s.procs.lookup(req.Process)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	if req.Input == nil {
		writeConnectUnaryError(w, newConnectError(connectInvalidArgument, "missing process input"))
		return
	}
	var data []byte
	if req.Input.PTY != nil {
		data = req.Input.PTY
	} else if req.Input.Stdin != nil {
		data = req.Input.Stdin
	}
	if err := proc.writeInput(data); err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	writeConnectUnaryResponse(w, codec, &EmptyMessage{})
}

func (s *Server) rpcProcessStreamInput(w http.ResponseWriter, r *http.Request) {
	codec, err := parseStreamCodec(r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	defer r.Body.Close()

	compression := r.Header.Get("Connect-Content-Encoding")
	sw := newConnectStreamWriter(w, codec)
	var proc *managedProcess

	for {
		flags, payload, err := readConnectFrame(r.Body, compression)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = sw.End(newConnectError(connectInvalidArgument, "invalid StreamInput frame"))
			return
		}
		if flags&connectFlagEndStream != 0 {
			break
		}
		var req StreamInputRequest
		if err := decodeMessage(codec, payload, &req); err != nil {
			_ = sw.End(err)
			return
		}
		if req.Start != nil {
			p, err := s.procs.lookup(req.Start.Process)
			if err != nil {
				_ = sw.End(err)
				return
			}
			proc = p
		} else if req.Data != nil {
			if proc == nil {
				_ = sw.End(newConnectError(connectFailedPrecondition, "StreamInput data before start"))
				return
			}
			if req.Data.Input != nil {
				var data []byte
				if req.Data.Input.PTY != nil {
					data = req.Data.Input.PTY
				} else if req.Data.Input.Stdin != nil {
					data = req.Data.Input.Stdin
				}
				if err := proc.writeInput(data); err != nil {
					_ = sw.End(err)
					return
				}
			}
		}
	}
	_ = sw.Send(&EmptyMessage{})
	_ = sw.End(nil)
}

func (s *Server) rpcProcessSendSignal(w http.ResponseWriter, r *http.Request) {
	codec, err := parseUnaryCodec(r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	var req SendSignalRequest
	if err := readConnectUnaryBody(r, codec, &req); err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	var sig syscall.Signal
	switch req.Signal {
	case SignalSIGTERM:
		sig = syscall.SIGTERM
	case SignalSIGKILL:
		sig = syscall.SIGKILL
	default:
		writeConnectUnaryError(w, newConnectError(connectUnimplemented, "unsupported signal"))
		return
	}
	proc, err := s.procs.lookup(req.Process)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	if err := proc.sendSignal(sig); err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	writeConnectUnaryResponse(w, codec, &EmptyMessage{})
}

func (s *Server) rpcProcessCloseStdin(w http.ResponseWriter, r *http.Request) {
	codec, err := parseUnaryCodec(r)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	var req ProcessSelectorRequest
	if err := readConnectUnaryBody(r, codec, &req); err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	proc, err := s.procs.lookup(req.Process)
	if err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	if err := proc.closeStdin(); err != nil {
		writeConnectUnaryError(w, err)
		return
	}
	writeConnectUnaryResponse(w, codec, &EmptyMessage{})
}

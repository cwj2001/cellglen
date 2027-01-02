package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/cwj2001/cellglen/internal/helperpolicy"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

const (
	daemonMaxConcurrentRPCs     = 256
	daemonMaxConcurrentDNS      = 64
	daemonMaxConcurrentStats    = 16
	daemonMaxConcurrentPrepared = 16
	daemonMaxConcurrentPings    = 16
	daemonMaxConcurrentRejects  = 16
	daemonRejectTimeout         = 50 * time.Millisecond
	daemonPingTimeout           = 2 * time.Second
	daemonReadTimeout           = 15 * time.Second
	daemonWriteTimeout          = 15 * time.Second
	daemonShutdownTimeout       = 15 * time.Second
)

var errDaemonBusy = errors.New("helper daemon busy")

// daemonVerbAllowed restricts RPC execution to non-streaming sandbox
// lifecycle and read-only observation verbs. Administrative policy updates,
// nested daemons, internal socketpair children, and streaming CLI readers are
// unconditionally forbidden over the daemon socket.
func daemonVerbAllowed(verb string) bool {
	switch verb {
	case firecracker.HelperPingVerb, firecracker.HelperStatsVerb, "net-plan", "net-prepared", "net-up", "net-claim", "net-update", "net-inspect", "net-down",
		"net-dns", "net-audit-open", "net-audit-rules", "audit-counters",
		"spawn", "boot", "claim-resume", "resume", "kill", "clean", "adopt", "vol-attach", "vol-detach",
		"status", "list":
		return true
	default:
		return false
	}
}

type policyFileStamp struct {
	dev  uint64
	ino  uint64
	size int64
	mtim unix.Timespec
	ctim unix.Timespec
}

func stampFromStat(st unix.Stat_t) (policyFileStamp, error) {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return policyFileStamp{}, errors.New("authority file is not a regular file")
	}
	return policyFileStamp{
		dev:  uint64(st.Dev),
		ino:  st.Ino,
		size: st.Size,
		mtim: st.Mtim,
		ctim: st.Ctim,
	}, nil
}

func statPolicyFile(path string) (policyFileStamp, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return policyFileStamp{}, err
	}
	return stampFromStat(st)
}

func statOpenRegularFile(f *os.File) (policyFileStamp, error) {
	st, err := statFile(f)
	if err != nil {
		return policyFileStamp{}, err
	}
	return stampFromStat(st)
}

type cachedAuthority struct {
	auth           *authority
	stamp          policyFileStamp
	hasBinaryStamp bool
	binaryStamp    policyFileStamp
	hasKernelStamp bool
	kernelStamp    policyFileStamp
	refs           int
	retired        bool
}

type daemonServer struct {
	socketPath string
	policyPath string
	reaper     *pidfdReaper

	jailNS           jailNamespaces
	teardown         *asyncTeardown
	telemetry        daemonTelemetry
	warmPoolEnabled  bool
	warmPoolInterval time.Duration

	// Overridable only in unit tests; production always uses strict root defaults.
	lockPolicy      func(path string) (io.Closer, error)
	lockStatsPolicy func(path string) (io.Closer, error)
	openAuth        func(reaper *pidfdReaper) (*authority, error)
	dnsDeps         func(*authority) domainQueryDeps
	peerCred        func(*net.UnixConn) (unix.Ucred, error)
	verifyPeer      func(cred unix.Ucred, cfg firecracker.JailConfig) error
	chownSocket     func(path string, uid, gid int) error

	mu                 sync.Mutex
	cached             *cachedAuthority
	sockGID            int
	deferWarmPoolStart bool

	sockDev uint64
	sockIno uint64

	readSem     chan struct{} // bounds non-root workers reading requests
	rejectSem   chan struct{} // bounds overflow workers draining requests
	waitSem     chan struct{} // bounds lifecycle workers waiting for sem
	sem         chan struct{}
	dnsSem      chan struct{}
	statsSem    chan struct{}
	preparedSem chan struct{}
	pingSem     chan struct{} // independent budget for root probes
	wg          sync.WaitGroup
}

func defaultDaemonVerifyPeer(cred unix.Ucred, cfg firecracker.JailConfig) error {
	if int(cred.Uid) != cfg.NodeUID || cred.Gid == 0 {
		return errors.New("helper daemon peer UID does not match configured nodeUID")
	}
	return nil
}

func newDaemonServer(socketPath, policyPath string, reaper *pidfdReaper) *daemonServer {
	return &daemonServer{
		socketPath:      socketPath,
		policyPath:      policyPath,
		reaper:          reaper,
		lockPolicy:      sharedPolicyLock,
		lockStatsPolicy: readOnlyPolicyLock,
		openAuth:        openAuthorityForDaemon,
		dnsDeps:         (*authority).domainQueryDeps,
		peerCred:        firecracker.PeerCredentials,
		verifyPeer:      defaultDaemonVerifyPeer,
		chownSocket:     os.Chown,
		readSem:         make(chan struct{}, daemonMaxConcurrentRPCs+daemonMaxConcurrentDNS+daemonMaxConcurrentStats+daemonMaxConcurrentPrepared),
		rejectSem:       make(chan struct{}, daemonMaxConcurrentRejects),
		waitSem:         make(chan struct{}, daemonMaxConcurrentRPCs),
		sem:             make(chan struct{}, daemonMaxConcurrentRPCs),
		dnsSem:          make(chan struct{}, daemonMaxConcurrentDNS),
		statsSem:        make(chan struct{}, daemonMaxConcurrentStats),
		preparedSem:     make(chan struct{}, daemonMaxConcurrentPrepared),
		pingSem:         make(chan struct{}, daemonMaxConcurrentPings),
	}
}

func sharedPolicyLock(path string) (io.Closer, error) {
	return helperpolicy.Lock(path, false)
}

func openAuthorityForDaemon(reaper *pidfdReaper) (*authority, error) {
	h, err := openAuthorityMode(false, reaper)
	if err != nil {
		return nil, err
	}
	if _, err := useNetlinkBackend(netBackendEnv, h.config.NetBackend); err != nil {
		h.close()
		return nil, err
	}
	native, err := useNFTNetlink(h.config.NFTBackend)
	if err != nil {
		h.close()
		return nil, err
	}
	if err := h.ensureHostNATInitialized(native); err != nil {
		h.close()
		return nil, err
	}
	if err := h.refreshControlFilter(); err != nil {
		h.close()
		return nil, err
	}
	h.hostIPCache = newHostIPCache(h.protectedHostPrefixes(), h.listHostInterfaceAddrs)
	return h, nil
}

// Refresh before publishing a new authority. This guard is host-wide: older
// namespaces keep their immutable receipts and cannot retain a route to a new
// control address. Serialize with host ruleset observations and CLI writers.
func (h *authority) refreshControlFilter() error {
	return h.withHostNFTLock(unix.LOCK_EX, func() error {
		return helperpolicy.InstallControlFilter(h.config)
	})
}

// Callers hold d.policyPath's shared lock through acquisition and dispatch.
func (d *daemonServer) acquireAuthority() (*cachedAuthority, error) {
	stamp, err := statPolicyFile(d.policyPath)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	cand := d.cached
	var binPath, kernPath string
	var wantBin, wantKern policyFileStamp
	var checkBin, checkKern bool
	if cand != nil && cand.stamp == stamp {
		if !cand.hasBinaryStamp && !cand.hasKernelStamp {
			cand.refs++
			d.mu.Unlock()
			return cand, nil
		}
		checkBin, binPath, wantBin = cand.hasBinaryStamp, cand.auth.config.Firecracker, cand.binaryStamp
		checkKern, kernPath, wantKern = cand.hasKernelStamp, cand.auth.config.Kernel, cand.kernelStamp
	}
	d.mu.Unlock()

	if cand != nil && (checkBin || checkKern) {
		artifactsMatch := true
		if checkBin {
			if cur, serr := statPolicyFile(binPath); serr != nil || cur != wantBin {
				artifactsMatch = false
			}
		}
		if artifactsMatch && checkKern {
			if cur, serr := statPolicyFile(kernPath); serr != nil || cur != wantKern {
				artifactsMatch = false
			}
		}
		if artifactsMatch {
			d.mu.Lock()
			if d.cached == cand && cand.stamp == stamp {
				cand.refs++
				d.mu.Unlock()
				return cand, nil
			}
			d.mu.Unlock()
		}
	}

	fresh, err := d.openAuth(d.reaper)
	if err != nil {
		return nil, err
	}
	fresh.jailNS = d.jailNS
	fresh.telemetry = &d.telemetry
	if d.teardown != nil && fresh.teardown == nil {
		fresh.teardown = d.teardown
	}
	// Pin exact opened artifact file stamps via fstat so atomic replacements
	// (e.g., `cellglen artifacts fetch`) trigger live reload on the next RPC.
	entry := &cachedAuthority{
		auth:  fresh,
		stamp: stamp,
		refs:  1,
	}
	if fresh.binary != nil {
		bs, berr := statOpenRegularFile(fresh.binary)
		if berr != nil {
			fresh.close()
			return nil, berr
		}
		entry.hasBinaryStamp = true
		entry.binaryStamp = bs
	}
	if fresh.kernel != nil {
		ks, kerr := statOpenRegularFile(fresh.kernel)
		if kerr != nil {
			fresh.close()
			return nil, kerr
		}
		entry.hasKernelStamp = true
		entry.kernelStamp = ks
	}

	var toClose *authority
	var updateSocketGID int

	// Never publish a replacement while the previous generation still owns
	// blank namespaces. Draining can wait on slot locks, so recheck the cache
	// after dropping d.mu: a competing loader may have won the swap.
	for {
		d.mu.Lock()
		old := d.cached
		if old != nil && old.stamp == entry.stamp &&
			old.hasBinaryStamp == entry.hasBinaryStamp && old.binaryStamp == entry.binaryStamp &&
			old.hasKernelStamp == entry.hasKernelStamp && old.kernelStamp == entry.kernelStamp {
			old.refs++
			d.mu.Unlock()
			fresh.close()
			return old, nil
		}
		if old == nil || old.auth == nil || old.auth.netnsPool.IsDrained() {
			break
		}
		pool := old.auth.netnsPool
		d.mu.Unlock()
		pool.Close()
	}
	var newPool *netnsPool
	if d.warmPoolEnabled && fresh.netnsPool == nil {
		if watermark := warmPoolWatermark(fresh.config); watermark > 0 {
			newPool = newNetnsPool(fresh, func() (io.Closer, error) {
				return d.lockPolicy(d.policyPath)
			}, watermark, d.warmPoolInterval)
			fresh.netnsPool = newPool
		}
	}
	old := d.cached
	fresh.policyHeld = true
	d.cached = entry
	if d.sockGID > 0 && fresh.gid > 0 && d.sockGID != fresh.gid {
		updateSocketGID = fresh.gid
	}
	if old != nil {
		if old.refs == 0 {
			toClose = old.auth
		} else {
			old.retired = true
		}
	}
	startPool := !d.deferWarmPoolStart
	d.mu.Unlock()

	if toClose != nil {
		toClose.close()
	}
	if startPool {
		newPool.Start()
	}
	if updateSocketGID > 0 && d.chownSocket != nil && d.socketPath != "" {
		if d.chownSocket(d.socketPath, 0, updateSocketGID) == nil {
			d.mu.Lock()
			if d.cached == entry {
				d.sockGID = updateSocketGID
			}
			d.mu.Unlock()
		}
	}
	return entry, nil
}

func (d *daemonServer) startWarmPool() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.deferWarmPoolStart = false
	d.cached.auth.netnsPool.Start()
}

func (d *daemonServer) releaseAuthority(entry *cachedAuthority) {
	if entry == nil {
		return
	}
	var toClose *authority
	d.mu.Lock()
	entry.refs--
	if entry.refs == 0 && entry.retired {
		toClose = entry.auth
	}
	d.mu.Unlock()
	if toClose != nil {
		toClose.close()
	}
}

// evictIdleAuthority closes the cached authority when no RPCs are in flight
// (or marks it retired so the last active RPC closes it). Invoked on SIGHUP
// and daemon shutdown.
func (d *daemonServer) evictIdleAuthority() {
	var toClose *authority
	d.mu.Lock()
	for d.cached != nil && d.cached.auth != nil && !d.cached.auth.netnsPool.IsDrained() {
		pool := d.cached.auth.netnsPool
		d.mu.Unlock()
		pool.Close()
		d.mu.Lock()
	}
	if d.cached != nil {
		old := d.cached
		d.cached = nil
		if old.refs == 0 {
			toClose = old.auth
		} else {
			old.retired = true
		}
	}
	d.mu.Unlock()
	if toClose != nil {
		toClose.close()
	}
}

// reloadOnSIGHUP evicts the cached authority and actively reloads under a brief
// LOCK_SH so nodeGID migrations reconcile socket ownership proactively. If
// policy-apply holds LOCK_EX (or reload fails), the cache stays evicted so the
// next RPC reloads and reconciles socket ownership.
func (d *daemonServer) reloadOnSIGHUP() {
	d.evictIdleAuthority()
	policyLock, err := d.lockPolicy(d.policyPath)
	if err != nil {
		return
	}
	defer policyLock.Close()
	entry, err := d.acquireAuthority()
	if err != nil {
		return
	}
	d.releaseAuthority(entry)
}

func (d *daemonServer) cachedPeerConfig() (firecracker.JailConfig, policyFileStamp, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cached == nil || d.cached.auth == nil {
		return firecracker.JailConfig{}, policyFileStamp{}, false
	}
	return d.cached.auth.config, d.cached.stamp, true
}

func writeDaemonPing(conn *net.UnixConn, req firecracker.HelperRPCRequest, input []byte) {
	switch {
	case req.Verb != firecracker.HelperPingVerb:
		_ = firecracker.WriteHelperRPCResponse(conn, firecracker.HelperRPCResponse{
			Error: fmt.Sprintf("unknown verb %q", req.Verb),
		}, nil, nil)
	case len(req.Args) != 0 || len(input) != 0:
		_ = firecracker.WriteHelperRPCResponse(conn, firecracker.HelperRPCResponse{
			Error: "helper ping takes no arguments or input",
		}, nil, nil)
	default:
		_ = firecracker.WriteHelperRPCResponse(conn, firecracker.HelperRPCResponse{OK: true}, []byte("pong\n"), nil)
	}
}

func (d *daemonServer) handleRootPingConn(ctx context.Context, conn *net.UnixConn) {
	defer conn.Close()
	defer func() { <-d.pingSem }()
	if ctx.Err() != nil {
		return
	}
	if err := conn.SetDeadline(time.Now().Add(daemonPingTimeout)); err != nil {
		return
	}
	req, input, err := firecracker.ReadHelperRPCRequest(conn)
	if err == nil {
		writeDaemonPing(conn, req, input)
	}
}

func (d *daemonServer) rejectBusyConn(conn *net.UnixConn) {
	defer func() { <-d.rejectSem }()
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(daemonRejectTimeout)); err != nil {
		return
	}
	// Drain all three pieces of the request before closing the stream; an
	// interrupted write would leave the client without a rejection proof.
	req, _, err := firecracker.ReadHelperRPCRequest(conn)
	if err != nil {
		return
	}
	_ = firecracker.WriteHelperRPCResponse(conn, firecracker.HelperRPCResponse{
		Error: errDaemonBusy.Error(),
	}, []byte(rejectionOutput(req.Verb, errDaemonBusy)), nil)
	_ = conn.CloseWrite()
}

const maxImmediatePollInterruptions = 1000

func pollImmediateWith(ctx context.Context, fds []unix.PollFd, poll func([]unix.PollFd, int) (int, error)) (int, error) {
	for attempt := 1; ; attempt++ {
		n, err := poll(fds, 0)
		if err != unix.EINTR || attempt >= maxImmediatePollInterruptions {
			return n, err
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		for i := range fds {
			fds[i].Revents = 0
		}
	}
}

// Only the daemon supplies the authenticated net-up peer connection.
type netUpPeerConnKey struct{}

func checkNetUpPeer(ctx context.Context, out io.Writer) error {
	return checkNetUpPeerWith(ctx, out, unix.Poll)
}

func checkNetUpPeerWith(ctx context.Context, out io.Writer, poll func([]unix.PollFd, int) (int, error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	conn, ok := ctx.Value(netUpPeerConnKey{}).(syscall.Conn)
	if !ok {
		// In one-shot mode sudo may be our parent. The caller owns the
		// reader of the reply pipe, not necessarily the process feeding stdin.
		file, ok := out.(*os.File)
		if !ok {
			return nil
		}
		info, err := file.Stat()
		if err != nil || info.Mode()&(os.ModeNamedPipe|os.ModeSocket) == 0 {
			return err
		}
		conn = file
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("check net-up peer: %w", err)
	}

	// Poll only for the unconditional hangup and error flags, not read
	// readiness or POLLRDHUP: a peer may CloseWrite and still await a reply.
	var revents int16
	var pollErr error
	if err := raw.Control(func(fd uintptr) {
		fds := [1]unix.PollFd{{Fd: int32(fd)}}
		_, pollErr = pollImmediateWith(ctx, fds[:], poll)
		revents = fds[0].Revents
	}); err != nil {
		return fmt.Errorf("check net-up peer: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if pollErr != nil {
		return fmt.Errorf("check net-up peer: %w", pollErr)
	}
	if revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
		return errors.New("net-up peer disconnected")
	}
	return nil
}

func (d *daemonServer) handleConn(ctx context.Context, conn *net.UnixConn, cred unix.Ucred) {
	defer conn.Close()
	permit := d.readSem
	defer func() { <-permit }()

	// Fast-path reject obviously unauthorized peers before reading request bytes,
	// unless policy changed on disk (re-verified authoritatively under policyLock).
	if cfg, stamp, ok := d.cachedPeerConfig(); ok {
		if d.verifyPeer(cred, cfg) != nil {
			if curStamp, sErr := statPolicyFile(d.policyPath); sErr == nil && curStamp == stamp {
				_ = conn.SetWriteDeadline(time.Now().Add(daemonWriteTimeout))
				_ = firecracker.WriteHelperRPCResponse(conn, firecracker.HelperRPCResponse{
					OK:    false,
					Error: "helper daemon peer UID does not match configured nodeUID",
				}, nil, nil)
				return
			}
		}
	}

	_ = conn.SetReadDeadline(time.Now().Add(daemonReadTimeout))
	req, input, err := firecracker.ReadHelperRPCRequest(conn)
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	writeErr := func(msg, output string) {
		_ = conn.SetWriteDeadline(time.Now().Add(daemonWriteTimeout))
		_ = firecracker.WriteHelperRPCResponse(conn, firecracker.HelperRPCResponse{
			OK:    false,
			Error: msg,
		}, []byte(output), nil)
	}

	if !daemonVerbAllowed(req.Verb) {
		writeErr(fmt.Sprintf("unknown verb %q", req.Verb), "")
		return
	}

	if req.Verb == firecracker.HelperPingVerb {
		// Check after reading the frame: policy may have changed during the read.
		// A ping never loads authority or takes a policy lock.
		cfg, stamp, ok := d.cachedPeerConfig()
		if !ok || d.verifyPeer(cred, cfg) != nil {
			writeErr("helper ping unavailable", "")
			return
		}
		if current, err := statPolicyFile(d.policyPath); err != nil || current != stamp {
			writeErr("helper ping unavailable", "")
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(daemonWriteTimeout))
		writeDaemonPing(conn, req, input)
		return
	}

	// Transfer the read permit before waiting on lifecycle capacity or locks.
	// DNS, stats, and prepared-slot lookups use independent permits.
	switch req.Verb {
	case "net-dns":
		select {
		case d.dnsSem <- struct{}{}:
			<-permit
			permit = d.dnsSem
		default:
			writeErr(errDaemonBusy.Error(), "")
			return
		}
	case firecracker.HelperStatsVerb:
		select {
		case d.statsSem <- struct{}{}:
			<-permit
			permit = d.statsSem
		default:
			writeErr(errStatsUnavailable.Error(), "")
			return
		}
	case "net-prepared":
		select {
		case d.preparedSem <- struct{}{}:
			<-permit
			permit = d.preparedSem
		default:
			writeErr(errDaemonBusy.Error(), "")
			return
		}
	default:
		select {
		case d.waitSem <- struct{}{}:
			<-permit
			permit = d.waitSem
		default:
			writeErr(errDaemonBusy.Error(), rejectionOutput(req.Verb, errDaemonBusy))
			return
		}
		select {
		case d.sem <- struct{}{}:
			<-permit
			permit = d.sem
		case <-ctx.Done():
			return
		}
	}

	// Acquire LOCK_SH per request and release both authority ref and policyLock
	// BEFORE writing the response so callers can immediately acquire
	// LOCK_EX|LOCK_NB once their RPC completes.
	var outBuf bytes.Buffer
	var replyFD *os.File
	defer func() {
		if replyFD != nil {
			_ = replyFD.Close()
		}
	}()
	err = func() error {
		if req.Verb == firecracker.HelperStatsVerb {
			return d.writeStats(cred, req.Args, input, &outBuf)
		}
		if req.Verb == "net-dns" {
			return dispatchDomainDNS(ctx, req.Args, func() ([]byte, error) { return input, nil }, &outBuf, d.dnsAuthority(cred))
		}
		policyLock, err := d.lockPolicy(d.policyPath)
		if err != nil {
			return err
		}
		defer policyLock.Close()

		entry, err := d.acquireAuthority()
		if err != nil {
			return err
		}
		defer d.releaseAuthority(entry)

		if err := d.verifyPeer(cred, entry.auth.config); err != nil {
			return err
		}

		switch req.Verb {
		case "net-audit-open":
			replyFD, err = entry.auth.dispatchAuditOpen(req.Args, &outBuf)
			return err
		case "net-prepared":
			if len(req.Args) != 0 || len(input) != 0 {
				return errors.New("net-prepared accepts no arguments or input")
			}
			return json.NewEncoder(&outBuf).Encode(entry.auth.netnsPool.preparedSlots())
		case "spawn":
			ctx = context.WithValue(ctx, spawnPeerPIDKey{}, int(cred.Pid))
		case "net-up":
			ctx = context.WithValue(ctx, netUpPeerConnKey{}, conn)
		}
		return entry.auth.dispatchVerb(ctx, int(cred.Gid), req.Verb, req.Args, func() ([]byte, error) {
			return input, nil
		}, &outBuf)
	}()
	if err != nil {
		writeErr(err.Error(), rejectionOutput(req.Verb, err))
		return
	}
	if outBuf.Len() > firecracker.MaxHelperRPCOutputBytes {
		writeErr("helper RPC output exceeds bound", "")
		return
	}

	_ = conn.SetWriteDeadline(time.Now().Add(daemonWriteTimeout))
	_ = firecracker.WriteHelperRPCResponse(conn, firecracker.HelperRPCResponse{OK: true}, outBuf.Bytes(), replyFD)
}

func (d *daemonServer) serve(ctx context.Context, ln *net.UnixListener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var fatal <-chan error
	if d.reaper != nil {
		fatal = d.reaper.fatal
		d.wg.Go(func() { d.maintainSerialLogs(ctx) })
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		defer signal.Stop(hup)
		// Join any in-progress reload before final authority eviction.
		d.wg.Go(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-hup:
					d.reloadOnSIGHUP()
				}
			}
		})
	}
	stopped := make(chan error, 1)
	go func() {
		var cause error
		select {
		case <-ctx.Done():
		case err := <-fatal:
			cause = fmt.Errorf("pidfd reaper failed: %w", err)
			cancel()
		}
		_ = ln.Close()
		stopped <- cause
	}()
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			// Brief backoff on transient EMFILE / accept errors.
			select {
			case <-ctx.Done():
				break
			case <-time.After(10 * time.Millisecond):
				continue
			}
			break
		}
		cred, err := d.peerCred(conn)
		if err != nil {
			_ = conn.Close()
			continue
		}
		if cred.Uid == 0 {
			select {
			case d.pingSem <- struct{}{}:
				d.wg.Go(func() { d.handleRootPingConn(ctx, conn) })
			default:
				_ = conn.Close()
			}
			continue
		}
		if cred.Gid == 0 {
			_ = conn.Close()
			continue
		}
		select {
		case d.readSem <- struct{}{}:
			d.wg.Go(func() { d.handleConn(ctx, conn, cred) })
		default:
			select {
			case d.rejectSem <- struct{}{}:
				d.wg.Go(func() { d.rejectBusyConn(conn) })
			default:
				_ = conn.Close()
			}
		}
	}
	cancel()
	// Pool eviction may itself wait on a slot lock. Warn about a slow drain,
	// but do not return (and release the daemon flock) while it is active.
	done := make(chan struct{})
	go func() {
		d.wg.Wait()
		d.evictIdleAuthority()
		d.teardown.Close(0)
		d.jailNS.close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(daemonShutdownTimeout):
		log.Print("vmm-helper: daemon shutdown still draining")
		<-done
	}
	return <-stopped
}

func openDaemonSocketParent(socketPath string, requireRootParent bool) (*os.File, error) {
	if !filepath.IsAbs(socketPath) || filepath.Clean(socketPath) != socketPath || socketPath == "/" {
		return nil, errors.New("daemon socket must be a canonical absolute path")
	}
	parentPath := filepath.Dir(socketPath)
	if requireRootParent && socketPath == firecracker.DefaultHelperDaemonSocket {
		if err := os.Mkdir(parentPath, 0755); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	parentDir, err := absolute(parentPath, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	if requireRootParent {
		if err := rootFile(parentDir, true); err != nil {
			parentDir.Close()
			return nil, fmt.Errorf("daemon socket parent %s: %w", parentPath, err)
		}
	}
	return parentDir, nil
}

func lockDaemonSocket(socketPath string, requireRootParent bool) (*os.File, error) {
	parent, err := openDaemonSocketParent(socketPath, requireRootParent)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	lock, err := beneath(parent, filepath.Base(socketPath)+".lock", unix.O_CREAT|unix.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if requireRootParent {
		err = rootFile(lock, false)
	}
	if err == nil {
		err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	}
	if err != nil {
		lock.Close()
		return nil, fmt.Errorf("lock daemon socket %s: %w", socketPath, err)
	}
	return lock, nil
}

func bindDaemonSocket(socketPath string, nodeGID int, requireRootParent bool) (*net.UnixListener, uint64, uint64, error) {
	parentDir, err := openDaemonSocketParent(socketPath, requireRootParent)
	if err != nil {
		return nil, 0, 0, err
	}
	defer parentDir.Close()
	baseName := filepath.Base(socketPath)
	var st unix.Stat_t
	if err := unix.Fstatat(int(parentDir.Fd()), baseName, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if st.Mode&unix.S_IFMT != unix.S_IFSOCK {
			return nil, 0, 0, errors.New("refusing to overwrite non-socket at daemon socket path")
		}
		// A predecessor from before the flock was introduced can still
		// listen here during rolling upgrades. Only proven stale sockets
		// are unlinked, even when no process holds the new lock.
		conn, err := net.DialTimeout("unix", socketPath, daemonPingTimeout)
		if err == nil {
			conn.Close()
			return nil, 0, 0, errors.New("helper daemon socket is already listening")
		}
		if !errors.Is(err, unix.ECONNREFUSED) && !errors.Is(err, unix.ENOENT) {
			return nil, 0, 0, err
		}
		if err := unix.Unlinkat(int(parentDir.Fd()), baseName, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return nil, 0, 0, err
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return nil, 0, 0, err
	}

	prevMask := unix.Umask(0077)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	unix.Umask(prevMask)
	if err != nil {
		return nil, 0, 0, err
	}
	// Do not let Go's UnixListener auto-unlink on Close; we verify (dev,ino)
	// before unlinking so a restarted replacement daemon's socket is never deleted.
	ln.SetUnlinkOnClose(false)

	if err := unix.Lstat(socketPath, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		_ = ln.Close()
		return nil, 0, 0, errors.New("bound daemon socket verification failed")
	}
	if requireRootParent {
		if err := os.Chown(socketPath, 0, nodeGID); err != nil {
			_ = ln.Close()
			_ = os.Remove(socketPath)
			return nil, 0, 0, err
		}
	}
	if err := os.Chmod(socketPath, 0660); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return nil, 0, 0, err
	}
	return ln, uint64(st.Dev), st.Ino, nil
}

func unlinkOwnedSocket(socketPath string, dev, ino uint64) {
	if socketPath == "" || ino == 0 {
		return
	}
	var st unix.Stat_t
	if err := unix.Lstat(socketPath, &st); err != nil {
		return
	}
	if st.Mode&unix.S_IFMT == unix.S_IFSOCK && uint64(st.Dev) == dev && st.Ino == ino {
		_ = os.Remove(socketPath)
	}
}

func (d *daemonServer) initDaemonSocket(requireRootParent bool) (*net.UnixListener, error) {
	// Keep both policy and initial authority pinned through the sweep; release
	// them before accepting requests so policy-apply can run when idle.
	policyLock, err := d.lockPolicy(d.policyPath)
	if err != nil {
		return nil, err
	}
	defer policyLock.Close()
	entry, err := d.acquireAuthority()
	if err != nil {
		return nil, err
	}
	defer d.releaseAuthority(entry)

	nodeGID := entry.auth.gid
	ln, dev, ino, err := bindDaemonSocket(d.socketPath, nodeGID, requireRootParent)
	if err != nil {
		return nil, err
	}
	d.sockDev, d.sockIno, d.sockGID = dev, ino, nodeGID
	entry.auth.sweepOrphanedSlotNets()
	d.startWarmPool()
	return ln, nil
}

func runDaemon(args []string) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return errors.New("vmm-helper daemon requires root")
	}
	// Never allow the unprivileged node user to spawn a persistent daemon via
	// the node sudoers rule. Administrators start it via systemd or directly as root.
	if su := os.Getenv("SUDO_UID"); su != "" && su != "0" {
		return errors.New("vmm-helper daemon must be started directly as root, not via sudo")
	}
	f := flag.NewFlagSet("daemon", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	socketPath := f.String("socket", firecracker.DefaultHelperDaemonSocket, "")
	if err := f.Parse(args); err != nil {
		return err
	}
	if len(f.Args()) != 0 {
		return errors.New("unexpected arguments")
	}

	lock, err := lockDaemonSocket(*socketPath, true)
	if err != nil {
		return err
	}
	defer lock.Close()

	reaper, err := newPidfdReaper()
	if err != nil {
		return err
	}
	defer reaper.Close()

	srv := newDaemonServer(*socketPath, jailConfigPath, reaper)
	if err := srv.jailNS.init(); err != nil {
		return fmt.Errorf("prepare jail namespaces: %w", err)
	}
	srv.teardown = newAsyncTeardown(defaultTeardownWorkers, defaultTeardownQueue)
	srv.warmPoolEnabled, srv.deferWarmPoolStart = true, true

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	ln, err := srv.initDaemonSocket(true)
	if err != nil {
		srv.evictIdleAuthority()
		srv.teardown.Close(0)
		srv.jailNS.close()
		return err
	}
	defer unlinkOwnedSocket(srv.socketPath, srv.sockDev, srv.sockIno)
	return srv.serve(ctx, ln)
}

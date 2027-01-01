package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	_ "unsafe" // go:linkname for the firecracker test-only peer UID override

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func unprivLockPolicy(path string, exclusive bool) (*os.File, error) {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	op := unix.LOCK_SH
	if exclusive {
		op = unix.LOCK_EX
	}
	if err := unix.Flock(int(f.Fd()), op|unix.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, errors.New("root policy authority busy")
	}
	return f, nil
}

func testDaemonConfig(nodeUID int) firecracker.JailConfig {
	cfg := networkConfig()
	cfg.NodeUID = nodeUID
	return cfg
}

func allowSlotFile(*os.File, bool) error { return nil }

func atomicWriteFileErr(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".policy-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp policy: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("write temp policy: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temp policy: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename temp policy: %w", err)
	}
	return nil
}

func atomicWriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := atomicWriteFileErr(path, data); err != nil {
		t.Fatal(err)
	}
}

func shortSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "cg-sock-*")
	if err != nil {
		t.Fatalf("create short socket dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func nonRootTestDaemonID(id int) int {
	if id == 0 {
		return 10001
	}
	return id
}

func testDaemonNodeUID() int { return nonRootTestDaemonID(os.Geteuid()) }

// Exercise the node lane even when tests are run as root. Preserve the real
// peer PID for dispatch paths that depend on it.
func testDaemonNodePeer(conn *net.UnixConn) (unix.Ucred, error) {
	cred, err := firecracker.PeerCredentials(conn)
	cred.Uid = uint32(nonRootTestDaemonID(int(cred.Uid)))
	cred.Gid = uint32(nonRootTestDaemonID(int(cred.Gid)))
	return cred, err
}

func startTestDaemonServer(t *testing.T, srv *daemonServer) string {
	t.Helper()
	srv.peerCred = testDaemonNodePeer
	return startTestDaemonListener(t, srv)
}

func startTestDaemonListener(t *testing.T, srv *daemonServer) string {
	t.Helper()
	gid := nonRootTestDaemonID(os.Getegid())
	ln, dev, ino, err := bindDaemonSocket(srv.socketPath, gid, false)
	if err != nil {
		t.Fatalf("bindDaemonSocket: %v", err)
	}
	srv.sockDev, srv.sockIno, srv.sockGID = dev, ino, gid
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		unlinkOwnedSocket(srv.socketPath, dev, ino)
	})
	return srv.socketPath
}

func rawDaemonRPC(sockPath, verb string, args []string, input []byte) (firecracker.HelperRPCResponse, []byte, error) {
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		return firecracker.HelperRPCResponse{}, nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := firecracker.WriteHelperRPCRequest(conn, firecracker.HelperRPCRequest{
		Verb: verb,
		Args: args,
	}, input); err != nil {
		return firecracker.HelperRPCResponse{}, nil, err
	}
	resp, out, fd, err := firecracker.ReadHelperRPCResponse(conn)
	if fd != nil {
		_ = fd.Close()
	}
	return resp, out, err
}

func newDaemonPingFixture(t *testing.T, cred unix.Ucred) *daemonServer {
	t.Helper()
	policy := filepath.Join(t.TempDir(), "policy.json")
	atomicWriteFile(t, policy, []byte("node policy"))
	srv := newDaemonServer(filepath.Join(shortSocketDir(t), "ping.sock"), policy, nil)
	srv.peerCred = func(*net.UnixConn) (unix.Ucred, error) { return cred, nil }
	srv.lockPolicy = func(string) (io.Closer, error) {
		t.Error("ping or rejected request touched the policy lock")
		return nil, errors.New("unexpected policy lock")
	}
	srv.lockStatsPolicy = srv.lockPolicy
	srv.openAuth = func(*pidfdReaper) (*authority, error) {
		t.Error("ping fixture attempted to open authority")
		return nil, errors.New("unexpected authority load")
	}
	return srv
}

func cacheDaemonPingPolicy(t *testing.T, srv *daemonServer, uid uint32) {
	t.Helper()
	stamp, err := statPolicyFile(srv.policyPath)
	uffdMust(t, err)
	srv.mu.Lock()
	srv.cached = &cachedAuthority{auth: &authority{config: testDaemonConfig(int(uid))}, stamp: stamp}
	srv.mu.Unlock()
}

func dialDaemonAdmissionTest(t *testing.T, sock string) *net.UnixConn {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	conn, err := (&net.Dialer{Deadline: deadline}).Dial("unix", sock)
	uffdMust(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	uffdMust(t, conn.SetDeadline(deadline))
	return conn.(*net.UnixConn)
}

func writeDaemonAdmissionTest(t *testing.T, conn *net.UnixConn, verb string, args []string, input []byte) {
	t.Helper()
	uffdMust(t, firecracker.WriteHelperRPCRequest(conn, firecracker.HelperRPCRequest{Verb: verb, Args: args}, input))
}

// Hold the cross-process lock until the queued request has opened the same
// inode. IN_OPEN proves it reached lock acquisition, without a timing sleep.
func holdNetUpSlot(t *testing.T, h *authority) (unlock, awaitLockOpen func()) {
	t.Helper()
	lockPath := filepath.Join(h.slots.Name(), "1.lock")
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	uffdMust(t, err)
	unlock = sync.OnceFunc(func() { _ = lock.Close() })
	t.Cleanup(unlock)
	uffdMust(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX))

	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	uffdMust(t, err)
	events := os.NewFile(uintptr(fd), "slot lock events")
	t.Cleanup(func() { events.Close() })
	_, err = unix.InotifyAddWatch(fd, lockPath, unix.IN_OPEN)
	uffdMust(t, err)
	return unlock, func() {
		t.Helper()
		uffdMust(t, events.SetReadDeadline(time.Now().Add(2*time.Second)))
		var event [unix.SizeofInotifyEvent]byte
		_, err := events.Read(event[:])
		uffdMust(t, err)
	}
}

func TestPollImmediateRetriesEINTR(t *testing.T) {
	fds := []unix.PollFd{{Fd: 7, Events: unix.POLLIN}, {Fd: 8}}
	calls := 0
	n, err := pollImmediateWith(t.Context(), fds, func(fds []unix.PollFd, timeout int) (int, error) {
		calls++
		if timeout != 0 || fds[0].Events != unix.POLLIN || fds[0].Revents != 0 || fds[1].Revents != 0 {
			t.Fatalf("poll %d: timeout=%d fds=%+v", calls, timeout, fds)
		}
		if calls <= 2 {
			fds[0].Revents, fds[1].Revents = unix.POLLERR, unix.POLLHUP
			return -1, unix.EINTR
		}
		fds[0].Revents = unix.POLLIN
		return 1, nil
	})
	if err != nil || calls != 3 || n != 1 || fds[0].Revents != unix.POLLIN || fds[1].Revents != 0 {
		t.Fatalf("calls=%d n=%d err=%v fds=%+v", calls, n, err, fds)
	}
}

func TestPollImmediateInterruptLimit(t *testing.T) {
	calls := 0
	_, err := pollImmediateWith(t.Context(), nil, func([]unix.PollFd, int) (int, error) {
		calls++
		if calls > maxImmediatePollInterruptions {
			t.Fatal("exceeded interruption limit")
		}
		return -1, unix.EINTR
	})
	if err != unix.EINTR || calls != maxImmediatePollInterruptions {
		t.Fatalf("poll returned %v after %d calls, want EINTR after %d", err, calls, maxImmediatePollInterruptions)
	}
}

func TestPollImmediateReturnsError(t *testing.T) {
	calls := 0
	n, err := pollImmediateWith(t.Context(), nil, func([]unix.PollFd, int) (int, error) {
		calls++
		if calls > 1 {
			t.Fatal("retried EBADF")
		}
		return -1, unix.EBADF
	})
	if n != -1 || err != unix.EBADF {
		t.Fatalf("poll = %d, %v; want -1, EBADF", n, err)
	}
}

func TestCheckNetUpPeerCanceledDuringPoll(t *testing.T) {
	reader, out, err := os.Pipe()
	uffdMust(t, err)
	defer reader.Close()
	defer out.Close()
	for _, pollErr := range []error{unix.EINTR, nil} {
		ctx, cancel := context.WithCancel(t.Context())
		calls := 0
		err := checkNetUpPeerWith(ctx, out, func([]unix.PollFd, int) (int, error) {
			calls++
			cancel()
			if calls == 1 && pollErr != nil {
				return -1, pollErr
			}
			return 0, nil
		})
		cancel()
		if err != context.Canceled || calls != 1 {
			t.Fatalf("poll error %v: got %v after %d calls, want cancellation after one poll", pollErr, err, calls)
		}
	}
}

func TestCheckNetUpPeerDisconnected(t *testing.T) {
	reader, out, err := os.Pipe()
	uffdMust(t, err)
	defer reader.Close()
	defer out.Close()
	for _, event := range []int16{unix.POLLHUP, unix.POLLERR, unix.POLLNVAL} {
		err := checkNetUpPeerWith(t.Context(), out, func(fds []unix.PollFd, _ int) (int, error) {
			fds[0].Revents = event
			return 1, nil
		})
		if err == nil || err.Error() != "net-up peer disconnected" {
			t.Fatalf("revents=%#x: got %v, want disconnected peer", event, err)
		}
	}
}

func TestCLIQueuedNetUp(t *testing.T) {
	for _, tc := range []struct {
		name       string
		pair       func() (*os.File, *os.File, error)
		disconnect bool
	}{
		{"closed-pipe", os.Pipe, true},
		{"live-pipe", os.Pipe, false},
		{"closed-socket", requestSocket, true},
		{"live-socket", requestSocket, false},
		{"regular-file", func() (*os.File, *os.File, error) {
			out, err := os.CreateTemp(t.TempDir(), "receipt")
			uffdMust(t, err)
			reader, err := os.Open(out.Name())
			return reader, out, err
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, network := slotNetworkFixture(t)
			plan, err := json.Marshal(slotPlan(t, h))
			uffdMust(t, err)
			reader, out, err := tc.pair()
			uffdMust(t, err)
			defer reader.Close()
			defer out.Close()
			unlock, awaitLockOpen := holdNetUpSlot(t, h)
			defer unlock()
			done := make(chan error, 1)
			go func() {
				done <- h.dispatchVerb(t.Context(), h.gid, "net-up", []string{"--id", "tenant", "--slot", "1"},
					func() ([]byte, error) { return plan, nil }, out)
			}()
			awaitLockOpen()
			if tc.disconnect {
				uffdMust(t, reader.Close())
			} else if tc.name == "live-socket" {
				// Closing the request direction leaves the response reader live.
				uffdMust(t, unix.Shutdown(int(reader.Fd()), unix.SHUT_WR))
			}
			unlock()
			err = <-done
			if tc.disconnect {
				if err == nil {
					t.Fatal("disconnected CLI net-up succeeded")
				}
				network.checkEvents(t)
				if _, err := h.loadSlot(1, nil); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("disconnected CLI left a slot: %v", err)
				}
				return
			}
			uffdMust(t, err)
			uffdMust(t, out.Close())
			var result firecracker.NetworkResult
			uffdMust(t, json.NewDecoder(reader).Decode(&result))
			saved, err := h.loadSlot(1, nil)
			uffdMust(t, err)
			if result.Receipt.Birth == "" || saved.ID != "tenant" || saved.Receipt != result.Receipt {
				t.Fatalf("CLI published %+v, reply receipt = %+v", saved.Receipt, result.Receipt)
			}
		})
	}
}

func TestDaemonQueuedNetUp(t *testing.T) {
	for _, fullClose := range []bool{true, false} {
		name := "write-half-close"
		if fullClose {
			name = "full-close"
		}
		t.Run(name, func(t *testing.T) {
			h, network := slotNetworkFixture(t)
			h.config.NodeUID = testDaemonNodeUID()
			plan, err := json.Marshal(slotPlan(t, h))
			uffdMust(t, err)

			unlock, awaitLockOpen := holdNetUpSlot(t, h)
			defer unlock()

			entered, publish := make(chan struct{}), make(chan struct{})
			releaseUp := sync.OnceFunc(func() { close(publish) })
			defer releaseUp()
			if !fullClose {
				create := h.netOps.createHostVeth
				h.netOps.createHostVeth = func(n int, host string) (slotNetCreation, error) {
					close(entered)
					<-publish
					return create(n, host)
				}
			}
			policy := filepath.Join(t.TempDir(), "policy.json")
			atomicWriteFile(t, policy, []byte(`{}`))
			startDaemon := func(auth *authority) string {
				srv := newDaemonServer(filepath.Join(shortSocketDir(t), "net.sock"), policy, nil)
				srv.lockPolicy = func(path string) (io.Closer, error) { return unprivLockPolicy(path, false) }
				srv.openAuth = func(*pidfdReaper) (*authority, error) { return auth, nil }
				return startTestDaemonServer(t, srv)
			}
			conn := dialDaemonAdmissionTest(t, startDaemon(h))
			args := []string{"--id", "tenant", "--slot", "1"}
			writeDaemonAdmissionTest(t, conn, "net-up", args, plan)
			// The request has opened the exact lock file and cannot proceed
			// while the independent flock used by recovery is held.
			awaitLockOpen()

			if fullClose {
				uffdMust(t, conn.Close())
				if _, err := h.loadSlot(1, nil); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("recovery should see no slot under its lock: %v", err)
				}
				unlock()
				// The queued request took h's slot mutex before opening the
				// lock file. Reacquire it without cancelling the daemon.
				release, err := h.lockSlot(1)
				uffdMust(t, err)
				defer release()
				network.checkEvents(t)
				if _, err := h.loadSlot(1, nil); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("disconnected request left a slot record: %v", err)
				}
				return
			}

			uffdMust(t, conn.CloseWrite())
			unlock()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("half-closed net-up did not reach network creation")
			}
			if _, err := h.loadSlot(1, nil); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("net-up should still be before publication: %v", err)
			}
			// Exercise the actual status --slot dispatch through an independent
			// authority so it must serialize on the flock, not a shared mutex.
			observer, err := network.open(h.slots.Name())
			uffdMust(t, err)
			t.Cleanup(observer.close)
			observer.config.NodeUID = testDaemonNodeUID()
			statusConn := dialDaemonAdmissionTest(t, startDaemon(observer))
			writeDaemonAdmissionTest(t, statusConn, "status", args, nil)
			awaitLockOpen()
			releaseUp()
			readReply := func(conn *net.UnixConn) []byte {
				resp, out, replyFD, err := firecracker.ReadHelperRPCResponse(conn)
				if replyFD != nil {
					_ = replyFD.Close()
				}
				uffdMust(t, err)
				if !resp.OK || resp.HasFD || replyFD != nil {
					t.Fatalf("RPC response = %+v, output = %q", resp, out)
				}
				return out
			}
			var status firecracker.Status
			uffdMust(t, json.Unmarshal(readReply(statusConn), &status))
			if status != (firecracker.Status{Slot: 1}) {
				t.Fatalf("status after net-up = %+v, want a reserved slot with no VMM birth", status)
			}

			var result firecracker.NetworkResult
			uffdMust(t, json.Unmarshal(readReply(conn), &result))
			saved, err := h.loadSlot(1, nil)
			uffdMust(t, err)
			if result.Receipt.Birth == "" || saved.ID != "tenant" || saved.Receipt != result.Receipt {
				t.Fatalf("half-closed net-up published %+v, reply receipt = %+v", saved.Receipt, result.Receipt)
			}
		})
	}
}

func expectDaemonClosed(t *testing.T, conn *net.UnixConn) {
	t.Helper()
	defer conn.Close()
	var trailing [1]byte
	if n, err := conn.Read(trailing[:]); n != 0 || err != io.EOF {
		t.Fatalf("expected daemon to close connection, read %d bytes: %v", n, err)
	}
}

func readDaemonAdmissionTest(t *testing.T, conn *net.UnixConn, wantErr, wantOutput string) {
	t.Helper()
	resp, out, fd, err := firecracker.ReadHelperRPCResponse(conn)
	if fd != nil {
		_ = fd.Close()
	}
	uffdMust(t, err)
	if resp.OK != (wantErr == "") || resp.Error != wantErr || string(out) != wantOutput || resp.HasFD || fd != nil {
		t.Fatalf("response=%+v output=%q fd=%v; want error=%q output=%q without an FD", resp, out, fd, wantErr, wantOutput)
	}
	expectDaemonClosed(t, conn)
}

func expectDaemonPing(t *testing.T, sock, wantErr string) {
	t.Helper()
	conn := dialDaemonAdmissionTest(t, sock)
	writeDaemonAdmissionTest(t, conn, firecracker.HelperPingVerb, nil, nil)
	var out string
	if wantErr == "" {
		out = "pong\n"
	}
	readDaemonAdmissionTest(t, conn, wantErr, out)
}

func awaitDaemonPermits(t *testing.T, sem chan struct{}, want int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for len(sem) != want {
		if time.Now().After(deadline) {
			t.Fatalf("daemon permits in use: got %d want %d", len(sem), want)
		}
		time.Sleep(time.Millisecond)
	}
}

func fillDaemonPermits(sem chan struct{}) {
	for range cap(sem) {
		sem <- struct{}{}
	}
}

func TestDaemonPingPeerCredentials(t *testing.T) {
	const nodeUID = 10001
	for _, tc := range []struct {
		name    string
		cred    unix.Ucred
		credErr error
		reject  string
	}{
		{name: "root-group", cred: unix.Ucred{Uid: 0, Gid: 0}},
		{name: "helm-group", cred: unix.Ucred{Uid: 0, Gid: 10001}},
		{name: "authorized-node", cred: unix.Ucred{Uid: nodeUID, Gid: 10001}},
		{name: "non-root-zero-gid", cred: unix.Ucred{Uid: nodeUID, Gid: 0}, reject: "close"},
		{name: "wrong-uid", cred: unix.Ucred{Uid: nodeUID + 1, Gid: 10001}, reject: "helper daemon peer UID does not match configured nodeUID"},
		{name: "other-user-and-group", cred: unix.Ucred{Uid: nodeUID + 1, Gid: 10002}, reject: "helper daemon peer UID does not match configured nodeUID"},
		{name: "credential-error", credErr: errors.New("SO_PEERCRED unavailable"), reject: "close"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newDaemonPingFixture(t, tc.cred)
			var recovered atomic.Bool
			srv.peerCred = func(*net.UnixConn) (unix.Ucred, error) {
				if recovered.Load() {
					return unix.Ucred{Uid: nodeUID, Gid: 10001}, nil
				}
				return tc.cred, tc.credErr
			}
			cacheDaemonPingPolicy(t, srv, nodeUID)
			sock := startTestDaemonListener(t, srv)
			switch tc.reject {
			case "":
				expectDaemonPing(t, sock, "")
			case "close":
				expectDaemonClosed(t, dialDaemonAdmissionTest(t, sock))
				recovered.Store(true)
				expectDaemonPing(t, sock, "") // Rejecting a peer must not stop the listener.
			default:
				// The warm cache must reject an unauthorized UID even before it writes a frame.
				readDaemonAdmissionTest(t, dialDaemonAdmissionTest(t, sock), tc.reject, "")
			}
		})
	}
}

func TestDaemonPingRejectsPayloadsAndRootRejectsOtherVerbs(t *testing.T) {
	for _, tc := range []struct {
		name string
		uid  uint32
	}{{"root", 0}, {"node", 10001}} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newDaemonPingFixture(t, unix.Ucred{Uid: tc.uid, Gid: 10001})
			cacheDaemonPingPolicy(t, srv, tc.uid)
			sock := startTestDaemonListener(t, srv)
			for _, bad := range []struct {
				args  []string
				input []byte
			}{{args: []string{"x"}}, {input: []byte("x")}} {
				conn := dialDaemonAdmissionTest(t, sock)
				writeDaemonAdmissionTest(t, conn, firecracker.HelperPingVerb, bad.args, bad.input)
				readDaemonAdmissionTest(t, conn, "helper ping takes no arguments or input", "")
			}

			conn := dialDaemonAdmissionTest(t, sock)
			_, err := conn.Write([]byte{0, 0, 0, 0}) // Invalid frame length.
			uffdMust(t, err)
			expectDaemonClosed(t, conn)

			if tc.uid == 0 {
				for _, verb := range []string{
					firecracker.HelperStatsVerb, "net-plan", "net-prepared", "net-up", "net-claim", "net-update", "net-inspect",
					"net-down", "net-dns", "net-audit-open", "net-audit-rules", "audit-counters",
					"spawn", "boot", "resume", "kill", "clean", "adopt", "vol-attach", "vol-detach",
					"status", "list", "policy-replace",
				} {
					conn := dialDaemonAdmissionTest(t, sock)
					writeDaemonAdmissionTest(t, conn, verb, nil, nil)
					readDaemonAdmissionTest(t, conn, fmt.Sprintf("unknown verb %q", verb), "")
				}
			}
			expectDaemonPing(t, sock, "")
		})
	}
}

func TestDaemonNodePingRequiresCurrentCache(t *testing.T) {
	const uid = 10001
	srv := newDaemonPingFixture(t, unix.Ucred{Uid: uid, Gid: uid})
	checked := make(chan struct{}, 1)
	srv.verifyPeer = func(cred unix.Ucred, cfg firecracker.JailConfig) error {
		select {
		case checked <- struct{}{}:
		default:
		}
		return defaultDaemonVerifyPeer(cred, cfg)
	}
	exclusive, err := unprivLockPolicy(srv.policyPath, true)
	uffdMust(t, err)
	defer exclusive.Close()
	for _, sem := range []chan struct{}{srv.waitSem, srv.sem, srv.statsSem} {
		fillDaemonPermits(sem)
	}
	sock := startTestDaemonListener(t, srv)

	expectDaemonPing(t, sock, "helper ping unavailable") // No cache yet.
	cacheDaemonPingPolicy(t, srv, uid)
	expectDaemonPing(t, sock, "") // No dependence on lifecycle, stats, or policy lock.
	select {
	case <-checked:
	default:
		t.Fatal("node ping did not verify peer credentials")
	}

	slow := dialDaemonAdmissionTest(t, sock)
	select {
	case <-checked:
	case <-time.After(time.Second):
		t.Fatal("slow peer did not reach the pre-frame authorization check")
	}
	atomicWriteFile(t, srv.policyPath, []byte("replaced node policy"))
	writeDaemonAdmissionTest(t, slow, firecracker.HelperPingVerb, nil, nil)
	readDaemonAdmissionTest(t, slow, "helper ping unavailable", "") // Old stamp cannot authorize.
	cacheDaemonPingPolicy(t, srv, uid)
	expectDaemonPing(t, sock, "")
	uffdMust(t, os.Remove(srv.policyPath))
	expectDaemonPing(t, sock, "helper ping unavailable") // Stat errors fail closed.

	atomicWriteFile(t, srv.policyPath, []byte("restored node policy"))
	cacheDaemonPingPolicy(t, srv, uid)
	srv.evictIdleAuthority()
	expectDaemonPing(t, sock, "helper ping unavailable") // Current file, evicted cache.
}

func TestDaemonReadBudgetCoversConcurrentLanes(t *testing.T) {
	srv := newDaemonPingFixture(t, unix.Ucred{Uid: 10001, Gid: 10001})
	cacheDaemonPingPolicy(t, srv, 10001)
	// Reserve all but one frame of the combined burst. The last peer must
	// still get to identify its verb instead of being dropped at accept.
	for range cap(srv.waitSem) + cap(srv.dnsSem) + cap(srv.statsSem) + cap(srv.preparedSem) - 1 {
		select {
		case srv.readSem <- struct{}{}:
		default:
			t.Fatal("read budget exhausted before all lanes could send a frame")
		}
	}
	expectDaemonPing(t, startTestDaemonListener(t, srv), "")
}

func TestDaemonRootPingIsolatedFromSaturatedNodeLanes(t *testing.T) {
	srv := newDaemonPingFixture(t, unix.Ucred{})
	var root atomic.Bool
	srv.peerCred = func(*net.UnixConn) (unix.Ucred, error) {
		if root.Load() {
			return unix.Ucred{Uid: 0, Gid: 10001}, nil
		}
		return unix.Ucred{Uid: 10001, Gid: 10001}, nil
	}
	exclusive, err := unprivLockPolicy(srv.policyPath, true)
	uffdMust(t, err)
	defer exclusive.Close()
	for _, sem := range []chan struct{}{srv.waitSem, srv.sem, srv.statsSem} {
		fillDaemonPermits(sem)
	}
	sock := startTestDaemonListener(t, srv)
	for range cap(srv.readSem) {
		conn := dialDaemonAdmissionTest(t, sock)
		_, err := conn.Write([]byte{0, 0}) // A partial frame holds the real read permit.
		uffdMust(t, err)
	}
	awaitDaemonPermits(t, srv.readSem, cap(srv.readSem))

	// A full read lane must drop overflow rather than park the accept loop.
	// Open the root probe behind that overflow, with all four node budgets,
	// the policy lock, and the cache mutex simultaneously held.
	srv.mu.Lock()
	defer srv.mu.Unlock()
	expectDaemonClosed(t, dialDaemonAdmissionTest(t, sock))
	root.Store(true)
	expectDaemonPing(t, sock, "")
}

func TestDaemonRootPingAdmissionAndDeadline(t *testing.T) {
	srv := newDaemonPingFixture(t, unix.Ucred{})
	var node atomic.Bool
	srv.peerCred = func(*net.UnixConn) (unix.Ucred, error) {
		if node.Load() {
			return unix.Ucred{Uid: 10001, Gid: 10001}, nil
		}
		return unix.Ucred{Uid: 0, Gid: 10001}, nil
	}
	cacheDaemonPingPolicy(t, srv, 10001)
	sock := startTestDaemonListener(t, srv)

	var slow [16]*net.UnixConn
	for i := range slow {
		slow[i] = dialDaemonAdmissionTest(t, sock)
		_, err := slow[i].Write([]byte{0, 0})
		uffdMust(t, err)
	}
	awaitDaemonPermits(t, srv.pingSem, len(slow))
	overflow := dialDaemonAdmissionTest(t, sock)
	uffdMust(t, overflow.SetReadDeadline(time.Now().Add(time.Second)))
	expectDaemonClosed(t, overflow)
	node.Store(true)
	expectDaemonPing(t, sock, "") // Saturated probes cannot block the node lane.
	node.Store(false)

	// Without a server read deadline these incomplete frames never close.
	for _, conn := range slow {
		expectDaemonClosed(t, conn)
	}
	expectDaemonPing(t, sock, "") // Timeouts release the probe budget.
}

func TestDaemonLifecycleWaitBudgetReleasesReadPermit(t *testing.T) {
	srv := newDaemonPingFixture(t, unix.Ucred{Uid: 10001, Gid: 10001})
	srv.readSem = make(chan struct{}, 1)
	srv.waitSem = make(chan struct{}, 1)
	srv.sem = make(chan struct{}, 1)
	cacheDaemonPingPolicy(t, srv, 10001)
	slots, err := os.Open(t.TempDir())
	uffdMust(t, err)
	srv.cached.auth.slots = slots
	srv.cached.auth.slotFileCheck = allowSlotFile
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	srv.lockPolicy = func(path string) (io.Closer, error) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return unprivLockPolicy(path, false)
	}
	sock := startTestDaemonListener(t, srv)
	list := func() *net.UnixConn {
		t.Helper()
		conn := dialDaemonAdmissionTest(t, sock)
		writeDaemonAdmissionTest(t, conn, "list", nil, nil)
		return conn
	}

	active := list()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first lifecycle RPC did not reach the policy lock")
	}
	queued := list()
	awaitDaemonPermits(t, srv.waitSem, 1)
	awaitDaemonPermits(t, srv.readSem, 0)
	readDaemonAdmissionTest(t, list(), "helper daemon busy", "")
	expectDaemonPing(t, sock, "") // Both lifecycle permits stay occupied.

	unblock()
	for _, conn := range []*net.UnixConn{active, queued} {
		readDaemonAdmissionTest(t, conn, "", "[]\n")
	}
}

// Use the unprivileged peer fixture from firecracker's daemon tests without
// exposing a production API to change the trusted UID.
//
//go:linkname daemonTestServerUID github.com/cwj2001/cellglen/internal/vmm/firecracker.daemonExpectedServerUID
var daemonTestServerUID uint32

func TestDaemonSaturatedSpawnIsCleanRejection(t *testing.T) {
	srv := newDaemonPingFixture(t, unix.Ucred{})
	cacheDaemonPingPolicy(t, srv, uint32(testDaemonNodeUID()))
	fillDaemonPermits(srv.waitSem)
	sock := startTestDaemonServer(t, srv)

	oldUID := daemonTestServerUID
	daemonTestServerUID = uint32(os.Geteuid())
	t.Cleanup(func() { daemonTestServerUID = oldUID })
	t.Setenv(firecracker.HelperDaemonSocketEnv, sock)

	const id = "vm"
	dir := t.TempDir()
	disk := filepath.Join(dir, "vms", id, "rootfs.ext4")
	uffdMust(t, os.MkdirAll(filepath.Dir(disk), 0700))
	uffdMust(t, os.WriteFile(disk, nil, 0600))
	driver := &firecracker.Driver{Root: dir, Helper: filepath.Join(dir, "vmm-helper")}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	run, err := driver.Boot(ctx, id, firecracker.Machine{VCPUs: 1, MemoryMiB: 64}, disk,
		firecracker.Network{Namespace: "cgvm-7"}, firecracker.Placement{}, "")
	var rejection *firecracker.HelperDaemonError
	if !errors.As(err, &rejection) || rejection.Verb != "spawn" || rejection.Message != errDaemonBusy.Error() {
		t.Fatalf("Boot error = %v, want daemon busy rejection of spawn", err)
	}
	if lost := firecracker.SpawnACKLost(err); run != (firecracker.RunIdentity{}) || lost {
		t.Fatalf("busy spawn left native custody indeterminate: identity=%+v lost ACK=%t error=%v", run, lost, err)
	}
	err = driver.ClaimStandby(ctx, id, 7, firecracker.RunIdentity{PID: 123, StartTicks: 456}, firecracker.ClaimConfiguration{})
	if !errors.As(err, &rejection) || rejection.Verb != "claim-resume" || rejection.Message != errDaemonBusy.Error() || firecracker.ClaimRejected(err) {
		t.Fatalf("busy claim supplied a pre-resume rejection: %v", err)
	}
}

func TestDaemonServerRejectsUnauthorizedPeer(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	atomicWriteFile(t, policyPath, []byte(`{"gen":1}`))
	slotsDir := filepath.Join(dir, "slots")
	if err := os.Mkdir(slotsDir, 0700); err != nil {
		t.Fatal(err)
	}

	var lockCalls atomic.Int64
	var slotCheckCalls atomic.Int64
	// Configure NodeUID to mismatch the node peer so defaultDaemonVerifyPeer rejects it.
	wrongUID := testDaemonNodeUID() + 1

	srv := newDaemonServer(filepath.Join(shortSocketDir(t), "d.sock"), policyPath, nil)
	srv.chownSocket = nil
	srv.lockPolicy = func(path string) (io.Closer, error) {
		lockCalls.Add(1)
		return unprivLockPolicy(path, false)
	}
	srv.openAuth = func(reaper *pidfdReaper) (*authority, error) {
		f, err := os.Open(slotsDir)
		if err != nil {
			return nil, err
		}
		return &authority{
			config: testDaemonConfig(wrongUID),
			slots:  f,
			gid:    os.Getegid(),
			reaper: reaper,
			slotFileCheck: func(f *os.File, dir bool) error {
				slotCheckCalls.Add(1)
				return nil
			},
		}, nil
	}
	sockPath := startTestDaemonServer(t, srv)

	// Populate a slot file so any accidental verb execution would read it.
	slotJSON, _ := json.Marshal(state{ID: "sbx-1", Index: 1})
	if err := os.WriteFile(filepath.Join(slotsDir, "1.json"), slotJSON, 0600); err != nil {
		t.Fatal(err)
	}

	// First request (cold cache): acquires authority under policyLock, then fails
	// authoritative SO_PEERCRED check before dispatching verb.
	resp, _, err := rawDaemonRPC(sockPath, "spawn", []string{"--id", "sbx-1", "--slot", "1", "--no-nic"},
		[]byte(`{"vcpus":1,"memoryMiB":64,"vsock":{"guest_cid":3,"uds_path":"/vsock/vsock.sock"}}`))
	if err != nil {
		t.Fatalf("cold unauthorized RPC transport error: %v", err)
	}
	if resp.OK || !strings.Contains(resp.Error, "peer UID") {
		t.Fatalf("cold unauthorized RPC = %+v, want OK:false peer UID rejection", resp)
	}
	if lockCalls.Load() != 1 {
		t.Fatalf("expected 1 policyLock acquisition on cold cache, got %d", lockCalls.Load())
	}
	if slotCheckCalls.Load() != 0 {
		t.Fatalf("verb executed despite unauthorized peer UID (slot checks=%d)", slotCheckCalls.Load())
	}

	// Second request (warm cache): fast-path rejects BEFORE taking policyLock or
	// reading request payload.
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("dial warm unauthorized peer: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	resp, _, fd, err := firecracker.ReadHelperRPCResponse(conn)
	if fd != nil {
		_ = fd.Close()
	}
	if err != nil {
		t.Fatalf("warm fast-path unauthorized response error: %v", err)
	}
	if resp.OK || !strings.Contains(resp.Error, "peer UID") {
		t.Fatalf("warm fast-path unauthorized RPC = %+v, want OK:false peer UID rejection", resp)
	}
	if lockCalls.Load() != 1 {
		t.Fatalf("warm fast-path rejection unexpectedly acquired policyLock (calls=%d)", lockCalls.Load())
	}
	if slotCheckCalls.Load() != 0 {
		t.Fatalf("verb executed on warm unauthorized peer (slot checks=%d)", slotCheckCalls.Load())
	}
}

func TestDaemonNetPrepared(t *testing.T) {
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	atomicWriteFile(t, policyPath, []byte("unauthorized"))
	slotsDir := t.TempDir()
	f := newFakeSlotNetwork()
	srv := newDaemonServer(filepath.Join(shortSocketDir(t), "d.sock"), policyPath, nil)
	srv.lockPolicy = func(path string) (io.Closer, error) { return unprivLockPolicy(path, false) }
	srv.openAuth = func(*pidfdReaper) (*authority, error) {
		policy, err := os.ReadFile(policyPath)
		if err != nil {
			return nil, err
		}
		h, err := f.open(slotsDir)
		if err != nil {
			return nil, err
		}
		h.config.NodeUID = testDaemonNodeUID()
		switch string(policy) {
		case "unauthorized":
			h.config.NodeUID++
		case "prepared", "reloaded":
			testWarmPool(h, 4) // Refill explicitly below; no background timing.
		}
		return h, nil
	}
	sockPath := startTestDaemonServer(t, srv)
	call := func(args []string, input []byte) (firecracker.HelperRPCResponse, []byte) {
		t.Helper()
		resp, out, err := rawDaemonRPC(sockPath, "net-prepared", args, input)
		if err != nil || resp.HasFD {
			t.Fatalf("net-prepared response: %+v, %v", resp, err)
		}
		return resp, out
	}
	reject := func(args []string, input []byte, want string) {
		t.Helper()
		resp, out := call(args, input)
		if resp.OK || len(out) != 0 || !strings.Contains(resp.Error, want) {
			t.Fatalf("net-prepared accepted invalid request: %+v, %q; want %q", resp, out, want)
		}
	}
	prepared := func(want ...int) preparedNetSlots {
		t.Helper()
		resp, out := call(nil, nil)
		var got preparedNetSlots
		if err := json.Unmarshal(out, &got); !resp.OK || err != nil || got.Generation == 0 || got.Slots == nil || !slices.Equal(got.Slots, want) {
			t.Fatalf("net-prepared = %+v %s (%v), want nonzero generation with slots %v", resp, out, err, want)
		}
		return got
	}

	reject(nil, nil, "peer UID") // First RPC with no cached authority.
	reject(nil, nil, "peer UID") // Cached authority must reject too.
	atomicWriteFile(t, policyPath, []byte("prepared"))
	empty := prepared()
	srv.mu.Lock()
	h := srv.cached.auth
	srv.mu.Unlock()
	if err := h.dispatchVerb(t.Context(), h.gid, "net-prepared", nil, nil, io.Discard); err == nil {
		t.Fatal("CLI dispatch served net-prepared")
	}

	for _, slot := range []int{4, 1, 3} {
		if warmed, _ := h.netnsPool.warmOne(slot); !warmed {
			t.Fatalf("failed to prepare slot %d", slot)
		}
	}
	reject([]string{"--slot", "1"}, nil, "no arguments or input")
	reject(nil, []byte("{}"), "no arguments or input")
	if lock, err := unprivLockPolicy(policyPath, true); err != nil {
		t.Fatal(err)
	} else {
		func() {
			defer lock.Close()
			reject(nil, nil, "root policy authority busy")
		}()
	}
	if got := prepared(1, 3, 4); got.Generation != empty.Generation {
		t.Fatal("refilling changed the pool generation")
	}
	if _, ok := h.netnsPool.Claim(3); !ok {
		t.Fatal("reading hints consumed a prepared namespace")
	}
	if got := prepared(1, 4); got.Generation != empty.Generation {
		t.Fatal("claiming changed the pool generation")
	}
	atomicWriteFile(t, policyPath, []byte("reloaded"))
	reloaded := prepared()
	if reloaded.Generation == empty.Generation || !h.netnsPool.IsDrained() {
		t.Fatal("authority reload did not drain and replace the old pool generation")
	}
	atomicWriteFile(t, policyPath, []byte("disabled"))
	if got := prepared(); got.Generation == reloaded.Generation {
		t.Fatal("missing pool reported the previous pool's generation")
	}
}

func TestDaemonNetPreparedIsolatedAdmission(t *testing.T) {
	const uid = 10001
	srv := newDaemonPingFixture(t, unix.Ucred{Uid: uid, Gid: uid})
	cacheDaemonPingPolicy(t, srv, uid)
	srv.readSem = make(chan struct{}, 1)
	fillDaemonPermits(srv.waitSem)
	fillDaemonPermits(srv.sem)

	// Park all 16 lookups at the policy lock while both lifecycle budgets
	// are exhausted. Each lookup must hand its read permit back first.
	entered, release := make(chan struct{}, 1), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	srv.lockPolicy = func(path string) (io.Closer, error) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return unprivLockPolicy(path, false)
	}
	sock := startTestDaemonListener(t, srv)
	lookup := func() *net.UnixConn {
		t.Helper()
		conn := dialDaemonAdmissionTest(t, sock)
		writeDaemonAdmissionTest(t, conn, "net-prepared", nil, nil)
		return conn
	}
	var admitted [16]*net.UnixConn
	for i := range admitted {
		admitted[i] = lookup()
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatalf("net-prepared request %d did not reach the policy lock", i+1)
		}
	}
	readDaemonAdmissionTest(t, lookup(), errDaemonBusy.Error(), "")
	expectDaemonPing(t, sock, "") // Prepared saturation does not pin the read permit.

	unblock()
	want := fmt.Sprintf("{\"generation\":%d,\"slots\":[]}\n", noWarmPoolGeneration)
	for _, conn := range admitted {
		readDaemonAdmissionTest(t, conn, "", want)
	}
	readDaemonAdmissionTest(t, lookup(), "", want) // The prepared permit was returned.
}

func TestDaemonServerRejectsForbiddenVerbs(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	atomicWriteFile(t, policyPath, []byte(`{"gen":1}`))
	slotsDir := filepath.Join(dir, "slots")
	if err := os.Mkdir(slotsDir, 0700); err != nil {
		t.Fatal(err)
	}

	var lockCalls atomic.Int64
	srv := newDaemonServer(filepath.Join(shortSocketDir(t), "d.sock"), policyPath, nil)
	srv.chownSocket = nil
	srv.lockPolicy = func(path string) (io.Closer, error) {
		lockCalls.Add(1)
		return unprivLockPolicy(path, false)
	}
	srv.openAuth = func(reaper *pidfdReaper) (*authority, error) {
		f, err := os.Open(slotsDir)
		if err != nil {
			return nil, err
		}
		return &authority{
			config:        testDaemonConfig(testDaemonNodeUID()),
			slots:         f,
			gid:           os.Getegid(),
			reaper:        reaper,
			slotFileCheck: allowSlotFile,
		}, nil
	}
	sockPath := startTestDaemonServer(t, srv)

	for _, verb := range []string{"policy-replace", "daemon", "jail", "capture-copy", "proxy", "net-audit"} {
		resp, _, err := rawDaemonRPC(sockPath, verb, nil, nil)
		if err != nil {
			t.Fatalf("verb %q RPC transport error: %v", verb, err)
		}
		wantErr := fmt.Sprintf("unknown verb %q", verb)
		if resp.OK || resp.Error != wantErr {
			t.Fatalf("verb %q: got resp=%+v, want OK:false Error=%q", verb, resp, wantErr)
		}
	}
	if lockCalls.Load() != 0 {
		t.Fatalf("forbidden verbs unexpectedly acquired policyLock (%d calls)", lockCalls.Load())
	}
}

func TestDaemonDispatchesLiveVolumesAndRejectsRetiredSpawnFlag(t *testing.T) {
	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.json")
	atomicWriteFile(t, policy, []byte(`{"gen":1}`))
	slots := filepath.Join(dir, "slots")
	uffdMust(t, os.Mkdir(slots, 0700))
	record, err := json.Marshal(state{ID: "vm", Index: 1, SpawnConfiguration: firecracker.SpawnConfiguration{VolumeSlots: 1}})
	uffdMust(t, err)
	uffdMust(t, os.WriteFile(filepath.Join(slots, "1.json"), record, 0600))

	srv := newDaemonServer(filepath.Join(shortSocketDir(t), "d.sock"), policy, nil)
	srv.lockPolicy = func(path string) (io.Closer, error) { return unprivLockPolicy(path, false) }
	srv.openAuth = func(reaper *pidfdReaper) (*authority, error) {
		files, err := os.Open(slots)
		if err != nil {
			return nil, err
		}
		return &authority{slots: files, config: testDaemonConfig(testDaemonNodeUID()), reaper: reaper, slotFileCheck: allowSlotFile}, nil
	}
	sock := startTestDaemonServer(t, srv)
	for _, tc := range []struct {
		verb, args, input, want string
	}{
		{"vol-attach", "--id vm --slot 0 --image /tmp/disk --read-only", "", "guest not started"},
		{"vol-detach", "--id vm --slot 0", "", "guest not started"},
		{"spawn", "--id vm --slot 1 --no-nic --snapshot snap --uffd --shared-memfd", `{"vsock":{"guest_cid":3,"uds_path":"/vsock/vsock.sock"}}`, "flag provided but not defined: -shared-memfd"},
		{"boot", "--id vm --slot 1 --mode load --shared-memfd", "", "flag provided but not defined: -shared-memfd"},
	} {
		result, out, err := rawDaemonRPC(sock, tc.verb, strings.Fields(tc.args), []byte(tc.input))
		if err != nil || result.OK || !strings.Contains(result.Error, tc.want) {
			t.Errorf("%s %s: %+v (%v), want %q", tc.verb, tc.args, result, err, tc.want)
		}
		var proof string
		if tc.verb == "spawn" {
			proof = firecracker.SpawnRejectionProof
		}
		if string(out) != proof {
			t.Errorf("%s refusal returned %q, want %q", tc.verb, out, proof)
		}
	}
}

func TestDaemonServerPolicyLockAndReload(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	atomicWriteFile(t, policyPath, []byte(`{"gen":1}`))
	slotsDir := filepath.Join(dir, "slots")
	if err := os.Mkdir(slotsDir, 0700); err != nil {
		t.Fatal(err)
	}
	slotJSON, _ := json.Marshal(state{ID: "sbx-hold", Index: 1})
	if err := os.WriteFile(filepath.Join(slotsDir, "1.json"), slotJSON, 0600); err != nil {
		t.Fatal(err)
	}

	var (
		mu        sync.Mutex
		opened    []*authority
		chownGID  atomic.Int64
		holdOnce  sync.Once
		inFlight  = make(chan struct{})
		releaseCh = make(chan struct{})
		armHold   atomic.Bool
	)

	srv := newDaemonServer(filepath.Join(shortSocketDir(t), "d.sock"), policyPath, nil)
	srv.chownSocket = func(path string, uid, gid int) error {
		if path == srv.socketPath && uid == 0 {
			chownGID.Store(int64(gid))
		}
		return nil
	}
	srv.lockPolicy = func(path string) (io.Closer, error) {
		return unprivLockPolicy(path, false)
	}
	srv.openAuth = func(reaper *pidfdReaper) (*authority, error) {
		f, err := os.Open(slotsDir)
		if err != nil {
			return nil, err
		}
		mu.Lock()
		gen := len(opened) + 1
		mu.Unlock()
		gid := nonRootTestDaemonID(os.Getegid())
		if gen > 1 {
			gid += gen // Simulate nodeGID update across policy reload.
		}
		h := &authority{
			config: testDaemonConfig(testDaemonNodeUID()),
			slots:  f,
			gid:    gid,
			reaper: reaper,
			slotFileCheck: func(sf *os.File, isDir bool) error {
				if gen == 1 && armHold.Load() {
					holdOnce.Do(func() {
						close(inFlight)
						<-releaseCh
					})
				}
				return nil
			},
		}
		mu.Lock()
		opened = append(opened, h)
		mu.Unlock()
		return h, nil
	}
	sockPath := startTestDaemonServer(t, srv)

	// 1. Warm the daemon with an initial list RPC.
	resp, out, err := rawDaemonRPC(sockPath, "list", nil, nil)
	if err != nil || !resp.OK {
		t.Fatalf("initial list failed: resp=%+v err=%v", resp, err)
	}
	var entries []firecracker.ListEntry
	if err := json.Unmarshal(out, &entries); err != nil || len(entries) != 1 || entries[0].ID != "sbx-hold" {
		t.Fatalf("unexpected initial list: out=%q err=%v", out, err)
	}

	// 2. While daemon is idle, an external LOCK_EX|LOCK_NB on policy.lock MUST
	//    succeed immediately (even in a tight post-RPC loop, since policyLock is
	//    released BEFORE WriteHelperRPCResponse sends the reply).
	for i := range 20 {
		resp, _, err = rawDaemonRPC(sockPath, "list", nil, nil)
		if err != nil || !resp.OK {
			t.Fatalf("tight post-RPC list %d failed: resp=%+v err=%v", i, resp, err)
		}
		exLock, err := unprivLockPolicy(policyPath, true)
		if err != nil {
			t.Fatalf("policy.lock still held immediately after RPC %d returned: %v", i, err)
		}
		if err := exLock.Close(); err != nil {
			t.Fatal(err)
		}
	}
	exLock, err := unprivLockPolicy(policyPath, true)
	if err != nil {
		t.Fatalf("daemon held policy.lock while idle: %v", err)
	}

	// 3. While external LOCK_EX is held, an RPC MUST fail with "root policy authority busy".
	resp, _, err = rawDaemonRPC(sockPath, "list", nil, nil)
	if err != nil {
		_ = exLock.Close()
		t.Fatalf("RPC during LOCK_EX transport error: %v", err)
	}
	if resp.OK || resp.Error != "root policy authority busy" {
		_ = exLock.Close()
		t.Fatalf("RPC during LOCK_EX = %+v, want Error=\"root policy authority busy\"", resp)
	}
	if err := exLock.Close(); err != nil {
		t.Fatal(err)
	}

	// 4. Verify cache reuse when policy file is unchanged.
	resp, _, err = rawDaemonRPC(sockPath, "list", nil, nil)
	if err != nil || !resp.OK {
		t.Fatalf("list after lock release failed: resp=%+v err=%v", resp, err)
	}
	mu.Lock()
	if len(opened) != 1 {
		mu.Unlock()
		t.Fatalf("expected cached authority reuse (opened=1), got %d", len(opened))
	}
	auth1 := opened[0]
	mu.Unlock()

	// 5. Hold one RPC in flight on auth1, replace policy on disk, and trigger a
	//    live reload via a concurrent RPC. auth1 MUST stay open until the
	//    in-flight RPC completes, then close immediately once drained.
	armHold.Store(true)
	heldDone := make(chan error, 1)
	go func() {
		r, body, e := rawDaemonRPC(sockPath, "status", []string{"--id", "sbx-hold", "--slot", "1"}, nil)
		if e != nil {
			heldDone <- e
			return
		}
		if !r.OK {
			heldDone <- fmt.Errorf("held status failed: %s", r.Error)
			return
		}
		var st firecracker.Status
		if e := json.Unmarshal(body, &st); e != nil || st.Slot != 1 {
			heldDone <- fmt.Errorf("unexpected held status body %q: %v", body, e)
			return
		}
		heldDone <- nil
	}()

	select {
	case <-inFlight:
	case <-time.After(5 * time.Second):
		close(releaseCh)
		t.Fatal("timed out waiting for held RPC to enter auth1")
	}

	// Atomically replace policy file with a different size/inode while RPC #1 is in flight.
	atomicWriteFile(t, policyPath, []byte(`{"gen":2,"reloaded":true}`))

	// Trigger live reload via a second RPC that does not hit auth1's hold hook.
	reqBytes, _ := json.Marshal(firecracker.NetworkRequest{})
	resp, _, err = rawDaemonRPC(sockPath, "net-plan", []string{"--id", "sbx-new", "--slot", "2"}, reqBytes)
	if err != nil || !resp.OK {
		close(releaseCh)
		t.Fatalf("net-plan triggering reload failed: resp=%+v err=%v", resp, err)
	}

	mu.Lock()
	openedCount := len(opened)
	var auth2 *authority
	if openedCount >= 2 {
		auth2 = opened[1]
	}
	mu.Unlock()
	if openedCount != 2 || auth2 == nil {
		close(releaseCh)
		t.Fatalf("policy replacement did not trigger live reload (opened=%d)", openedCount)
	}
	if gotGID := int(chownGID.Load()); gotGID != auth2.gid {
		close(releaseCh)
		t.Fatalf("socket chown GID = %d, want %d after nodeGID change", gotGID, auth2.gid)
	}

	// Retired auth1 MUST still have open FDs while the held RPC is in flight.
	if _, err := auth1.slots.Stat(); err != nil {
		close(releaseCh)
		t.Fatalf("retired auth1 closed prematurely while RPC still in flight: %v", err)
	}

	// Release the in-flight RPC and verify it completes cleanly.
	close(releaseCh)
	if err := <-heldDone; err != nil {
		t.Fatalf("held RPC failed after reload: %v", err)
	}

	// Once in-flight RPC drains, retired auth1 MUST be closed while auth2 stays live.
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, statErr := auth1.slots.Stat()
		if errors.Is(statErr, os.ErrClosed) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("retired auth1 was not closed after in-flight RPC drained (statErr=%v)", statErr)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := auth2.slots.Stat(); err != nil {
		t.Fatalf("active auth2 slots FD unexpectedly closed: %v", err)
	}

	// 6. Verify reloadOnSIGHUP reconciles sockGID even after eviction (old == nil),
	//    and leaves cache evicted if LOCK_EX is busy so the next RPC reconciles.
	srv.evictIdleAuthority()
	busyLock, err := unprivLockPolicy(policyPath, true)
	if err != nil {
		t.Fatalf("acquire busyLock before SIGHUP: %v", err)
	}
	srv.reloadOnSIGHUP()
	srv.mu.Lock()
	cachedWhileBusy := srv.cached
	srv.mu.Unlock()
	if cachedWhileBusy != nil {
		_ = busyLock.Close()
		t.Fatal("expected cache to remain evicted when SIGHUP hits LOCK_EX busy")
	}
	if err := busyLock.Close(); err != nil {
		t.Fatal(err)
	}
	// Now run SIGHUP while idle -> actively reloads (gen 3 -> gid+3) and updates socket GID.
	srv.reloadOnSIGHUP()
	mu.Lock()
	openedAfterHUP := len(opened)
	var auth3 *authority
	if openedAfterHUP >= 3 {
		auth3 = opened[2]
	}
	mu.Unlock()
	if openedAfterHUP != 3 || auth3 == nil {
		t.Fatalf("reloadOnSIGHUP did not actively reload authority (opened=%d)", openedAfterHUP)
	}
	if gotGID := int(chownGID.Load()); gotGID != auth3.gid {
		t.Fatalf("reloadOnSIGHUP socket chown GID = %d, want %d", gotGID, auth3.gid)
	}
	srv.mu.Lock()
	trackedSockGID := srv.sockGID
	srv.mu.Unlock()
	if trackedSockGID != auth3.gid {
		t.Fatalf("srv.sockGID = %d, want %d", trackedSockGID, auth3.gid)
	}
}

func TestDaemonServerReloadsOnArtifactReplacement(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	atomicWriteFile(t, policyPath, []byte(`{"gen":1}`))
	binPath := filepath.Join(dir, "firecracker")
	kernPath := filepath.Join(dir, "vmlinux")
	atomicWriteFile(t, binPath, []byte("fc-binary-v1"))
	atomicWriteFile(t, kernPath, []byte("kernel-v1"))
	slotsDir := filepath.Join(dir, "slots")
	if err := os.Mkdir(slotsDir, 0700); err != nil {
		t.Fatal(err)
	}

	var (
		mu     sync.Mutex
		opened []*authority
	)
	srv := newDaemonServer(filepath.Join(shortSocketDir(t), "d.sock"), policyPath, nil)
	srv.chownSocket = nil
	srv.lockPolicy = func(path string) (io.Closer, error) {
		return unprivLockPolicy(path, false)
	}
	srv.openAuth = func(reaper *pidfdReaper) (*authority, error) {
		sf, err := os.Open(slotsDir)
		if err != nil {
			return nil, err
		}
		bf, err := os.Open(binPath)
		if err != nil {
			_ = sf.Close()
			return nil, err
		}
		kf, err := os.Open(kernPath)
		if err != nil {
			_ = bf.Close()
			_ = sf.Close()
			return nil, err
		}
		cfg := testDaemonConfig(testDaemonNodeUID())
		cfg.Firecracker = binPath
		cfg.Kernel = kernPath
		h := &authority{
			config:        cfg,
			slots:         sf,
			binary:        bf,
			kernel:        kf,
			gid:           os.Getegid(),
			reaper:        reaper,
			slotFileCheck: allowSlotFile,
		}
		mu.Lock()
		opened = append(opened, h)
		mu.Unlock()
		return h, nil
	}
	sockPath := startTestDaemonServer(t, srv)

	// Initial RPC loads v1; second RPC with unchanged artifacts reuses cache.
	for range 2 {
		resp, _, err := rawDaemonRPC(sockPath, "list", nil, nil)
		if err != nil || !resp.OK {
			t.Fatalf("list RPC failed: resp=%+v err=%v", resp, err)
		}
	}
	mu.Lock()
	if len(opened) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 authority load with unchanged artifacts, got %d", len(opened))
	}
	auth1 := opened[0]
	mu.Unlock()

	// Atomically replace Firecracker binary (policy file unchanged) -> triggers reload.
	atomicWriteFile(t, binPath, []byte("fc-binary-v2-replaced"))
	resp, _, err := rawDaemonRPC(sockPath, "list", nil, nil)
	if err != nil || !resp.OK {
		t.Fatalf("list after binary replacement failed: resp=%+v err=%v", resp, err)
	}
	mu.Lock()
	if len(opened) != 2 {
		mu.Unlock()
		t.Fatalf("Firecracker binary replacement did not reload authority (opened=%d)", len(opened))
	}
	auth2 := opened[1]
	mu.Unlock()
	if _, err := auth1.binary.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("retired auth1 binary FD was not closed (err=%v)", err)
	}

	// Atomically replace Kernel image (policy file unchanged) -> triggers reload.
	atomicWriteFile(t, kernPath, []byte("kernel-v2-replaced-image"))
	resp, _, err = rawDaemonRPC(sockPath, "list", nil, nil)
	if err != nil || !resp.OK {
		t.Fatalf("list after kernel replacement failed: resp=%+v err=%v", resp, err)
	}
	mu.Lock()
	if len(opened) != 3 {
		mu.Unlock()
		t.Fatalf("Kernel replacement did not reload authority (opened=%d)", len(opened))
	}
	auth3 := opened[2]
	mu.Unlock()
	if _, err := auth2.kernel.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("retired auth2 kernel FD was not closed (err=%v)", err)
	}
	if _, err := auth3.kernel.Stat(); err != nil {
		t.Fatalf("active auth3 kernel FD unexpectedly closed: %v", err)
	}
}

func TestDaemonServerNetDownBurst(t *testing.T) {
	const burst = 128
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	atomicWriteFile(t, policyPath, []byte(`{"gen":1}`))
	slots := t.TempDir()
	f := newFakeSlotNetwork()
	for n := 1; n <= burst; n++ {
		data, err := json.Marshal(state{ID: fmt.Sprintf("sbx-%d", n), Index: n})
		if err != nil {
			t.Fatal(err)
		}
		atomicWriteFile(t, filepath.Join(slots, stateName(n)), data)
		f.ns[n], f.links[n] = uint64(n), true
	}

	srv := newDaemonServer(filepath.Join(shortSocketDir(t), "d.sock"), policyPath, nil)
	srv.chownSocket = nil
	srv.lockPolicy = func(path string) (io.Closer, error) { return unprivLockPolicy(path, false) }
	srv.openAuth = func(*pidfdReaper) (*authority, error) {
		h, err := f.open(slots)
		if err != nil {
			return nil, err
		}
		h.config.NodeUID = testDaemonNodeUID()
		h.config.Slots = burst
		return h, nil
	}
	srv.teardown = newAsyncTeardown(defaultTeardownWorkers, defaultTeardownQueue)
	sock := startTestDaemonServer(t, srv)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for n := 1; n <= burst; n++ {
		wg.Go(func() {
			<-start
			slot := strconv.Itoa(n)
			resp, _, err := rawDaemonRPC(sock, "net-down", []string{"--id", "sbx-" + slot, "--slot", slot}, nil)
			if err != nil || !resp.OK {
				t.Errorf("net-down slot %d: %+v, %v", n, resp, err)
			}
		})
	}
	close(start)
	wg.Wait()
	srv.teardown.Close(0)
	if len(f.ns) != 0 || len(f.links) != 0 {
		t.Fatalf("burst left %d namespaces and %d links", len(f.ns), len(f.links))
	}
}

func TestDaemonServerStressReload(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	atomicWriteFile(t, policyPath, []byte(`{"gen":0}`))
	slotsDir := filepath.Join(dir, "slots")
	if err := os.Mkdir(slotsDir, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 4; i++ {
		b, _ := json.Marshal(state{ID: fmt.Sprintf("sbx-%d", i), Index: i})
		if err := os.WriteFile(filepath.Join(slotsDir, stateName(i)), b, 0600); err != nil {
			t.Fatal(err)
		}
	}

	var reloads atomic.Int64
	var firstLoadedOnce sync.Once
	firstLoaded := make(chan struct{})

	srv := newDaemonServer(filepath.Join(shortSocketDir(t), "d.sock"), policyPath, nil)
	srv.chownSocket = nil
	srv.lockPolicy = func(path string) (io.Closer, error) {
		return unprivLockPolicy(path, false)
	}
	srv.openAuth = func(reaper *pidfdReaper) (*authority, error) {
		reloads.Add(1)
		firstLoadedOnce.Do(func() { close(firstLoaded) })
		f, err := os.Open(slotsDir)
		if err != nil {
			return nil, err
		}
		return &authority{
			config:        testDaemonConfig(testDaemonNodeUID()),
			slots:         f,
			gid:           os.Getegid(),
			reaper:        reaper,
			slotFileCheck: allowSlotFile,
		}, nil
	}
	sockPath := startTestDaemonServer(t, srv)

	netPlanInput, err := json.Marshal(firecracker.NetworkRequest{})
	if err != nil {
		t.Fatal(err)
	}
	forbiddenVerbs := []string{"policy-replace", "daemon", "jail", "capture-copy", "proxy", "net-audit"}

	const workers = 32
	const iters = 12
	startCh := make(chan struct{})
	stopReload := make(chan struct{})
	reloadErrCh := make(chan error, 1)
	var reloadWG sync.WaitGroup
	reloadWG.Add(1)
	go func() {
		defer reloadWG.Done()
		select {
		case <-firstLoaded:
		case <-stopReload:
			return
		}
		for gen := 1; gen <= 6; gen++ {
			payload := fmt.Sprintf(`{"gen":%d,"pad":%q}`, gen, strings.Repeat("x", gen*7))
			if err := atomicWriteFileErr(policyPath, []byte(payload)); err != nil {
				reloadErrCh <- err
				return
			}
			select {
			case <-stopReload:
				return
			case <-time.After(3 * time.Millisecond):
			}
		}
	}()

	var wg sync.WaitGroup
	errCh := make(chan error, workers*iters)
	for w := range workers {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			<-startCh
			for iter := range iters {
				switch (worker + iter) % 4 {
				case 0: // status
					id := fmt.Sprintf("sbx-%d", (worker%4)+1)
					resp, out, e := rawDaemonRPC(sockPath, "status", []string{"--id", id}, nil)
					if e != nil || !resp.OK {
						errCh <- fmt.Errorf("worker %d status %s: resp=%+v err=%v", worker, id, resp, e)
						return
					}
					var st firecracker.Status
					if e := json.Unmarshal(out, &st); e != nil || st.Slot != (worker%4)+1 {
						errCh <- fmt.Errorf("worker %d status decode %q: %v", worker, out, e)
						return
					}
				case 1: // list
					resp, out, e := rawDaemonRPC(sockPath, "list", nil, nil)
					if e != nil || !resp.OK {
						errCh <- fmt.Errorf("worker %d list: resp=%+v err=%v", worker, resp, e)
						return
					}
					var entries []firecracker.ListEntry
					if e := json.Unmarshal(out, &entries); e != nil || len(entries) != 4 {
						errCh <- fmt.Errorf("worker %d list decode (%d entries): %v", worker, len(entries), e)
						return
					}
				case 2: // net-plan
					slot := strconv.Itoa((worker % 32) + 1)
					resp, out, e := rawDaemonRPC(sockPath, "net-plan", []string{"--id", fmt.Sprintf("plan-%d", worker), "--slot", slot}, netPlanInput)
					if e != nil || !resp.OK {
						errCh <- fmt.Errorf("worker %d net-plan: resp=%+v err=%v", worker, resp, e)
						return
					}
					if _, e := firecracker.DecodeNetworkPlan(out); e != nil {
						errCh <- fmt.Errorf("worker %d net-plan decode: %v", worker, e)
						return
					}
				case 3: // forbidden verb
					v := forbiddenVerbs[(worker+iter)%len(forbiddenVerbs)]
					resp, _, e := rawDaemonRPC(sockPath, v, nil, nil)
					if e != nil {
						errCh <- fmt.Errorf("worker %d forbidden %s transport err: %v", worker, v, e)
						return
					}
					wantErr := fmt.Sprintf("unknown verb %q", v)
					if resp.OK || resp.Error != wantErr {
						errCh <- fmt.Errorf("worker %d forbidden %s: got resp=%+v want %q", worker, v, resp, wantErr)
						return
					}
				}
			}
		}(w)
	}

	close(startCh)
	wg.Wait()
	close(stopReload)
	reloadWG.Wait()
	close(reloadErrCh)
	close(errCh)

	for e := range reloadErrCh {
		t.Fatal(e)
	}
	for e := range errCh {
		t.Fatal(e)
	}
	if reloads.Load() < 2 {
		t.Fatalf("expected at least one mid-flight policy reload (openAuth calls=%d)", reloads.Load())
	}
}

func TestSlotIndexExternalMutations(t *testing.T) {
	slotsDir := t.TempDir()
	slotsFile, err := os.Open(slotsDir)
	if err != nil {
		t.Fatal(err)
	}
	h := &authority{
		config:        testDaemonConfig(os.Geteuid()),
		slots:         slotsFile,
		slotFileCheck: allowSlotFile,
	}
	t.Cleanup(h.close)

	// Populate initial slots via reserveSlot.
	if err := h.reserveSlot(state{ID: "sbx-alpha", Index: 1}); err != nil {
		t.Fatalf("reserveSlot 1: %v", err)
	}
	if err := h.reserveSlot(state{ID: "sbx-beta", Index: 2}); err != nil {
		t.Fatalf("reserveSlot 2: %v", err)
	}

	// Verify O(1) lookup via withID and duplicate rejection via reserveSlot.
	var gotSlot int
	if err := h.withID("sbx-alpha", 0, func(s state) error {
		gotSlot = s.Index
		return nil
	}); err != nil || gotSlot != 1 {
		t.Fatalf("withID(sbx-alpha) = (slot=%d, err=%v), want (1, nil)", gotSlot, err)
	}
	if err := h.withID("sbx-beta", 0, func(s state) error {
		gotSlot = s.Index
		return nil
	}); err != nil || gotSlot != 2 {
		t.Fatalf("withID(sbx-beta) = (slot=%d, err=%v), want (2, nil)", gotSlot, err)
	}
	if err := h.withID("sbx-nonexistent", 0, func(state) error { return nil }); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("withID(nonexistent) = %v, want os.ErrNotExist", err)
	}
	if err := h.reserveSlot(state{ID: "sbx-alpha", Index: 3}); err == nil || !strings.Contains(err.Error(), "id already owns a slot") {
		t.Fatalf("duplicate ID across slots got err=%v, want id already owns a slot", err)
	}
	if err := h.reserveSlot(state{ID: "sbx-gamma", Index: 1}); err == nil || !strings.Contains(err.Error(), "slot already reserved") {
		t.Fatalf("duplicate slot got err=%v, want slot already reserved", err)
	}

	h.idxMu.Lock()
	inotifyActive := h.idxInit && h.idxInotifyOpen
	h.idxMu.Unlock()
	if !inotifyActive {
		t.Fatal("expected inotify-backed slotIndex to be initialized and open")
	}

	writeExternal := func(slot int, id string, viaRename bool) {
		t.Helper()
		raw, err := json.Marshal(state{ID: id, Index: slot})
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(slotsDir, stateName(slot))
		if viaRename {
			tmp := target + ".exttmp"
			if err := os.WriteFile(tmp, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(tmp, target); err != nil {
				t.Fatal(err)
			}
			return
		}
		if err := os.WriteFile(target, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}

	assertLookupAndWithID := func(id string, wantFound bool, wantSlot int) {
		t.Helper()
		slot, found, err := h.lookupSlotByID(id)
		if err != nil {
			t.Fatalf("lookupSlotByID(%q) error: %v", id, err)
		}
		if found != wantFound || (wantFound && slot != wantSlot) {
			t.Fatalf("lookupSlotByID(%q) = (slot=%d, found=%v), want (slot=%d, found=%v)", id, slot, found, wantSlot, wantFound)
		}
		var seen int
		err = h.withID(id, 0, func(s state) error {
			seen = s.Index
			return nil
		})
		if wantFound {
			if err != nil || seen != wantSlot {
				t.Fatalf("withID(%q) = (slot=%d, err=%v), want (slot=%d, nil)", id, seen, err, wantSlot)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("withID(%q) = %v, want os.ErrNotExist", id, err)
		}
	}

	// Execute all external create, modify, and unlink mutations back-to-back with
	// ZERO sleeps so they fall within the same coarse filesystem mtime tick.
	// 1. External create via direct os.WriteFile.
	writeExternal(10, "ext-write-created", false)
	assertLookupAndWithID("ext-write-created", true, 10)

	// 2. External create via os.Rename.
	writeExternal(11, "ext-rename-created", true)
	assertLookupAndWithID("ext-rename-created", true, 11)

	// 3. External update of existing <n>.json to a new ID (both WriteFile and Rename).
	writeExternal(10, "ext-write-updated", false)
	assertLookupAndWithID("ext-write-created", false, 0)
	assertLookupAndWithID("ext-write-updated", true, 10)

	writeExternal(11, "ext-rename-updated", true)
	assertLookupAndWithID("ext-rename-created", false, 0)
	assertLookupAndWithID("ext-rename-updated", true, 11)

	// 4. External unlink bypassing h.unlinkSlotState.
	if err := os.Remove(filepath.Join(slotsDir, stateName(10))); err != nil {
		t.Fatal(err)
	}
	assertLookupAndWithID("ext-write-updated", false, 0)

	if err := os.Remove(filepath.Join(slotsDir, stateName(11))); err != nil {
		t.Fatal(err)
	}
	assertLookupAndWithID("ext-rename-updated", false, 0)

	// 5. Corrupt slot file must propagate errors persistently until cleaned up.
	corruptPath := filepath.Join(slotsDir, stateName(12))
	if err := os.WriteFile(corruptPath, []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.lookupSlotByID("sbx-alpha"); err == nil {
		t.Fatal("expected lookup error on corrupt slot file (1st call)")
	}
	if _, _, err := h.lookupSlotByID("sbx-alpha"); err == nil {
		t.Fatal("expected lookup error on corrupt slot file (2nd call; must not mask)")
	}
	if err := os.Remove(corruptPath); err != nil {
		t.Fatal(err)
	}

	// Recover cleanly, then inject a non-numeric bad.json while idxInit == true
	// (forcing full rescan error path): two consecutive calls MUST both fail
	// without masking the error behind stale idxInit=true maps.
	assertLookupAndWithID("sbx-alpha", true, 1)
	badNamePath := filepath.Join(slotsDir, "bad.json")
	if err := os.WriteFile(badNamePath, []byte(`{"id":"x","slot":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.lookupSlotByID("sbx-alpha"); err == nil {
		t.Fatal("expected lookup error on non-numeric bad.json (1st call)")
	}
	if _, _, err := h.lookupSlotByID("sbx-alpha"); err == nil {
		t.Fatal("expected lookup error on non-numeric bad.json (2nd call; rescan failure masked error)")
	}
	if err := os.Remove(badNamePath); err != nil {
		t.Fatal(err)
	}

	// Original slots must remain intact after recovery.
	assertLookupAndWithID("sbx-alpha", true, 1)
	assertLookupAndWithID("sbx-beta", true, 2)
}

func TestPidfdReaper(t *testing.T) {
	reaper, err := newPidfdReaper()
	if err != nil {
		t.Fatalf("newPidfdReaper: %v", err)
	}
	t.Cleanup(reaper.Close)

	truePath, err := exec.LookPath("true")
	if err != nil {
		t.Fatalf("lookpath true: %v", err)
	}
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Fatalf("lookpath sh: %v", err)
	}

	const count = 10
	pids := make([]int, 0, count)
	for i := range count {
		var cmd *exec.Cmd
		if i%2 == 0 {
			cmd = exec.Command(truePath)
		} else {
			cmd = exec.Command(shPath, "-c", "sleep 0.02")
		}
		if err := cmd.Start(); err != nil {
			t.Fatalf("start child %d: %v", i, err)
		}
		pid := cmd.Process.Pid
		reaper.Watch(pid)
		if err := cmd.Process.Release(); err != nil {
			t.Fatalf("release child %d: %v", i, err)
		}
		pids = append(pids, pid)
	}

	// Every watched short-lived child MUST be reaped (no zombies left behind).
	deadline := time.Now().Add(2 * time.Second)
	for _, pid := range pids {
		for {
			err := unix.Kill(pid, 0)
			if errors.Is(err, unix.ESRCH) {
				break
			}
			if time.Now().After(deadline) {
				stat, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
				t.Fatalf("child pid %d was not reaped within 2s (kill err=%v, stat=%q)", pid, err, string(stat))
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	// Start a still-running child, watch it, then Close() the reaper.
	// Close() MUST return cleanly WITHOUT signaling or killing the live child.
	liveCmd := exec.Command(shPath, "-c", "sleep 30")
	if err := liveCmd.Start(); err != nil {
		t.Fatalf("start live child: %v", err)
	}
	livePID := liveCmd.Process.Pid
	t.Cleanup(func() {
		_ = unix.Kill(livePID, unix.SIGKILL)
		for {
			var ws unix.WaitStatus
			_, werr := unix.Wait4(livePID, &ws, 0, nil)
			if !errors.Is(werr, unix.EINTR) {
				break
			}
		}
	})
	reaper.Watch(livePID)
	if err := liveCmd.Process.Release(); err != nil {
		t.Fatalf("release live child: %v", err)
	}

	closedCh := make(chan struct{})
	go func() {
		reaper.Close()
		close(closedCh)
	}()
	select {
	case <-closedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("reaper.Close() hung with a live watched child")
	}

	// Confirm the live child is still alive and NOT a zombie.
	if err := unix.Kill(livePID, 0); err != nil {
		t.Fatalf("reaper.Close() killed live child %d: %v", livePID, err)
	}
	statBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", livePID))
	if err != nil {
		t.Fatalf("read /proc/%d/stat after Close: %v", livePID, err)
	}
	if end := strings.LastIndexByte(string(statBytes), ')'); end >= 0 {
		fields := strings.Fields(string(statBytes[end+1:]))
		if len(fields) > 0 && fields[0] == "Z" {
			t.Fatalf("live child %d became zombie after reaper.Close()", livePID)
		}
	}

	// Idempotent second Close() and Watch() after Close() must not panic or race.
	reaper.Close()
	reaper.Watch(livePID)
}

func TestPartitionNamespaceRulesetKernelParity(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not installed")
	}
	if os.Getenv("VMM_HELPER_TEST_RULESET_PARITY_USERNS") != "1" {
		requireUnprivilegedUserNS(t)
		cmd := exec.Command("unshare", "-Urn", os.Args[0], "-test.run=^TestPartitionNamespaceRulesetKernelParity$")
		cmd.Env = append(os.Environ(), "VMM_HELPER_TEST_RULESET_PARITY_USERNS=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("userns ruleset parity test failed: %v\n%s", err, out)
		}
		return
	}

	inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	host, peer, err := addresses(1)
	if err != nil {
		t.Fatal(err)
	}

	assertParity := func(label string, cfg firecracker.JailConfig, req firecracker.NetworkRequest) {
		t.Helper()
		netPlan, err := prepareNetwork(cfg, 1, req, inventory)
		if err != nil {
			t.Fatalf("%s prepareNetwork: %v", label, err)
		}
		compiled, err := compileNetwork(cfg, 1, netPlan, inventory, []uint16{8080})
		if err != nil {
			t.Fatalf("%s compileNetwork: %v", label, err)
		}
		nat, err := buildNamespaceNATIR(compiled, host, peer, []uint16{8080}, netPlan.HostStoragePorts, nil, netPlan.Policy)
		if err != nil {
			t.Fatalf("%s buildNamespaceNATIR: %v", label, err)
		}
		if err := nft("flush ruleset\n" + namespacePlanScript(compiled, nat)); err != nil {
			t.Fatalf("%s install real namespace nft ruleset: %v", label, err)
		}

		slotState := state{ID: "sbx-parity", Index: 1, Policy: &netPlan.Policy}
		now := time.Now

		// Legacy 3x `nft -j list table ...` digest.
		egressLegacyRaw, err := observeRawNFT("table", "inet", "cellglen_egress")
		if err != nil {
			t.Fatalf("%s legacy observe inet cellglen_egress: %v", label, err)
		}
		egressLegacyCanon, err := canonicalEgressTableNFT(egressLegacyRaw, slotState, nil, now)
		if err != nil {
			t.Fatalf("%s legacy canonicalEgressTableNFT: %v", label, err)
		}
		arpLegacyCanon, err := observeNFT("table", "arp", "cellglen_egress")
		if err != nil {
			t.Fatalf("%s legacy observe arp cellglen_egress: %v", label, err)
		}
		vmmLegacyCanon, err := observeNFT("table", "inet", "cellglen_vmm")
		if err != nil {
			t.Fatalf("%s legacy observe inet cellglen_vmm: %v", label, err)
		}
		legacySum := sha256.New()
		for _, part := range [][]byte{egressLegacyCanon, arpLegacyCanon, vmmLegacyCanon} {
			legacySum.Write(part)
			legacySum.Write([]byte{0})
		}
		legacyDigest := hex.EncodeToString(legacySum.Sum(nil))

		// New single `nft -j list ruleset` + partitionNamespaceRuleset digest.
		rulesetRaw, err := observeRawRuleset()
		if err != nil {
			t.Fatalf("%s observe ruleset: %v", label, err)
		}
		egressPart, arpPart, vmmPart, err := partitionNamespaceRuleset(rulesetRaw)
		if err != nil {
			t.Fatalf("%s partitionNamespaceRuleset: %v", label, err)
		}
		egressNewCanon, err := canonicalEgressTableNFT(egressPart, slotState, nil, now)
		if err != nil {
			t.Fatalf("%s new canonicalEgressTableNFT: %v", label, err)
		}
		arpNewCanon, err := canonicalNFT(arpPart)
		if err != nil {
			t.Fatalf("%s new canonicalNFT(arp): %v", label, err)
		}
		vmmNewCanon, err := canonicalNFT(vmmPart)
		if err != nil {
			t.Fatalf("%s new canonicalNFT(vmm): %v", label, err)
		}
		newSum := sha256.New()
		for _, part := range [][]byte{egressNewCanon, arpNewCanon, vmmNewCanon} {
			newSum.Write(part)
			newSum.Write([]byte{0})
		}
		newDigest := hex.EncodeToString(newSum.Sum(nil))

		if !bytes.Equal(egressNewCanon, egressLegacyCanon) {
			t.Fatalf("%s inet cellglen_egress canonical bytes diverged", label)
		}
		if !bytes.Equal(arpNewCanon, arpLegacyCanon) {
			t.Fatalf("%s arp cellglen_egress canonical bytes diverged", label)
		}
		if !bytes.Equal(vmmNewCanon, vmmLegacyCanon) {
			t.Fatalf("%s inet cellglen_vmm canonical bytes diverged", label)
		}
		if newDigest != legacyDigest {
			t.Fatalf("%s SHA-256 digest mismatch: single-ruleset=%s legacy-3x=%s", label, newDigest, legacyDigest)
		}
	}

	// 1. Numeric-only egress policy parity.
	numCfg := networkConfig()
	numCfg.Egress.Mode = egress.Allow
	numCfg.Egress.Infrastructure = []egress.Rule{
		endpointRule("172.30.0.1", 8443),
		endpointRule("127.0.0.1", 8443),
	}
	assertParity("numeric", numCfg, firecracker.NetworkRequest{
		Request: egress.Request{Internet: new(true)},
		Storage: []firecracker.StorageEndpoint{{Address: "host", Port: 8443}},
	})

	// 2. Domain-bearing egress policy parity (dynamic timeout sets + counters + NAT).
	domCfg := networkConfig()
	domCfg.Egress.Mode = egress.Allowlist
	domCfg.Egress.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	domCfg.Egress.Domains = []egress.DomainRule{
		{
			Domain:   "*.example.com",
			Protocol: egress.TCP,
			Ports:    []egress.PortRange{{443, 443}},
		},
	}
	domCfg.Egress.Infrastructure = []egress.Rule{
		endpointRule("172.30.0.1", 8443),
		endpointRule("127.0.0.1", 8443),
	}
	assertParity("domain", domCfg, firecracker.NetworkRequest{
		Request: egress.Request{
			Internet:     new(true),
			AllowDomains: []string{"api.example.com"},
		},
		Storage: []firecracker.StorageEndpoint{{Address: "host", Port: 8443}},
	})

	// 3. Inject a rogue 4th table and assert partitionNamespaceRuleset rejects it.
	if err := nft("add table ip rogue\n"); err != nil {
		t.Fatalf("inject rogue table: %v", err)
	}
	rogueRaw, err := observeRawRuleset()
	if err != nil {
		t.Fatalf("observe ruleset with rogue table: %v", err)
	}
	if _, _, _, err := partitionNamespaceRuleset(rogueRaw); err == nil || err.Error() != "installed network policy mismatch" {
		t.Fatalf("rogue 4th table got err=%v, want \"installed network policy mismatch\"", err)
	}

	// 4. Clean up rogue table and verify missing managed table is rejected.
	if err := nft("delete table ip rogue\ndelete table arp cellglen_egress\n"); err != nil {
		t.Fatalf("delete rogue and arp tables: %v", err)
	}
	incompleteRaw, err := observeRawRuleset()
	if err != nil {
		t.Fatalf("observe incomplete ruleset: %v", err)
	}
	if _, _, _, err := partitionNamespaceRuleset(incompleteRaw); err == nil || err.Error() != "nft projection inspection unavailable" {
		t.Fatalf("missing managed table got err=%v, want \"nft projection inspection unavailable\"", err)
	}

	// 5. Verify aggregate ruleset budget accepts up to 6 MiB and rejects > 6 MiB.
	if _, _, _, err := partitionNamespaceRuleset(make([]byte, maxNFTRulesetBytes+1)); err == nil || err.Error() != "nft observation exceeds bounds" {
		t.Fatalf("oversized ruleset got err=%v, want nft observation exceeds bounds", err)
	}
}

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func TestDaemonSocketFlockSurvivesUntilProcessExit(t *testing.T) {
	const childEnv = "CELLGLEN_TEST_DAEMON_LOCK_SOCKET"
	if socketPath := os.Getenv(childEnv); socketPath != "" {
		lock, err := lockDaemonSocket(socketPath, false)
		uffdMust(t, err)
		defer lock.Close()
		ln, _, _, err := bindDaemonSocket(socketPath, os.Getegid(), false)
		uffdMust(t, err)
		defer ln.Close()
		_, err = os.Stdout.Write([]byte{'R'})
		uffdMust(t, err)
		_, err = io.Copy(io.Discard, os.Stdin)
		uffdMust(t, err)
		return
	}

	socketPath := filepath.Join(shortSocketDir(t), "locked.sock")
	cmd := exec.Command(os.Args[0], "-test.run=^TestDaemonSocketFlockSurvivesUntilProcessExit$")
	cmd.Env = append(os.Environ(), childEnv+"="+socketPath)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	uffdMust(t, err)
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	uffdMust(t, err)
	uffdMust(t, cmd.Start())
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	ready := make(chan error, 1)
	go func() {
		var b [1]byte
		_, err := io.ReadFull(stdout, b[:])
		if err == nil && b[0] != 'R' {
			err = errors.New("unexpected lock-holder startup output")
		}
		ready <- err
	}()
	select {
	case err := <-ready:
		uffdMust(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("lock holder did not bind its socket")
	}
	if second, err := lockDaemonSocket(socketPath, false); !errors.Is(err, unix.EWOULDBLOCK) {
		if second != nil {
			second.Close()
		}
		t.Fatalf("second daemon did not reject the predecessor's lock: %v", err)
	}
	// Also protect a live listener encountered without a lock, as on rollout
	// from the version that did not yet hold one.
	if second, _, _, err := bindDaemonSocket(socketPath, os.Getegid(), false); err == nil {
		second.Close()
		t.Fatal("second daemon overwrote a live listener")
	}
	conn, err := net.Dial("unix", socketPath)
	uffdMust(t, err)
	conn.Close()

	uffdMust(t, cmd.Process.Kill())
	var exit *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != unix.SIGKILL {
		t.Fatalf("predecessor did not receive SIGKILL: %v", err)
	}
	if st, err := os.Lstat(socketPath); err != nil || st.Mode()&os.ModeSocket == 0 {
		t.Fatalf("expected crash to leave a stale socket: %v", err)
	}
	lock, err := lockDaemonSocket(socketPath, false)
	uffdMust(t, err)
	defer lock.Close()
	ln, dev, ino, err := bindDaemonSocket(socketPath, os.Getegid(), false)
	uffdMust(t, err)
	defer unlinkOwnedSocket(socketPath, dev, ino)
	defer ln.Close()
}

func TestDaemonSocketLockRejectsSymlink(t *testing.T) {
	path := filepath.Join(shortSocketDir(t), "daemon.sock")
	foreign := filepath.Join(t.TempDir(), "foreign")
	uffdMust(t, os.WriteFile(foreign, []byte("unrelated"), 0600))
	uffdMust(t, os.Symlink(foreign, path+".lock"))
	if lock, err := lockDaemonSocket(path, false); err == nil {
		lock.Close()
		t.Fatal("followed daemon lock symlink")
	}
	b, err := os.ReadFile(foreign)
	uffdMust(t, err)
	if string(b) != "unrelated" {
		t.Fatalf("lock acquisition touched an unrelated file: %q", b)
	}
}

func TestDaemonReadOverflowReturnsSpawnRejection(t *testing.T) {
	srv := newDaemonPingFixture(t, unix.Ucred{})
	fillDaemonPermits(srv.readSem)
	sock := startTestDaemonServer(t, srv)

	// Larger than the socket send buffer: replying and closing immediately
	// after the header would interrupt the third client write.
	input := bytes.Repeat([]byte{'x'}, firecracker.NetworkInputLimit)
	for _, verb := range []string{"spawn", "net-claim", "claim-resume", "list"} {
		conn := dialDaemonAdmissionTest(t, sock)
		writeDaemonAdmissionTest(t, conn, verb, nil, input)
		var output string
		if verb == "spawn" {
			output = firecracker.SpawnRejectionProof
		}
		readDaemonAdmissionTest(t, conn, errDaemonBusy.Error(), output)
	}

	oldUID := daemonTestServerUID
	daemonTestServerUID = uint32(os.Geteuid())
	t.Cleanup(func() { daemonTestServerUID = oldUID })
	t.Setenv(firecracker.HelperDaemonSocketEnv, sock)
	dir := t.TempDir()
	const id = "vm"
	disk := filepath.Join(dir, "vms", id, "rootfs.ext4")
	uffdMust(t, os.MkdirAll(filepath.Dir(disk), 0700))
	uffdMust(t, os.WriteFile(disk, nil, 0600))
	driver := &firecracker.Driver{Root: dir, Helper: filepath.Join(dir, "vmm-helper")}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	run, err := driver.Boot(ctx, id, firecracker.Machine{VCPUs: 1, MemoryMiB: 64}, disk,
		firecracker.Network{Namespace: "cgvm-7"}, firecracker.Placement{}, "")
	var rejection *firecracker.HelperDaemonError
	if !errors.As(err, &rejection) || rejection.Verb != "spawn" || rejection.Message != errDaemonBusy.Error() ||
		firecracker.SpawnACKLost(err) || run != (firecracker.RunIdentity{}) {
		t.Fatalf("overflow spawn: identity=%+v err=%v", run, err)
	}
}

func TestDaemonRejectOverflowLeavesRootPingIndependent(t *testing.T) {
	srv := newDaemonPingFixture(t, unix.Ucred{})
	var root atomic.Bool
	srv.peerCred = func(*net.UnixConn) (unix.Ucred, error) {
		if root.Load() {
			return unix.Ucred{Uid: 0, Gid: 10001}, nil
		}
		return unix.Ucred{Uid: 10001, Gid: 10001}, nil
	}
	fillDaemonPermits(srv.readSem)
	fillDaemonPermits(srv.rejectSem)
	sock := startTestDaemonListener(t, srv)
	expectDaemonClosed(t, dialDaemonAdmissionTest(t, sock))
	root.Store(true)
	expectDaemonPing(t, sock, "")
}

func TestDaemonShutdownWaitsForRejectWorker(t *testing.T) {
	srv := newDaemonPingFixture(t, unix.Ucred{Uid: 10001, Gid: 10001})
	fillDaemonPermits(srv.readSem)
	ln, dev, ino, err := bindDaemonSocket(srv.socketPath, os.Getegid(), false)
	uffdMust(t, err)
	defer unlinkOwnedSocket(srv.socketPath, dev, ino)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- srv.serve(ctx, ln) }()
	conn := dialDaemonAdmissionTest(t, srv.socketPath)
	_, err = conn.Write([]byte{0, 0}) // An incomplete frame cannot get a response.
	uffdMust(t, err)
	awaitDaemonPermits(t, srv.rejectSem, 1)
	cancel()
	select {
	case err := <-stopped:
		uffdMust(t, err)
	case <-time.After(time.Second):
		t.Fatal("shutdown did not join the rejection worker after its short deadline")
	}
	if len(srv.rejectSem) != 0 {
		t.Fatal("daemon stopped before its rejection worker finished")
	}
	expectDaemonClosed(t, conn)
}

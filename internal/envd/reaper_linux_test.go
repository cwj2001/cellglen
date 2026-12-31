// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

func TestPID1ReaperRetriesTransientScanFailure(t *testing.T) {
	procRoot := filepath.Join(t.TempDir(), "proc")
	synctest.Test(t, func(t *testing.T) {
		s := &Server{procs: newProcessManager(nil), reapStop: make(chan struct{})}
		defer close(s.reapStop)
		var scans atomic.Int32
		go s.reapLoop(nil, func() bool {
			scans.Add(1)
			return s.procs.reapOrphanedZombies(procRoot)
		})
		wantScans := func(want int32) {
			t.Helper()
			synctest.Wait()
			if got := scans.Load(); got != want {
				t.Fatalf("got %d reaper runs, want %d", got, want)
			}
		}

		// Missing procfs exhausts all immediate passes. No child exit wakes us.
		wantScans(1)
		time.Sleep(199 * time.Millisecond)
		wantScans(1)
		time.Sleep(time.Millisecond)
		wantScans(2)
		requireOK(t, os.Mkdir(procRoot, 0o755))
		time.Sleep(200 * time.Millisecond)
		wantScans(3)
		time.Sleep(time.Second)
		wantScans(3)

		// A clean wake before the deadline must cancel the outstanding retry.
		requireOK(t, os.Remove(procRoot))
		s.procs.reapWake <- struct{}{}
		wantScans(4)
		requireOK(t, os.Mkdir(procRoot, 0o755))
		s.procs.reapWake <- struct{}{}
		wantScans(5)
		time.Sleep(time.Second)
		wantScans(5)

		// Shut down with a retry armed, without waiting for another wake.
		requireOK(t, os.Remove(procRoot))
		s.procs.reapWake <- struct{}{}
		wantScans(6)
	})
}

func TestPID1Subreaper(t *testing.T) {
	// Isolate both the process-wide subreaper setting and SIGCHLD delivery.
	const role = "CELLGLEN_TEST_REAPER"
	const burst = 8
	var pids [2 * burst]int
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	helper := func(mode string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPID1Subreaper$")
		cmd.Env = append(os.Environ(), role+"="+mode)
		return cmd
	}
	switch os.Getenv(role) {
	case "parent":
		// Leave half as zombies and half blocked on a pipe until after adoption.
		null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
		requireOK(t, err)
		defer null.Close()
		for i := range pids {
			in := null
			if i >= burst {
				in = os.Stdin
			}
			p, err := os.StartProcess("/bin/cat", []string{"cat"}, &os.ProcAttr{Files: []*os.File{in, null, null}})
			requireOK(t, err)
			if i < burst {
				requireOK(t, unix.Waitid(unix.P_PID, p.Pid, &unix.Siginfo{}, unix.WEXITED|unix.WNOWAIT, nil))
			}
			fmt.Println(p.Pid)
			requireOK(t, p.Release())
		}
		return
	case "subreaper":
		requireOK(t, unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0))
	default:
		if out, err := helper("subreaper").CombinedOutput(); err != nil {
			t.Fatalf("subreaper: %v\n%s", err, out)
		}
		return
	}

	r, w, err := os.Pipe()
	requireOK(t, err)
	defer w.Close()
	parent := helper("parent")
	parent.Stdin = r
	out, err := parent.Output()
	r.Close()
	requireOK(t, err)
	input := bytes.NewReader(out)
	const observe = unix.WEXITED | unix.WNOWAIT | unix.WNOHANG
	for i := range pids {
		_, err := fmt.Fscan(input, &pids[i])
		requireOK(t, err)
		var info unix.Siginfo
		requireOK(t, unix.Waitid(unix.P_PID, pids[i], &info, observe, nil))
		if (info.Signo == int32(unix.SIGCHLD)) != (i < burst) {
			t.Fatalf("unexpected exit state at adoption: child %d", i)
		}
	}
	waitReaped := func(pids []int) {
		t.Helper()
		for _, pid := range pids {
			for {
				err := unix.Waitid(unix.P_PID, pid, &unix.Siginfo{}, observe, nil)
				if err == unix.ECHILD {
					break
				}
				if err != nil || ctx.Err() != nil {
					t.Fatalf("child %d not reaped: %v, %v", pid, err, ctx.Err())
				}
				time.Sleep(time.Millisecond)
			}
		}
	}

	s, _, username := newTestServer(t)
	pm := s.procs
	// Model PID reuse while the old managed process's pipes are draining.
	draining := &managedProcess{pid: uint32(pids[0])}
	pm.byPID[draining.pid] = draining
	done := make(chan struct{})
	go func() { defer close(done); s.pid1ReapLoop() }()
	defer func() { s.reapOnce.Do(func() { close(s.reapStop) }); <-done }()
	waitReaped(pids[1:burst]) // Initial scan; these exited before registration.

	user, err := s.users.lookupUser(username)
	requireOK(t, err)
	result, err := s.ExecuteWithLimits(ctx, user, &ProcessConfig{Cmd: "/bin/sh", Args: []string{"-c", "exit 37"}}, OutputLimits{})
	requireOK(t, err)
	if result.ExitCode != 37 {
		t.Fatalf("managed child's exit status lost: %+v", result)
	}

	// Coalesce the second burst while the reaper is excluded from /proc.
	func() {
		pm.spawnMu.Lock()
		defer pm.spawnMu.Unlock()
		requireOK(t, w.Close())
		for _, pid := range pids[burst:] {
			requireOK(t, unix.Waitid(unix.P_PID, pid, &unix.Siginfo{}, unix.WEXITED|unix.WNOWAIT, nil))
		}
	}()
	waitReaped(pids[burst:])
	requireOK(t, unix.Waitid(unix.P_PID, pids[0], &unix.Siginfo{}, observe, nil))
	pm.remove(draining) // No later child exit to trigger another SIGCHLD.
	waitReaped(pids[:1])
}

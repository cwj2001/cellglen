package main

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func TestAPISocketReadiness(t *testing.T) {
	for _, tc := range []string{"already-bound", "late-run", "late-bind", "wrong-type", "symlink", "timeout", "exit", "reused-pid"} {
		t.Run(tc, func(t *testing.T) {
			root, err := os.Open(t.TempDir())
			uffdMust(t, err)
			defer root.Close()
			dir := filepath.Join(root.Name(), "run")
			path := filepath.Join(dir, "api.sock")
			if tc != "late-run" {
				uffdMust(t, os.Mkdir(dir, 0700))
			}
			bind := func() {
				ln, err := net.Listen("unix", path)
				uffdMust(t, err)
				t.Cleanup(func() { ln.Close() })
			}
			pid := os.Getpid()
			var child *exec.Cmd
			timeout := 2 * time.Second
			switch tc {
			case "already-bound":
				bind()
			case "wrong-type":
				uffdMust(t, os.WriteFile(path, nil, 0600))
			case "symlink":
				uffdMust(t, os.Symlink(root.Name(), path))
			case "timeout":
				timeout = 15 * time.Millisecond
			case "exit":
				child = exec.CommandContext(t.Context(), "sleep", "10")
				uffdMust(t, child.Start())
				defer child.Wait()
				defer child.Process.Kill()
				pid = child.Process.Pid
			}
			run, alive, err := firecracker.ProcessIdentity(pid)
			if err != nil || !alive {
				t.Fatalf("identity unavailable: %v", err)
			}
			if tc == "reused-pid" {
				run.StartTicks++
			}
			type result struct {
				sock *os.File
				err  error
			}
			done := make(chan result, 1)
			go func() {
				sock, err := waitAPISocket(root, run, time.Now().Add(timeout))
				done <- result{sock, err}
			}()
			switch tc {
			case "late-run", "late-bind", "exit":
				select {
				case res := <-done:
					t.Fatalf("premature result: %+v", res)
				case <-time.After(10 * time.Millisecond):
				}
				if tc == "exit" {
					uffdMust(t, child.Process.Kill())
				} else {
					if tc == "late-run" {
						uffdMust(t, os.Mkdir(dir, 0700))
					}
					bind()
				}
			}
			res := <-done
			if res.sock != nil {
				defer res.sock.Close()
			}
			switch tc {
			case "timeout":
				if !errors.Is(res.err, errAPISocketTimeout) {
					t.Fatal(res.err)
				}
			case "exit", "reused-pid":
				if !errors.Is(res.err, errAPISocketExit) {
					t.Fatal(res.err)
				}
			case "wrong-type", "symlink":
				if res.err == nil || res.sock != nil || errors.Is(res.err, errAPISocketTimeout) {
					t.Fatalf("invalid socket accepted or ignored: %+v", res)
				}
			default:
				uffdMust(t, res.err)
				assertPinnedAPISocket(t, path, res.sock)
			}
		})
	}
}

func TestAPISocketInotifyFallback(t *testing.T) {
	for _, op := range []string{"init", "root-watch", "run-watch"} {
		for _, tc := range []struct {
			name     string
			injected error
			want     error
		}{
			{"emfile/bind", unix.EMFILE, nil},
			{"emfile/exit", unix.EMFILE, errAPISocketExit},
			{"enospc/bind", unix.ENOSPC, nil},
			{"enospc/exit", unix.ENOSPC, errAPISocketExit},
			{"enospc/timeout", unix.ENOSPC, errAPISocketTimeout},
			{"eacces", unix.EACCES, unix.EACCES},
		} {
			t.Run(op+"/"+tc.name, func(t *testing.T) {
				root, err := os.Open(shortSocketDir(t))
				uffdMust(t, err)
				defer root.Close()
				dir := filepath.Join(root.Name(), "run")
				path := filepath.Join(dir, "api.sock")
				uffdMust(t, os.Mkdir(dir, 0700))

				pid := os.Getpid()
				var child *exec.Cmd
				if tc.want == errAPISocketExit {
					child = exec.CommandContext(t.Context(), "sleep", "10")
					uffdMust(t, child.Start())
					defer child.Wait()
					defer child.Process.Kill()
					pid = child.Process.Pid
				}
				run, alive, err := firecracker.ProcessIdentity(pid)
				if err != nil || !alive {
					t.Fatalf("identity unavailable: %v", err)
				}

				failed := make(chan struct{})
				fail := func() (int, error) {
					close(failed)
					return -1, tc.injected
				}
				init, addWatch := unix.InotifyInit1, unix.InotifyAddWatch
				if op == "init" {
					init = func(int) (int, error) { return fail() }
				} else {
					rootPath := fdPath(int(root.Fd()))
					addWatch = func(fd int, path string, mask uint32) (int, error) {
						if path == rootPath && op == "root-watch" || path != rootPath && op == "run-watch" {
							return fail()
						}
						return unix.InotifyAddWatch(fd, path, mask)
					}
				}

				timeout := 2 * time.Second
				if tc.want == errAPISocketTimeout {
					timeout = 50 * time.Millisecond
				}
				var sock *os.File
				var waitErr error
				done := make(chan struct{})
				go func() {
					defer close(done)
					sock, waitErr = waitAPISocketWithInotify(root, run, time.Now().Add(timeout), init, addWatch)
				}()
				defer func() {
					<-done
					if sock != nil {
						sock.Close()
					}
				}()

				if tc.want == nil || tc.want == errAPISocketExit {
					select {
					case <-failed:
					case <-done:
						t.Fatalf("wait returned before the inotify failure: %v", waitErr)
					}
					if child != nil {
						uffdMust(t, child.Process.Kill())
					} else {
						// Leave the socket absent across multiple polling intervals.
						time.Sleep(10 * time.Millisecond)
						ln, err := net.Listen("unix", path)
						uffdMust(t, err)
						defer ln.Close()
					}
				}
				<-done
				select {
				case <-failed:
				default:
					t.Fatal("wait bypassed the injected inotify failure")
				}
				if !errors.Is(waitErr, tc.want) || (sock != nil) != (tc.want == nil) {
					t.Fatalf("wait returned socket=%v, err=%v; want err=%v", sock != nil, waitErr, tc.want)
				}
				if sock != nil {
					assertPinnedAPISocket(t, path, sock)
				}
			})
		}
	}
}

func assertPinnedAPISocket(t *testing.T, path string, sock *os.File) {
	t.Helper()
	st, err := os.Stat(path)
	uffdMust(t, err)
	uffdMust(t, os.Remove(path))
	uffdMust(t, os.WriteFile(path, nil, 0600))
	pinned, err := sock.Stat()
	if err != nil || !os.SameFile(st, pinned) || pinned.Mode()&os.ModeSocket == 0 {
		t.Fatalf("lost original socket: %v", err)
	}
}

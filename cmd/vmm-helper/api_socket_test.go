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
				st, err := os.Stat(path)
				uffdMust(t, err)
				uffdMust(t, os.Remove(path))
				uffdMust(t, os.WriteFile(path, nil, 0600))
				pinned, err := res.sock.Stat()
				if err != nil || !os.SameFile(st, pinned) || pinned.Mode()&os.ModeSocket == 0 {
					t.Fatalf("lost original socket: %v", err)
				}
			}
		})
	}
}

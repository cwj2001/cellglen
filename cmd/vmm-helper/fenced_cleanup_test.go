package main

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestHelperDeadSlotCleanupRequiresExactDeadBirth(t *testing.T) {
	for _, airGapped := range []bool{false, true} {
		verb, wrongVerb := "net-down", "clean"
		if airGapped {
			verb, wrongVerb = wrongVerb, verb
		}
		t.Run(verb, func(t *testing.T) {
			h, _ := slotNetworkFixture(t)
			const id = "vm"
			dir := t.TempDir()
			var err error
			h.vms, err = os.Open(dir)
			uffdMust(t, err)
			jail := filepath.Join(dir, id)
			uffdMust(t, os.Mkdir(jail, 0700))

			cmd := exec.Command("/bin/sleep", "30")
			uffdMust(t, cmd.Start())
			t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
			run, alive, err := firecracker.ProcessIdentity(cmd.Process.Pid)
			uffdMust(t, err)
			if !alive {
				t.Fatal("fixture VMM did not start")
			}
			s := state{ID: id, Index: 1, AirGapped: airGapped}
			if !airGapped {
				uffdMust(t, upSlot(h, id, slotPlan(t, h), io.Discard))
				s, err = h.load(1)
				uffdMust(t, err)
			}
			s.VMM, s.ExecutionStarted = run, true
			uffdMust(t, h.save(s))
			args := []string{"--id", id, "--slot", "1", "--pid", strconv.Itoa(run.PID), "--start-ticks", strconv.FormatUint(run.StartTicks, 10)}
			dispatch := func(verb string, args []string) error {
				return h.dispatchVerb(t.Context(), h.gid, verb, args, nil, io.Discard)
			}
			refuses := func(verb string, args []string) {
				t.Helper()
				if err := dispatch(verb, args); err == nil {
					t.Fatalf("%s accepted live or divergent custody: %v", verb, args)
				}
				_, err := h.recordFor(id, 1)
				uffdMust(t, err)
				_, err = os.Stat(jail)
				uffdMust(t, err)
			}
			refuses(verb, args)
			if alive, err := live(run); err != nil || !alive {
				t.Fatalf("dead-slot cleanup killed the VMM: alive=%t err=%v", alive, err)
			}
			uffdMust(t, cmd.Process.Kill())
			_ = cmd.Wait()
			refuses(wrongVerb, args)
			refuses(verb, args[:6]) // incomplete birth
			args[1] = "foreign"
			refuses(verb, args)
			args[1] = id
			args[7] = strconv.FormatUint(run.StartTicks+1, 10)
			refuses(verb, args)
			args[7] = strconv.FormatUint(run.StartTicks, 10)
			uffdMust(t, dispatch(verb, args))
			if _, err := h.recordFor(id, 1); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("dead-slot cleanup retained root custody: %v", err)
			}
			if _, err := os.Stat(jail); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("dead-slot cleanup retained the jail: %v", err)
			}
		})
	}
}

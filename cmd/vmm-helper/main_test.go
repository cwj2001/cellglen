package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "capture-copy" {
		if err := mainErr(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	// Root fixtures mount state trees. Keep every test mount out of the host
	// and existing service mount namespaces, including when an assertion fails.
	if os.Geteuid() == 0 {
		if os.Getenv("VMM_HELPER_TEST_MOUNT_NS") != "1" {
			cmd := exec.Command(os.Args[0], os.Args[1:]...)
			cmd.Env = append(os.Environ(), "VMM_HELPER_TEST_MOUNT_NS=1")
			cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			if err := cmd.Run(); err != nil {
				if exit, ok := err.(*exec.ExitError); ok {
					os.Exit(exit.ExitCode())
				}
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			os.Exit(0)
		}
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	os.Exit(m.Run())
}

func TestAddressesDistinctPointToPointPairs(t *testing.T) {
	for _, tt := range []struct {
		n          int
		host, peer string
	}{{1, "10.200.0.2", "10.200.0.3"}, {128, "10.200.1.0", "10.200.1.1"}, {32767, "10.200.255.254", "10.200.255.255"}} {
		host, peer, e := addresses(tt.n)
		if e != nil || host != tt.host || peer != tt.peer {
			t.Fatalf("%d: %s %s %v", tt.n, host, peer, e)
		}
	}
	for _, n := range []int{-1, 0, 32768} {
		if _, _, e := addresses(n); e == nil {
			t.Fatalf("accepted %d", n)
		}
	}
}

func TestRemoveNetworkArtifactRequiresConfirmedAbsence(t *testing.T) {
	removeErr := errors.New("delete failed")
	probeErr := errors.New("observation unavailable")
	type observation struct {
		present bool
		err     error
	}
	for _, tc := range []struct {
		name         string
		observations []observation
		removeErr    error
		wantRemove   bool
		wantErr      error
	}{
		{"already-absent", []observation{{}}, removeErr, false, nil},
		{"initial-probe-failed", []observation{{err: probeErr}}, nil, false, probeErr},
		{"deleted", []observation{{present: true}}, nil, true, nil},
		{"absent-after-failed-delete", []observation{{present: true}, {}}, removeErr, true, nil},
		{"present-after-failed-delete", []observation{{present: true}, {present: true}}, removeErr, true, removeErr},
		{"failed-probe-after-failed-delete", []observation{{present: true}, {err: probeErr}}, removeErr, true, probeErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probes, removed := 0, false
			err := removeNetworkArtifact(func() (bool, error) {
				if probes == len(tc.observations) {
					t.Fatal("unexpected extra absence probe")
				}
				observation := tc.observations[probes]
				probes++
				return observation.present, observation.err
			}, func() error {
				removed = true
				return tc.removeErr
			})
			if !errors.Is(err, tc.wantErr) || removed != tc.wantRemove || probes != len(tc.observations) {
				t.Fatalf("cleanup: err=%v removed=%v probes=%d", err, removed, probes)
			}
			if tc.name == "failed-probe-after-failed-delete" && !errors.Is(err, removeErr) {
				t.Fatal("lost original deletion error")
			}
		})
	}
}

func TestInterfaceProbeAcceptsOnlyDeviceAbsence(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		present bool
		absent  bool
	}{
		{"present", nil, true, false},
		{"no-device", unix.ENODEV, false, true},
		{"no-address", unix.ENXIO, false, true},
		{"wrapped-no-device", fmt.Errorf("query: %w", unix.ENODEV), false, true},
		{"interrupted", unix.EINTR, false, false},
		{"permission-denied", unix.EPERM, false, false},
		{"invalid-query", unix.EINVAL, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			present, err := interfaceProbeResult(tc.err)
			if present != tc.present || (err == nil) != (tc.present || tc.absent) || err != nil && !errors.Is(err, tc.err) {
				t.Fatalf("probe: present=%v err=%v", present, err)
			}
		})
	}
}

func TestInterfaceExistsUsesTargetedQuery(t *testing.T) {
	if present, err := interfaceExists("lo"); err != nil || !present {
		t.Fatalf("loopback query: present=%v err=%v", present, err)
	}
	if present, err := interfaceExists("cgprobe-absent"); err != nil || present {
		t.Fatalf("missing-device query: present=%v err=%v", present, err)
	}
	if present, err := interfaceExists("interface-name-exceeds-IFNAMSIZ"); err == nil || present {
		t.Fatalf("invalid query accepted as absence: present=%v err=%v", present, err)
	}
}

func TestNetworkSetupAndChildrenStayInPrivateNamespace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("network namespaces require root")
	}
	name := fmt.Sprintf("cgsetup-test-%d", os.Getpid())
	if out, err := exec.Command("ip", "netns", "add", name).CombinedOutput(); err != nil {
		t.Fatalf("create private namespace: %v: %s", err, out)
	}
	t.Cleanup(func() {
		if out, err := exec.Command("ip", "netns", "del", name).CombinedOutput(); err != nil {
			t.Errorf("remove private namespace: %v: %s", err, out)
		}
	})
	target, err := os.Stat("/run/netns/" + name)
	if err != nil {
		t.Fatal(err)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	threadNS := fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid())
	host, err := os.Stat(threadNS)
	if err != nil {
		t.Fatal(err)
	}
	refused := errors.New("setup refused")
	for _, result := range []error{nil, refused} {
		err := inNetworkNamespace(name, func() error {
			inside, err := os.Stat(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()))
			if err != nil || !os.SameFile(target, inside) {
				return fmt.Errorf("setup escaped private namespace: %w", err)
			}
			out, err := exec.Command("readlink", "/proc/self/ns/net").Output()
			if err != nil {
				return err
			}
			want := fmt.Sprintf("net:[%d]", target.Sys().(*syscall.Stat_t).Ino)
			if strings.TrimSpace(string(out)) != want {
				return errors.New("setup child escaped private namespace")
			}
			return result
		})
		if !errors.Is(err, result) {
			t.Fatalf("setup result: %v, want %v", err, result)
		}
		after, err := os.Stat(threadNS)
		if err != nil || !os.SameFile(host, after) {
			t.Fatalf("setup changed caller namespace: %v", err)
		}
	}
}

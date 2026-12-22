package firecracker

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func uffdRestoreFixture(t *testing.T) (*Driver, Snapshot, string, string) {
	t.Helper()
	d := &Driver{Root: shortSocketDir(t), Helper: "/test/helper"}
	path, err := d.UFFDSocketPath("vm")
	uffdMust(t, err)
	disk := filepath.Join(filepath.Dir(path), "rootfs.ext4")
	uffdMust(t, os.MkdirAll(filepath.Dir(disk), 0700))
	uffdMust(t, os.WriteFile(disk, nil, 0400))
	state := filepath.Join(d.Root, "snapshots/snap/snapshot.state")
	uffdMust(t, os.MkdirAll(filepath.Dir(state), 0700))
	uffdMust(t, os.WriteFile(state, []byte("state"), 0600))
	return d, Snapshot{State: state}, disk, path
}

func uffdListener(t *testing.T, path string) *net.UnixListener {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	uffdMust(t, err)
	ln.SetUnlinkOnClose(false)
	t.Cleanup(func() { ln.Close() })
	return ln
}

func TestDriverRestoreWithUFFDRejectsUnsafeInputs(t *testing.T) {
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	daemon, calls := startMockHelperDaemon(t, func(HelperRPCRequest, []byte) mockRPCResult {
		return mockRPCResult{resp: HelperRPCResponse{OK: false, Error: "unexpected dispatch"}}
	})
	t.Setenv(HelperDaemonSocketEnv, daemon)
	for _, tc := range []string{"empty", "foreign", "traversal", "unclean", "missing", "symlink", "vm-symlink", "vms-symlink", "home-symlink", "regular", "fifo", "hardlink", "foreign-owner", "writable-parent", "foreign-state", "foreign-mem", "no-state", "invalid-id"} {
		t.Run(tc, func(t *testing.T) {
			d, snap, disk, path := uffdRestoreFixture(t)
			id := "vm"
			if tc != "missing" && tc != "regular" && tc != "fifo" {
				uffdListener(t, path)
			}
			switch tc {
			case "empty":
				path = ""
			case "foreign":
				path = filepath.Join(d.Root, "vms/other/uffd.sock")
				uffdMust(t, os.Mkdir(filepath.Dir(path), 0700))
				uffdListener(t, path)
			case "traversal":
				path = filepath.Dir(path) + "/../vm/uffd.sock"
			case "unclean":
				path = filepath.Dir(path) + "/./uffd.sock"
			case "symlink", "vm-symlink", "vms-symlink", "home-symlink":
				link := map[string]string{"symlink": path, "vm-symlink": filepath.Dir(path), "vms-symlink": filepath.Join(d.Root, "vms"), "home-symlink": d.Root}[tc]
				uffdMust(t, os.Rename(link, link+"-real"))
				t.Cleanup(func() { os.RemoveAll(link + "-real") })
				uffdMust(t, os.Symlink(link+"-real", link))
			case "regular":
				uffdMust(t, os.WriteFile(path, nil, 0600))
			case "fifo":
				uffdMust(t, unix.Mkfifo(path, 0600))
			case "hardlink":
				uffdMust(t, os.Link(path, path+"-link"))
			case "foreign-owner":
				if os.Geteuid() != 0 {
					if err := checkUFFDSocket(filepath.Dir(path), os.Geteuid()+1); err == nil || !strings.Contains(err.Error(), "single-link socket") {
						t.Fatalf("wrong socket UID: %v", err)
					}
					return
				}
				uffdMust(t, os.Chown(path, 65534, -1))
			case "writable-parent":
				uffdMust(t, os.Chmod(filepath.Dir(path), 0770))
			case "foreign-state":
				snap.State = filepath.Join(d.Root, "elsewhere/snapshot.state")
			case "foreign-mem":
				snap.Mem = filepath.Join(d.Root, "snapshots/other/snapshot.mem")
			case "no-state":
				snap.State = ""
			case "invalid-id":
				id = "../vm"
			}
			if _, err := d.RestoreWithUFFD(t.Context(), id, snap, disk, Network{Namespace: "cgvm-1"}, Placement{}, path); err == nil {
				t.Fatal("unsafe UFFD restore accepted")
			}
			st, err := os.Stat(disk)
			uffdMust(t, err)
			if calls.Load() != 0 || st.Mode().Perm() != 0400 {
				t.Fatal("rejection came after disk mutation or helper dispatch")
			}
		})
	}
}

func TestDriverRestoreWithUFFDDaemon(t *testing.T) {
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	for _, tc := range []string{"base", "diff", "air-gapped", "shared-memfd"} {
		t.Run(tc, func(t *testing.T) {
			d, snap, disk, sock := uffdRestoreFixture(t)
			uffdListener(t, sock)
			network := Network{Namespace: "cgvm-7"}
			wantInput := "{}"
			if tc == "shared-memfd" {
				snap.SharedMemfd = true
				snap.Mem = filepath.Join(filepath.Dir(snap.State), "snapshot.mem")
				if _, err := d.Restore(t.Context(), "vm", snap, disk, network, Placement{}); err == nil || !strings.Contains(err.Error(), "UFFD") {
					t.Fatalf("SharedMemfd without UFFD: %v", err)
				}
			} else if tc == "base" {
				snap.ReadOnlyDrives = []string{"/images/base"}
				snap.Vsock = &VsockConfig{GuestCID: 3, UDSPath: JailVsockSock}
				wantInput = `{"readOnlyDrives":["/images/base"],"vsock":{"guest_cid":3,"uds_path":"/vsock/vsock.sock"}}`
				snap.Mem = filepath.Join(filepath.Dir(snap.State), "snapshot.mem")
				uffdMust(t, os.WriteFile(snap.Mem, []byte("RAM"), 0600))
			} else if tc == "air-gapped" {
				network = Network{Slot: 7}
				snap.Vsock = &VsockConfig{GuestCID: 3, UDSPath: JailVsockSock}
				wantInput = `{"vsock":{"guest_cid":3,"uds_path":"/vsock/vsock.sock"}}`
			} else if _, err := d.Restore(t.Context(), "vm", snap, disk, network, Placement{}); err == nil {
				t.Fatal("ordinary file restore accepted a state-only snapshot")
			}
			daemon, calls := startMockHelperDaemon(t, func(req HelperRPCRequest, input []byte) mockRPCResult {
				switch req.Verb {
				case "spawn":
					want := []string{"--id", "vm", "--slot", "7"}
					if tc == "air-gapped" {
						want = append(want, "--no-nic")
					}
					want = append(want, "--snapshot", "snap", "--uffd")
					if tc == "shared-memfd" {
						want = append(want, "--shared-memfd")
					}
					want = append(want, "--group", "placement")
					if !slices.Equal(req.Args, want) || string(input) != wantInput {
						t.Errorf("unexpected spawn authority: %v %q", req.Args, input)
					}
					return mockRPCResult{resp: HelperRPCResponse{OK: true}, output: []byte(`{"PID":123,"StartTicks":456}`)}
				case "boot":
					if !slices.Equal(req.Args, []string{"--id", "vm", "--slot", "7", "--mode", "load"}) || len(input) != 0 {
						t.Errorf("boot should only reference recorded custody: %v %q", req.Args, input)
					}
					return mockRPCResult{resp: HelperRPCResponse{OK: true}}
				default:
					t.Errorf("unexpected verb: %s", req.Verb)
					return mockRPCResult{}
				}
			})
			t.Setenv(HelperDaemonSocketEnv, daemon)
			run, err := d.RestoreWithUFFD(t.Context(), "vm", snap, disk, network, Placement{Name: "placement"}, sock)
			uffdMust(t, err)
			if run != (RunIdentity{PID: 123, StartTicks: 456}) || calls.Load() != 2 {
				t.Fatalf("restore: %+v, calls=%d", run, calls.Load())
			}
		})
	}
}

func TestSharedMemfdRestoreReorderedPartition(t *testing.T) {
	page := uint64(os.Getpagesize())
	backing := uffdOpen(t, uffdFile(t, 3, map[int]byte{0: 0x11, 2: 0x22}))
	mem, err := CreateSealedMemfd("guest", backing.Size())
	uffdMust(t, err)
	defer mem.Close()
	ops := new(uffdRecorder)
	sock := filepath.Join(t.TempDir(), UFFDSocketName)
	h, err := StartUFFDHandler(sock, backing, UFFDOptions{ExpectSharedMemfd: true}, withUFFDOps(ops))
	uffdMust(t, err)
	defer h.Close()
	pair := uffdSocketPair(t)
	defer unix.Close(pair[1])
	// The backing is contiguous, but host addresses are disjoint and reversed.
	uffdSend(t, sock, uffdJSON(t,
		UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr, Offset: 2 * page, Size: page},
		UFFDMemoryMapping{BaseHostVirtAddr: uffdTestAddr + 8*page, Size: 2 * page},
	), pair[0], int(mem.Fd()))
	uffdMust(t, unix.Close(pair[0]))
	uffdWait(t, h.Ready())
	uffdMust(t, h.Err())
	guest := h.TakeSharedMemfd()
	if guest == nil {
		t.Fatal("missing guest RAM after valid handoff")
	}
	defer guest.Close()
	uffdMust(t, ValidateSharedMemfd(guest, backing.Size()))

	// Fault lookup must still use host order after checking backing order.
	uffdSendEvents(t, pair[1], uffdFault(0), uffdFault(8))
	uffdMust(t, unix.Shutdown(pair[1], unix.SHUT_WR))
	uffdWait(t, h.Done())
	uffdMust(t, h.Err())
	uffdExpectCalls(t, ops.calls, "copy:0+1", "copy:8+1")
	if ops.calls[0].data[0] != 0x22 || ops.calls[1].data[0] != 0x11 {
		t.Fatal("faults read from the wrong backing offsets")
	}
}

func TestDriverStaleUFFDSocketRequiresCleanup(t *testing.T) {
	d := testDriver(t)
	d.Root = shortSocketDir(t)
	path, err := d.UFFDSocketPath("one")
	uffdMust(t, err)
	uffdMust(t, os.MkdirAll(filepath.Dir(path), 0700))
	uffdMust(t, uffdListener(t, path).Close())
	stale, err := os.Lstat(path)
	uffdMust(t, err)
	b := uffdOpen(t, uffdFile(t, 1, nil))
	if _, _, err := d.StartUFFD("one", b); !errors.Is(err, unix.EADDRINUSE) {
		t.Fatalf("stale socket not refused: %v", err)
	}
	if got, err := os.Lstat(path); err != nil || !os.SameFile(stale, got) {
		t.Fatal("stale socket was replaced before custody cleanup")
	}
	uffdMust(t, d.Kill(t.Context(), "one"))
	_, _, err = d.StartUFFD("one", b)
	uffdMust(t, err)
	defer d.CloseAllUFFD()
	uffdMust(t, os.Rename(path, path+"-old"))
	uffdMust(t, os.WriteFile(path, []byte("replacement"), 0600))
	uffdMust(t, d.CloseUFFD("one"))
	if got, err := os.ReadFile(path); err != nil || string(got) != "replacement" {
		t.Fatalf("handler unlinked replacement: %q %v", got, err)
	}
}

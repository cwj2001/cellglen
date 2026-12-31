package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func uffdMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func uffdFixture(t *testing.T) (*authority, string) {
	t.Helper()
	home := shortSocketDir(t)
	for _, path := range []string{"vms/vm/rootfs.ext4", "snapshots/snap/snapshot.state"} {
		name := filepath.Join(home, path)
		uffdMust(t, os.MkdirAll(filepath.Dir(name), 0700))
		uffdMust(t, os.WriteFile(name, []byte(path), 0600))
	}
	root, err := os.Open(home)
	uffdMust(t, err)
	h := &authority{home: root, config: testDaemonConfig(os.Geteuid())}
	t.Cleanup(h.close)
	return h, filepath.Join(home, "vms/vm/uffd.sock")
}

func listenUFFD(t *testing.T, path string) *net.UnixListener {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	uffdMust(t, err)
	ln.SetUnlinkOnClose(false)
	t.Cleanup(func() { ln.Close() })
	uffdMust(t, os.Chmod(path, 0600))
	return ln
}

func TestHelperRejectsUnsafeUFFDSocket(t *testing.T) {
	for _, tc := range []string{"missing", "regular", "fifo", "socket-symlink", "vm-symlink", "vms-symlink", "hardlink", "foreign-owner", "writable-parent"} {
		t.Run(tc, func(t *testing.T) {
			h, path := uffdFixture(t)
			if tc != "missing" && tc != "regular" && tc != "fifo" {
				listenUFFD(t, path)
			}
			switch tc {
			case "missing":
				listenUFFD(t, filepath.Join(h.home.Name(), "uffd.sock"))
			case "regular":
				uffdMust(t, os.WriteFile(path, nil, 0600))
			case "fifo":
				uffdMust(t, unix.Mkfifo(path, 0600))
			case "socket-symlink", "vm-symlink", "vms-symlink":
				link := map[string]string{"socket-symlink": path, "vm-symlink": filepath.Dir(path), "vms-symlink": filepath.Join(h.home.Name(), "vms")}[tc]
				uffdMust(t, os.Rename(link, link+"-other"))
				uffdMust(t, os.Symlink(link+"-other", link))
			case "hardlink":
				uffdMust(t, os.Link(path, path+"-link"))
			case "writable-parent":
				uffdMust(t, os.Chmod(filepath.Dir(path), 0770))
			case "foreign-owner":
				vm, err := os.Open(filepath.Dir(path))
				uffdMust(t, err)
				defer vm.Close()
				h.config.NodeUID++
				if sock, err := h.vmSocket(vm, firecracker.UFFDSocketName); err == nil {
					sock.Close()
					t.Fatal("accepted foreign socket owner")
				}
				return
			}
			if disk, state, backend, _, err := h.spawnInputs(spawnSpec{ID: "vm", Snapshot: "snap", UFFD: true}); err == nil {
				disk.Close()
				state.Close()
				backend.Close()
				t.Fatal("accepted unsafe socket")
			}
		})
	}
}

func TestHelperRejectsUnsafeSharedFSSocket(t *testing.T) {
	for _, tc := range []string{"regular", "socket-symlink", "vm-symlink", "hardlink", "writable-parent", "foreign-owner"} {
		t.Run(tc, func(t *testing.T) {
			h, uffd := uffdFixture(t)
			path := filepath.Join(filepath.Dir(uffd), "sharedfs.sock")
			if tc == "regular" {
				uffdMust(t, os.WriteFile(path, nil, 0600))
			} else {
				listenUFFD(t, path)
			}
			switch tc {
			case "socket-symlink", "vm-symlink":
				link := path
				if tc == "vm-symlink" {
					link = filepath.Dir(path)
				}
				uffdMust(t, os.Rename(link, link+"-other"))
				uffdMust(t, os.Symlink(link+"-other", link))
			case "hardlink":
				uffdMust(t, os.Link(path, path+"-link"))
			case "writable-parent":
				uffdMust(t, os.Chmod(filepath.Dir(path), 0770))
			case "foreign-owner":
				if os.Geteuid() == 0 {
					uffdMust(t, os.Chown(path, 65534, -1))
					break
				}
				vm, err := os.Open(filepath.Dir(path))
				uffdMust(t, err)
				defer vm.Close()
				h.config.NodeUID++
				if sock, err := h.vmSocket(vm, firecracker.SharedFSSocketName); err == nil {
					sock.Close()
					t.Fatal("accepted foreign socket owner")
				} else if !strings.Contains(err.Error(), "single-link socket") {
					t.Fatalf("wrong rejection: %v", err)
				}
				return
			}
			spec := spawnSpec{ID: "vm", Configuration: firecracker.SpawnConfiguration{SharedFSSock: path}}
			disk, _, _, shared, err := h.spawnInputs(spec)
			if err == nil {
				disk.Close()
				shared.Close()
				t.Fatal("accepted unsafe sharedfs socket")
			}
		})
	}
}

func TestHelperRestorePinsOneRAMSource(t *testing.T) {
	for _, withMem := range []bool{false, true} {
		h, path := uffdFixture(t)
		listenUFFD(t, path)
		mem := filepath.Join(h.home.Name(), "snapshots/snap/snapshot.mem")
		if withMem {
			uffdMust(t, os.WriteFile(mem, []byte("RAM"), 0600))
		}
		spec := spawnSpec{ID: "vm", Snapshot: "snap", UFFD: true}
		disk, state, backend, _, err := h.spawnInputs(spec)
		uffdMust(t, err)
		disk.Close()
		state.Close()
		uffdMust(t, os.Rename(path, path+"-old"))
		listenUFFD(t, path)
		uffdMust(t, setSocketOwnerMode(backend, os.Geteuid(), os.Getegid(), 0660))
		backend.Close()
		for name, mode := range map[string]os.FileMode{path: 0600, path + "-old": 0660} {
			st, err := os.Lstat(name)
			uffdMust(t, err)
			if st.Mode() != os.ModeSocket|mode {
				t.Fatalf("permissions followed a replacement: %s %v", name, st.Mode())
			}
		}
		spec.UFFD = false
		disk, state, backend, _, err = h.spawnInputs(spec)
		if !withMem {
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("file restore without snapshot.mem: %v", err)
			}
			continue
		}
		uffdMust(t, err)
		disk.Close()
		state.Close()
		data, err := io.ReadAll(backend)
		backend.Close()
		uffdMust(t, err)
		if string(data) != "RAM" {
			t.Fatalf("file restore used the wrong input: %q", data)
		}
	}
}

// The listener lives outside both the mount and network namespaces. Exercise
// the actual detached read-only socket mount and the preboot API lockdown.
func TestJailUFFDSocketMount(t *testing.T) {
	const child = "VMM_HELPER_TEST_UFFD_MOUNT"
	if os.Getenv(child) == "" {
		requireUnprivilegedUserNS(t)
		h, path := uffdFixture(t)
		ln := listenUFFD(t, path)
		cmd := exec.Command("unshare", "-Urnm", os.Args[0], "-test.run=^TestJailUFFDSocketMount$")
		cmd.Dir = h.home.Name()
		cmd.Env = append(os.Environ(), child+"=1", "VMM_HELPER_TEST_MOUNT_NS=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("private jail mount: %v\n%s", err, out)
		}
		uffdMust(t, ln.SetDeadline(time.Now().Add(time.Second)))
		conn, err := ln.AcceptUnix()
		uffdMust(t, err)
		conn.Close()
		vms, err := os.Open(filepath.Join(h.home.Name(), "jails"))
		uffdMust(t, err)
		h.vms = vms
		placeholder, err := os.Stat(filepath.Join(vms.Name(), "vm/root/run/uffd.sock"))
		uffdMust(t, err)
		if !placeholder.Mode().IsRegular() {
			t.Fatal("socket mount propagated outside the jail")
		}
		uffdMust(t, h.clean(state{ID: "vm", SnapshotID: "snap", UFFD: true}))
		if _, err := os.Stat(filepath.Join(vms.Name(), "vm")); !os.IsNotExist(err) {
			t.Fatalf("jail retained after clean: %v", err)
		}
		if _, err := os.Lstat(path); err != nil {
			t.Fatal("root cleanup removed the worker's listener", err)
		}
		return
	}
	home, err := os.Open(".")
	uffdMust(t, err)
	defer home.Close()
	h := &authority{home: home, config: testDaemonConfig(os.Geteuid())}
	disk, state, sock, _, err := h.spawnInputs(spawnSpec{ID: "vm", Snapshot: "snap", UFFD: true})
	uffdMust(t, err)
	defer disk.Close()
	defer state.Close()
	defer sock.Close()
	uffdMust(t, setSocketOwnerMode(sock, os.Geteuid(), os.Getegid(), 0660))
	sm, err := cloneMount(state, true)
	uffdMust(t, err)
	defer sm.Close()
	bm, err := cloneMount(sock, true)
	uffdMust(t, err)
	defer bm.Close()
	const rootPath = "jails/vm/root"
	uffdMust(t, os.MkdirAll(rootPath+"/restore", 0755))
	root, err := os.Open(rootPath)
	uffdMust(t, err)
	defer root.Close()
	run, err := mkdir(root, "run", 0711, os.Geteuid(), os.Getegid())
	uffdMust(t, err)
	defer run.Close()
	spec := jailSpec{State: int(sm.Fd()), Backend: int(bm.Fd()), UFFD: true}
	uffdMust(t, spec.mountRestore(root))
	if _, err := os.Lstat(rootPath + "/restore/snapshot.mem"); !os.IsNotExist(err) {
		t.Fatalf("unexpected memory file in jail: %v", err)
	}
	data, err := os.ReadFile(rootPath + "/restore/snapshot.state")
	uffdMust(t, err)
	if string(data) != "snapshots/snap/snapshot.state" {
		t.Fatalf("wrong mounted state: %q", data)
	}
	api := rootPath + "/run/api.sock"
	listenUFFD(t, api)
	uffdMust(t, os.Chmod(api, 0660))
	if f, err := h.bootOwner.prebootAPISocket(run); err == nil {
		f.Close()
		t.Fatal("preboot accepted a group-writable API socket")
	}
	uffdMust(t, os.Chmod(api, 0600))
	f, err := h.bootOwner.prebootAPISocket(run)
	uffdMust(t, err)
	f.Close()
	conn, err := net.DialTimeout("unix", rootPath+"/run/uffd.sock", time.Second)
	uffdMust(t, err)
	conn.Close()
}

func TestUFFDSpawnProtocol(t *testing.T) {
	for _, transport := range []string{"cli", "daemon"} {
		t.Run(transport, func(t *testing.T) {
			h, _ := slotNetworkFixture(t)
			uffdMust(t, h.save(state{ID: "vm", Index: 1}))
			var socket string
			if transport == "daemon" {
				socket = startAuditDaemon(t, h)
			}
			for _, tc := range []struct{ verb, flags, want string }{
				{"spawn", "--uffd", "--uffd requires --snapshot"},
				{"spawn", "--uffd --snapshot ../other", "invalid id or snapshot"},
				{"spawn", "--uffd --snapshot snap --id ../vm", "invalid id"},
				{"spawn", "--uffd --snapshot snap --id /tmp/vm", "invalid id"},
				{"spawn", "--uffd=/tmp/foreign --snapshot snap", "invalid boolean value"},
				{"spawn", "--uffd /tmp/foreign", "unexpected arguments"},
				{"spawn", "--uffd-sock /tmp/foreign", "flag provided but not defined"},
				{"boot", "--mode load --uffd", "flag not supported"},
				{"clean", "--uffd", "flag not supported"},
				// Valid syntax reaches the normal preboot network gate. This
				// fixture deliberately owns no installed network receipt.
				{"spawn", "--snapshot snap --uffd", "network policy receipt missing"},
			} {
				args := strings.Fields("--id vm --slot 1 " + tc.flags)
				input := []byte(`{}`)
				var message string
				if socket != "" {
					resp, _, err := rawDaemonRPC(socket, tc.verb, args, input)
					uffdMust(t, err)
					message = resp.Error
				} else if err := h.dispatchVerb(t.Context(), h.gid, tc.verb, args, func() ([]byte, error) { return input, nil }, io.Discard); err != nil {
					message = err.Error()
				}
				if !strings.Contains(message, tc.want) {
					t.Errorf("%s %s: got %q, want %q", tc.verb, tc.flags, message, tc.want)
				}
			}
		})
	}
}

func TestUFFDCustodyStatusListAndGuardedKill(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	dir := t.TempDir()
	var err error
	h.vms, err = os.Open(dir)
	uffdMust(t, err)
	uffdMust(t, os.Mkdir(filepath.Join(dir, "vm"), 0700))
	marker := filepath.Join(dir, "vm", "shared-memfd")
	uffdMust(t, os.WriteFile(marker, nil, 0600))

	cmd := exec.Command("sleep", "30")
	uffdMust(t, cmd.Start())
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	run, _, err := firecracker.ProcessIdentity(cmd.Process.Pid)
	uffdMust(t, err)
	pager, _, err := firecracker.ProcessIdentity(os.Getpid())
	uffdMust(t, err)
	proxy := exec.Command("/bin/sleep", "30")
	uffdMust(t, proxy.Start())
	defer func() { _ = proxy.Process.Kill(); _ = proxy.Wait() }()
	proxyRun, proxyAlive, err := firecracker.ProcessIdentity(proxy.Process.Pid)
	if err != nil || !proxyAlive {
		t.Fatalf("legacy proxy fixture unavailable: %v", err)
	}
	s := state{ID: "vm", Index: 1, Proxy: proxyRun}
	recordTestSpawn(t, &s, spawnSpec{Snapshot: "snap", UFFD: true, Pager: pager}, run)
	uffdMust(t, h.save(s))

	var out bytes.Buffer
	args := []string{"--id", "vm", "--slot", "1"}
	uffdMust(t, h.dispatchVerb(t.Context(), h.gid, "status", args, nil, &out))
	var status firecracker.Status
	uffdMust(t, json.Unmarshal(out.Bytes(), &status))
	if !status.Alive || !status.UFFD || status.Run != run || status.Pager != pager {
		t.Fatalf("wrong status custody: %+v", status)
	}
	out.Reset()
	uffdMust(t, h.dispatchVerb(t.Context(), h.gid, "list", nil, nil, &out))
	var entries []firecracker.ListEntry
	uffdMust(t, json.Unmarshal(out.Bytes(), &entries))
	if len(entries) != 1 || entries[0].ID != s.ID || !entries[0].Alive || !entries[0].UFFD || entries[0].Run != run || entries[0].Pager != pager {
		t.Fatalf("wrong list custody: %+v", entries)
	}

	kill := func(ticks uint64) error {
		return h.dispatchVerb(t.Context(), h.gid, "kill", append(args, "--pid", fmt.Sprint(run.PID), "--start-ticks", fmt.Sprint(ticks)), nil, io.Discard)
	}
	if err := kill(run.StartTicks + 1); err == nil {
		t.Fatal("accepted stale pager's kill")
	}
	if alive, err := live(run); err != nil || !alive {
		t.Fatalf("stale kill affected replacement: %v", err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("stale kill affected legacy marker: %v", err)
	}
	if alive, err := live(proxyRun); err != nil || !alive {
		t.Fatalf("stale kill affected legacy proxy: alive=%t err=%v", alive, err)
	}
	uffdMust(t, kill(run.StartTicks))
	uffdMust(t, requireDead(s))
	if alive, err := live(proxyRun); err != nil || alive {
		t.Fatalf("guarded kill retained legacy proxy: alive=%t err=%v", alive, err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("guarded kill retained legacy marker: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(marker)); err != nil {
		t.Fatalf("guarded kill removed the jail before clean: %v", err)
	}
	uffdMust(t, kill(run.StartTicks))
}

func TestUFFDSlotCustody(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	s := state{ID: "vm", Index: 1}
	for _, spec := range []spawnSpec{{Snapshot: "snap", UFFD: true}, {Snapshot: "next"}, {Snapshot: "snap", UFFD: true}, {}} {
		s.ExecutionStarted = true
		recordTestSpawn(t, &s, spec, firecracker.RunIdentity{PID: 123})
		uffdMust(t, h.save(s))
		got, err := h.load(1)
		uffdMust(t, err)
		if got.UFFD != spec.UFFD || got.SnapshotID != spec.Snapshot || got.ExecutionStarted {
			t.Fatalf("wrong restore custody: %+v", got)
		}
	}
	for _, id := range []string{"", "../foreign", "/tmp/foreign"} {
		s.UFFD, s.SnapshotID = true, id
		uffdMust(t, h.save(s))
		if _, err := h.load(1); err == nil {
			t.Fatalf("accepted UFFD slot without a valid snapshot: %q", id)
		}
	}
}

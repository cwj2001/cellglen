package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func TestAirGappedFirecrackerFirstExecution(t *testing.T) {
	c := networkConfig()
	vsock := firecracker.VsockConfig{GuestCID: 3, UDSPath: "/vsock/vsock.sock"}
	for _, tc := range []struct {
		mode, backend, path string
		uffd                bool
		want                []string
	}{
		{"cold", "", "", false, []string{"PUT /machine-config", "PUT /boot-source", "PUT /drives/rootfs", "PUT /entropy", "PUT /drives/vol0", "PUT /drives/vol1", "PUT /vsock", "PUT /actions"}},
		{"load", "File", "/restore/snapshot.mem", false, []string{"PUT /snapshot/load", "PATCH /drives/vol0"}},
		{"load", "Uffd", "/run/uffd.sock", true, []string{"PUT /snapshot/load", "PATCH /drives/vol0"}},
		{"load", "SharedMemfd", "/run/uffd.sock", true, []string{"PUT /snapshot/load", "PATCH /drives/vol0"}},
	} {
		t.Run(tc.mode+tc.backend, func(t *testing.T) {
			slot := state{ID: "owned", Index: 1, AirGapped: true, UFFD: tc.uffd, SpawnConfiguration: firecracker.SpawnConfiguration{
				VolumeSlots: 2, VolumePaths: []string{"/staged/data.ext4"}, Vsock: &vsock,
			}}
			if tc.mode == "cold" {
				slot.SpawnConfiguration.VCPUs, slot.SpawnConfiguration.MemoryMiB = 1, 64
			} else {
				slot.SnapshotID = "captured"
			}
			execution := firstExecutionState{state: slot, SharedMemfd: tc.backend == "SharedMemfd"}
			var requests []string
			err := executeFirstGuest(t.Context(), c, execution, tc.mode, nil, func(_ context.Context, method, path string, body any) error {
				requests = append(requests, method+" "+path)
				switch {
				case path == "/snapshot/load":
					want := map[string]any{
						"snapshot_path":     "/restore/snapshot.state",
						"mem_backend":       map[string]string{"backend_type": tc.backend, "backend_path": tc.path},
						"track_dirty_pages": true,
						"resume_vm":         false,
					}
					if tc.backend == "SharedMemfd" {
						want["huge_pages"] = "None"
					}
					if !reflect.DeepEqual(body, want) {
						t.Errorf("snapshot load: got %v, want %v", body, want)
					}
				case path == "/vsock":
					payload, err := json.Marshal(body)
					if err != nil || string(payload) != `{"guest_cid":3,"uds_path":"/vsock/vsock.sock"}` {
						t.Errorf("cold vsock: %s (%v)", payload, err)
					}
				case path == "/drives/vol0" && method == "PATCH":
					if !reflect.DeepEqual(body, map[string]string{"drive_id": "vol0", "path_on_host": "/attachments/vol0"}) {
						t.Errorf("unexpected restored volume: %v", body)
					}
				case path == "/drives/vol0" || path == "/drives/vol1":
					if body.(map[string]any)["path_on_host"] != "/volumes/"+filepath.Base(path) {
						t.Errorf("cold drive uses an unstable captured path: %v", body)
					}
				}
				return nil
			})
			if err != nil || !reflect.DeepEqual(requests, tc.want) {
				t.Fatalf("requests=%v; expected %v: %v", requests, tc.want, err)
			}
		})
	}
}

func TestSharedMemfdSpawnCustody(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	var err error
	h.vms, err = os.Open(t.TempDir())
	uffdMust(t, err)
	s := state{ID: "vm", Index: 1}
	uffdMust(t, h.save(s))
	for _, tc := range []struct {
		verb, flags, want string
	}{
		{"spawn", "--shared-memfd", "requires --uffd"},
		{"spawn", "--shared-memfd --snapshot snap", "requires --uffd"},
		{"spawn", "--shared-memfd --uffd", "requires --snapshot"},
		{"spawn", "--shared-memfd --uffd --snapshot snap", "network policy receipt missing"},
		{"boot", "--shared-memfd --mode load", "flag not supported"},
	} {
		args := strings.Fields("--id vm --slot 1 " + tc.flags)
		err := h.dispatchVerb(t.Context(), h.gid, tc.verb, args, func() ([]byte, error) { return []byte("{}"), nil }, io.Discard)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s %s: %v, want %q", tc.verb, tc.flags, err, tc.want)
		}
	}
	// Reload the root-owned state as a separate boot invocation would.
	// A same-slot replacement must not inherit the previous run's backend.
	for _, shared := range []bool{true, false} {
		vm, err := h.newVM(s.ID)
		uffdMust(t, err)
		spec := spawnSpec{Snapshot: "snap", UFFD: true, SharedMemfd: shared}
		uffdMust(t, h.saveSpawn(vm, &s, spec, firecracker.RunIdentity{}))
		uffdMust(t, vm.Close())
		record, err := h.load(s.Index)
		uffdMust(t, err)
		execution, err := h.loadFirstExecution(record)
		uffdMust(t, err)
		if execution.SharedMemfd != shared || !execution.UFFD || execution.SnapshotID != "snap" {
			t.Fatalf("wrong recorded load: %+v", execution)
		}
		uffdMust(t, h.removeDeadJail(record))
	}
}

func boundMonitorSocket(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	run, err := os.Open(shortSocketDir(t))
	uffdMust(t, err)
	t.Cleanup(func() { run.Close() })
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	uffdMust(t, err)
	socket := os.NewFile(uintptr(fd), filepath.Join(run.Name(), "api.sock"))
	t.Cleanup(func() { socket.Close() })
	uffdMust(t, unix.Bind(fd, &unix.SockaddrUnix{Name: socket.Name()}))
	return run, socket
}

func TestMonitorClientWaitsForListen(t *testing.T) {
	run, socket := boundMonitorSocket(t)
	vmm, _, err := firecracker.ProcessIdentity(os.Getpid())
	uffdMust(t, err)
	client := monitorClient(run, vmm)
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()

	// Hold off listen until a real refused connect and its first retry.
	// Scheduling the listener on a timer alone could miss the race entirely.
	var refused atomic.Int32
	retried := make(chan struct{})
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{ConnectDone: func(_, _ string, err error) {
		if errors.Is(err, unix.ECONNREFUSED) && refused.Add(1) == 2 {
			close(retried)
		}
	}})
	done := make(chan error, 1)
	go func() { done <- resumeMonitor(ctx, monitorMutation(client)) }()
	select {
	case err := <-done:
		t.Fatalf("request finished before listen: %v", err)
	case <-retried:
	}
	uffdMust(t, unix.Listen(int(socket.Fd()), 1))
	listener, err := net.FileListener(socket)
	uffdMust(t, err)
	var requests atomic.Int32
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 2 {
			panic(http.ErrAbortHandler) // Lose the reply after accepting a mutation.
		}
		if r.Method != http.MethodPatch || r.URL.Path != "/vm" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	defer server.Close()
	go func() { _ = server.Serve(listener) }()
	uffdMust(t, <-done)
	if n := requests.Load(); n != 1 {
		t.Fatalf("got %d monitor mutations, want one", n)
	}
	if err := resumeMonitor(ctx, monitorMutation(client)); err == nil || requests.Load() != 2 {
		t.Fatalf("lost reply: got %v after %d total mutations, want failure without replay", err, requests.Load())
	}
}

func TestMonitorClientDialStops(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"dead-vmm", unix.ECONNREFUSED},
		{"canceled", context.Canceled},
		{"missing-socket", unix.ENOENT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run, socket := boundMonitorSocket(t)
			pid := os.Getpid()
			var child *exec.Cmd
			if tc.name == "dead-vmm" {
				child = exec.CommandContext(t.Context(), "sleep", "10")
				uffdMust(t, child.Start())
				pid = child.Process.Pid
			}
			vmm, alive, err := firecracker.ProcessIdentity(pid)
			if child != nil {
				killErr := child.Process.Kill()
				_ = child.Wait()
				uffdMust(t, killErr)
			}
			if err != nil || !alive {
				t.Fatalf("fixture identity unavailable: %v", err)
			}
			if tc.name == "missing-socket" {
				uffdMust(t, os.Remove(socket.Name()))
			}
			client := monitorClient(run, vmm)
			defer client.CloseIdleConnections()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			var attempts atomic.Int32
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{ConnectDone: func(_, _ string, err error) {
				attempts.Add(1)
				if tc.name == "canceled" && errors.Is(err, unix.ECONNREFUSED) {
					cancel()
				}
			}})
			_, err = client.Transport.(*http.Transport).DialContext(ctx, "unix", "")
			if !errors.Is(err, tc.want) || attempts.Load() != 1 || ctx.Err() == context.DeadlineExceeded {
				t.Fatalf("got %v after %d attempts, want %v after one", err, attempts.Load(), tc.want)
			}
		})
	}
}

func TestLoadRequiresCapturedVsockConfiguration(t *testing.T) {
	vmm, _, err := firecracker.ProcessIdentity(os.Getpid())
	uffdMust(t, err)
	for _, tc := range []struct {
		name, config string
		cid          uint32
		gapped       bool
		valid        bool
	}{
		{"legacy matching", `{"network-interfaces":[],"vsock":{"guest_cid":3,"uds_path":"/vsock/vsock.sock"}}`, 3, true, true},
		{"missing", `{"network-interfaces":[]}`, 3, true, false},
		{"wrong path", `{"vsock":{"guest_cid":3,"uds_path":"/vsock/other"}}`, 3, true, false},
		{"legacy wrong CID", `{"vsock":{"guest_cid":7,"uds_path":"/vsock/vsock.sock"}}`, 3, true, false},
		{"unexpected NIC", `{"network-interfaces":[{"iface_id":"eth0","host_dev_name":"tap0"}],"vsock":{"guest_cid":3,"uds_path":"/vsock/vsock.sock"}}`, 3, true, false},
		{"networked sharedfs matching", `{"network-interfaces":[{"iface_id":"eth0","host_dev_name":"tap0"}],"vsock":{"guest_cid":9,"uds_path":"/vsock/vsock.sock"}}`, 9, false, true},
		{"air-gapped sharedfs matching", `{"network-interfaces":[],"vsock":{"guest_cid":9,"uds_path":"/vsock/vsock.sock"}}`, 9, true, true},
		{"networked sharedfs wrong CID", `{"network-interfaces":[{"iface_id":"eth0","host_dev_name":"tap0"}],"vsock":{"guest_cid":3,"uds_path":"/vsock/vsock.sock"}}`, 9, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run, err := os.Open(shortSocketDir(t))
			uffdMust(t, err)
			defer run.Close()
			listener, err := net.Listen("unix", filepath.Join(run.Name(), "api.sock"))
			uffdMust(t, err)
			server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/vm/config" {
					t.Errorf("unexpected monitor request: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_, _ = io.WriteString(w, tc.config)
			})}
			defer server.Close()
			go func() { _ = server.Serve(listener) }()
			client := monitorClient(run, vmm)
			defer client.CloseIdleConnections()
			expected := &firecracker.VsockConfig{GuestCID: tc.cid, UDSPath: "/vsock/vsock.sock"}
			if err := verifyRestoreVsock(t.Context(), client, tc.gapped, expected); (err == nil) != tc.valid {
				t.Fatalf("monitor configuration accepted=%t, want=%t (%v)", err == nil, tc.valid, err)
			}
		})
	}
}

func TestRootColdBootWritableDrivesAndEntropy(t *testing.T) {
	c := networkConfig()
	inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	input, err := prepareNetwork(c, 1, firecracker.NetworkRequest{}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	slot := state{ID: "owned", Index: 1, Policy: &input.Policy, SpawnConfiguration: firecracker.SpawnConfiguration{
		VCPUs: 2, MemoryMiB: 96, VolumeSlots: 2,
	}}
	requests := make(map[string]any)
	err = executeFirstGuest(t.Context(), c, firstExecutionState{state: slot}, "cold", inventory, func(_ context.Context, method, path string, body any) error {
		if method != "PUT" {
			t.Fatalf("unexpected request: %s %s", method, path)
		}
		if path == "/actions" && requests["/entropy"] == nil {
			t.Fatal("InstanceStart requested before entropy configuration")
		}
		requests[path] = body
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/drives/rootfs", "/drives/vol0", "/drives/vol1"} {
		drive, ok := requests[path].(map[string]any)
		if !ok || drive["is_read_only"] != false || drive["discard"] != true {
			t.Errorf("%s = %v; want writable drive with discard", path, requests[path])
		}
	}
	wantEntropy := map[string]any{
		"rate_limiter": map[string]any{
			"bandwidth": map[string]any{"size": 65536, "refill_time": 1000},
		},
	}
	if !reflect.DeepEqual(requests["/entropy"], wantEntropy) {
		t.Errorf("PUT /entropy = %v, want %v", requests["/entropy"], wantEntropy)
	}
	if !reflect.DeepEqual(requests["/actions"], map[string]any{"action_type": "InstanceStart"}) {
		t.Errorf("unexpected PUT /actions: %v", requests["/actions"])
	}
}

func TestSharedFSFirstExecutionKeepsRestoredDevicePaused(t *testing.T) {
	c := networkConfig()
	const slotID = 7
	inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	for _, airGapped := range []bool{false, true} {
		for _, mode := range []string{"cold", "load"} {
			t.Run(fmt.Sprintf("%s/airgapped=%t", mode, airGapped), func(t *testing.T) {
				s := state{ID: "vm", Index: slotID, AirGapped: airGapped, SpawnConfiguration: firecracker.SpawnConfiguration{
					SharedFSSock: "/var/lib/node/vms/vm/sharedfs.sock",
					Vsock:        &firecracker.VsockConfig{GuestCID: firecracker.VsockMinGuestCID, UDSPath: "/vsock/vsock.sock"},
				}}
				if !airGapped {
					plan, err := prepareNetwork(c, slotID, firecracker.NetworkRequest{}, inventory)
					uffdMust(t, err)
					s.Policy = &plan.Policy
				}
				if mode == "cold" {
					s.SpawnConfiguration.VCPUs, s.SpawnConfiguration.MemoryMiB = 1, 64
				} else {
					s.SnapshotID = "captured"
				}
				var requests []string
				err := executeFirstGuest(t.Context(), c, firstExecutionState{state: s}, mode, inventory, func(_ context.Context, method, path string, body any) error {
					requests = append(requests, method+" "+path)
					switch path {
					case "/vsock":
						raw, err := json.Marshal(body)
						if err != nil || string(raw) != `{"guest_cid":3,"uds_path":"/vsock/vsock.sock"}` {
							t.Errorf("PUT /vsock = %s (%v)", raw, err)
						}
					case "/snapshot/load":
						if load := body.(map[string]any); load["resume_vm"] != false {
							t.Errorf("shared guest may resume with incompatible vsock: %v", load)
						}
					}
					return nil
				})
				uffdMust(t, err)
				if mode == "load" {
					if want := []string{"PUT /snapshot/load"}; !reflect.DeepEqual(requests, want) {
						t.Fatalf("restored devices were reconfigured, or guest was resumed: %v", requests)
					}
				} else if len(requests) < 2 || !reflect.DeepEqual(requests[len(requests)-2:], []string{"PUT /vsock", "PUT /actions"}) {
					t.Fatalf("cold guest started without a slot-specific vsock: %v", requests)
				}
			})
		}
	}
}

func TestRootFirstExecutionOptionalDevices(t *testing.T) {
	c := networkConfig()
	inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	input, err := prepareNetwork(c, 1, firecracker.NetworkRequest{}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	drives := []string{"/host/base", "/host/tools"}
	vsock := &firecracker.VsockConfig{GuestCID: 3, UDSPath: "/vsock/custom.sock", VsockID: "envd"}
	cold := []string{"/machine-config", "/boot-source", "/drives/rootfs", "/network-interfaces/eth0", "/entropy", "/drives/vol0"}
	for _, tc := range []struct {
		name   string
		load   bool
		drives []string
		vsock  *firecracker.VsockConfig
		want   []string
	}{
		{"legacy", false, nil, nil, append(cold, "/balloon", "/actions")},
		{"cold", false, drives, vsock, append(cold, "/drives/ro0", "/drives/ro1", "/balloon", "/vsock", "/actions")},
		{"load", true, drives, nil, []string{"/snapshot/load"}},
		{"load with vsock", true, drives, vsock, []string{"/snapshot/load"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			slot := state{ID: "owned", Index: 1, Policy: &input.Policy, Restore: tc.load}
			cfg := firecracker.SpawnConfiguration{ReadOnlyDrives: tc.drives, Vsock: tc.vsock}
			mode := "cold"
			if tc.load {
				mode, slot.SnapshotID = "load", "captured"
			} else {
				cfg.VCPUs, cfg.MemoryMiB, cfg.VolumeSlots = 1, 64, 1
				cfg.Balloon = &firecracker.BalloonConfig{DeflateOnOOM: true}
			}
			slot.SpawnConfiguration = cfg
			var paths []string
			err := executeFirstGuest(t.Context(), c, firstExecutionState{state: slot}, mode, inventory, func(_ context.Context, method, path string, body any) error {
				if method != "PUT" {
					t.Fatalf("unexpected request: %s %s", method, path)
				}
				paths = append(paths, path)
				switch path {
				case "/drives/ro0", "/drives/ro1":
					id := path[len("/drives/"):]
					want := map[string]any{"drive_id": id, "path_on_host": "/shared/" + id, "is_root_device": false, "is_read_only": true}
					if !reflect.DeepEqual(body, want) {
						t.Errorf("%s = %v, want %v", path, body, want)
					}
				case "/vsock":
					raw, err := json.Marshal(body)
					if err != nil || string(raw) != `{"guest_cid":3,"uds_path":"/vsock/custom.sock","vsock_id":"envd"}` {
						t.Errorf("PUT /vsock = %s: %v", raw, err)
					}
				case "/snapshot/load":
					assertSnapshotLoad(t, body, "File", "/restore/snapshot.mem", true)
				}
				return nil
			})
			if err != nil || !reflect.DeepEqual(paths, tc.want) {
				t.Fatalf("requests = %v (%v), want %v", paths, err, tc.want)
			}
		})
	}
}

func assertSnapshotLoad(t *testing.T, body any, backend, path string, resume bool) {
	t.Helper()
	want := map[string]any{
		"snapshot_path":     "/restore/snapshot.state",
		"mem_backend":       map[string]string{"backend_type": backend, "backend_path": path},
		"track_dirty_pages": true,
		"resume_vm":         resume,
		"network_overrides": []map[string]string{{"iface_id": "eth0", "host_dev_name": "tap0"}},
	}
	if backend == "SharedMemfd" {
		want["huge_pages"] = "None"
	}
	if !reflect.DeepEqual(body, want) {
		t.Errorf("PUT /snapshot/load = %v, want %v", body, want)
	}
}

func TestRootRestoreReplacesVolumeImagesBeforeResume(t *testing.T) {
	c := networkConfig()
	inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	input, err := prepareNetwork(c, 1, firecracker.NetworkRequest{}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	slot := state{ID: "owned", Index: 1, Policy: &input.Policy, Restore: true}
	slot.recordSpawn(spawnSpec{Snapshot: "captured", Configuration: firecracker.SpawnConfiguration{
		VolumeSlots: 3, VolumePaths: []string{"/host/one", firecracker.JailVolumePlaceholder(1), "/host/three"},
	}}, firecracker.RunIdentity{PID: 123})
	rejected := errors.New("drive rejected")
	for _, fail := range []bool{false, true} {
		want := []string{"PUT /snapshot/load", "PATCH /drives/vol0", "PATCH /drives/vol2"}
		if !fail {
			want = append(want, "PATCH /vm")
		}
		var requests []string
		err := executeFirstGuest(t.Context(), c, firstExecutionState{state: slot}, "load", inventory, func(_ context.Context, method, path string, body any) error {
			requests = append(requests, method+" "+path)
			switch path {
			case "/snapshot/load":
				assertSnapshotLoad(t, body, "File", "/restore/snapshot.mem", false)
			case "/drives/vol0", "/drives/vol2":
				id := path[len("/drives/"):]
				expected := map[string]string{"drive_id": id, "path_on_host": "/attachments/" + id}
				if !reflect.DeepEqual(body, expected) {
					t.Errorf("%s: got %v, want %v", path, body, expected)
				}
				if fail && id == "vol2" {
					return rejected
				}
			case "/vm":
				if !reflect.DeepEqual(body, map[string]string{"state": "Resumed"}) {
					t.Errorf("unexpected resume body: %v", body)
				}
			}
			return nil
		})
		if (fail && !errors.Is(err, rejected)) || (!fail && err != nil) || !reflect.DeepEqual(requests, want) {
			t.Fatalf("fail=%t: got %v (%v), want %v", fail, requests, err, want)
		}
	}
}

func TestRootFirstExecutionRefusesCeilingNarrowedAfterSpawn(t *testing.T) {
	for _, tc := range []struct {
		name, mode, backend, path string
	}{
		{"cold", "cold", "", ""},
		{"file", "load", "File", "/restore/snapshot.mem"},
		{"uffd", "load", "Uffd", "/run/uffd.sock"},
		{"shared", "load", "SharedMemfd", "/run/uffd.sock"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mode := tc.mode
			source := networkConfig()
			source.Egress.Mode = egress.Allowlist
			source.Egress.Rules = []egress.Rule{endpointRule("203.0.113.8", 443)}
			inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
			enabled := true
			input, err := prepareNetwork(source, 1, firecracker.NetworkRequest{Request: egress.Request{Internet: &enabled}}, inventory)
			if err != nil {
				t.Fatal(err)
			}
			slot := firstExecutionState{state: state{
				ID: "owned", Index: 1, Policy: &input.Policy, Restore: mode == "load",
				SpawnConfiguration: firecracker.SpawnConfiguration{VCPUs: 2, MemoryMiB: 96, BootArgs: "console=ttyS0"},
			}}
			wantPaths := []string{"/machine-config", "/boot-source", "/drives/rootfs", "/network-interfaces/eth0", "/entropy", "/actions"}
			if mode == "load" {
				slot.SharedMemfd = tc.backend == "SharedMemfd"
				slot.recordSpawn(spawnSpec{Snapshot: "root-recorded-capture", UFFD: tc.backend == "Uffd" || slot.SharedMemfd}, firecracker.RunIdentity{PID: 123})
				wantPaths = []string{"/snapshot/load"}
			}
			target := source
			target.Egress = egress.Ceiling{Version: 1, Mode: egress.Deny}
			calls := 0
			api := func(context.Context, string, string, any) error { calls++; return nil }
			if err := executeFirstGuest(context.Background(), target, slot, mode, inventory, api); err == nil || calls != 0 {
				t.Fatalf("new execution escaped current-ceiling authorization: calls=%d err=%v", calls, err)
			}
			var paths []string
			api = func(_ context.Context, method, path string, body any) error {
				if method != "PUT" {
					t.Fatalf("unexpected legacy boot method: %s %s", method, path)
				}
				paths = append(paths, path)
				switch path {
				case "/machine-config":
					value, ok := body.(map[string]any)
					if !ok || value["vcpu_count"] != 2 || value["mem_size_mib"] != 96 || value["track_dirty_pages"] != true {
						t.Fatalf("cold machine configuration = %v; want 2 vCPUs, 96 MiB, and dirty page tracking", body)
					}
				case "/snapshot/load":
					assertSnapshotLoad(t, body, tc.backend, tc.path, true)
				}
				return nil
			}
			if err := executeFirstGuest(context.Background(), source, slot, mode, inventory, api); err != nil || !reflect.DeepEqual(paths, wantPaths) {
				t.Fatalf("first execution: got %v (%v), want %v", paths, err, wantPaths)
			}
			count := len(paths)
			if !slot.UFFD {
				slot.SharedMemfd = true
				if err := executeFirstGuest(t.Context(), source, slot, mode, inventory, api); err == nil || len(paths) != count {
					t.Fatalf("%s without UFFD accepted SharedMemfd", mode)
				}
				slot.SharedMemfd = false
			}
			if mode == "cold" {
				slot.UFFD = true
				if err := executeFirstGuest(t.Context(), source, slot, mode, inventory, api); err == nil || len(paths) != count {
					t.Fatal("cold boot accepted a UFFD custody record")
				}
				slot.UFFD = false
			}
			slot.ExecutionStarted = true
			if err := executeFirstGuest(context.Background(), source, slot, mode, inventory, api); err == nil || len(paths) != count {
				t.Fatal("root boot could repeat first execution")
			}
		})
	}
}

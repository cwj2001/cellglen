package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/cwj2001/cellglen/internal/qos"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

type firstExecutionAPI func(context.Context, string, string, any) error

// Keep boot pacing across live switches without pinning the host's rates.
func (s *state) recordBoot(c firecracker.JailConfig) {
	s.DriveFastRefillBytes, s.DriveFastRefillOps = c.DriveRateLimit.FastRefill()
	s.ExecutionStarted = true
}

func (s state) driveLimit(c firecracker.JailConfig) *firecracker.TokenBucketLimit {
	limit := qos.ClampBucket(c.DriveRateLimit, s.SpawnConfiguration.DriveRateLimit)
	if limit != nil {
		limit.FastRefillBytes = limit.BytesPerSec != 0 && (limit.FastRefillBytes || s.DriveFastRefillBytes)
		limit.FastRefillOps = limit.OpsPerSec != 0 && (limit.FastRefillOps || s.DriveFastRefillOps)
	}
	return limit
}

func patchDrive(ctx context.Context, api firstExecutionAPI, limit *firecracker.TokenBucketLimit, id, target string) error {
	if limit == nil {
		limit = &firecracker.TokenBucketLimit{}
	}
	body := map[string]any{"drive_id": id, "rate_limiter": limit.PATCHPayload()}
	if target != "" {
		body["path_on_host"] = target
	}
	return api(ctx, http.MethodPatch, "/drives/"+id, body)
}

func authorizeAirGappedSlot(c firecracker.JailConfig, s state) error {
	if _, err := c.VMMUID(s.Index); err != nil {
		return err
	}
	if s.Policy != nil || s.Receipt.Version != 0 {
		return errors.New("air-gapped slots must not have a network receipt")
	}
	return s.SpawnConfiguration.ValidateVsockPlacement(c.Home, s.ID, s.Index, true)
}

func (s state) verifyRestoredVsock() bool {
	return s.AirGapped || s.SpawnConfiguration.SharedFSSock != ""
}

func executeFirstGuest(ctx context.Context, c firecracker.JailConfig, s state, mode string, inventory []netip.Addr, api firstExecutionAPI) error {
	if s.ExecutionStarted {
		return errors.New("guest execution already started")
	}
	if mode != "cold" && mode != "load" || (mode == "load") != (s.SnapshotID != "") || s.UFFD && mode != "load" {
		return errors.New("boot mode does not match recorded spawn")
	}
	if err := s.SpawnConfiguration.Validate(mode == "load", c.MaxCaptureMiB); err != nil {
		return err
	}
	if err := authorizeSlotBoot(c, s, inventory); err != nil {
		return err
	}
	configuration := s.SpawnConfiguration
	drive := s.driveLimit(c)
	var network *firecracker.NetworkRateLimitConfig
	if !s.AirGapped {
		network = qos.ClampNetwork(c.NetworkRateLimit, configuration.NetworkRateLimit)
	}
	if mode == "load" {
		backend, sock := firecracker.MemBackendFile, ""
		if s.UFFD {
			backend, sock = firecracker.MemBackendUffd, firecracker.JailUFFDSock
		}
		load := firecracker.SnapshotLoadPayload(backend, sock)
		load["resume_vm"] = false
		if s.AirGapped {
			delete(load, "network_overrides")
		}
		if err := api(ctx, http.MethodPut, "/snapshot/load", load); err != nil {
			return err
		}
		// Template and workload snapshots can both contain stale limiters.
		// Align every device, including unoccupied slots, before any resume.
		if err := patchDrive(ctx, api, drive, "rootfs", ""); err != nil {
			return err
		}
		for i := range configuration.VolumeSlots {
			var target string
			if volumeSlotOccupied(configuration.VolumePaths, i) {
				target = firecracker.JailVolumeImage(i)
			}
			if err := patchDrive(ctx, api, drive, firecracker.VolumeDriveID(i), target); err != nil {
				return err
			}
		}
		for i := range configuration.ReadOnlyDrives {
			if err := patchDrive(ctx, api, drive, firecracker.ReadOnlyDriveID(i), ""); err != nil {
				return err
			}
		}
		if !s.AirGapped {
			if network == nil {
				network = &firecracker.NetworkRateLimitConfig{}
			}
			body := map[string]any{"iface_id": "eth0"}
			network.ApplyPATCH(body)
			if err := api(ctx, http.MethodPatch, "/network-interfaces/eth0", body); err != nil {
				return err
			}
		}
		if s.verifyRestoredVsock() {
			return nil // boot verifies the captured vsock before resuming.
		}
		return resumeMonitor(ctx, api)
	}
	putDrive := func(id, path string, root, readOnly bool) error {
		body := map[string]any{"drive_id": id, "path_on_host": path, "is_root_device": root, "is_read_only": readOnly}
		if !readOnly {
			body["discard"] = true
		}
		if drive != nil {
			body["rate_limiter"] = drive.PUTPayload()
		}
		return api(ctx, http.MethodPut, "/drives/"+id, body)
	}
	for _, request := range []struct {
		path string
		body any
	}{
		{"/machine-config", map[string]any{"vcpu_count": configuration.VCPUs, "mem_size_mib": configuration.MemoryMiB, "track_dirty_pages": true}},
		{"/boot-source", map[string]any{"kernel_image_path": firecracker.JailKernel, "boot_args": configuration.BootArgs}},
	} {
		if err := api(ctx, http.MethodPut, request.path, request.body); err != nil {
			return err
		}
	}
	if err := putDrive("rootfs", firecracker.JailDisk, true, false); err != nil {
		return err
	}
	if !s.AirGapped {
		body := map[string]any{
			"iface_id": "eth0", "host_dev_name": "tap0", "guest_mac": fmt.Sprintf("02:fc:00:00:%02x:%02x", s.Index>>8, s.Index&255),
		}
		if network != nil {
			network.ApplyPUT(body)
		}
		if err := api(ctx, http.MethodPut, "/network-interfaces/eth0", body); err != nil {
			return err
		}
	}
	if err := api(ctx, http.MethodPut, "/entropy", map[string]any{
		"rate_limiter": map[string]any{"bandwidth": map[string]any{"size": 65536, "refill_time": 1000}},
	}); err != nil {
		return err
	}
	for i := range configuration.VolumeSlots {
		if err := putDrive(firecracker.VolumeDriveID(i), firecracker.JailVolumePlaceholder(i), false, false); err != nil {
			return err
		}
	}
	for i := range configuration.ReadOnlyDrives {
		if err := putDrive(firecracker.ReadOnlyDriveID(i), firecracker.JailReadOnlyDrive(i), false, true); err != nil {
			return err
		}
	}
	if configuration.Balloon != nil {
		if err := api(ctx, http.MethodPut, "/balloon", configuration.Balloon); err != nil {
			return err
		}
	}
	if configuration.Vsock != nil {
		if err := api(ctx, http.MethodPut, "/vsock", configuration.Vsock); err != nil {
			return err
		}
	}
	return api(ctx, http.MethodPut, "/actions", map[string]any{"action_type": "InstanceStart"})
}

// Firecracker needed to create api.sock, but from now on it needs only
// search permission on /run to reach the separately mounted UFFD socket.
func prebootAPISocket(run *os.File) (*os.File, error) {
	if err := setOwnerMode(run, 0, 0, 0755); err != nil {
		return nil, err
	}
	socket, err := beneath(run, "api.sock", unix.O_PATH, 0)
	if err != nil {
		return nil, err
	}
	status, err := statFile(socket)
	if err != nil || status.Mode&unix.S_IFMT != unix.S_IFSOCK || status.Uid != 0 || status.Mode&0077 != 0 {
		socket.Close()
		return nil, errors.New("preboot API socket is not root-only")
	}
	return socket, nil
}

func handoffBootSocket(socket *os.File, uid, gid int) error {
	if err := os.Chmod(fdPath(int(socket.Fd())), 0600); err != nil {
		return err
	}
	return unix.Fchownat(int(socket.Fd()), "", uid, gid, unix.AT_EMPTY_PATH)
}

func handoffVsock(root *os.File, path string, uid, gid int) error {
	dir, err := beneath(root, firecracker.JailVsockDir[1:], unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	// Stop replacements before pinning the control socket; publish the
	// directory last. The separately mounted sharedfs listener retains its
	// node ownership and slot-group connect permission.
	if err := setOwnerMode(dir, 0, 0, 0700); err != nil {
		return err
	}
	socket, err := beneath(dir, filepath.Base(path), unix.O_PATH, 0)
	if err != nil {
		return err
	}
	defer socket.Close()
	st, err := statFile(socket)
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return errors.New("invalid vsock socket")
	}
	if err := handoffBootSocket(socket, uid, gid); err != nil {
		return err
	}
	return dir.Chmod(0755)
}

func (h *authority) boot(peerGID int, s state, mode string) (result error) {
	if s.ExecutionStarted {
		return errors.New("guest execution already started")
	}
	// Any failure after monitor spawn retains exact custody and kills that monitor;
	// its API socket is never exposed to the node on a half-completed boot.
	defer func() {
		if result != nil {
			result = errors.Join(result, firecracker.KillIdentity(s.VMM))
		}
	}()
	if alive, err := live(s.VMM); err != nil || !alive {
		return errors.New("recorded VMM unavailable before first execution")
	}
	var inventory []netip.Addr
	if !s.AirGapped {
		var err error
		inventory, _, err = h.inspectNetworkWithInventory(s)
		if err != nil {
			return err
		}
	}
	root, err := beneath(h.vms, s.ID+"/root", unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer root.Close()
	run, err := beneath(root, "run", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer run.Close()
	socket, err := prebootAPISocket(run)
	if err != nil {
		return err
	}
	defer socket.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client := monitorClient(run, s.VMM)
	defer client.CloseIdleConnections()
	api := monitorMutation(client)
	return h.currentBootPolicy(func(configuration firecracker.JailConfig) error {
		if err := executeFirstGuest(ctx, configuration, s, mode, inventory, api); err != nil {
			return err
		}
		if mode == "load" && s.verifyRestoredVsock() {
			if err := verifyRestoreVsock(ctx, client, s.AirGapped, s.SpawnConfiguration.Vsock); err != nil {
				return err
			}
			if err := resumeMonitor(ctx, api); err != nil {
				return err
			}
		}
		s.recordBoot(configuration)
		if err := h.save(s); err != nil {
			return err
		}
		if vsock := s.SpawnConfiguration.Vsock; vsock != nil {
			if err := handoffVsock(root, vsock.UDSPath, configuration.NodeUID, peerGID); err != nil {
				return err
			}
		}
		return handoffBootSocket(socket, configuration.NodeUID, peerGID)
	})
}

func monitorClient(run *os.File, vmm firecracker.RunIdentity) *http.Client {
	const timeout = 10 * time.Second
	path := fmt.Sprintf("/proc/self/fd/%d/api.sock", run.Fd())
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		// net/http can detach a dial from the request deadline.
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		var dialer net.Dialer
		for delay := 200 * time.Microsecond; ; delay = min(2*delay, 25*time.Millisecond) {
			conn, err := dialer.DialContext(ctx, "unix", path)
			// bind publishes api.sock before listen. Only a refused connect
			// is safe to retry here; never replay a monitor mutation.
			if !errors.Is(err, unix.ECONNREFUSED) {
				return conn, err
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(delay):
			}
			if alive, liveErr := live(vmm); liveErr != nil || !alive {
				return nil, errors.Join(err, liveErr)
			}
		}
	}}
	return &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func monitorMutation(client *http.Client) firstExecutionAPI {
	return func(ctx context.Context, method, path string, body any) error {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		request, err := http.NewRequestWithContext(ctx, method, "http://firecracker"+path, bytes.NewReader(raw))
		if err != nil {
			return err
		}
		request.Header.Set("Content-Type", "application/json")
		response, err := client.Do(request)
		if err != nil {
			return errors.New("VMM monitor API unavailable")
		}
		defer response.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		if response.StatusCode != http.StatusNoContent {
			return fmt.Errorf("VMM monitor API refused %s %s: HTTP %d", method, path, response.StatusCode)
		}
		return nil
	}
}

func verifyRestoreVsock(ctx context.Context, client *http.Client, airGapped bool, expected *firecracker.VsockConfig) error {
	// Firecracker v1.17 restores the vsock device, CID and jailed UDS
	// from the snapshot; do not PUT a second vsock device.
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://firecracker/vm/config", nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return errors.New("restored VMM configuration unavailable")
	}
	defer response.Body.Close()
	var configuration struct {
		Interfaces []json.RawMessage        `json:"network-interfaces"`
		Vsock      *firecracker.VsockConfig `json:"vsock"`
	}
	if response.StatusCode != http.StatusOK ||
		json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&configuration) != nil ||
		(airGapped && len(configuration.Interfaces) != 0) || configuration.Vsock == nil ||
		configuration.Vsock.GuestCID != expected.GuestCID || configuration.Vsock.UDSPath != expected.UDSPath {
		return errors.New("snapshot does not match the slot's vsock configuration")
	}
	return nil
}

func resumeMonitor(ctx context.Context, api firstExecutionAPI) error {
	return api(ctx, http.MethodPatch, "/vm", map[string]string{"state": "Resumed"})
}

func (h *authority) resume(ctx context.Context, s state) error {
	if !s.ExecutionStarted {
		return errors.New("guest has not started")
	}
	if alive, err := live(s.VMM); err != nil || !alive {
		return errors.Join(errors.New("recorded VMM unavailable for resume"), err)
	}
	if s.AirGapped {
		if err := authorizeAirGappedSlot(h.config, s); err != nil {
			return err
		}
	} else if err := h.inspectNetwork(s); err != nil {
		return err
	}
	run, err := beneath(h.vms, s.ID+"/root/run", unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer run.Close()
	client := monitorClient(run, s.VMM)
	defer client.CloseIdleConnections()
	return resumeMonitor(ctx, monitorMutation(client))
}

func boot(s state, mode string) error {
	return current.boot(current.gid, s, mode)
}

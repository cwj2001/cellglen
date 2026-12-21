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

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

type firstExecutionAPI func(context.Context, string, string, any) error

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
	if mode == "load" {
		backend := firecracker.MemBackendFile
		if s.UFFD {
			backend = firecracker.MemBackendUffd
		}
		load := firecracker.SnapshotLoadPayload(backend, firecracker.JailUFFDSock)
		count := len(s.SpawnConfiguration.VolumePaths)
		load["resume_vm"] = count == 0
		if err := api(ctx, http.MethodPut, "/snapshot/load", load); err != nil {
			return err
		}
		if count == 0 {
			return nil
		}
		// Restore the captured topology, switch only the provisioned slots,
		// and then resume. No guest I/O can race against the drive switches.
		for i := range count {
			id := firecracker.VolumeDriveID(i)
			if err := api(ctx, http.MethodPatch, "/drives/"+id, map[string]string{
				"drive_id": id, "path_on_host": firecracker.JailVolumeImage(i),
			}); err != nil {
				return err
			}
		}
		return api(ctx, http.MethodPatch, "/vm", map[string]string{"state": "Resumed"})
	}
	configuration := s.SpawnConfiguration
	for _, request := range []struct {
		path string
		body any
	}{
		{"/machine-config", map[string]any{"vcpu_count": configuration.VCPUs, "mem_size_mib": configuration.MemoryMiB, "track_dirty_pages": true}},
		{"/boot-source", map[string]any{"kernel_image_path": firecracker.JailKernel, "boot_args": configuration.BootArgs}},
		{"/drives/rootfs", map[string]any{"drive_id": "rootfs", "path_on_host": firecracker.JailDisk, "is_root_device": true, "is_read_only": false, "discard": true}},
		{"/network-interfaces/eth0", map[string]any{"iface_id": "eth0", "host_dev_name": "tap0", "guest_mac": fmt.Sprintf("02:fc:00:00:%02x:%02x", s.Index>>8, s.Index&255)}},
		{"/entropy", map[string]any{
			"rate_limiter": map[string]any{
				"bandwidth": map[string]any{"size": 65536, "refill_time": 1000},
			},
		}},
	} {
		if err := api(ctx, http.MethodPut, request.path, request.body); err != nil {
			return err
		}
	}
	for i := range configuration.VolumeSlots {
		id := firecracker.VolumeDriveID(i)
		if err := api(ctx, http.MethodPut, "/drives/"+id, map[string]any{
			"drive_id": id, "path_on_host": firecracker.JailVolumePlaceholder(i), "is_root_device": false, "is_read_only": false, "discard": true,
		}); err != nil {
			return err
		}
	}
	for i := range configuration.ReadOnlyDrives {
		id := firecracker.ReadOnlyDriveID(i)
		if err := api(ctx, http.MethodPut, "/drives/"+id, map[string]any{
			"drive_id": id, "path_on_host": firecracker.JailReadOnlyDrive(i), "is_root_device": false, "is_read_only": true,
		}); err != nil {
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
	// Stop replacements before pinning the socket; publish the directory last.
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
	inventory, _, err := h.inspectNetworkWithInventory(s)
	if err != nil {
		return err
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
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", fmt.Sprintf("/proc/self/fd/%d/api.sock", run.Fd()))
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	api := func(ctx context.Context, method, path string, body any) error {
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
			return errors.New("first-execution API unavailable")
		}
		defer response.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		if response.StatusCode != 204 {
			return fmt.Errorf("first-execution API refused %s %s: HTTP %d", method, path, response.StatusCode)
		}
		return nil
	}
	return h.currentBootPolicy(func(configuration firecracker.JailConfig) error {
		if err := executeFirstGuest(ctx, configuration, s, mode, inventory, api); err != nil {
			return err
		}
		s.ExecutionStarted = true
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

func boot(s state, mode string) error {
	return current.boot(current.gid, s, mode)
}

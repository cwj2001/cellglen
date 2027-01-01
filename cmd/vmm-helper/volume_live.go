package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

// These verbs use a zero-based drive slot, never the helper's network slot.
// Dispatch before the generic lifecycle flag parser, under its policy lock.
func (h *authority) runVolAttach(args []string) error {
	ro := len(args) == 7 && args[6] == "--read-only"
	if len(args) != 6 && !ro || args[4] != "--image" {
		return errors.New("expected --id ID --slot N --image PATH [--read-only]")
	}
	id, slot, err := volumeArgs(args[:4])
	if err != nil {
		return err
	}
	// --read-only describes guest policy, not the monitor's open mode.
	return h.attachVolume(id, slot, args[5])
}

func (h *authority) runVolDetach(args []string) error {
	id, slot, err := volumeArgs(args)
	if err != nil {
		return err
	}
	return h.detachVolume(id, slot)
}

func volumeArgs(args []string) (string, int, error) {
	if len(args) != 4 || args[0] != "--id" || !identifier.MatchString(args[1]) || args[2] != "--slot" ||
		len(args[3]) != 1 || args[3][0] < '0' || args[3][0] >= '0'+firecracker.MaxVolumeSlots {
		return "", 0, errors.New("expected --id ID --slot N")
	}
	return args[1], int(args[3][0] - '0'), nil
}

// The local and object drivers both create private, fenced working copies.
// The node's state directory is configurable; pin both private directories
// in the staging suffix before inspecting or granting access to the image.
var stagedVolumeName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}-fence-[1-9][0-9]{0,19}\.ext4$`)

func (h *authority) openLiveVolumeImage(id, path string, uid int) (*os.File, error) {
	dir, name := filepath.Dir(path), filepath.Base(path)
	parent := filepath.Dir(dir)
	if !filepath.IsAbs(path) || path != filepath.Clean(path) || !stagedVolumeName.MatchString(name) ||
		filepath.Base(parent) != "staged-volumes" || filepath.Base(dir) != id {
		return nil, errors.New("volume image outside sandbox staging tree")
	}
	root, err := absolute(parent, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	stage, err := beneath(root, id, unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer stage.Close()
	for _, d := range []*os.File{root, stage} {
		st, err := statFile(d)
		if err != nil || int(st.Uid) != h.config.NodeUID || st.Mode&07777 != 0700 {
			return nil, errors.New("volume staging directory must be private and node-owned")
		}
	}
	pin, err := beneath(stage, name, unix.O_PATH, 0)
	if err != nil {
		return nil, err
	}
	defer pin.Close()
	st, err := statFile(pin)
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || int(st.Uid) != h.config.NodeUID || st.Nlink != 1 || st.Size < 512 || st.Size%512 != 0 {
		return nil, errors.New("invalid staged volume inode")
	}
	// A newly staged image starts private (0600). Like boot, grant only
	// this VMM's group access, without reopening the caller's pathname.
	image, err := os.Open(fdPath(int(pin.Fd())))
	if err != nil {
		return nil, err
	}
	if st.Mode&07777 == 0600 {
		if err := setOwnerMode(image, h.config.NodeUID, uid, 0660); err != nil {
			image.Close()
			return nil, err
		}
	}
	st, err = statFile(image)
	if err != nil || st.Nlink != 1 || int(st.Uid) != h.config.NodeUID || int(st.Gid) != uid || st.Mode&07777 != 0660 {
		image.Close()
		return nil, errors.New("volume must be node-owned with slot group and mode 0660")
	}
	return image, nil
}

func (h *authority) cloneLiveVolumeImage(id, path string, uid int) (*os.File, error) {
	img, err := h.openLiveVolumeImage(id, path, uid)
	if err != nil {
		return nil, err
	}
	defer img.Close()
	// PATCH always reopens volN O_RDWR, just like boot. Read-only leases
	// use a disposable stage and enforce read-only access inside the guest.
	return cloneMount(img, false)
}

// Hold one pidfd across both proc lookups. Separate start-time reads alone
// cannot prove that the original thread group survived between them.
func pinVolumeNamespace(run firecracker.RunIdentity, jail *os.File) (ns, root *os.File, err error) {
	pidfd, err := unix.PidfdOpen(run.PID, 0)
	if err != nil {
		return nil, nil, err
	}
	defer unix.Close(pidfd)
	if alive, err := live(run); err != nil || !alive {
		return nil, nil, errors.Join(errors.New("VMM identity mismatch"), err)
	}
	proc := "/proc/" + strconv.Itoa(run.PID)
	ns, err = os.Open(proc + "/ns/mnt")
	if err != nil {
		return nil, nil, err
	}
	root, err = os.Open(proc + "/root")
	if err != nil {
		ns.Close()
		return nil, nil, err
	}
	actual, e1 := root.Stat()
	expected, e2 := jail.Stat()
	alive, e3 := live(run)
	n, e4 := pollImmediateWith(context.Background(), []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}, unix.Poll)
	if e1 != nil || e2 != nil || !os.SameFile(actual, expected) || !alive || e3 != nil || n != 0 || e4 != nil {
		ns.Close()
		root.Close()
		return nil, nil, errors.Join(errors.New("VMM or jail identity changed"), e1, e2, e3, e4)
	}
	return ns, root, nil
}

const (
	volumeAttach = 1
	volumeDetach = 2
)

// VMMV v1, synchronized with cmd/vmm-jailer/main.c. No path crosses the
// socket. The native, single-threaded jailer is mandatory for setns.
func volumeRequest(op, slot int, cold bool) ([8]byte, error) {
	if op != volumeAttach && op != volumeDetach || slot < 0 || slot >= firecracker.MaxVolumeSlots || cold && op != volumeAttach {
		return [8]byte{}, errors.New("invalid live volume request")
	}
	r := [8]byte{'V', 'M', 'M', 'V', 1, byte(op), byte(slot)}
	if cold {
		r[7] = 1
	}
	return r, nil
}

func runVolumeJailer(jailer, ns, mount *os.File, slot int, cold bool) error {
	op := volumeDetach
	if mount != nil {
		op = volumeAttach
	}
	request, err := volumeRequest(op, slot, cold)
	if err != nil {
		return err
	}
	parent, child, err := requestSocket()
	if err != nil {
		return err
	}
	defer child.Close()
	_, err = parent.Write(request[:])
	if err = errors.Join(err, parent.Close()); err != nil {
		return err
	}
	files := []*os.File{child, ns}
	if mount != nil {
		files = append(files, mount)
	}
	cmd := jailCommand("", jailer, files)
	cmd.Dir = "/"
	if msg, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("live volume jailer: %w: %s", err, strings.TrimSpace(string(msg)))
	}
	return nil
}

// Sparse startup paths use the slot's own jailed placeholder as the marker,
// not an empty host path (which is invalid in SpawnConfiguration).
func volumeSlotOccupied(paths []string, slot int) bool {
	return slot < len(paths) && paths[slot] != firecracker.JailVolumePlaceholder(slot)
}

func (h *authority) attachVolume(id string, slot int, imagePath string) error {
	if imagePath == "" {
		return errors.New("volume image required")
	}
	return h.changeVolume(id, slot, imagePath)
}

func (h *authority) detachVolume(id string, slot int) error {
	return h.changeVolume(id, slot, "")
}

func (h *authority) changeVolume(id string, slot int, path string) error {
	return h.withID(id, 0, func(s state) error {
		cfg := s.SpawnConfiguration
		if !s.ExecutionStarted || slot < 0 || slot >= cfg.VolumeSlots || cfg.VolumeSlots > firecracker.MaxVolumeSlots || len(cfg.VolumePaths) > cfg.VolumeSlots {
			return errors.New("invalid live volume slot or guest not started")
		}
		if path != "" && (volumeSlotOccupied(cfg.VolumePaths, slot) || slices.Contains(cfg.VolumePaths, path) || slices.Contains(cfg.ReadOnlyDrives, path)) {
			return errors.New("volume slot or image already in use")
		}
		jail, err := beneath(h.vms, id+"/root", unix.O_PATH|unix.O_DIRECTORY, 0)
		if err != nil {
			return err
		}
		defer jail.Close()
		ns, root, err := pinVolumeNamespace(s.VMM, jail)
		if err != nil {
			return err
		}
		defer ns.Close()
		defer root.Close()
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		jailer := resolveJailerBinary(exe, 0, h.config.JailerPath)
		if jailer == nil {
			return errors.New("live volumes require a trusted native vmm-jailer")
		}
		defer jailer.Close()
		run, err := beneath(root, "run", unix.O_PATH|unix.O_DIRECTORY, 0)
		if err != nil {
			return err
		}
		defer run.Close()
		client := monitorClient(run, s.VMM)
		defer client.CloseIdleConnections()
		uid, err := h.config.VMMUID(s.Index)
		if err != nil {
			return err
		}
		var source *os.File
		if path != "" {
			source, err = h.cloneLiveVolumeImage(id, path, uid)
			if err != nil {
				return err
			}
			defer source.Close()
		} else if s.SnapshotID == "" {
			// A cold boot with an initial volume has no separate placeholder.
			// Promote it once, including when retrying a refused PATCH.
			orig, err := beneath(root, firecracker.JailVolumePlaceholder(slot)[1:], unix.O_PATH, 0)
			if err != nil {
				return err
			}
			defer orig.Close()
			st, err := statFile(orig)
			if err != nil {
				return err
			}
			if st.Uid != 0 {
				if int(st.Uid) != h.config.NodeUID || int(st.Gid) != uid || st.Mode&unix.S_IFMT != unix.S_IFREG {
					return errors.New("invalid cold volume")
				}
				mount, err := cloneMount(orig, false)
				if err != nil {
					return err
				}
				defer mount.Close()
				if err := runVolumeJailer(jailer, ns, mount, slot, true); err != nil {
					return err
				}
			}
		}
		return switchVolume(s, slot, path, s.driveLimit(h.config), monitorMutation(client), func(attach bool) error {
			if attach {
				return runVolumeJailer(jailer, ns, source, slot, false)
			}
			return runVolumeJailer(jailer, ns, nil, slot, false)
		}, h.save)
	})
}

// Keep the slot lock across publication, PATCH and rollback. PATCH reopens
// the disk, updates capacity and notifies the guest via a config interrupt.
func switchVolume(s state, slot int, path string, limit *firecracker.TokenBucketLimit, api firstExecutionAPI, mount func(bool) error, save func(state) error) error {
	id := firecracker.VolumeDriveID(slot)
	patch := func(target string) error {
		return patchDrive(context.Background(), api, limit, id, target)
	}
	// A live policy can introduce faster pacing after boot. Keep it for
	// this execution, including a compensating PATCH, but not the host rates.
	bytes, ops := limit.FastRefill()
	if bytes && !s.DriveFastRefillBytes || ops && !s.DriveFastRefillOps {
		s.DriveFastRefillBytes = s.DriveFastRefillBytes || bytes
		s.DriveFastRefillOps = s.DriveFastRefillOps || ops
		// Attach already saves custody before PATCH. Detach must first
		// persist pacing with the old path still occupied, even on a lost ACK.
		if path == "" {
			if err := save(s); err != nil {
				return err
			}
		}
	}
	updated := s
	paths := slices.Clone(s.SpawnConfiguration.VolumePaths)
	if path != "" {
		for len(paths) < slot {
			paths = append(paths, firecracker.JailVolumePlaceholder(len(paths)))
		}
		if slot == len(paths) {
			paths = append(paths, path)
		} else {
			paths[slot] = path
		}
		updated.SpawnConfiguration.VolumePaths = paths
		if err := mount(true); err != nil {
			return err
		}
		// Record custody before the monitor can hold the image open.
		err := save(updated)
		var reset error
		if err == nil {
			err = patch(firecracker.JailVolumeImage(slot))
			if err == nil {
				return nil
			}
			// A lost API response does not prove that the old disk is still
			// open. Switch back before removing the attachment mount.
			reset = patch(firecracker.JailVolumePlaceholder(slot))
		}
		if reset != nil {
			// The monitor may still hold the attachment. Keep both its
			// mount and the durable slot record until a proven detach.
			return errors.Join(firecracker.ErrVolumeChangeUnknown, err, reset)
		}
		if undo := mount(false); undo != nil {
			return errors.Join(firecracker.ErrVolumeChangeUnknown, err, undo)
		}
		if restore := save(s); restore != nil {
			return errors.Join(firecracker.ErrVolumeChangeUnknown, err, restore)
		}
		return err
	}
	if err := patch(firecracker.JailVolumePlaceholder(slot)); err != nil {
		return err
	}
	if err := mount(false); err != nil {
		return err
	}
	if slot < len(paths) {
		paths[slot] = firecracker.JailVolumePlaceholder(slot)
		for len(paths) > 0 && !volumeSlotOccupied(paths, len(paths)-1) {
			paths = paths[:len(paths)-1]
		}
	}
	updated.SpawnConfiguration.VolumePaths = paths
	return save(updated)
}

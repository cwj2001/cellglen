// Package firecracker owns Firecracker processes and their local state.
// Every VMM runs jailed by vmm-helper; inside its root the paths are constant
// (see Jail* below), so snapshots are independent of host layout.
package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type VM struct {
	ID  string
	Dir string
}
type Machine struct {
	VCPUs     int
	MemoryMiB int
}
type Network struct {
	Namespace string
	TapName   string
	GuestMAC  string
}

// Placement names a child beneath the operator-configured cgroupRoot.
// An empty name places the VMM in cgroupRoot itself, never the sudo session.
type Placement struct{ Name string }
type RunIdentity struct {
	PID        int
	StartTicks uint64
}

type Status struct {
	Run   RunIdentity `json:"run"`
	Alive bool        `json:"alive"`
	Slot  int         `json:"slot"`
	UFFD  bool        `json:"uffd"`
	Pager RunIdentity `json:"pager,omitzero"`
}
type ListEntry struct {
	ID        string      `json:"id"`
	Slot      int         `json:"slot"`
	Run       RunIdentity `json:"run"`
	Alive     bool        `json:"alive"`
	UFFD      bool        `json:"uffd"`
	Pager     RunIdentity `json:"pager,omitzero"`
	Namespace string      `json:"namespace"`
}
type Snapshot struct{ Mem, State string }

// Paths as seen by the jailed VMM. Host paths never reach the Firecracker API.
const (
	JailBinary = "/firecracker"
	JailKernel = "/kernel"
	JailDisk   = "/rootfs.ext4"
	jailMem    = "/restore/snapshot.mem"
	jailState  = "/restore/snapshot.state"
	jailOut    = "/out"
)

type Driver struct {
	Root, Helper string
	DiskLimits   RootfsLimits

	uffdMu       sync.Mutex
	uffdHandlers map[string]*UFFDHandler

	// Defaults to LoadJailConfig; tests can supply a non-root fixture.
	loadAPIJailConfig func(string) (JailConfig, error)
}

var validID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
var validTemplateSnapshotID = regexp.MustCompile(`^template-[0-9a-f]{64}$`)

// ValidSnapshotID accepts ordinary capture IDs and the full canonical pristine
// template digest. The template exception is not a native VM/sandbox ID rule.
func ValidSnapshotID(id string) bool {
	return validID.MatchString(id) || validTemplateSnapshotID.MatchString(id)
}

func (d *Driver) vm(id string) (VM, error) {
	if !validID.MatchString(id) {
		return VM{}, fmt.Errorf("invalid VM id %q", id)
	}
	if !filepath.IsAbs(d.Root) {
		return VM{}, errors.New("Firecracker root must be absolute")
	}
	return VM{id, filepath.Join(d.Root, "vms", id)}, nil
}

type startOptions struct {
	configuration SpawnConfiguration
	snapshotID    string
	uffd          bool
}

// start materializes the per-VM disk and has the helper spawn the jailed VMM.
func (d *Driver) start(ctx context.Context, id, rootfs string, n Network, p Placement, opts startOptions) (RunIdentity, error) {
	v, err := d.vm(id)
	if err != nil {
		return RunIdentity{}, err
	}
	if !filepath.IsAbs(rootfs) || !filepath.IsAbs(d.Helper) {
		return RunIdentity{}, errors.New("helper and rootfs must be absolute")
	}
	var expectedRawBytes int64
	if d.DiskLimits.MaxDiskBytes > 0 || d.DiskLimits.MaxInodes > 0 {
		geom, err := ValidateRootfsQuota(rootfs, 0, d.DiskLimits.MaxDiskBytes, d.DiskLimits.MaxInodes)
		if err != nil {
			return RunIdentity{}, err
		}
		expectedRawBytes = geom.RawBytes
	}
	index, err := strconv.Atoi(strings.TrimPrefix(n.Namespace, "cgvm-"))
	if err != nil || n.Namespace != fmt.Sprintf("cgvm-%d", index) || index < 1 || index > 32767 {
		return RunIdentity{}, errors.New("invalid network namespace")
	}
	if err = os.MkdirAll(filepath.Dir(v.Dir), 0700); err != nil {
		return RunIdentity{}, err
	}
	if err = os.MkdirAll(v.Dir, 0700); err != nil {
		return RunIdentity{}, err
	}
	target := filepath.Join(v.Dir, "rootfs.ext4")
	if rootfs != target {
		if out, e := exec.CommandContext(ctx, "cp", "--reflink=auto", "--sparse=always", "--", rootfs, target).CombinedOutput(); e != nil {
			return RunIdentity{}, fmt.Errorf("reflink rootfs: %w: %s", e, out)
		}
		if d.DiskLimits.MaxDiskBytes > 0 || d.DiskLimits.MaxInodes > 0 {
			if _, err = ValidateRootfsQuota(target, expectedRawBytes, d.DiskLimits.MaxDiskBytes, d.DiskLimits.MaxInodes); err != nil {
				return RunIdentity{}, err
			}
		}
	}
	if err = os.Chmod(target, 0600); err != nil {
		return RunIdentity{}, err
	}
	args := []string{"spawn", "--id", id, "--slot", strconv.Itoa(index)}
	mode := "cold"
	if opts.snapshotID != "" {
		mode = "load"
		args = append(args, "--snapshot", opts.snapshotID)
		if opts.uffd {
			args = append(args, "--uffd")
		}
	}
	if p.Name != "" {
		args = append(args, "--group", p.Name)
	}
	payload, err := json.Marshal(opts.configuration)
	if err != nil {
		return RunIdentity{}, err
	}
	out, err := d.helperInput(ctx, payload, args...)
	if err != nil {
		return RunIdentity{}, err
	}
	var r RunIdentity
	if err = json.Unmarshal(out, &r); err != nil {
		return r, err
	}
	// The monitor socket remains root-only until root performs the first guest
	// execution under current-policy authorization and hands the socket over.
	_, err = d.helper(ctx, "boot", "--id", id, "--slot", strconv.Itoa(index), "--mode", mode)
	return r, err
}
func stderr(err error) string {
	var e *exec.ExitError
	if errors.As(err, &e) {
		return string(e.Stderr)
	}
	return ""
}
func (d *Driver) Boot(ctx context.Context, id string, m Machine, rootfs string, n Network, p Placement, args string) (r RunIdentity, err error) {
	if m.VCPUs < 1 || m.MemoryMiB < 1 {
		return r, errors.New("invalid machine size")
	}
	return d.start(ctx, id, rootfs, n, p, startOptions{configuration: SpawnConfiguration{VCPUs: m.VCPUs, MemoryMiB: m.MemoryMiB, BootArgs: args}})
}
func (d *Driver) Restore(ctx context.Context, id string, s Snapshot, rootfs string, n Network, p Placement) (RunIdentity, error) {
	if !filepath.IsAbs(s.Mem) || !filepath.IsAbs(s.State) {
		return RunIdentity{}, errors.New("snapshot paths must be absolute")
	}
	snapshot, err := d.snapshotID(s)
	if err != nil {
		return RunIdentity{}, err
	}
	return d.start(ctx, id, rootfs, n, p, startOptions{snapshotID: snapshot})
}

// RestoreWithUFFD uses the caller's listener as the only RAM source. Mem
// may be omitted for a diff; only the snapshot ID and mode go to root.
func (d *Driver) RestoreWithUFFD(ctx context.Context, id string, s Snapshot, rootfs string, n Network, p Placement, uffdSock string) (RunIdentity, error) {
	snapshot, err := d.snapshotID(s)
	if err != nil {
		return RunIdentity{}, err
	}
	expected, err := d.UFFDSocketPath(id)
	if err != nil {
		return RunIdentity{}, err
	}
	if uffdSock != expected || filepath.Clean(d.Root) != d.Root {
		return RunIdentity{}, errors.New("UFFD socket must be the VM's canonical uffd.sock")
	}
	if err := checkUFFDSocket(filepath.Dir(expected), os.Geteuid()); err != nil {
		return RunIdentity{}, fmt.Errorf("check UFFD socket: %w", err)
	}
	return d.start(ctx, id, rootfs, n, p, startOptions{snapshotID: snapshot, uffd: true})
}
func (d *Driver) Pause(ctx context.Context, id string) error {
	return d.api(ctx, id, "PATCH", "/vm", map[string]string{"state": "Paused"})
}
func (d *Driver) Resume(ctx context.Context, id string) error {
	if _, err := InspectNetwork(ctx, d.Helper, id, 0); err != nil {
		return err
	}
	return d.api(ctx, id, "PATCH", "/vm", map[string]string{"state": "Resumed"})
}

// CreateSnapshot has the jailed VMM write a Full snapshot into its private
// output directory, then the helper adopts the files into dest (node-owned,
// existing). The VMM never gets write access outside its jail.
func (d *Driver) CreateSnapshot(ctx context.Context, id, dest string) error {
	return d.createSnapshot(ctx, id, dest, "Full")
}

// CreateDiffSnapshot creates a Diff snapshot and adopts it into dest under
// the same jail and destination rules as CreateSnapshot.
func (d *Driver) CreateDiffSnapshot(ctx context.Context, id, dest string) error {
	return d.createSnapshot(ctx, id, dest, "Diff")
}

func (d *Driver) createSnapshot(ctx context.Context, id, dest, snapshotType string) error {
	if _, err := d.vm(id); err != nil {
		return err
	}
	snapshot, err := d.snapshotDirID(dest)
	if err != nil {
		return err
	}
	if err = d.api(ctx, id, "PUT", "/snapshot/create", map[string]any{
		"snapshot_type":       snapshotType,
		"snapshot_path":       jailOut + "/snapshot.state",
		"mem_file_path":       jailOut + "/snapshot.mem",
		"sync_snapshot_files": true,
	}); err != nil {
		return err
	}
	_, err = d.helper(ctx, "adopt", "--id", id, "--snapshot", snapshot)
	return err
}

// State reports the VMM's own instance state ("Running", "Paused", ...). It is
// an observation of the last completed transition, never an ACK for one.
func (d *Driver) State(ctx context.Context, id string) (string, error) {
	out, err := d.call(ctx, id, "GET", "/", nil, 200)
	if err != nil {
		return "", err
	}
	var info struct {
		ID    string `json:"id"`
		State string `json:"state"`
	}
	if json.Unmarshal(out, &info) != nil || info.ID != id || info.State == "" {
		return "", errors.New("Firecracker instance info is invalid")
	}
	return info.State, nil
}
func (d *Driver) api(ctx context.Context, id, method, path string, body any) error {
	_, err := d.call(ctx, id, method, path, body, 204)
	return err
}
func (d *Driver) call(ctx context.Context, id, method, path string, body any, want int) ([]byte, error) {
	if path == "/actions" || path == "/snapshot/load" {
		return nil, errors.New("first guest execution is helper-owned")
	}
	if _, err := d.vm(id); err != nil {
		return nil, err
	}
	load := d.loadAPIJailConfig
	if load == nil {
		load = LoadJailConfig
	}
	config, err := load(JailConfigPath)
	if err != nil {
		return nil, err
	}
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(b)
	}
	// sun_path is 108 bytes; deep Homes plus SID-length VM ids exceed it. Dial
	// through a directory descriptor so the socket path length is constant.
	dirfd, err := unix.Open(filepath.Join(config.StateDir, "vms", id, "root", "run"), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dirfd)
	sock := fmt.Sprintf("/proc/self/fd/%d/api.sock", dirfd)
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, method, "http://firecracker"+path, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Transport: transport, Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if resp.StatusCode != want {
		return nil, fmt.Errorf("Firecracker %s %s: %s: %s", method, path, resp.Status, out)
	}
	return out, nil
}

// Reaping between open and read of /proc/<pid>/stat can return ESRCH.
func isProcStatGone(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH)
}

// ProcessIdentity reads the kernel process start time, preventing PID reuse errors.
func ProcessIdentity(pid int) (RunIdentity, bool, error) {
	// Pin the group before reading its identity. Reading stat first could pair
	// an exited group's start ticks with a recycled PID's live pidfd.
	fd, err := unix.PidfdOpen(pid, 0)
	if errors.Is(err, unix.ESRCH) {
		return RunIdentity{}, false, nil
	}
	if err != nil {
		return RunIdentity{}, false, err
	}
	defer unix.Close(fd)
	return pinnedProcessIdentity(pid, fd)
}

func pinnedProcessIdentity(pid, fd int) (RunIdentity, bool, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if isProcStatGone(err) {
		return RunIdentity{}, false, nil
	}
	if err != nil {
		return RunIdentity{}, false, err
	}
	end := strings.LastIndexByte(string(b), ')')
	if end < 0 {
		return RunIdentity{}, false, errors.New("malformed proc stat")
	}
	fields := strings.Fields(string(b[end+1:]))
	if len(fields) < 20 {
		return RunIdentity{}, false, errors.New("short proc stat")
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return RunIdentity{}, false, err
	}
	identity := RunIdentity{pid, ticks}
	// A zombie group leader can still have live worker threads. pidfd POLLIN
	// becomes ready only after the entire thread group has exited. If the PID
	// was recycled during the stat read, the pinned original group has exited
	// and this fd is readable. Never report its replacement as live.
	exited, err := pollGroupExit(fd, 0)
	return identity, !exited, err
}

// Status includes the root-recorded paging custody of the current run.
func (d *Driver) Status(ctx context.Context, id string) (Status, error) {
	s, err := d.statusSlot(ctx, id, 0)
	if err != nil && ctx.Err() != nil {
		return Status{}, ctx.Err()
	}
	return s, err
}
func (d *Driver) statusSlot(ctx context.Context, id string, slot int) (Status, error) {
	var s Status
	if _, err := d.vm(id); err != nil {
		return s, err
	}
	args := []string{"status", "--id", id}
	if slot > 0 {
		args = append(args, "--slot", strconv.Itoa(slot))
	}
	out, err := d.helper(ctx, args...)
	if err != nil {
		return s, err
	}
	if err = json.Unmarshal(out, &s); err != nil {
		return s, err
	}
	if slot > 0 && s.Slot != 0 && s.Slot != slot {
		return s, errors.New("invalid helper slot status")
	}
	return s, nil
}
func (d *Driver) Alive(id string) (RunIdentity, bool, error) {
	return d.AliveContext(context.Background(), id)
}

// AliveContext bounds the helper status lookup by the caller's proof lifetime.
func (d *Driver) AliveContext(ctx context.Context, id string) (RunIdentity, bool, error) {
	s, err := d.Status(ctx, id)
	return s.Run, s.Alive, err
}

// KillUFFDRun fences only the observed run. The helper checks both identity
// fields under the slot lock. Normal removal still owns disk/network cleanup.
func (d *Driver) KillUFFDRun(ctx context.Context, id string, slot int, run RunIdentity) error {
	if !validID.MatchString(id) || slot < 1 || slot > 32767 || run.PID <= 0 || run.StartTicks == 0 {
		return errors.New("invalid UFFD run identity")
	}
	_, err := d.helper(ctx, "kill", "--id", id, "--slot", strconv.Itoa(slot),
		"--pid", strconv.Itoa(run.PID), "--start-ticks", strconv.FormatUint(run.StartTicks, 10))
	return err
}
func (d *Driver) Kill(ctx context.Context, id string) error {
	return d.killWithSlot(ctx, id, 0)
}
func (d *Driver) KillSlot(ctx context.Context, id string, slot int) error {
	if slot < 1 || slot > 32767 {
		return d.killWithSlot(ctx, id, 0)
	}
	return d.killWithSlot(ctx, id, slot)
}
func (d *Driver) killWithSlot(ctx context.Context, id string, slot int) (err error) {
	v, err := d.vm(id)
	if err != nil {
		return err
	}
	s, err := d.statusSlot(ctx, id, slot)
	if err != nil {
		return err
	}
	if s.Slot != 0 {
		if _, err = d.helper(ctx, "kill", "--id", id, "--slot", strconv.Itoa(s.Slot)); err != nil {
			return err
		}
	}
	// A failed status or kill is not proof of absence. Keep paging until
	// the helper has confirmed that the guest can no longer fault.
	if uffdErr := d.CloseUFFD(id); uffdErr != nil {
		defer func() { err = errors.Join(err, uffdErr) }()
	}
	if s.Slot != 0 {
		if _, err = d.helper(ctx, "clean", "--id", id, "--slot", strconv.Itoa(s.Slot)); err != nil {
			return err
		}
	}
	// This is node authority, not root authority: it owns its disk directory.
	return os.RemoveAll(v.Dir)
}

// ListEntries retains slot and process identities for recovery decisions.
func (d *Driver) ListEntries(ctx context.Context) ([]ListEntry, error) {
	out, err := d.helper(ctx, "list")
	if err != nil {
		return nil, err
	}
	var entries []ListEntry
	if err = json.Unmarshal(out, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

func (d *Driver) List() ([]string, error) {
	entries, err := d.ListEntries(context.Background())
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.Alive {
			ids = append(ids, e.ID)
		}
	}
	return ids, nil
}
func (d *Driver) helper(ctx context.Context, args ...string) ([]byte, error) {
	return d.helperInput(ctx, nil, args...)
}

func (d *Driver) helperInput(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	if len(args) > 0 {
		res, used, err := CallHelperDaemon(ctx, d.Helper, args[0], args[1:], input)
		if used {
			if res.FD != nil {
				_ = res.FD.Close()
			}
			if err != nil {
				return nil, err
			}
			return res.Output, nil
		}
	}
	command := exec.CommandContext(ctx, "sudo", append([]string{"-n", d.Helper}, args...)...)
	if len(args) > 0 && args[0] == "status" && ctx.Done() != nil {
		// A cancelled sudo process may leave a descendant holding the output
		// pipes. Bound the wait for those pipes as well as the process itself.
		command.WaitDelay = time.Second
	}
	if input != nil {
		command.Stdin = bytes.NewReader(input)
	}
	out, err := command.Output()
	if err != nil {
		return nil, fmt.Errorf("vmm-helper: %w (%s)", err, stderr(err))
	}
	return out, nil
}
func (d *Driver) snapshotDirID(dir string) (string, error) {
	id := filepath.Base(dir)
	if !ValidSnapshotID(id) || dir != filepath.Join(d.Root, "snapshots", id) {
		return "", errors.New("snapshot must be directly beneath Home/snapshots")
	}
	return id, nil
}
func (d *Driver) snapshotID(s Snapshot) (string, error) {
	dir := filepath.Dir(s.State)
	id, err := d.snapshotDirID(dir)
	if err != nil || s.State != filepath.Join(dir, "snapshot.state") || s.Mem != "" && s.Mem != filepath.Join(dir, "snapshot.mem") {
		return "", errors.New("invalid snapshot input layout")
	}
	return id, nil
}

// KillIdentity is shared with the privileged helper. It never signals a recycled PID.
func KillIdentity(r RunIdentity) error {
	fd, err := unix.PidfdOpen(r.PID, 0)
	if errors.Is(err, unix.ESRCH) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	current, alive, err := pinnedProcessIdentity(r.PID, fd)
	if err != nil {
		return err
	}
	if !alive || current != r {
		return nil
	}
	if err = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	exited, err := pollGroupExit(fd, 10*time.Second)
	if err != nil {
		return err
	}
	if !exited {
		return errors.New("process did not exit after SIGKILL")
	}
	return nil
}

// pollGroupExit reports whether the pidfd's whole thread group has exited
// within timeout. poll(2) is never restarted after a signal handler runs, and
// the Go runtime signals its own threads (SIGURG preemption). Retry ordinary
// interruptions, but bound retries after the deadline to retain uncertainty
// rather than hang forever during a sustained signal storm.
func pollGroupExit(fd int, timeout time.Duration) (bool, error) {
	return pollGroupExitWith(fd, timeout, unix.Poll)
}

func pollGroupExitWith(fd int, timeout time.Duration, poll func([]unix.PollFd, int) (int, error)) (bool, error) {
	deadline := time.Now().Add(timeout)
	lateInterruptions := 0
	for {
		remaining := time.Until(deadline)
		if remaining < 0 {
			remaining = 0
		}
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		_, err := poll(p, int(remaining.Milliseconds()))
		if errors.Is(err, unix.EINTR) {
			if remaining == 0 {
				lateInterruptions++
				if lateInterruptions >= 1000 {
					return false, err
				}
			}
			continue
		}
		if err != nil {
			return false, err
		}
		return p[0].Revents != 0, nil
	}
}

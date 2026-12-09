package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cwj2001/cellglen/internal/helperpolicy"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

type spawnSpec struct {
	ID               string
	Index            int
	Snapshot, Cgroup string
	Configuration    firecracker.SpawnConfiguration
}

type captureFile struct {
	Device, Inode uint64
	Size          int64
}

func copiedCaptureExists(dest *os.File, name string, want captureFile) (bool, error) {
	f, err := beneath(dest, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	st, err := statFile(f)
	if err != nil {
		return false, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || int(st.Uid) != current.config.NodeUID || uint64(st.Dev) != want.Device || st.Ino != want.Inode || st.Size != want.Size {
		return false, os.ErrExist
	}
	return true, nil
}

// Deliver only a checked capture into a node-owned temporary inode. All data
// allocation runs without root credentials; the root process only validates
// and publishes the completed file under the pinned Home directory.
func copyCapture(source, dest *os.File, name string, checked captureStamp, record func(captureFile) error) error {
	limit, err := current.config.CaptureLimitBytes()
	if err != nil {
		return err
	}
	if checked.Size < 0 || checked.Size > limit {
		return errors.New("capture exceeds configured maxCaptureMiB")
	}
	if err = captureUnchanged(source, checked); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(fdPath(int(dest.Fd())), ".vmm-capture-")
	if err != nil {
		return err
	}
	tmpName := filepath.Base(tmp.Name())
	defer tmp.Close()
	defer unix.Unlinkat(int(dest.Fd()), tmpName, 0)
	if err = tmp.Chown(current.config.NodeUID, current.gid); err != nil {
		return err
	}
	if err = copyCaptureContents(source, tmp, checked); err != nil {
		return err
	}
	if err = captureUnchanged(source, checked); err != nil {
		return err
	}
	if err = tmp.Chmod(firecracker.RestoreInputMode); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	st, err := statFile(tmp)
	if err != nil {
		return err
	}
	if st.Size != checked.Size {
		return errors.New("copied capture has unexpected size")
	}
	identity := captureFile{Device: uint64(st.Dev), Inode: st.Ino, Size: checked.Size}
	if err = record(identity); err != nil {
		return err
	}
	if err = unix.Renameat2(int(dest.Fd()), tmpName, int(dest.Fd()), name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	ok, err := copiedCaptureExists(dest, name, identity)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("published capture disappeared")
	}
	return dest.Sync()
}

func requestSocket() (*os.File, *os.File, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	return os.NewFile(uintptr(fds[0]), "parent"), os.NewFile(uintptr(fds[1]), "child"), nil
}
func mkdir(dir *os.File, name string, mode uint32, uid, gid int) (*os.File, error) {
	if err := unix.Mkdirat(int(dir.Fd()), name, mode); err != nil {
		return nil, err
	}
	f, err := beneath(dir, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	if uid != 0 {
		err = f.Chown(uid, gid)
	}
	if err == nil {
		err = f.Chmod(os.FileMode(mode))
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
func spawn(s spawnSpec) error {
	if !identifier.MatchString(s.ID) || (s.Snapshot != "" && !firecracker.ValidSnapshotID(s.Snapshot)) {
		return errors.New("invalid id or snapshot")
	}
	record, err := recordFor(s.ID, s.Index)
	if err != nil {
		return err
	}
	if err = requireDead(record); err != nil {
		return err
	}
	if err = inspectNetworkBeforeBoot(record); err != nil {
		return err
	}
	if record.Restore && s.Snapshot == "" {
		return errors.New("restore spawn requires its captured snapshot")
	}
	if err = s.Configuration.Validate(s.Snapshot != "", current.config.MaxCaptureMiB); err != nil {
		return err
	}
	uid, err := current.config.VMMUID(s.Index)
	if err != nil {
		return err
	}
	disk, err := input("vms/"+s.ID+"/rootfs.ext4", false)
	if err != nil {
		return err
	}
	defer disk.Close()
	var mem, snapState *os.File
	if s.Snapshot != "" {
		mem, err = input("snapshots/"+s.Snapshot+"/snapshot.mem", true)
		if err != nil {
			return err
		}
		defer mem.Close()
		snapState, err = input("snapshots/"+s.Snapshot+"/snapshot.state", true)
		if err != nil {
			return err
		}
		defer snapState.Close()
	}
	cg, err := placementFD(s.Cgroup)
	if err != nil {
		return err
	}
	defer cg.Close()
	vm, err := newVM(s.ID)
	if err != nil {
		return err
	}
	defer vm.Close()
	// The root itself stays root-owned: the node can traverse root/run, while
	// neither the node nor VMM can replace the tree used for future helper work.
	root, err := mkdir(vm, "root", 0711, 0, 0)
	if err != nil {
		return err
	}
	defer root.Close()
	out, err := mkdir(vm, "out", 0700, uid, uid)
	if err != nil {
		return err
	}
	defer out.Close()
	log, err := beneath(vm, "serial.log", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer log.Close()
	if err = setOwnerMode(log, current.config.NodeUID, current.gid, 0600); err != nil {
		return err
	}
	// The VMM writes the disk through its slot group only: an owner could chmod
	// it setuid and the node could then execute it as the slot UID outside the jail.
	if err = setOwnerMode(disk, current.config.NodeUID, uid, 0660); err != nil {
		return err
	}
	netns, err := absolute("/run/netns/"+namespace(s.Index), unix.O_RDONLY)
	if err != nil {
		return err
	}
	defer netns.Close()
	parent, child, err := requestSocket()
	if err != nil {
		return err
	}
	defer parent.Close()
	defer child.Close()
	files := []*os.File{child}
	var mounts []*os.File
	defer func() {
		for _, f := range mounts {
			f.Close()
		}
	}()
	addMount := func(source *os.File, readOnly bool) (int, error) {
		mount, e := cloneMount(source, readOnly)
		if e != nil {
			return 0, e
		}
		mounts = append(mounts, mount)
		files = append(files, mount)
		return len(files) + 2, nil
	}
	spec := jailSpec{ID: s.ID, RootPath: filepath.Join(current.config.StateDir, "vms", s.ID, "root"), UID: uid}
	for _, source := range []struct {
		f  *os.File
		ro bool
		fd *int
	}{{root, false, &spec.Root}, {out, false, &spec.Out}, {disk, false, &spec.Disk}, {current.binary, true, &spec.Binary}, {current.kernel, true, &spec.Kernel}} {
		if *source.fd, err = addMount(source.f, source.ro); err != nil {
			return err
		}
	}
	files = append(files, netns)
	spec.NetNS = len(files) + 2
	for i, path := range []string{"/dev/kvm", "/dev/net/tun", "/dev/null", "/dev/urandom"} {
		device, e := absolute(path, unix.O_PATH)
		if e != nil {
			return e
		}
		spec.Devices[i], e = addMount(device, false)
		device.Close()
		if e != nil {
			return e
		}
	}
	if mem != nil {
		if err = mem.Chmod(firecracker.RestoreInputMode); err != nil {
			return err
		}
		if err = snapState.Chmod(firecracker.RestoreInputMode); err != nil {
			return err
		}
		if spec.Mem, err = addMount(mem, true); err != nil {
			return err
		}
		if spec.State, err = addMount(snapState, true); err != nil {
			return err
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	c := exec.Command(exe, "jail")
	c.ExtraFiles = files
	c.Dir = "/"
	c.Stdout = log
	c.Stderr = log
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Cloneflags: unix.CLONE_NEWNS | unix.CLONE_NEWPID, UseCgroupFD: true, CgroupFD: int(cg.Fd())}
	if err = c.Start(); err != nil {
		return err
	}
	r, alive, err := firecracker.ProcessIdentity(c.Process.Pid)
	if err != nil || !alive {
		_ = c.Process.Kill()
		_ = c.Wait()
		return errors.New("VMM exited at spawn")
	}
	// Custody is durable before the child is allowed to enter a namespace or
	// execute any VMM code. A failed reply leaves a discoverable recorded run.
	record.SpawnConfiguration = s.Configuration
	record.SnapshotID = s.Snapshot
	record.ExecutionStarted = false
	record.VMM = r
	if err = save(record); err != nil {
		_ = c.Process.Kill()
		_ = c.Wait()
		return err
	}
	if err = json.NewEncoder(parent).Encode(spec); err != nil {
		_ = firecracker.KillIdentity(r)
		return err
	}
	_ = c.Process.Release()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		sock, e := beneath(root, "run/api.sock", unix.O_PATH, 0)
		if e == nil {
			st, e := statFile(sock)
			if e == nil && st.Mode&unix.S_IFMT == unix.S_IFSOCK {
				e = unix.Fchownat(int(sock.Fd()), "", 0, 0, unix.AT_EMPTY_PATH)
				if e == nil {
					e = os.Chmod(fmt.Sprintf("/proc/self/fd/%d", sock.Fd()), 0600)
				}
				sock.Close()
				if e != nil {
					return e
				}
				return json.NewEncoder(os.Stdout).Encode(r)
			}
			sock.Close()
			if e != nil {
				return e
			}
		} else if !errors.Is(e, unix.ENOENT) {
			return e
		}
		if alive, e := live(r); e != nil || !alive {
			return errors.New("VMM exited before creating API socket; inspect serial.log")
		}
	}
	return errors.New("VMM control socket timeout")
}

func adopt(s state, snapshot string) error {
	if !firecracker.ValidSnapshotID(snapshot) {
		return errors.New("invalid snapshot")
	}
	uid, err := current.config.VMMUID(s.Index)
	if err != nil {
		return err
	}
	limit, err := current.config.CaptureLimitBytes()
	if err != nil {
		return err
	}
	vm, err := beneath(current.vms, s.ID, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer vm.Close()
	out, err := beneath(vm, "out", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer out.Close()
	dest, err := beneath(current.home, "snapshots/"+snapshot, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer dest.Close()
	st, err := statFile(dest)
	if err != nil {
		return err
	}
	if int(st.Uid) != current.config.NodeUID {
		return errors.New("destination must be node-owned")
	}
	if err = unix.Mkdirat(int(vm.Fd()), "staging", 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	stagingRoot, err := beneath(vm, "staging", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer stagingRoot.Close()
	if err = unix.Mkdirat(int(stagingRoot.Fd()), snapshot, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	staging, err := beneath(stagingRoot, snapshot, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer staging.Close()
	type receipt struct {
		Snapshot string
		Checked  map[string]captureStamp
		Done     map[string]bool
		Copied   map[string]captureFile
	}
	r := receipt{Snapshot: snapshot, Checked: map[string]captureStamp{}, Done: map[string]bool{}, Copied: map[string]captureFile{}}
	rf, e := beneath(staging, "adoption.json", unix.O_RDONLY, 0)
	if e == nil {
		e = json.NewDecoder(rf).Decode(&r)
		rf.Close()
		if e != nil {
			return e
		}
		if r.Snapshot != snapshot {
			return errors.New("capture already belongs to another snapshot")
		}
	} else if !errors.Is(e, unix.ENOENT) {
		return e
	}
	persist := func() error {
		b, e := json.Marshal(r)
		if e != nil {
			return e
		}
		_ = unix.Unlinkat(int(staging.Fd()), "receipt.tmp", 0)
		f, e := beneath(staging, "receipt.tmp", unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		_, e = f.Write(b)
		if e == nil {
			e = f.Sync()
		}
		f.Close()
		if e != nil {
			return e
		}
		if e = unix.Renameat(int(staging.Fd()), "receipt.tmp", int(staging.Fd()), "adoption.json"); e != nil {
			return e
		}
		return staging.Sync()
	}
	names := [2]string{"snapshot.mem", "snapshot.state"}
	var sources [2]*os.File
	defer func() {
		for _, f := range sources {
			if f != nil {
				f.Close()
			}
		}
	}()
	var checked [2]captureStamp
	var delivered [2]bool
	// Seal and validate the pair before allocating either destination. Persist
	// the original checked sizes/mtimes so retries cannot rebase a growing source.
	for i, name := range names {
		if proof, ok := r.Copied[name]; ok {
			found, e := copiedCaptureExists(dest, name, proof)
			if e != nil {
				return e
			}
			if found {
				stamp, ok := r.Checked[name]
				if !ok {
					return errors.New("capture receipt has no checked size")
				}
				checked[i] = stamp
				delivered[i] = true
				continue
			}
		}
		if r.Done[name] {
			return errors.New("previously delivered capture disappeared")
		}
		f, e := beneath(staging, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
		if errors.Is(e, unix.ENOENT) {
			e = unix.Renameat2(int(out.Fd()), name, int(staging.Fd()), name, unix.RENAME_NOREPLACE)
			if e != nil {
				return e
			}
			f, e = beneath(staging, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
		}
		if e != nil {
			return e
		}
		sources[i] = f
		st, e := statFile(f)
		if e != nil {
			return e
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || int(st.Uid) != uid {
			return errors.New("capture output must be slot-owned single-link regular file")
		}
		stamp, exists := r.Checked[name]
		if exists {
			if e = captureUnchanged(f, stamp); e != nil {
				return e
			}
		} else {
			stamp = captureStampOf(st)
			r.Checked[name] = stamp
		}
		checked[i] = stamp
	}
	if err = captureBudget(checked, limit); err != nil {
		return err
	}
	if err = persist(); err != nil {
		return err
	}
	for i, name := range names {
		if r.Done[name] {
			continue
		}
		if !delivered[i] {
			if err = copyCapture(sources[i], dest, name, checked[i], func(proof captureFile) error { r.Copied[name] = proof; return persist() }); err != nil {
				return err
			}
		} else if err = dest.Sync(); err != nil {
			return err
		}
		if err = unix.Unlinkat(int(staging.Fd()), name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
		r.Done[name] = true
		if err = persist(); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	if err := mainErr(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func mainErr() error {
	// Administrative publication is deliberately absent from the node sudo target.
	if len(os.Args) > 1 && os.Args[1] == "policy-replace" {
		return fmt.Errorf("unknown verb %q", os.Args[1])
	}
	if os.Geteuid() != 0 {
		return errors.New("vmm-helper requires root")
	}
	unix.Umask(0022)
	if err := os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"); err != nil {
		return err
	}
	if len(os.Args) < 2 {
		return errors.New("verb required")
	}
	verb := os.Args[1]
	if verb == "net-audit" {
		parent := os.Getppid()
		if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGTERM), 0, 0, 0); err != nil {
			return err
		}
		if os.Getppid() != parent {
			return errors.New("audit caller exited")
		}
	}
	if verb == "jail" {
		var s jailSpec
		if err := childRequest(&s); err != nil {
			return err
		}
		if os.Getpid() != 1 {
			return errors.New("jail requires PID namespace")
		}
		return enterJail(s)
	}
	if verb == "capture-copy" {
		var s captureCopySpec
		if err := childRequest(&s); err != nil {
			return err
		}
		return runCaptureCopy(s)
	}
	if verb == "proxy" {
		var s proxySpec
		if err := childRequest(&s); err != nil {
			return err
		}
		if err := syscall.Setgroups([]int{}); err != nil {
			return err
		}
		if err := syscall.Setgid(s.GID); err != nil {
			return err
		}
		if err := syscall.Setuid(s.UID); err != nil {
			return err
		}
		return proxy(s.Peer, s.Ports)
	}
	policyLock, err := helperpolicy.Lock(jailConfigPath, false)
	if err != nil {
		return err
	}
	defer policyLock.Close()
	h, err := openAuthority()
	if err != nil {
		return err
	}
	defer func() {
		if h != nil {
			h.close()
		}
	}()
	current = h
	f := flag.NewFlagSet(verb, flag.ContinueOnError)
	id := f.String("id", "", "")
	slot := f.Int("slot", 0, "")
	snapshot := f.String("snapshot", "", "")
	group := f.String("group", "", "")
	mode := f.String("mode", "", "")
	var ports stringsFlag
	f.Var(&ports, "host-port", "")
	if err = f.Parse(os.Args[2:]); err != nil {
		return err
	}
	if len(f.Args()) != 0 {
		return errors.New("unexpected arguments")
	}
	invalidFlag := false
	f.Visit(func(value *flag.Flag) {
		if !helperFlagAllowed(verb, value.Name) {
			invalidFlag = true
		}
	})
	if invalidFlag {
		return errors.New("flag not supported by helper verb")
	}
	if verb != "list" && !identifier.MatchString(*id) {
		return errors.New("invalid id")
	}
	switch verb {
	case "audit-counters":
		data, err := networkInput()
		if err != nil {
			return err
		}
		receipt, err := auditCounterRequest(data)
		if err != nil {
			return err
		}
		result, err := readAuditCounters(*id, *slot, receipt)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	case "net-audit":
		if *slot < 1 || *slot > 32767 {
			return errors.New("exact audit slot required")
		}
		spec, socket, err := prepareAudit(*id, *slot)
		if err != nil {
			return err
		}
		defer socket.Close()
		// Retain only the exact namespace's netlink socket and inherited output
		// pipe. No root directory/cgroup/artifact authority reaches the reader.
		policyLock.Close()
		h.close()
		h = nil
		current = nil
		return runAuditReader(spec, int(socket.Fd()))
	case "net-plan":
		data, err := networkInput()
		if err != nil {
			return err
		}
		request, err := firecracker.DecodeNetworkRequest(data)
		if err != nil {
			return err
		}
		inventory, err := hostAddresses()
		if err != nil {
			return err
		}
		plan, err := prepareNetwork(current.config, *slot, request, inventory)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(plan)
	case "net-inspect":
		return withID(*id, *slot, func(s state) error {
			if err := inspectNetwork(s); err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(s.Receipt)
		})
	case "net-dns":
		if *slot < 1 || *slot > 32767 {
			return errors.New("exact DNS slot required")
		}
		data, err := networkInput()
		if err != nil {
			return err
		}
		req, err := firecracker.DecodeDomainDNSRequest(data)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		resp, err := handleDomainDNS(ctx, *id, *slot, req)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(resp)
	case "net-up":
		if !identifier.MatchString(*id) {
			return errors.New("invalid id")
		}
		data, err := networkInput()
		if err != nil {
			return err
		}
		plan, err := firecracker.DecodeNetworkPlan(data)
		if err != nil {
			return err
		}
		lock, err := slotLock(*slot)
		if err != nil {
			return err
		}
		defer lock.Close()
		return up(*id, *slot, ports, plan)
	case "net-update":
		if !identifier.MatchString(*id) {
			return errors.New("invalid id")
		}
		if *slot < 1 || *slot > 32767 {
			return errors.New("exact slot required")
		}
		data, err := networkInput()
		if err != nil {
			return err
		}
		plan, err := firecracker.DecodeNetworkPlan(data)
		if err != nil {
			return err
		}
		lock, err := slotLock(*slot)
		if err != nil {
			return err
		}
		defer lock.Close()
		return updateNet(*id, *slot, plan)
	case "spawn":
		data, err := networkInput()
		if err != nil {
			return err
		}
		configuration, err := firecracker.DecodeSpawnConfiguration(data)
		if err != nil {
			return err
		}
		return withID(*id, *slot, func(s state) error {
			return spawn(spawnSpec{ID: *id, Index: s.Index, Snapshot: *snapshot, Cgroup: *group, Configuration: configuration})
		})
	case "boot":
		if *mode != "cold" && *mode != "load" {
			return errors.New("boot mode must be cold or load")
		}
		return withID(*id, *slot, func(s state) error { return boot(s, *mode) })
	case "kill":
		return withID(*id, *slot, func(s state) error {
			if s.VMM.PID == 0 {
				return nil
			}
			return firecracker.KillIdentity(s.VMM)
		})
	case "clean":
		return withID(*id, *slot, clean)
	case "adopt":
		return withID(*id, *slot, func(s state) error { return adopt(s, *snapshot) })
	case "net-down":
		return withID(*id, *slot, func(s state) error { return down(s.ID, s.Index) })
	case "status":
		err := withID(*id, *slot, func(s state) error {
			alive, e := live(s.VMM)
			if e != nil {
				return e
			}
			return json.NewEncoder(os.Stdout).Encode(firecracker.Status{Run: s.VMM, Alive: alive, Slot: s.Index})
		})
		if errors.Is(err, os.ErrNotExist) {
			return json.NewEncoder(os.Stdout).Encode(firecracker.Status{})
		}
		return err
	case "list":
		entries, err := h.slotEntries()
		if err != nil {
			return err
		}
		records := make([]firecracker.ListEntry, 0, len(entries))
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			n, e := strconv.Atoi(strings.TrimSuffix(entry.Name(), ".json"))
			if e != nil {
				return e
			}
			lock, e := slotLock(n)
			if e != nil {
				return e
			}
			s, e := load(n)
			if errors.Is(e, os.ErrNotExist) {
				lock.Close()
				continue
			}
			if e != nil {
				lock.Close()
				return e
			}
			alive, e := live(s.VMM)
			lock.Close()
			if e != nil {
				return e
			}
			records = append(records, firecracker.ListEntry{ID: s.ID, Slot: n, Run: s.VMM, Alive: alive, Namespace: namespace(n)})
		}
		return json.NewEncoder(os.Stdout).Encode(records)
	}
	return fmt.Errorf("unknown verb %q", verb)
}
func (h *authority) slotEntries() ([]os.DirEntry, error) {
	f, err := beneath(h.state, "slots", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.ReadDir(-1)
}

//go:build linux

package worker

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

type runtimeCPUAccountingPath struct {
	path                 string
	identity             RuntimeCPUDirectoryIdentity
	excludeStartingGuest bool
	dedicatedWorkload    bool
}

// Both chains terminate at the original reader's cgroup-v2 root. A hidden mount
// ancestry is unsupported rather than guessed from an arbitrary process prefix.
func runtimeCPUAccountingChain(path string, top RuntimeCPUDirectoryIdentity) ([]runtimeCPUAccountingPath, error) {
	var chain []runtimeCPUAccountingPath
	for {
		dir, err := runtimeCPUOpenDirectory(path)
		if err != nil {
			return nil, err
		}
		var fs unix.Statfs_t
		fsErr := unix.Fstatfs(int(dir.Fd()), &fs)
		identity, err := runtimeCPUIdentity(dir)
		closeErr := dir.Close()
		if fsErr != nil || err != nil || closeErr != nil {
			return nil, errors.Join(fsErr, err, closeErr)
		}
		if uint64(fs.Type) != uint64(unix.CGROUP2_SUPER_MAGIC) {
			return nil, errors.New("runtimeCPU accounting ancestry leaves the original unified hierarchy")
		}
		chain = append(chain, runtimeCPUAccountingPath{path: path, identity: identity})
		if identity == top {
			return chain, nil
		}
		if filepath.Dir(path) == path {
			return nil, errors.New("runtimeCPU accounting ancestry cannot reach the original unified root")
		}
		path = filepath.Dir(path)
	}
}

// Identity, not lexical path ancestry, determines shared domains. Keep the self
// chain's stable paths and mark only workload ancestors eligible for guest credit.
func runtimeCPUMergeAccountingPaths(self, workload []runtimeCPUAccountingPath) []runtimeCPUAccountingPath {
	paths := make([]runtimeCPUAccountingPath, len(self), len(self)+len(workload))
	copy(paths, self)
	indices := make(map[RuntimeCPUDirectoryIdentity]int, len(self)+len(workload))
	for index := range paths {
		paths[index].excludeStartingGuest = true
		paths[index].dedicatedWorkload = false
		indices[paths[index].identity] = index
	}
	for i, path := range workload {
		if index, exists := indices[path.identity]; exists {
			paths[index].excludeStartingGuest = false
		} else {
			path.excludeStartingGuest = false
			// Only the exact root, and only if absent from the entire self
			// chain. An enclosing ancestor can also contain unrelated work.
			path.dedicatedWorkload = i == 0
			indices[path.identity] = len(paths)
			paths = append(paths, path)
		}
	}
	return paths
}

func (r *linuxResourceReader) configureRuntimeCPUAccounting(root *RuntimeCPURoot) error {
	dir, err := runtimeCPUOpenDirectory("/sys/fs/cgroup")
	if err != nil {
		return err
	}
	top, err := runtimeCPUIdentity(dir)
	closeErr := dir.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	self, err := runtimeCPUAccountingChain(r.cgroup, top)
	if err != nil {
		return err
	}
	workload, err := runtimeCPUAccountingChain(root.Receipt().RootPath, top)
	if err != nil {
		return err
	}
	r.runtimeCPU = root
	r.runtimeCPUPaths = runtimeCPUMergeAccountingPaths(self, workload)
	return r.validateSelfScope()
}

func (r *linuxResourceReader) validateRuntimeCPUAccounting() error {
	root := r.runtimeCPU
	root.mu.RLock()
	limit, err := root.validate()
	if err == nil && limit != root.limit {
		err = errors.New("original runtimeCPU parent capacity changed during node sampling")
	}
	root.mu.RUnlock()
	if err != nil {
		return err
	}
	for _, path := range r.runtimeCPUPaths {
		dir, err := runtimeCPUOpenDirectory(path.path)
		if err != nil {
			return err
		}
		identity, err := runtimeCPUIdentity(dir)
		closeErr := dir.Close()
		if err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
		if identity != path.identity {
			return errors.New("original runtimeCPU accounting ancestor identity changed")
		}
	}
	return nil
}

// Bind CPU custody to this actual database and the same original authority-lock
// inode, not a copied pool UUID or a second allocator at a different stateDir.
func (n *NodeResources) runtimeCPUAuthorityReceipt() (string, error) {
	if n.lock == nil {
		return "", errors.New("runtimeCPU authority lock unavailable")
	}
	file, err := privateFile(filepath.Join(n.cfg.StateDir, "resources.sqlite"), 0600)
	if err != nil {
		return "", err
	}
	var database, lock, pathLock unix.Stat_t
	statErr := unix.Fstat(int(file.Fd()), &database)
	closeErr := file.Close()
	if statErr != nil || closeErr != nil {
		return "", errors.Join(statErr, closeErr)
	}
	if err = unix.Fstat(int(n.lock.Fd()), &lock); err != nil {
		return "", err
	}
	if err = unix.Lstat(filepath.Join(n.cfg.StateDir, "authority.lock"), &pathLock); err != nil || lock.Dev != pathLock.Dev || lock.Ino != pathLock.Ino {
		return "", errors.New("original runtimeCPU authority lock path identity changed")
	}
	receipt := struct {
		StateDir                                             string
		DatabaseDevice, DatabaseInode, LockDevice, LockInode uint64
	}{n.cfg.StateDir, uint64(database.Dev), database.Ino, uint64(lock.Dev), lock.Ino}
	encoded, err := json.Marshal(receipt)
	return string(encoded), err
}

// Only the sampler may reuse a successful proof. A registration is immutable
// and unique even if a later claim reuses the SID, PID, or cgroup name.
type sampledMembership struct {
	registration *startingRun
	identity     RunIdentity
	owner        *RuntimeCPURun
	child        RuntimeCPUDirectoryIdentity
	operation    string
	expires      time.Time
}

func (m sampledMembership) valid(run *startingRun, now time.Time) bool {
	if m.registration != run || m.identity != run.identity || m.owner != run.runtimeCPU || !now.Before(m.expires) {
		return false
	}
	owner := m.owner
	owner.mu.Lock()
	defer owner.mu.Unlock()
	return !owner.draining && owner.child != nil && owner.receipt.Configured && !owner.receipt.Retired &&
		owner.receipt.Child == m.child && owner.receipt.Spec.OperationID == m.operation
}

func (r *linuxResourceReader) rememberMembership(sid string, run *startingRun, now time.Time) {
	if r.memberships == nil {
		r.memberships = make(map[string]sampledMembership)
	}
	receipt := run.runtimeCPU.Receipt()
	r.memberships[sid] = sampledMembership{
		registration: run, identity: run.identity, owner: run.runtimeCPU,
		child: receipt.Child, operation: receipt.Spec.OperationID, expires: now.Add(2 * time.Second),
	}
}

// A matching SID, path prefix, descendant or newly observed inode is never owned
// membership. Status authenticates retained original root/child descriptors and
// policy; procfs must name that exact child, including exact thread membership.
func runtimeCPUValidateMembership(run *RuntimeCPURun, id RunIdentity) error {
	pid := id.PID
	receipt := run.Receipt()
	if !receipt.Created || !receipt.Configured || receipt.Retired || receipt.Child.Inode == 0 {
		return errors.New("native run has no Configured original runtimeCPU child")
	}
	if _, err := run.Status(); err != nil {
		return err
	}
	path, err := processCgroup(strconv.FormatUint(uint64(pid), 10))
	if err != nil {
		return err
	}
	dir, err := runtimeCPUOpenDirectory(path)
	if err != nil {
		return err
	}
	identity, err := runtimeCPUIdentity(dir)
	closeErr := dir.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	if identity != receipt.Child {
		return errors.New("native accepted run is outside its exact original runtimeCPU child")
	}
	member, err := cgroupHasThread(path, pid)
	if err == nil && !member {
		if ticks, e := readProcessStartTicks(pid); nativeProcessExited(id, ticks, e) {
			return errNativeProcessExited
		}
	}
	if err != nil || !member {
		return errors.New("native accepted run thread is outside its exact original runtimeCPU child")
	}
	if after, err := processCgroup(strconv.FormatUint(uint64(pid), 10)); err == errNativeProcessExited {
		return err
	} else if err != nil || after != path {
		return errors.New("native accepted run cgroup changed during original membership proof")
	}
	_, err = run.Status()
	return err
}

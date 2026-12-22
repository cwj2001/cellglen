package main

import (
	"encoding/json"
	"errors"
	"io"
	"sync/atomic"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

// Counters belong to the daemon, not to a reloadable authority or warm pool.
type daemonTelemetry struct {
	warmPoolHits   atomic.Uint64
	warmPoolMisses atomic.Uint64
	prepare        atomic.Uint64
	prepareErrors  atomic.Uint64
	teardown       atomic.Uint64
	teardownErrors atomic.Uint64
	netUpdate      atomic.Uint64
}

func (t *daemonTelemetry) finishPrepare(result *error) {
	if *result != nil {
		t.prepareErrors.Add(1)
	}
}

var errStatsUnavailable = errors.New("helper stats unavailable")

// The lifecycle already initialized the policy lock before binding the socket.
// Observe the same lock inode without creating it or normalizing its mode.
func readOnlyPolicyLock(path string) (io.Closer, error) {
	f, err := absolute(path+".lock", unix.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return nil, err
	}
	if err = rootFile(f, false); err == nil {
		err = unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func (d *daemonServer) writeStats(cred unix.Ucred, args []string, input []byte, out io.Writer) error {
	policyLock, err := d.lockStatsPolicy(d.policyPath)
	if err != nil {
		return errStatsUnavailable
	}
	defer policyLock.Close()
	stamp, err := statPolicyFile(d.policyPath)
	if err != nil {
		return errStatsUnavailable
	}
	// Never refresh authority from a scrape: a reload can program host
	// rules, refill namespaces or change socket ownership. Fail closed for
	// an evicted/stale cache until a lifecycle RPC or SIGHUP reloads it.
	d.mu.Lock()
	entry := d.cached
	if entry == nil || entry.stamp != stamp {
		d.mu.Unlock()
		return errStatsUnavailable
	}
	entry.refs++
	d.mu.Unlock()
	defer d.releaseAuthority(entry)
	if err := d.verifyPeer(cred, entry.auth.config); err != nil {
		return err
	}
	if len(args) != 0 || len(input) != 0 {
		return errors.New("helper stats takes no arguments or input")
	}
	return d.telemetry.writeSnapshot(entry.auth, out)
}

func (t *daemonTelemetry) writeSnapshot(h *authority, out io.Writer) error {
	// Slot custody is authoritative even after a VMM exits and the reaper
	// collects it. Sync the existing index to include external CLI changes
	// and pre-existing reservations, without acquiring any per-slot lock.
	if !h.idxMu.TryLock() {
		return errStatsUnavailable
	}
	err := h.syncSlotIndexLocked()
	active := len(h.idxBySlot)
	h.idxMu.Unlock()
	if err != nil {
		return errStatsUnavailable
	}
	var depth uint64
	if p := h.netnsPool; p != nil {
		depth = p.depth.Load()
	}
	return json.NewEncoder(out).Encode(firecracker.HelperStats{
		WarmPoolDepth:  depth,
		WarmPoolHits:   t.warmPoolHits.Load(),
		WarmPoolMisses: t.warmPoolMisses.Load(),
		PrepareErrors:  t.prepareErrors.Load(),
		Prepare:        t.prepare.Load(),
		TeardownErrors: t.teardownErrors.Load(),
		Teardown:       t.teardown.Load(),
		NetUpdate:      t.netUpdate.Load(),
		ActiveSlots:    uint64(active),
	})
}

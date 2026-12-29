package nodeagent

import (
	"sync"

	"github.com/cwj2001/cellglen/internal/volumes"
)

// Only the directory and summaries are protected by mu. Admission can read
// them under Agent.mu; it never waits for the operation lock or for I/O.
type volumeState struct {
	mu   sync.Mutex
	byID map[string]*volumeEntry
}

type volumeEntry struct {
	op  sync.Mutex // serializes custody, lease changes and I/O for exactly one SID
	set sandboxVolumes

	users   int // includes waiters, so the lock cannot be replaced under them
	summary volumeSummary
}

// Never acquire this lock under Agent.mu. The active reservation excludes
// admission for this SID until its updated summary has been published.
func (a *Agent) lockVolumes(id string) (*sandboxVolumes, func()) {
	state := &a.volumeState
	state.mu.Lock()
	entry := state.byID[id]
	if entry == nil {
		if state.byID == nil {
			state.byID = make(map[string]*volumeEntry)
		}
		entry = new(volumeEntry)
		state.byID[id] = entry
	}
	entry.users++
	state.mu.Unlock()

	entry.op.Lock()
	return &entry.set, func() { state.unlock(id, entry) }
}

// A kill can succeed before removal reports failure. Keep dirty stages
// abort-only across retries, without holding the volume lock over native I/O.
func (a *Agent) latchVolumeAbort(id string) {
	set, unlock := a.lockVolumes(id)
	for n := range set.bindings {
		set.bindings[n].abort = true
	}
	unlock()
}

// Fence teardown retries busy sandboxes instead of waiting for volume I/O.
// A missing entry needs no cleanup; only contention returns false.
func (state *volumeState) tryLockExisting(id string) (*volumeEntry, bool) {
	state.mu.Lock()
	defer state.mu.Unlock()
	entry := state.byID[id]
	if entry == nil {
		return nil, true
	}
	if !entry.op.TryLock() {
		return nil, false
	}
	entry.users++
	return entry, true
}

func (state *volumeState) unlock(id string, entry *volumeEntry) {
	state.mu.Lock()
	entry.summary = entry.set.summary()
	entry.users--
	if entry.users == 0 && len(entry.set.bindings) == 0 && !entry.set.cleanupPending {
		delete(state.byID, id)
	}
	state.mu.Unlock()
	entry.op.Unlock()
}

type volumeSummary struct {
	bound, attached, writable, uncertain bool
}

func (set *sandboxVolumes) summary() (s volumeSummary) {
	for i := range set.bindings {
		b := &set.bindings[i]
		if !b.detached {
			s.attached = true
			s.writable = s.writable || !b.ReadOnly
			s.uncertain = s.uncertain || b.abort || b.State == volumes.AttachmentStateAttaching
		}
	}
	return s
}

func (a *Agent) volumeSummary(id string) volumeSummary {
	a.volumeState.mu.Lock()
	defer a.volumeState.mu.Unlock()
	if entry := a.volumeState.byID[id]; entry != nil {
		s := entry.summary
		// Include in-flight operations and detached copies pending
		// publication when deciding whether a checkpoint may migrate.
		s.bound = true
		return s
	}
	return volumeSummary{}
}

func (a *Agent) hasVolumesAttached(id string) bool         { return a.volumeSummary(id).attached }
func (a *Agent) hasWritableVolumesAttached(id string) bool { return a.volumeSummary(id).writable }

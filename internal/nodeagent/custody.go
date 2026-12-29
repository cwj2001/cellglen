package nodeagent

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"

	"github.com/cwj2001/cellglen/internal/core"
)

// Readiness can also be unknown for a proven birth. Only an explicit loss of
// custody forbids removal and replacement of the occupant of this slot.
const custodyUnknownKey = "custodyUnknown:"

const (
	custodyMarkerDir      = "custody-unknown"
	custodyMarkerContents = "1\n"
)

// Install the fence while the native operation still owns active. Never wait
// for the journal with mu held, or depend on a successful COMMIT to keep it.
func (a *Agent) fenceCustody(id string) {
	a.mu.Lock()
	if a.custodyUnknown == nil {
		a.custodyUnknown = make(map[string]bool)
	}
	a.custodyUnknown[id] = true
	a.mu.Unlock()
	a.forgetBalloon(id)
}

func (a *Agent) hasUnknownCustody(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.custodyUnknown[id]
}

// Persist independently before attempting SQLite settlement. Keep the marker
// until the same fence is committed in SQLite. The active reservation spans
// this write but a.mu must not span either durability mechanism.
func (a *Agent) recordUnknownCustody(id string) bool {
	a.fenceCustody(id)
	var err error
	if !identifier.MatchString(id) {
		err = errors.New("invalid custody marker identifier")
	} else {
		dir := filepath.Join(a.cfg.StateDir, custodyMarkerDir)
		err = writePrivateAtomic(dir, id, []byte(custodyMarkerContents), func() error { return syncDirectory(dir) })
	}
	if err != nil {
		slog.Warn("could not publish independent native custody marker", "sandbox_id", id, "err", err)
	}
	return err == nil
}

func (a *Agent) loadCustodyMarkers() (map[string]bool, error) {
	if a.cfg.StateDir == "" {
		return nil, nil
	}
	// Allocate and sync the private directory before disk pressure can make
	// publication of the first independent fence need another directory.
	dir := filepath.Join(a.cfg.StateDir, custodyMarkerDir)
	if err := protectedDir(dir); err != nil {
		return nil, err
	}
	if err := syncDirectory(a.cfg.StateDir); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	markers := make(map[string]bool)
	for _, entry := range entries {
		id := entry.Name()
		if !identifier.MatchString(id) { // Includes unpublished staging files.
			continue
		}
		f, err := privateFile(filepath.Join(dir, id))
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(f, int64(len(custodyMarkerContents)+1)))
		f.Close()
		if err != nil || string(data) != custodyMarkerContents {
			return nil, errors.New("invalid native custody marker")
		}
		a.fenceCustody(id)
		markers[id] = true
	}
	return markers, nil
}

func (a *Agent) forgetCustodyMarker(id string) {
	if !identifier.MatchString(id) {
		return
	}
	dir := filepath.Join(a.cfg.StateDir, custodyMarkerDir)
	err := os.Remove(filepath.Join(dir, id))
	if os.IsNotExist(err) {
		return
	}
	if err == nil {
		err = syncDirectory(dir)
	}
	if err != nil {
		slog.Warn("could not retire projected native custody marker", "sandbox_id", id, "err", err)
	}
}

func settleUnknownCustody(tx *sql.Tx, id string) error {
	if _, err := tx.Exec("UPDATE bindings SET phase='unknown' WHERE id=? AND kind='instance' AND phase!='unknown'", id); err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT INTO authority(key,value) VALUES(?,'1') ON CONFLICT(key) DO NOTHING", custodyUnknownKey+id); err != nil {
		return err
	}
	_, err := tx.Exec("DELETE FROM cancellations WHERE id=? AND kind='instance'", id)
	return err
}

func (a *Agent) persistUnknownCustody(ctx context.Context, id string) error {
	return a.journal.batcher.Do(ctx, a.journal.db, func(tx *sql.Tx) error {
		return settleUnknownCustody(tx, id)
	})
}

// Called after the transaction has released the writer, before releasing
// active. A durable marker alone is enough for admission recovery on restart.
func (a *Agent) finishCustodyPersist(id string, marked bool, err error) {
	if err == nil {
		if marked {
			a.forgetCustodyMarker(id)
		}
		return
	}
	slog.Warn("could not persist indeterminate native custody", "sandbox_id", id, "err", err)
	a.mu.Lock()
	if a.pendingCustodyPersist == nil {
		a.pendingCustodyPersist = make(map[string]bool)
	}
	a.pendingCustodyPersist[id] = marked
	a.mu.Unlock()
}

// Keep the in-memory fence throughout. Overlapping sweeps may both attempt
// the idempotent writes; a failed retry must never requeue a successful one.
func (a *Agent) retryPendingCustody(ctx context.Context) error {
	a.mu.Lock()
	pending := maps.Clone(a.pendingCustodyPersist)
	a.mu.Unlock()
	var failed error
	for id, marked := range pending {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := a.persistUnknownCustody(ctx, id)
		if err != nil && marked {
			continue
		}
		if err != nil && !a.recordUnknownCustody(id) {
			failed = err
			continue
		}
		a.mu.Lock()
		_, stillPending := a.pendingCustodyPersist[id]
		if err == nil {
			delete(a.pendingCustodyPersist, id)
		} else if stillPending {
			a.pendingCustodyPersist[id] = true
		}
		a.mu.Unlock()
		if err == nil || !stillPending { // This or another retry committed.
			a.forgetCustodyMarker(id)
		}
	}
	return failed
}

// In-place restores have no startup finalizer. Settle the same fence before
// releasing their active reservation, even when the request was cancelled.
func (a *Agent) fenceInPlaceRestore(i core.Instance) response {
	marked := a.recordUnknownCustody(i.ID)
	a.finishCustodyPersist(i.ID, marked, a.persistUnknownCustody(context.Background(), i.ID))
	return custodyUnknownResponse(i)
}

func custodyUnknownResponse(i core.Instance) response {
	out := custodyPending()
	i.State = "unknown"
	d := instanceWire(i)
	out.Instance = &d
	return out
}

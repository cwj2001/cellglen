package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"

	"github.com/cwj2001/cellglen/internal/core"
)

// Readiness can also be unknown for a proven birth. A loss of custody bars
// replacement and permits removal only after the engine proves native absence.
const custodyUnknownKey = "custodyUnknown:"

const (
	custodyMarkerDir      = "custody-unknown"
	custodyMarkerContents = "1\n"
)

// Install the in-memory fence without relying on a successful COMMIT.
func (a *Agent) fenceCustody(id string) {
	a.mu.Lock()
	a.latchCustodyFenceLocked(id)
	a.mu.Unlock()
	a.forgetBalloon(id)
}

func (a *Agent) latchCustodyFenceLocked(id string) {
	if a.custodyUnknown == nil {
		a.custodyUnknown = make(map[string]bool)
	}
	a.custodyUnknown[id] = true
}

func (a *Agent) hasUnknownCustodyLocked(id string) bool {
	return a.custodyUnknown[id] || a.resources != nil && a.resources.NativeCustodyUnknown(id)
}

func (a *Agent) hasUnknownCustody(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.hasUnknownCustodyLocked(id)
}

// Persist independently before attempting SQLite settlement. Neither Agent.mu
// nor the resource authority mutex may span either durability mechanism.
func (a *Agent) recordUnknownCustody(id string) bool {
	a.fenceCustody(id)
	return a.writeCustodyMarker(id)
}

func (a *Agent) writeCustodyMarker(id string) bool {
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
		path := filepath.Join(dir, id)
		f, err := privateFile(path)
		if err != nil {
			if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
				continue // A notifier already projected this marker into SQLite.
			}
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(f, int64(len(custodyMarkerContents)+1)))
		f.Close()
		if err != nil || string(data) != custodyMarkerContents {
			return nil, errors.New("invalid native custody marker")
		}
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
	_, err := projectUnknownCustody(tx, id)
	return err
}

func projectUnknownCustody(tx *sql.Tx, id string) (bool, error) {
	var phase string
	err := tx.QueryRow("SELECT phase FROM bindings WHERE id=? AND kind='instance'", id).Scan(&phase)
	if errors.Is(err, sql.ErrNoRows) || bindingTerminal(phase) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// The custody marker fences the run independently of its phase. Keep
	// the pending rewind target and its binding phase in agreement.
	if phase != "unknown" && phase != "rewind-pending" {
		if _, err := tx.Exec("UPDATE bindings SET phase='unknown' WHERE id=?", id); err != nil {
			return false, err
		}
	}
	if _, err := tx.Exec("INSERT INTO authority(key,value) VALUES(?,'1') ON CONFLICT(key) DO NOTHING", custodyUnknownKey+id); err != nil {
		return false, err
	}
	_, err = tx.Exec("DELETE FROM cancellations WHERE id=? AND kind='instance'", id)
	return true, err
}

func (a *Agent) persistUnknownCustody(ctx context.Context, id string) error {
	var live bool
	err := a.journal.batcher.Do(ctx, a.journal.db, func(tx *sql.Tx) error {
		var err error
		live, err = projectUnknownCustody(tx, id)
		return err
	})
	if err == nil && !live {
		a.clearCustodyFence(id)
	}
	return err
}

// Call only after durable terminal settlement or proof there is no binding.
// A retry already writing a marker rechecks the fence and retires its own file.
func (a *Agent) clearCustodyFence(id string) {
	a.mu.Lock()
	delete(a.custodyUnknown, id)
	delete(a.pendingCustodyPersist, id)
	a.mu.Unlock()
	a.forgetCustodyMarker(id)
}

func (a *Agent) startCustodyNotifications() {
	a.mu.Lock()
	a.custodyNotificationsOpen = true
	a.mu.Unlock()
	a.resources.SetCustodyNotifier(a.notifyUnknownCustody)
}

func (a *Agent) notifyUnknownCustody(id string) {
	if p := a.standbyPool; p != nil && p.fenceAnonymous(id) {
		return
	}
	a.mu.Lock()
	if !a.custodyNotificationsOpen {
		a.mu.Unlock()
		return
	}
	a.custodyNotifications.Add(1)
	a.mu.Unlock()
	defer a.custodyNotifications.Done()
	marked := a.recordUnknownCustody(id)
	a.finishCustodyPersist(id, marked, a.persistUnknownCustody(context.Background(), id))
}

func (a *Agent) stopCustodyNotifications() {
	a.mu.Lock()
	open := a.custodyNotificationsOpen
	a.custodyNotificationsOpen = false
	a.mu.Unlock()
	if open {
		a.resources.SetCustodyNotifier(nil)
		a.custodyNotifications.Wait()
	}
}

// Called after the transaction has released the writer, before releasing
// active. A durable marker alone is enough for admission recovery on restart.
func (a *Agent) finishCustodyPersist(id string, marked bool, err error) {
	if err == nil {
		a.mu.Lock()
		marked = marked || a.pendingCustodyPersist[id]
		delete(a.pendingCustodyPersist, id)
		a.mu.Unlock()
		if marked {
			a.forgetCustodyMarker(id)
		}
		return
	}
	slog.Warn("could not persist indeterminate native custody", "sandbox_id", id, "err", err)
	a.mu.Lock()
	if a.custodyUnknown[id] {
		if a.pendingCustodyPersist == nil {
			a.pendingCustodyPersist = make(map[string]bool)
		}
		a.pendingCustodyPersist[id] = a.pendingCustodyPersist[id] || marked
	}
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
		a.mu.Lock()
		_, stillPending := a.pendingCustodyPersist[id]
		fenced := a.custodyUnknown[id]
		a.mu.Unlock()
		if !stillPending || !fenced {
			continue
		}
		err := a.persistUnknownCustody(ctx, id)
		if err == nil {
			a.mu.Lock()
			delete(a.pendingCustodyPersist, id)
			a.mu.Unlock()
			a.forgetCustodyMarker(id)
			continue
		}
		if marked {
			continue
		}
		a.mu.Lock()
		marked, stillPending = a.pendingCustodyPersist[id]
		fenced = a.custodyUnknown[id]
		a.mu.Unlock()
		if !stillPending || !fenced || marked {
			continue
		}
		// Unlike recordUnknownCustody, writing the independent marker alone
		// cannot re-fence a SID that was removed while SQLite was unavailable.
		marked = a.writeCustodyMarker(id)
		a.mu.Lock()
		_, stillPending = a.pendingCustodyPersist[id]
		stillPending = stillPending && a.custodyUnknown[id]
		if marked && stillPending {
			a.pendingCustodyPersist[id] = true
		}
		a.mu.Unlock()
		if !stillPending {
			a.forgetCustodyMarker(id)
		} else if !marked {
			failed = err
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

// Follow native absence with the same terminal transaction for explicit
// removal and boot recovery. Never rewrite a completed startup/adoption or
// removal result, including records that describe rolled-back leases.
func settleFencedRemoval(tx *sql.Tx, i core.Instance, terminal string) error {
	if err := terminalBinding(tx, i.ID, terminal); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM authority WHERE key=?", custodyUnknownKey+i.ID); err != nil {
		return err
	}
	i.State, i.AccessToken = "failed", ""
	if err := settleStart(tx, i, "execution_failed", true); err != nil {
		return err
	}
	raw, err := json.Marshal(response{})
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE operations SET phase='done',result=? WHERE sid=? AND phase='pending'
		AND EXISTS (SELECT 1 FROM intents WHERE key=operations.key
			AND json_extract(CAST(payload AS TEXT),'$.operation')='remove'
			AND json_extract(CAST(payload AS TEXT),'$.id')=operations.sid)`, raw, i.ID)
	return err
}

func custodyUnknownResponse(i core.Instance) response {
	out := custodyPending()
	i.State = "unknown"
	d := instanceWire(i)
	out.Instance = &d
	return out
}

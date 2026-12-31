package worker

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	nativeOwnerKey   = "native_owner:"
	nativeBindingKey = "native_binding:"
	nativeCustodySQL = `key LIKE 'native_binding:%' OR key LIKE 'native_owner:%'`

	nativeFilling   = "filling"
	nativeStandby   = "standby"
	nativeClaiming  = "claiming"
	nativeClaimed   = "claimed"
	nativeRewinding = "rewinding"
	nativeRetiring  = "retiring"
)

var standbyIDPattern = regexp.MustCompile(`^sb-[0-9a-f]{32}$`)
var errNativeBinding = errors.New("native ownership binding is inconsistent")

// An alias survives changes of process, including a rewind with no resident.
// Only resident is authoritative for the current registered birth and charge.
// Both keys contain the same canonical value, changed together by compare-and-swap.
type nativeOwner struct {
	NativeID   string `json:"nativeID"`
	LogicalSID string `json:"logicalSID"`
	Home       string `json:"home"`
	PoolUUID   string `json:"poolUUID"`
	VCPUs      int    `json:"vcpus"`
	State      string `json:"state"`
}

func (o nativeOwner) sid() string {
	if o.LogicalSID != "" {
		return o.LogicalSID
	}
	return o.NativeID
}

func (o nativeOwner) valid(pool string) bool {
	if o.PoolUUID != pool || !standbyIDPattern.MatchString(o.NativeID) || o.VCPUs < 1 ||
		!filepath.IsAbs(o.Home) || filepath.Clean(o.Home) != o.Home || strings.ContainsRune(o.Home, 0) {
		return false
	}
	if o.LogicalSID == "" {
		return o.State == nativeFilling || o.State == nativeStandby || o.State == nativeRetiring
	}
	return identifier.MatchString(o.LogicalSID) && !standbyIDPattern.MatchString(o.LogicalSID) &&
		(o.State == nativeClaiming || o.State == nativeClaimed || o.State == nativeRewinding || o.State == nativeRetiring)
}

func (o nativeOwner) encoded() string {
	b, _ := json.Marshal(o) // only strings and an integer
	return string(b)
}

func (o nativeOwner) withState(state string) nativeOwner {
	o.State = state
	return o
}

// Called during exclusive startup. Reject an orphaned index, collisions or a
// foreign resident instead of arbitrarily choosing one side of a broken pair.
func (n *NodeResources) loadNativeBindings(ctx context.Context) error {
	rows, err := n.readHandle().QueryContext(ctx, `SELECT key,value FROM metadata WHERE `+nativeCustodySQL)
	if err != nil {
		return err
	}
	defer rows.Close()
	owners := make(map[string]nativeOwner)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return err
		}
		var o nativeOwner
		if json.Unmarshal([]byte(value), &o) != nil || !o.valid(n.identity) || o.encoded() != value {
			return errNativeBinding
		}
		switch key {
		case nativeOwnerKey + o.NativeID:
			owners[o.NativeID] = o
		case nativeBindingKey + o.LogicalSID:
			if o.LogicalSID == "" {
				return errNativeBinding
			}
			owners[o.LogicalSID] = o
		default:
			return errNativeBinding
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for id, o := range owners {
		if owners[o.sid()] != o || owners[o.NativeID] != o {
			return errNativeBinding
		}
		if id != o.NativeID {
			continue
		}
		var conflict bool
		if err := n.readHandle().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM resident
			WHERE (sid=? AND owner<>?) OR (sid=? AND sid<>?))`, o.sid(), o.Home, o.NativeID, o.sid()).Scan(&conflict); err != nil {
			return err
		}
		if conflict {
			return errNativeBinding
		}
	}
	n.mu.Lock()
	n.nativeMu.Lock()
	n.native = owners
	n.nativeMu.Unlock()
	n.mu.Unlock()
	return nil
}

// The index is a projection of committed SQLite rows, never a second journal.
// Publish before dropping the corresponding claim/removal exclusion.
func (n *NodeResources) publishNativeLocked(before, after nativeOwner) {
	n.nativeMu.Lock()
	defer n.nativeMu.Unlock()
	if before.NativeID != "" {
		delete(n.native, before.NativeID)
		delete(n.native, before.LogicalSID)
	}
	if after.NativeID != "" {
		if n.native == nil {
			n.native = make(map[string]nativeOwner)
		}
		n.native[after.NativeID] = after
		n.native[after.sid()] = after
	}
}

func (n *NodeResources) nativeFor(id string) nativeOwner {
	n.nativeMu.RLock()
	defer n.nativeMu.RUnlock()
	return n.native[id]
}

// An older, never-enrolled ledger may predate metadata. Never enroll a new
// resource domain around a temporarily resident-less native promise.
func retainedNativeCustody(db policyDB) (bool, error) {
	var exists bool
	if err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='metadata' COLLATE NOCASE)`).Scan(&exists); err != nil || !exists {
		return false, err
	}
	err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM metadata WHERE ` + nativeCustodySQL + `)`).Scan(&exists)
	return exists, err
}

func (n *NodeResources) nativeAdmissionLocked(w *resourceWaiter) bool {
	o := n.native[w.sid]
	switch w.native.State {
	case "", nativeFilling:
		return o.NativeID == ""
	case nativeRewinding:
		return o == w.native && o.LogicalSID == w.sid && o.Home == w.owner && o.VCPUs == w.vcpus
	default:
		return false
	}
}

func verifyNative(tx *sql.Tx, o nativeOwner) error {
	var matches bool
	encoded := o.encoded()
	err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM metadata WHERE key=? AND value=?)
 		AND (?='' OR EXISTS(SELECT 1 FROM metadata WHERE key=? AND value=?))
 		AND (SELECT value FROM metadata WHERE key='pool_uuid')=?`,
		nativeOwnerKey+o.NativeID, encoded, o.LogicalSID, nativeBindingKey+o.LogicalSID, encoded, o.PoolUUID).Scan(&matches)
	if err != nil {
		return err
	}
	if !matches {
		return errNativeBinding
	}
	return nil
}

// An empty before/after denotes admission/removal. A new logical key must not
// already exist: an UPSERT must never overwrite another owner's binding.
func changeNative(tx *sql.Tx, before, after nativeOwner) error {
	if before.NativeID == "" && after.NativeID == "" {
		return nil
	}
	old, next := before.encoded(), after.encoded()
	change := func(prefix, from, to string) error {
		switch {
		case from == "" && to == "":
			return nil
		case from == "":
			return requireResidentUpdate(tx.Exec(`INSERT INTO metadata(key,value) VALUES(?,?) ON CONFLICT(key) DO NOTHING`, prefix+to, next))
		case to == "":
			return requireResidentUpdate(tx.Exec(`DELETE FROM metadata WHERE key=? AND value=?`, prefix+from, old))
		case from != to:
			return errNativeBinding
		default:
			return requireResidentUpdate(tx.Exec(`UPDATE metadata SET value=? WHERE key=? AND value=?`, next, prefix+from, old))
		}
	}
	if err := change(nativeBindingKey, before.LogicalSID, after.LogicalSID); err != nil {
		return err
	}
	return change(nativeOwnerKey, before.NativeID, after.NativeID)
}

type runBinding struct{ nativeID, resourceSID string }

func (f *Firecracker) resolveRunBinding(id string) runBinding {
	if f.w != nil && f.w.resources != nil {
		if o := f.w.resources.nativeFor(id); o.NativeID != "" && o.Home == f.w.config.Home {
			return runBinding{o.NativeID, o.sid()}
		}
	}
	return runBinding{id, id}
}

func (f *Firecracker) resourceSID(nativeID string) string {
	return f.resolveRunBinding(nativeID).resourceSID
}

// HasNativeBinding distinguishes an interrupted takeover from an ordinary
// abandoned start. A missing agent witness is not proof of non-execution.
func (f *Firecracker) HasNativeBinding(sid string) bool {
	return f.resolveRunBinding(sid).nativeID != sid
}

// The caller holds the SID removal guard. A resident-less rewind must keep
// both keys until physical cleanup has succeeded, including on cancellation.
func (n *NodeResources) beginNativeRetirement(ctx context.Context, sid, home string) error {
	o := n.nativeFor(sid)
	if o.NativeID == "" {
		return nil
	}
	if o.sid() != sid || o.Home != home {
		return errResidentOwner
	}
	if o.State == nativeRewinding {
		if _, found, err := n.ResidentRunIdentity(ctx, sid, home); err != nil || !found {
			return err
		}
	}
	return n.transitionNative(ctx, o, nativeRetiring)
}

func (n *NodeResources) transitionNative(ctx context.Context, o nativeOwner, state string) error {
	next := o.withState(state)
	var written bool
	err := n.batcher.Do(ctx, n.db, func(tx *sql.Tx) error {
		err := changeNative(tx, o, next)
		written = err == nil
		return err
	})
	err = ledgerCommitOutcome(err, written)
	n.mu.Lock()
	defer n.mu.Unlock()
	if err == nil {
		n.publishNativeLocked(o, next)
	} else if ctx.Err() == nil || written {
		n.latchLedgerErrLocked(err)
		n.publishCapacityLocked()
	}
	return err
}

// RetireOrphanAlias is only for a proven stopped, cleaned rewind without a
// replacement reservation. It cannot settle a resident or a different alias.
func (n *NodeResources) RetireOrphanAlias(ctx context.Context, logicalSID, nativeID, home string) error {
	n.mu.Lock()
	o := n.native[logicalSID]
	if logicalSID == "" || o.NativeID != nativeID || o.LogicalSID != logicalSID || o.Home != home ||
		o.State != nativeRewinding || o.PoolUUID != n.identity || n.native[nativeID] != o ||
		n.claims[logicalSID] != nil || n.claims[nativeID] != nil || n.nativeCustodyFencedLocked(logicalSID) ||
		n.rebootRetiredUnknownCustody[logicalSID] || n.runtimeCPU != nil && n.runtimeCPU.runs[logicalSID] != nil {
		n.mu.Unlock()
		return errNativeBinding
	}
	if err := n.beginWorkLocked(); err != nil {
		n.mu.Unlock()
		return err
	}
	g := n.guardRemovalLocked(logicalSID)
	n.mu.Unlock()
	defer n.endResidentRemoval(logicalSID)
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, path := range []string{filepath.Join(home, "vms", nativeID), filepath.Join(home, "networks", nativeID+".json")} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return errIndeterminateCustody
		}
	}
	var written bool
	err := n.batcher.Do(ctx, n.db, func(tx *sql.Tx) error {
		var absent bool
		if err := tx.QueryRow(`SELECT NOT EXISTS(SELECT 1 FROM resident WHERE sid IN (?,?))
			AND (SELECT value FROM metadata WHERE key='pool_uuid')=?`, logicalSID, nativeID, n.identity).Scan(&absent); err != nil {
			return err
		}
		if !absent {
			return errNativeBinding
		}
		err := changeNative(tx, o, nativeOwner{})
		written = err == nil
		return err
	})
	err = ledgerCommitOutcome(err, written)
	n.mu.Lock()
	defer n.mu.Unlock()
	if err == nil {
		n.publishNativeLocked(o, nativeOwner{})
	} else if !errors.Is(err, errNativeBinding) && ctx.Err() == nil {
		n.latchLedgerErrLocked(err)
		n.publishCapacityLocked()
	}
	return err
}

package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/cwj2001/cellglen/internal/worker"
)

const recoveryNativeID = "sb-815b1ff565ac416eb79f87e6c9c1660a"

// Seed the actual on-disk pair at a crash cut with the authority closed. A
// fresh resource authority must authenticate both rows before using them.
func seedRecoveryAlias(t *testing.T, r *worker.NodeResources, cfg Config, sid, state string) *worker.NodeResources {
	t.Helper()
	pool := r.Identity()
	mustOK(t, r.Close())
	for _, dir := range []string{"networks", "vms", "snapshots"} {
		mustOK(t, os.MkdirAll(filepath.Join(cfg.Worker.Home, dir), 0700))
	}
	db, err := sql.Open("sqlite3", filepath.Join(cfg.NodeResources.StateDir, "resources.sqlite"))
	mustOK(t, err)
	owner := fmt.Sprintf(`{"nativeID":%q,"logicalSID":%q,"home":%q,"poolUUID":%q,"vcpus":1,"state":%q}`, recoveryNativeID, sid, cfg.Worker.Home, pool, state)
	_, err = db.Exec("INSERT INTO metadata(key,value) VALUES(?,?),(?,?)", "native_owner:"+recoveryNativeID, owner, "native_binding:"+sid, owner)
	mustOK(t, err)
	mustOK(t, db.Close())
	reopened, err := worker.NewNodeResources(cfg.NodeResources)
	mustOK(t, err)
	t.Cleanup(func() { mustOK(t, reopened.Close()) })
	return reopened
}

type recoveryFenceEngine struct {
	*nativeStartupEngine
	resources *worker.NodeResources
	sid       string
}

func (e *recoveryFenceEngine) RecoverNativeRuns(ctx context.Context, lookup func(context.Context, string) (worker.NativeOperationEvidence, error)) (map[string]bool, error) {
	protected, err := e.nativeStartupEngine.RecoverNativeRuns(ctx, lookup)
	if err != nil {
		return nil, err
	}
	// This happens after loadAdmission, not before it like a pre-existing
	// ledger fence. Only the live custody notifier can project this one.
	return protected, e.resources.RestoreCustodyFence(ctx, e.sid)
}

func TestStartupNativeFenceReachesAgentJournal(t *testing.T) {
	h, e, _ := nativeStartupHarness(t)
	s := startRemoteSuspensionHarness(t, h, e, true)
	waitBalloonCapacity(t, h.agent)
	i, err := s.Create(t.Context(), h.request())
	mustOK(t, err)
	reserveGuardedResident(t, h, i.ID)
	h.stop()
	h.resources = seedRecoveryAlias(t, h.resources, h.cfg, i.ID, "claimed")
	if h.resources.NativeCustodyUnknown(i.ID) {
		t.Fatal("fence existed before recovery")
	}
	e.aliases = []string{i.ID}
	engine := &recoveryFenceEngine{nativeStartupEngine: e, resources: h.resources, sid: i.ID}
	startRemoteSuspensionHarness(t, h, engine, true)
	defer h.stop()
	a := h.agent
	a.mu.Lock()
	fenced, native := a.custodyUnknown[i.ID], a.custodyUnknown[recoveryNativeID]
	a.mu.Unlock()
	var projected bool
	mustOK(t, a.journal.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM authority WHERE key=? AND value='1')`, custodyUnknownKey+i.ID).Scan(&projected))
	if !fenced || native || !projected || !h.resources.NativeCustodyUnknown(i.ID) {
		t.Fatalf("recovery forgot logical custody: agent=%t physical=%t journal=%t", fenced, native, projected)
	}
}

func TestAuthenticatedDoneLaunchIsEvidenceNotPublicationAuthority(t *testing.T) {
	h, e, _ := nativeStartupHarness(t)
	s := startRemoteSuspensionHarness(t, h, e, true)
	ctx := t.Context()
	i, err := s.Create(ctx, h.request())
	mustOK(t, err)
	key := "create:" + i.ID
	w, err := h.agent.readCompletion(key)
	mustOK(t, err)
	var intent, result []byte
	mustOK(t, h.agent.journal.db.QueryRow(`SELECT i.payload,o.result FROM operations o JOIN intents i USING(key) WHERE o.key=? AND o.phase='done'`, key).Scan(&intent, &result))
	var q command
	mustOK(t, json.Unmarshal(intent, &q))
	h.stop()
	e.aliases = []string{i.ID}
	startRemoteSuspensionHarness(t, h, e, true)
	if got := e.evidence[i.ID]; got != (worker.NativeOperationEvidence{Witnessed: true}) {
		t.Fatalf("completed launch not authenticated: %+v", got)
	}
	if err := h.agent.adoptCompletionLifetime(ctx, q, w); err == nil {
		t.Fatal("successful historical operation was reopened")
	}
	var saved []byte
	mustOK(t, h.agent.journal.db.QueryRow(`SELECT result FROM operations WHERE key=? AND phase='done'`, key).Scan(&saved))
	if !bytes.Equal(saved, result) {
		t.Fatal("startup rewrote the completed launch")
	}
	// An unrelated successful witness cannot override a failed terminal result.
	_, err = h.agent.journal.db.Exec(`UPDATE operations SET result=? WHERE key=?`, []byte(`{"code":"execution_failed"}`), key)
	mustOK(t, err)
	got, err := h.agent.nativeOperationEvidence(ctx, i.ID)
	mustOK(t, err)
	if got.Witnessed || got.Pending {
		t.Fatalf("contradictory terminal evidence accepted: %+v", got)
	}
}

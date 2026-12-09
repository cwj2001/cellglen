package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/cwj2001/cellglen/internal/core"
	"path/filepath"
	"testing"
	"time"
)

func TestSavedReadyWitnessAdoptsLeaseBeforeUnavailableBusinessProofAndExpiry(t *testing.T) {
	h := recoveryHarness(t)
	h.engine.version = "0.10.0-witness-only"
	request := h.request()
	request.TimeoutSeconds = 60
	faultCompletion(t, h)
	_, err := h.client.Create(context.Background(), request)
	if err == nil {
		t.Fatal("completion fault hidden")
	}
	clearCompletionFault(t, h)
	w, err := h.agent.readCompletion("create:" + request.ID)
	mustOK(t, err)
	h.stop()
	// Model the pre-fix persisted admission cut: backend completion and witness
	// survived, but the old journal still contains its earlier provisional lease.
	db, err := sql.Open("sqlite3", filepath.Join(h.cfg.StateDir, "agent.sqlite"))
	mustOK(t, err)
	var payload []byte
	mustOK(t, db.QueryRow("SELECT payload FROM bindings WHERE id=?", request.ID).Scan(&payload))
	var reservation instanceDTO
	mustOK(t, json.Unmarshal(payload, &reservation))
	reservation.CreatedAt = time.Now().UTC().Add(-61 * time.Second)
	reservation.ExpiresAt = reservation.CreatedAt.Add(60 * time.Second)
	reservation.State = "starting"
	reservation.EnvdObservation = core.EnvdObservation{}
	payload, _ = json.Marshal(reservation)
	_, err = db.Exec("UPDATE bindings SET payload=?,phase='starting' WHERE id=?", payload, request.ID)
	mustOK(t, err)
	_, err = db.Exec("INSERT INTO deadlines VALUES(?,?) ON CONFLICT(id) DO UPDATE SET expires=excluded.expires", request.ID, reservation.ExpiresAt.UnixNano())
	mustOK(t, err)
	mustOK(t, db.Close())
	h.engine.mu.Lock()
	saved := h.engine.storage.CredentialsFile
	h.engine.storage.CredentialsFile = "temporary-business-readiness-outage"
	h.engine.mu.Unlock()
	h.start()
	actual, phase, err := h.agent.journal.instance(request.ID)
	mustOK(t, err)
	if phase == "ready" || !actual.CreatedAt.Equal(w.ReadyAt) || !actual.ExpiresAt.Equal(w.ExpiresAt) {
		t.Fatal("business proof failure prevented canonical lease adoption or falsely activated binding")
	}
	var deadline int64
	mustOK(t, h.agent.journal.db.QueryRow("SELECT expires FROM deadlines WHERE id=?", request.ID).Scan(&deadline))
	if deadline != w.ExpiresAt.UnixNano() {
		t.Fatal("expiry still consumes provisional admission deadline")
	}
	// Cross the regular expiry worker's next tick while strictly inside the
	// witnessed lease. The old provisional deadline is already in the past.
	time.Sleep(1100 * time.Millisecond)
	h.engine.mu.Lock()
	_, live := h.engine.live[request.ID]
	starts := h.engine.starts
	h.engine.storage.CredentialsFile = saved
	h.engine.mu.Unlock()
	if !live || starts != 1 {
		t.Fatal("temporary readiness failure deleted or replayed a still-leased accepted VM")
	}
	report, err := h.client.Reconcile(context.Background(), "create:"+request.ID)
	mustOK(t, err)
	if report.Recovered != 1 {
		t.Fatal("same operation did not recover after business proof returned")
	}
	recovered, err := h.client.Create(context.Background(), request)
	mustOK(t, err)
	requireEnvdVersion(t, recovered, "0.10.0-witness-only")
	if recovered.AccessToken != w.Result.Instance.AccessToken || !recovered.ExpiresAt.Equal(w.ExpiresAt) || !recovered.CreatedAt.Equal(w.ReadyAt) {
		t.Fatal("reproof changed canonical identity or lease")
	}
	mustOK(t, h.client.Remove(context.Background(), request.ID))
}

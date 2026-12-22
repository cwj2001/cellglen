package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestCompletionLifetimeCannotOvertakeCancellation(t *testing.T) {
	h := recoveryHarness(t)
	h.engine.version = "0.10.0-late-completion"
	req := h.request()
	faultCompletion(t, h)
	if _, err := h.agent.Create(t.Context(), req); err == nil {
		t.Fatal("completion unexpectedly finalized")
	}
	clearCompletionFault(t, h)
	a := h.agent
	w, err := a.readCompletion("create:" + req.ID)
	mustOK(t, err)
	db := a.journal.db
	var raw []byte
	mustOK(t, db.QueryRow("SELECT payload FROM intents WHERE key=?", w.Key).Scan(&raw))
	var q command
	mustOK(t, json.Unmarshal(raw, &q))
	provisional := *w.Result.Instance
	provisional.State = "starting"
	provisional.CreatedAt = w.ReadyAt.Add(-time.Minute)
	provisional.ExpiresAt = w.ExpiresAt.Add(-time.Minute)
	provisional.EnvdObservation = core.EnvdObservation{}
	payload, err := json.Marshal(provisional)
	mustOK(t, err)
	result, err := json.Marshal(response{Code: "instance_cancelled", Instance: &provisional})
	mustOK(t, err)

	// Keep the cancellation reaper out of the cut we are testing. Neither
	// the late completion nor its transaction relies on the agent lock.
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, tc := range []struct {
		binding, operation string
		marker             bool
	}{
		{"starting", "pending", true},
		{"cancelled", "pending", false},
		{"queued", "pending", false},
		{"cancelling", "pending", false},
		{"starting", "queued", false},
		{"starting", "done", false},
		{"starting", "cancelled", false},
	} {
		t.Run(tc.binding+"/"+tc.operation, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			tx, err := db.BeginTx(ctx, nil)
			mustOK(t, err)
			defer tx.Rollback()
			exec := func(stmt string, args ...any) {
				t.Helper()
				_, err := tx.Exec(stmt, args...)
				mustOK(t, err)
			}
			exec("DELETE FROM cancellations WHERE id=?", req.ID)
			exec("DELETE FROM deadlines WHERE id=?", req.ID)
			exec("UPDATE bindings SET phase='starting',payload=? WHERE id=?", payload, req.ID)
			exec("UPDATE operations SET phase='pending',result=? WHERE key=?", result, w.Key)
			// Positive control: this exact witness and provisional binding
			// authenticate before the competing transition commits.
			mustOK(t, a.validateCompletionLifetimeInTx(tx, q, w))
			waits := db.Stats().WaitCount
			completed := make(chan error, 1)
			go func() { completed <- a.adoptCompletionLifetime(ctx, q, w) }()
			for db.Stats().WaitCount == waits {
				if ctx.Err() != nil {
					t.Fatal("completion never reached the leased journal writer")
				}
				time.Sleep(time.Millisecond)
			}
			exec("UPDATE bindings SET phase=? WHERE id=?", tc.binding, req.ID)
			exec("UPDATE operations SET phase=? WHERE key=?", tc.operation, w.Key)
			if tc.marker {
				exec("INSERT INTO cancellations VALUES(?,'instance')", req.ID)
			}
			mustOK(t, tx.Commit())
			if err := <-completed; err == nil || ctx.Err() != nil {
				t.Fatalf("late completion not rejected by the journal guard: %v", err)
			}
			var phase, op string
			var binding, outcome []byte
			var deadline, cancelled bool
			mustOK(t, db.QueryRow(`SELECT b.phase,b.payload,o.phase,o.result,
				EXISTS(SELECT 1 FROM deadlines WHERE id=b.id),EXISTS(SELECT 1 FROM cancellations WHERE id=b.id)
				FROM bindings b JOIN operations o ON b.id=o.sid WHERE o.key=?`, w.Key).
				Scan(&phase, &binding, &op, &outcome, &deadline, &cancelled))
			if phase != tc.binding || op != tc.operation || !bytes.Equal(binding, payload) || !bytes.Equal(outcome, result) || deadline || cancelled != tc.marker {
				t.Fatalf("late completion overwrote cancellation: binding=%s operation=%s deadline=%t cancelled=%t", phase, op, deadline, cancelled)
			}
		})
	}
}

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

package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
)

const checkpointPinKey = "checkpointPin:"

// The replacement owns its pin independently of the local import snapshot.
func retainCheckpointPin(db interface {
	Exec(string, ...any) (sql.Result, error)
}, id string, receipt checkpointstore.Receipt) error {
	raw, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	result, err := db.Exec(`INSERT INTO authority(key,value) VALUES(?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value WHERE authority.value=excluded.value`, checkpointPinKey+id, raw)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return errors.New("checkpoint pin custody conflict")
	}
	return nil
}

// The caller holds the sandbox's removal authority and has proved the local VM
// gone. Keep journal custody until deletion is acknowledged so removal can retry
// after store failure or restart without touching the source sandbox's pin.
func (a *Agent) releaseCheckpointPin(ctx context.Context, id string) error {
	key := checkpointPinKey + id
	var raw []byte
	err := a.journal.db.QueryRowContext(ctx, "SELECT value FROM authority WHERE key=?", key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var receipt checkpointstore.Receipt
	if a.checkpoints == nil || strictPersisted(raw, &receipt) != nil || !checkpointstore.ValidReceiptVersion(receipt.Version) || !validCheckpointDigest(receipt.ManifestSHA256) {
		return errors.New("checkpoint pin custody unavailable")
	}
	if err := a.checkpoints.DeletePin(ctx, receipt.ID, id); err != nil {
		return err
	}
	_, err = a.journal.db.ExecContext(ctx, "DELETE FROM authority WHERE key=?", key)
	return err
}

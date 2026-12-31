package nodeagent

import (
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
)

// A shared restore reserves its TARGET SID before artifact mutation, without
// inventing a VM/token/lease. All ordinary create/restore admissions consult this
// same local indexed authority, so a different operation cannot steal the SID.
func (a *Agent) checkpointTargetAllows(q command) (bool, error) {
	if q.Create == nil {
		return false, errors.New("checkpoint target request missing")
	}
	if imports := a.journal.importsMayExist; imports != nil && !imports.Load() {
		return true, nil
	}
	var encoded []byte
	var artifactID string
	if q.Operation == "restore" {
		artifactID = q.ID
	}
	err := a.journal.db.QueryRow("SELECT payload FROM checkpoint_imports WHERE target_sid=? OR id=? ORDER BY target_sid=? DESC LIMIT 1", q.Create.ID, artifactID, q.Create.ID).Scan(&encoded)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	var record checkpointImport
	if json.Unmarshal(encoded, &record) != nil {
		return false, errors.New("checkpoint target authority invalid")
	}
	if record.TargetSID != q.Create.ID {
		// Reusing a full imported capture preserves ordinary local restore.
		// Cold and remote-memory artifacts belong only to the original target.
		return record.RestoreRequest.RestoreFidelity == "" && !record.isRemoteUFFD() && record.Spec.WorkspaceLeases != checkpointstore.WorkspaceLeased, nil
	}
	if q.Operation != "restore" || q.ID != record.ID {
		return false, nil
	}
	return digest(q) == digest(record.restoreCommand()), nil
}

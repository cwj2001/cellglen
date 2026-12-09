package nodeagent

import (
	"database/sql"
	"encoding/json"
	"errors"
)

// A shared restore reserves its TARGET SID before artifact mutation, without
// inventing a VM/token/lease. All ordinary create/restore admissions consult this
// same local indexed authority, so a different operation cannot steal the SID.
func (a *Agent) checkpointTargetAllows(q command) (bool, error) {
	if q.Create == nil {
		return false, errors.New("checkpoint target request missing")
	}
	var encoded []byte
	err := a.journal.db.QueryRow("SELECT payload FROM checkpoint_imports WHERE target_sid=?", q.Create.ID).Scan(&encoded)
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
	if q.Operation != "restore" || q.ID != record.ID {
		return false, nil
	}
	expected := command{Operation: "restore", ID: record.ID, Key: "restore:" + record.RestoreRequest.OperationID, Create: &record.RestoreRequest}
	return digest(q) == digest(expected), nil
}

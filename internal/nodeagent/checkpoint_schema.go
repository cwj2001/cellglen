package nodeagent

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"unicode"
)

// All journals include Remote suspension semantics, even before the first
// suspension. There are no released older readers to fence by promotion.
const currentJournalVersion = 8

var baseAgentSchema = map[string]string{
	"identity":         "CREATE TABLE identity(id INTEGER PRIMARY KEY CHECK(id=1), incarnation TEXT NOT NULL, config TEXT NOT NULL)",
	"bindings":         "CREATE TABLE bindings(id TEXT PRIMARY KEY,kind TEXT NOT NULL,payload BLOB NOT NULL,phase TEXT NOT NULL)",
	"integrity_fences": "CREATE TABLE integrity_fences(id TEXT PRIMARY KEY NOT NULL REFERENCES bindings(id),reason_code TEXT NOT NULL CHECK(reason_code='egress_integrity_unproven'))",
	"binding_ports":    "CREATE TABLE binding_ports(id TEXT NOT NULL REFERENCES bindings(id),guest_port INTEGER NOT NULL CHECK(guest_port BETWEEN 1 AND 65535),host_port INTEGER NOT NULL UNIQUE CHECK(host_port BETWEEN 1 AND 65535),PRIMARY KEY(id,guest_port))",
	"operations":       "CREATE TABLE operations(key TEXT PRIMARY KEY, sid TEXT NOT NULL, digest TEXT NOT NULL, result BLOB, phase TEXT NOT NULL)",
	"forks":            "CREATE TABLE forks(id TEXT PRIMARY KEY,payload BLOB NOT NULL)",
	"deadlines":        "CREATE TABLE deadlines(id TEXT PRIMARY KEY,expires INTEGER NOT NULL)",
	"expiry_due":       "CREATE INDEX expiry_due ON deadlines(expires,id)",
	"authority":        "CREATE TABLE authority(key TEXT PRIMARY KEY,value BLOB NOT NULL)",
	"intents":          "CREATE TABLE intents(key TEXT PRIMARY KEY,payload BLOB NOT NULL)",
	"cancellations":    "CREATE TABLE cancellations(id TEXT PRIMARY KEY,kind TEXT NOT NULL)",
}

const diagnosticOperationsIndex = "operations_sandbox_key ON operations(sid,key)"
const catalogBindingsIndex = "catalog_bindings_kind_phase_id ON bindings(kind,phase,id)"

const diagnosticUnsettledOperations = "phase!='done'"
const diagnosticUnsettledBindings = "phase NOT IN ('ready','removed','cancelled')"
const diagnosticUnsettledOperationsIndex = "diagnostic_unsettled_operations ON operations(key) WHERE " + diagnosticUnsettledOperations
const diagnosticUnsettledBindingsIndex = "diagnostic_unsettled_bindings ON bindings(id) WHERE " + diagnosticUnsettledBindings

// Read indexes are optional in existing journals of the same format. Only the
// exact definition is allowed; unknown objects and changed constraints still fail.
// Old-binary downgrade is not promised: an older strict schema reader may reject
// these optional indexes even though user_version and authority tables are unchanged.
var agentReadIndexes = map[string]string{
	"operations_sandbox_key":              "CREATE INDEX " + diagnosticOperationsIndex,
	"catalog_bindings_kind_phase_id":      "CREATE INDEX " + catalogBindingsIndex,
	"diagnostic_unsettled_operations":     "CREATE INDEX " + diagnosticUnsettledOperationsIndex,
	"diagnostic_unsettled_bindings":       "CREATE INDEX " + diagnosticUnsettledBindingsIndex,
	"create_result_intent_create_subject": "CREATE INDEX " + createResultIntentCreateSubjectIndex,
	"create_result_intent_id_subject":     "CREATE INDEX " + createResultIntentIDSubjectIndex,
	"create_result_invalid_intent":        "CREATE INDEX " + createResultInvalidIntentIndex,
}

var checkpointAgentSchema = map[string]string{
	"checkpoint_captures":     "CREATE TABLE checkpoint_captures(id TEXT PRIMARY KEY NOT NULL,payload BLOB NOT NULL)",
	"checkpoint_publications": "CREATE TABLE checkpoint_publications(key TEXT PRIMARY KEY NOT NULL,digest TEXT NOT NULL,phase TEXT NOT NULL CHECK(phase IN ('export','delivery','done')),payload BLOB NOT NULL)",
	"checkpoint_imports":      "CREATE TABLE checkpoint_imports(id TEXT PRIMARY KEY NOT NULL,target_sid TEXT NOT NULL UNIQUE,digest TEXT NOT NULL,phase TEXT NOT NULL CHECK(phase IN ('accepted','effect','verified','cancelled')),payload BLOB NOT NULL)",
}

type agentSchemaReader interface {
	Query(string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func normalizedSchema(statement string) string {
	statement = strings.Replace(statement, "CREATE TABLE IF NOT EXISTS ", "CREATE TABLE ", 1)
	statement = strings.Replace(statement, "CREATE UNIQUE INDEX IF NOT EXISTS ", "CREATE UNIQUE INDEX ", 1)
	statement = strings.Replace(statement, "CREATE INDEX IF NOT EXISTS ", "CREATE INDEX ", 1)
	var output strings.Builder
	quoted := false
	for _, character := range statement {
		if character == '\'' {
			quoted = !quoted
		}
		if !quoted && unicode.IsSpace(character) {
			continue
		}
		output.WriteRune(character)
	}
	return strings.TrimSuffix(output.String(), ";")
}

func validateAgentSchema(reader agentSchemaReader, version int) error {
	if version != currentJournalVersion {
		return errors.New("unsupported agent authority schema")
	}
	rows, err := reader.Query("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' AND type IN ('table','index','trigger','view')")
	if err != nil {
		return errors.New("agent authority schema unavailable")
	}
	defer rows.Close()
	seen := make(map[string]bool, len(baseAgentSchema)+len(checkpointAgentSchema)+len(stepAgentSchema))
	for rows.Next() {
		var name string
		var statement sql.NullString
		if rows.Scan(&name, &statement) != nil || !statement.Valid {
			return errors.New("agent authority schema invalid")
		}
		expected, ok := baseAgentSchema[name]
		if !ok {
			expected, ok = checkpointAgentSchema[name]
		}
		if !ok {
			expected, ok = stepAgentSchema[name]
		}
		if !ok {
			if readIndex, optional := agentReadIndexes[name]; optional && normalizedSchema(statement.String) == normalizedSchema(readIndex) {
				continue
			}
		}
		if !ok || (normalizedSchema(statement.String) != normalizedSchema(expected) && !validLegacyStepSchema(name, statement.String)) {
			return errors.New("agent authority schema has unknown objects or changed constraints")
		}
		seen[name] = true
	}
	if rows.Err() != nil {
		return errors.New("agent authority schema unavailable")
	}
	for _, required := range []map[string]string{baseAgentSchema, checkpointAgentSchema} {
		for name := range required {
			if !seen[name] {
				return errors.New("agent authority schema incomplete")
			}
		}
	}
	if err := rows.Close(); err != nil {
		return errors.New("agent authority schema unavailable")
	}
	if _, err := stepCatalogInstalled(context.Background(), reader); err != nil {
		return err
	}
	fences, err := reader.Query("SELECT COUNT(*) FROM integrity_fences f LEFT JOIN bindings b ON b.id=f.id WHERE b.id IS NULL OR b.kind!='instance' OR b.phase IN ('removed','cancelled') OR f.reason_code!='egress_integrity_unproven'")
	if err != nil {
		return errors.New("network integrity authority unavailable")
	}
	var invalid int
	if !fences.Next() || fences.Scan(&invalid) != nil || fences.Err() != nil || invalid != 0 {
		fences.Close()
		return errors.New("network integrity authority invalid")
	}
	if err := fences.Close(); err != nil {
		return errors.New("network integrity authority unavailable")
	}
	return validateSuspensionJournalAuthority(reader)
}

// Validate retained local and Remote authority independently of schema objects.
func validateSuspensionJournalAuthority(reader agentSchemaReader) error {
	rows, err := reader.Query("SELECT value FROM authority WHERE key GLOB 'suspension:*' ORDER BY key")
	if err != nil {
		return errors.New("suspension authority unavailable")
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if rows.Scan(&raw) != nil {
			return errors.New("suspension authority unavailable")
		}
		if _, decodeErr := decodeSuspensionAuthority(raw); decodeErr != nil {
			return decodeErr
		}
	}
	return rows.Err()
}

// Fresh journals create the base authority in one transaction. Existing
// journals must match the format before optional additions are installed.
func initializeCheckpointJournal(db *sql.DB) error {
	var version int
	if db.QueryRow("PRAGMA user_version").Scan(&version) != nil {
		return errors.New("agent schema unavailable")
	}
	if version == currentJournalVersion {
		return validateAgentSchema(db, version)
	}
	if version != 0 {
		return errors.New("agent journal schema requires offline migration; existing rows retained")
	}
	tx, err := db.Begin()
	if err != nil {
		return errors.New("agent schema initialization unavailable")
	}
	defer tx.Rollback()
	var objects int
	if tx.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").Scan(&objects) != nil || objects != 0 {
		return errors.New("agent journal schema requires offline migration; existing rows retained")
	}
	// Tables precede their indexes and referenced relations.
	for _, name := range []string{"identity", "bindings", "integrity_fences", "binding_ports", "operations", "forks", "deadlines", "expiry_due", "authority", "intents", "cancellations"} {
		if _, err = tx.Exec(baseAgentSchema[name]); err != nil {
			return errors.New("agent schema initialization failed")
		}
	}
	for _, name := range []string{"checkpoint_captures", "checkpoint_publications", "checkpoint_imports"} {
		if _, err = tx.Exec(checkpointAgentSchema[name]); err != nil {
			return errors.New("agent schema initialization failed")
		}
	}
	if _, err = tx.Exec("PRAGMA user_version=8"); err != nil {
		return errors.New("agent schema initialization version failed")
	}
	if err = validateAgentSchema(tx, currentJournalVersion); err != nil {
		return err
	}
	if tx.Commit() != nil {
		return errors.New("agent schema initialization commit uncertain")
	}
	return nil
}

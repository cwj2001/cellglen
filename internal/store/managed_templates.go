package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/templatebuild"
)

var _ templatebuild.MetadataStore = (*Store)(nil)

// The manifest digest is the publication marker, independent of readiness:
// a building or failed template can already have artifacts and registrations.
// Timestamps are UTC Unix nanoseconds on both backends.
const managedTemplateSchema = `
CREATE TABLE IF NOT EXISTS managed_templates (
 template_id TEXT PRIMARY KEY NOT NULL,
 alias TEXT NOT NULL UNIQUE,
 build_id TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('building','ready','error','deleting')),
 spec_json TEXT NOT NULL,
 manifest_sha256 TEXT NOT NULL DEFAULT '',
 bundle_sha256 TEXT NOT NULL DEFAULT '',
 bundle_bytes BIGINT NOT NULL DEFAULT 0,
 synced_nodes_json TEXT NOT NULL DEFAULT 'null',
 sync_errors_json TEXT NOT NULL DEFAULT 'null',
 error_message TEXT NOT NULL DEFAULT '',
 created_at BIGINT NOT NULL,
 updated_at BIGINT NOT NULL,
 finished_at BIGINT NOT NULL DEFAULT 0,
 owner_controller TEXT NOT NULL,
 CHECK(status <> 'ready' OR manifest_sha256 <> '')
);
CREATE TABLE IF NOT EXISTS managed_template_names (
 name TEXT PRIMARY KEY NOT NULL,
 template_id TEXT NOT NULL REFERENCES managed_templates(template_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS managed_template_names_owner ON managed_template_names(template_id);
`

const managedTemplateColumns = `template_id,alias,build_id,status,spec_json,manifest_sha256,bundle_sha256,bundle_bytes,
 synced_nodes_json,sync_errors_json,error_message,created_at,updated_at,finished_at,owner_controller`

// Only the process holding the prior owner's private directory lock may
// interrupt its work. A partially removed template must not become ready again.
func (s *Store) recoverInterruptedTemplates(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE managed_templates SET status='error',
 error_message=CASE status WHEN 'building' THEN 'build interrupted by controller restart' ELSE 'template deletion interrupted by controller restart' END,
 updated_at=$1,finished_at=$1 WHERE owner_controller=$2 AND status IN ('building','deleting')`, time.Now().UnixNano(), s.controller)
	return databaseError(err)
}

func (s *Store) templateChanged(rec templatebuild.BuildRecord, status string, err error) error {
	if err == nil && s.OnTemplateChange != nil {
		rec.Status = status
		s.OnTemplateChange(rec)
	}
	return err
}

func (s *Store) ReserveTemplate(ctx context.Context, rec templatebuild.BuildRecord) error {
	spec, err := json.Marshal(rec.Spec)
	if err != nil {
		return err
	}
	defer s.lockLocalWrite()()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return databaseError(err)
	}
	defer tx.Rollback()
	id, alias := rec.Spec.TemplateID, rec.Spec.Alias
	_, err = tx.ExecContext(ctx, `INSERT INTO managed_templates(template_id,alias,build_id,status,spec_json,created_at,updated_at,owner_controller)
 VALUES($1,$2,$3,'building',$4,$5,$6,$7)`, id, alias, rec.BuildID, string(spec), rec.CreatedAt.UnixNano(), rec.UpdatedAt.UnixNano(), s.controller)
	if err != nil {
		return reservationError(err)
	}
	// A single lock order also covers two simultaneous, reversed ID/alias pairs.
	for _, name := range [...]string{min(id, alias), max(id, alias)} {
		if _, err = tx.ExecContext(ctx, `INSERT INTO managed_template_names(name,template_id) VALUES($1,$2)`, name, id); err != nil {
			return reservationError(err)
		}
		if id == alias {
			break
		}
	}
	return s.templateChanged(rec, templatebuild.StatusBuilding, databaseError(tx.Commit()))
}

func reservationError(err error) error {
	err = databaseError(err)
	if errors.Is(err, ErrConflict) {
		return templatebuild.ErrConflict
	}
	return err
}

// UpdateTemplateBuild records publication before sync and the final result
// afterwards. Neither update may resurrect a deleted or superseded build.
func (s *Store) UpdateTemplateBuild(ctx context.Context, rec templatebuild.BuildRecord) error {
	nodes, err := json.Marshal(rec.SyncedNodes)
	if err != nil {
		return err
	}
	failures, err := json.Marshal(rec.SyncErrors)
	if err != nil {
		return err
	}
	var finished int64
	if !rec.FinishedAt.IsZero() {
		finished = rec.FinishedAt.UnixNano()
	}
	// Builder diagnostics can contain arbitrary bytes; PostgreSQL TEXT cannot.
	message := strings.ToValidUTF8(strings.ReplaceAll(rec.Error, "\x00", ""), "�")
	err = templateMutation(s.db.ExecContext(ctx, `UPDATE managed_templates SET status=$1,manifest_sha256=$2,bundle_sha256=$3,bundle_bytes=$4,
 synced_nodes_json=$5,sync_errors_json=$6,error_message=$7,updated_at=$8,finished_at=$9
 WHERE template_id=$10 AND build_id=$11 AND status='building' AND owner_controller=$12`,
		rec.Status, rec.ManifestSHA256, rec.BundleSHA256, rec.BundleBytes, string(nodes), string(failures), message,
		rec.UpdatedAt.UnixNano(), finished, rec.Spec.TemplateID, rec.BuildID, s.controller))
	return s.templateChanged(rec, rec.Status, err)
}

func templateMutation(result sql.Result, err error) error {
	if err != nil {
		return databaseError(err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return databaseError(err)
	}
	if n != 1 {
		return templatebuild.ErrConflict
	}
	return nil
}

func scanManagedTemplate(row scanner) (templatebuild.BuildRecord, string, error) {
	var rec templatebuild.BuildRecord
	var id, alias, owner string
	var spec, nodes, failures []byte
	var created, updated, finished int64
	err := row.Scan(&id, &alias, &rec.BuildID, &rec.Status, &spec, &rec.ManifestSHA256, &rec.BundleSHA256, &rec.BundleBytes,
		&nodes, &failures, &rec.Error, &created, &updated, &finished, &owner)
	if errors.Is(err, sql.ErrNoRows) {
		return rec, "", templatebuild.ErrNotFound
	}
	if err != nil {
		return rec, "", databaseError(err)
	}
	if json.Unmarshal(spec, &rec.Spec) != nil || rec.Spec.TemplateID != id || rec.Spec.Alias != alias ||
		json.Unmarshal(nodes, &rec.SyncedNodes) != nil || json.Unmarshal(failures, &rec.SyncErrors) != nil {
		return templatebuild.BuildRecord{}, "", errors.New("invalid managed template metadata")
	}
	rec.CreatedAt, rec.UpdatedAt = time.Unix(0, created).UTC(), time.Unix(0, updated).UTC()
	if finished != 0 {
		rec.FinishedAt = time.Unix(0, finished).UTC()
	}
	return rec, owner, nil
}

func (s *Store) LookupTemplate(ctx context.Context, name string) (templatebuild.BuildRecord, error) {
	rec, _, err := scanManagedTemplate(s.db.QueryRowContext(ctx, `SELECT `+managedTemplateColumns+` FROM managed_templates
 WHERE template_id=(SELECT template_id FROM managed_template_names WHERE name=$1)`, name))
	return rec, err
}

func (s *Store) ListManagedTemplates(ctx context.Context) ([]templatebuild.BuildRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+managedTemplateColumns+` FROM managed_templates ORDER BY template_id`)
	if err != nil {
		return nil, databaseError(err)
	}
	defer rows.Close()
	var list []templatebuild.BuildRecord
	for rows.Next() {
		rec, _, err := scanManagedTemplate(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, rec)
	}
	return list, databaseError(rows.Err())
}

func (s *Store) BeginTemplateDelete(ctx context.Context, id string) (templatebuild.BuildRecord, error) {
	defer s.lockLocalWrite()()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return templatebuild.BuildRecord{}, databaseError(err)
	}
	defer tx.Rollback()
	rec, owner, err := scanManagedTemplate(tx.QueryRowContext(ctx, `SELECT `+managedTemplateColumns+` FROM managed_templates WHERE template_id=$1`+s.forUpdate(), id))
	if err != nil {
		return templatebuild.BuildRecord{}, err
	}
	switch rec.Status {
	case templatebuild.StatusBuilding:
		return templatebuild.BuildRecord{}, templatebuild.ErrBuildInProgress
	case templatebuild.StatusDeleting:
		if owner != "" {
			return templatebuild.BuildRecord{}, templatebuild.ErrConflict
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE managed_templates SET status='deleting',updated_at=$1,owner_controller=$2 WHERE template_id=$3`, time.Now().UnixNano(), s.controller, id); err != nil {
		return templatebuild.BuildRecord{}, databaseError(err)
	}
	return rec, s.templateChanged(rec, templatebuild.StatusDeleting, databaseError(tx.Commit()))
}

func (s *Store) AbortTemplateDelete(ctx context.Context, rec templatebuild.BuildRecord) error {
	owner := s.controller
	if rec.Status == templatebuild.StatusDeleting {
		owner = ""
	}
	err := templateMutation(s.db.ExecContext(ctx, `UPDATE managed_templates SET status=$1,updated_at=$2,owner_controller=$3
 WHERE template_id=$4 AND build_id=$5 AND status='deleting' AND owner_controller=$6`, rec.Status, time.Now().UnixNano(), owner, rec.Spec.TemplateID, rec.BuildID, s.controller))
	return s.templateChanged(rec, rec.Status, err)
}

func (s *Store) CompleteTemplateDelete(ctx context.Context, rec templatebuild.BuildRecord) error {
	err := templateMutation(s.db.ExecContext(ctx, `DELETE FROM managed_templates
 WHERE template_id=$1 AND build_id=$2 AND status='deleting' AND owner_controller=$3`, rec.Spec.TemplateID, rec.BuildID, s.controller))
	return s.templateChanged(rec, "", err)
}

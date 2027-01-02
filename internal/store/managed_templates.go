package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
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

// Additive (no schema version bump): old readers and writers can continue to
// use managed_templates. Removal work must survive release of the template ID.
const managedTemplateDeletionSchema = `
CREATE TABLE IF NOT EXISTS managed_template_node_work (
 node_id TEXT NOT NULL,
 template_id TEXT NOT NULL,
 build_id TEXT NOT NULL,
 remove_pending BOOLEAN NOT NULL,
 PRIMARY KEY(node_id, template_id, build_id)
);
CREATE INDEX IF NOT EXISTS managed_template_node_work_build ON managed_template_node_work(template_id, build_id);
`

const managedOCIRefSchema = `
CREATE TABLE IF NOT EXISTS managed_oci_refs (
 image_ref TEXT NOT NULL,
 arch TEXT NOT NULL,
 geometry_key TEXT NOT NULL,
 manifest_digest TEXT NOT NULL,
 template_id TEXT NOT NULL REFERENCES managed_templates(template_id) ON DELETE CASCADE,
 updated_at BIGINT NOT NULL,
 PRIMARY KEY (image_ref,arch,geometry_key)
);
CREATE INDEX IF NOT EXISTS managed_oci_refs_template ON managed_oci_refs(template_id);
`

func (s *Store) LookupOCIRef(ctx context.Context, image, arch, geometry string) (digest, id, buildID string, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT r.manifest_digest,r.template_id,t.build_id
 FROM managed_oci_refs r JOIN managed_templates t ON t.template_id=r.template_id
 WHERE r.image_ref=$1 AND r.arch=$2 AND r.geometry_key=$3`, image, arch, geometry).Scan(&digest, &id, &buildID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", "", templatebuild.ErrNotFound
	}
	return digest, id, buildID, databaseError(err)
}

func (s *Store) UpsertOCIRef(ctx context.Context, image, arch, geometry, digest, id, buildID string) error {
	defer s.lockLocalWrite()()
	return templateMutation(s.db.ExecContext(ctx, `INSERT INTO managed_oci_refs
 (image_ref,arch,geometry_key,manifest_digest,template_id,updated_at)
 SELECT $1,$2,$3,$4,template_id,$5 FROM managed_templates
 WHERE template_id=$6 AND build_id=$7 AND status IN ('building','ready')
 ON CONFLICT(image_ref,arch,geometry_key) DO UPDATE SET
 manifest_digest=excluded.manifest_digest,template_id=excluded.template_id,updated_at=excluded.updated_at`,
		image, arch, geometry, digest, s.templateNow().UnixNano(), id, buildID))
}

// The advisory transaction occupies a connection while the reservation
// needs another. Pool policy can be tightened after Store.Open, so count
// holders against the live limit rather than replacing a channel on resize.
type ociImportGate struct {
	mu      sync.Mutex
	active  int
	changed chan struct{}
}

func (g *ociImportGate) acquire(ctx context.Context, db *sql.DB) error {
	for {
		maxOpen := db.Stats().MaxOpenConnections
		if maxOpen == 1 {
			return errors.New("tag imports require at least two PostgreSQL connections")
		}
		limit := DefaultPostgresMaxOpenConns / 4
		if maxOpen > 1 {
			limit = min(limit, max(1, (maxOpen-1)/2))
		}
		g.mu.Lock()
		if g.active < limit {
			g.active++
			g.mu.Unlock()
			return nil
		}
		if g.changed == nil {
			g.changed = make(chan struct{})
		}
		changed := g.changed
		g.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}

func (g *ociImportGate) release() {
	g.mu.Lock()
	g.active--
	if g.changed != nil {
		close(g.changed)
		g.changed = nil
	}
	g.mu.Unlock()
}

// Serialize tag misses across controllers before the digest (and therefore
// the primary key) is known. Never hold a transaction through VM execution.
// The caller rechecks the mapping after winning; digest pulls need no lock.
func (s *Store) WithOCIImportLock(ctx context.Context, key string, resolve func() error) error {
	if s.local {
		return resolve() // one controller, already coalesced by its singleflight
	}
	if err := s.ociImports.acquire(ctx, s.db); err != nil {
		return err
	}
	defer s.ociImports.release()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return databaseError(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || ':oci:' || $1, 0))`, key); err != nil {
		return databaseError(err)
	}
	return resolve()
}

// A canonical ID always owns its own name. Upserting a different alias never
// mutates the immutable build specification or managed_templates.alias.
func (s *Store) UpsertTemplateAlias(ctx context.Context, alias, id string) error {
	if !templatebuild.ValidTemplateID(alias) || !templatebuild.ValidTemplateID(id) {
		return templatebuild.ErrInvalidSpec
	}
	defer s.lockLocalWrite()()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return databaseError(err)
	}
	defer tx.Rollback()
	err = templateMutation(tx.ExecContext(ctx, `INSERT INTO managed_template_names(name,template_id)
 SELECT $1,template_id FROM managed_templates WHERE template_id=$2 AND status IN ('building','ready')
 ON CONFLICT(name) DO NOTHING`, alias, id))
	if errors.Is(err, templatebuild.ErrConflict) {
		// Use a fresh statement snapshot after waiting for a concurrent
		// reservation: its immutable alias may not have been visible above.
		var available bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM managed_templates
 WHERE template_id=$1 AND status IN ('building','ready'))`, id).Scan(&available); err != nil {
			return databaseError(err)
		}
		if !available {
			return templatebuild.ErrNotFound
		}
		err = templateMutation(tx.ExecContext(ctx, `UPDATE managed_template_names SET template_id=$1
 WHERE name=$2 AND (template_id=$1 OR (name<>template_id AND NOT EXISTS (
 SELECT 1 FROM managed_templates t WHERE t.alias=managed_template_names.name)))`, id, alias))
	}
	if err != nil {
		return err
	}
	return databaseError(tx.Commit())
}

func (s *Store) ListTemplateAliases(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name,template_id FROM managed_template_names WHERE name<>template_id`)
	if err != nil {
		return nil, databaseError(err)
	}
	defer rows.Close()
	aliases := make(map[string]string)
	for rows.Next() {
		var name, id string
		if err := rows.Scan(&name, &id); err != nil {
			return nil, databaseError(err)
		}
		aliases[name] = id
	}
	return aliases, databaseError(rows.Err())
}

const managedTemplateSummaryColumns = `template_id,alias,build_id,status,spec_json,manifest_sha256,bundle_sha256,bundle_bytes,
 synced_nodes_json,sync_errors_json,error_message,created_at,updated_at,finished_at,owner_controller,base_image,preset,dockerfile_sha256`

const managedTemplateFullColumns = managedTemplateSummaryColumns + `,dockerfile`

const (
	managedTemplateScrubPageSize  = 256
	managedTemplateScrubPageBytes = 16 << 20
	managedTemplateScrubColumns   = 8
)

// A projected preset or digest rules out pure OCI, so a row with one of
// those only needs repair if it still has inline metadata. Do not fetch the
// projected Dockerfile: its digest is enough to identify a non-OCI build.
const legacyManagedTemplateSpecs = `SELECT template_id,spec_json,base_image,preset,dockerfile_sha256,error_message,sync_errors_json
 FROM managed_templates
 WHERE (spec_json LIKE '%"buildArgs"%' OR spec_json LIKE '%"dockerfile"%' OR spec_json LIKE '%"baseImage"%'
 OR (base_image IS NOT NULL AND COALESCE(preset,'')='' AND COALESCE(dockerfile_sha256,'')=''))`

// Scrub the legacy rows in primary-key order, without a growing OFFSET or a
// cursor held during writes. PostgreSQL locks each selected generation to
// prevent a concurrent replacement before its update. SQLite's migration
// transaction is already an immediate write transaction.
func scrubManagedTemplateSpecs(ctx context.Context, tx interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, rowLock string) error {
	query := legacyManagedTemplateSpecs + ` ORDER BY template_id LIMIT $1` + rowLock
	nextQuery := legacyManagedTemplateSpecs + ` AND template_id>$1 ORDER BY template_id LIMIT $2` + rowLock
	limit := managedTemplateScrubPageSize
	args := []any{limit}
	var updates []any
	for {
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return databaseError(err)
		}
		var id string
		var n, bytesRead int
		for rows.Next() {
			var spec, failures []byte
			var message string
			var p managedTemplateProvenance
			if err := rows.Scan(&id, &spec, &p.baseImage, &p.preset, &p.digest, &message, &failures); err != nil {
				rows.Close()
				return databaseError(err)
			}
			next, err := appendManagedTemplateScrub(updates, id, spec, message, failures, &p)
			if err != nil {
				rows.Close()
				return err
			}
			updates = next
			n++
			bytesRead += len(spec) + len(message) + len(failures)
			if bytesRead >= managedTemplateScrubPageBytes {
				break
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return databaseError(err)
		}
		if len(updates) != 0 {
			if _, err := tx.ExecContext(ctx, managedTemplateScrubUpdate(len(updates)), updates...); err != nil {
				return databaseError(err)
			}
			clear(updates)
			updates = updates[:0]
		}
		if n < limit && bytesRead < managedTemplateScrubPageBytes {
			return nil
		}
		// Use the previous page's average size to avoid repeatedly fetching
		// rows beyond the byte cap when legacy recipes contain large bodies.
		limit = min(managedTemplateScrubPageSize, max(1, int(int64(managedTemplateScrubPageBytes)*int64(n)/int64(bytesRead))))
		query = nextQuery
		args = []any{id, limit}
	}
}

func managedTemplateScrubUpdate(params int) string {
	query := []byte(`WITH page(template_id,spec_json,base_image,preset,dockerfile,digest,error_message,sync_errors_json) AS (VALUES `)
	for i := 0; i < params; i += managedTemplateScrubColumns {
		if i > 0 {
			query = append(query, ',')
		}
		query = append(query, '(')
		for j := range managedTemplateScrubColumns {
			if j > 0 {
				query = append(query, ',')
			}
			// The first tuple fixes the type of each VALUES column even when
			// every bound parameter in that column is NULL.
			if i == 0 {
				query = append(query, "CAST("...)
			}
			query = strconv.AppendInt(append(query, '$'), int64(i+j+1), 10)
			if i == 0 {
				query = append(query, " AS TEXT)"...)
			}
		}
		query = append(query, ')')
	}
	return string(append(query, `)
 UPDATE managed_templates AS t SET spec_json=COALESCE(page.spec_json,t.spec_json),base_image=page.base_image,
 preset=COALESCE(page.preset,t.preset),dockerfile=COALESCE(t.dockerfile,page.dockerfile),
 dockerfile_sha256=COALESCE(page.digest,t.dockerfile_sha256),error_message=COALESCE(page.error_message,t.error_message),
 sync_errors_json=COALESCE(page.sync_errors_json,t.sync_errors_json)
 FROM page WHERE t.template_id=page.template_id`...))
}

func appendManagedTemplateScrub(updates []any, id string, data []byte, message string, failures []byte, p *managedTemplateProvenance) ([]any, error) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return nil, errors.New("invalid legacy managed template metadata")
	}
	rawInputs := fields["buildArgs"] != nil || fields["dockerfile"] != nil
	if !rawInputs && fields["baseImage"] == nil && !p.baseImage.Valid {
		return updates, nil
	}
	rec := templatebuild.BuildRecord{Error: message}
	if json.Unmarshal(data, &rec.Spec) != nil {
		return nil, errors.New("invalid legacy managed template metadata")
	}
	if len(rec.Spec.BuildArgs) > 0 && json.Unmarshal(failures, &rec.SyncErrors) != nil {
		return nil, errors.New("invalid legacy template sync errors")
	}
	inlineBase := rec.Spec.BaseImage
	p.apply(&rec.Spec)
	rec = templatebuild.SanitizeRecord(rec)
	pure := rec.Spec.IsPureOCI()
	fixBase := (pure && inlineBase != rec.Spec.BaseImage) || (!pure && fields["baseImage"] != nil)

	var metadata, preset, dockerfile, digest, diagnostic any
	if rawInputs {
		delete(fields, "buildArgs")
		delete(fields, "dockerfile")
		if rec.Spec.HasBuildArgs {
			fields["hasBuildArgs"] = json.RawMessage("true")
		}
		if rec.Spec.HasDockerfile {
			fields["hasDockerfile"] = json.RawMessage("true")
		}
		if rec.Spec.DockerfileSHA256 != "" {
			fields["dockerfileSHA256"], _ = json.Marshal(rec.Spec.DockerfileSHA256)
		}
		preset = nullableTemplateText(rec.Spec.Preset)
		dockerfile = nullableTemplateText(rec.Spec.Dockerfile)
		digest = nullableTemplateText(rec.Spec.DockerfileSHA256)
	}
	if fixBase {
		if pure {
			fields["baseImage"], _ = json.Marshal(rec.Spec.BaseImage)
		} else {
			delete(fields, "baseImage")
		}
	}
	if rawInputs || fixBase {
		spec, err := json.Marshal(fields)
		if err != nil {
			return nil, errors.New("invalid legacy managed template metadata")
		}
		metadata = string(spec)
	} else if rec.Spec.BaseImage == p.baseImage.String {
		return updates, nil
	}
	if rec.Error != message {
		diagnostic = rec.Error
	}
	var syncErrors any
	if len(rec.SyncErrors) > 0 {
		encoded, err := json.Marshal(rec.SyncErrors)
		if err != nil {
			return nil, err
		}
		syncErrors = string(encoded)
	}
	return append(updates, id, metadata, nullableTemplateText(rec.Spec.BaseImage), preset, dockerfile, digest, diagnostic, syncErrors), nil
}

type managedTemplateProvenance struct {
	baseImage, preset, digest, body sql.NullString
}

// Pre-existing specs may still supply fields missing from the columns.
func (p *managedTemplateProvenance) apply(s *templatebuild.BuildSpec) {
	if p.baseImage.Valid {
		s.BaseImage = p.baseImage.String
	}
	if p.preset.Valid {
		s.Preset = p.preset.String
	}
	if p.digest.Valid {
		s.DockerfileSHA256 = p.digest.String
	}
	if p.body.Valid {
		s.Dockerfile = p.body.String
	}
}

func nullableTemplateText(value string) any {
	if value == "" {
		return nil
	}
	return value
}

// Only the process holding the prior owner's private directory lock may
// interrupt its work. A partially removed template must not become ready again.
func (s *Store) recoverInterruptedTemplates(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE managed_templates SET status='error',
 error_message=CASE status WHEN 'building' THEN 'build interrupted by controller restart' ELSE 'template deletion interrupted by controller restart' END,
  updated_at=$1,finished_at=$1 WHERE owner_controller=$2 AND status IN ('building','deleting')`, s.templateNow().UnixNano(), s.controller)
	return databaseError(err)
}

func (s *Store) templateNow() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Store) templateStaleTTL() time.Duration {
	if s.StaleTemplateTTL > 0 {
		return s.StaleTemplateTTL
	}
	return templatebuild.DefaultTemplateLeaseStaleTTL
}

func (s *Store) templateChanged(rec templatebuild.BuildRecord, status string, err error) error {
	if err == nil && s.OnTemplateChange != nil {
		rec.Status = status
		s.OnTemplateChange(templatebuild.SanitizeRecord(rec))
	}
	return err
}

func (s *Store) ReserveTemplate(ctx context.Context, rec templatebuild.BuildRecord) error {
	err := s.reserveTemplate(ctx, rec)
	if !errors.Is(err, templatebuild.ErrConflict) {
		return err
	}
	// Reconcile a conflict after the reservation transaction is rolled back.
	// Both names stay reserved until the failed build is explicitly deleted.
	for i, name := range [...]string{rec.Spec.TemplateID, rec.Spec.Alias} {
		if i == 1 && name == rec.Spec.TemplateID {
			break
		}
		if _, refreshErr := s.lookupTemplate(ctx, name, false); refreshErr != nil && !errors.Is(refreshErr, templatebuild.ErrNotFound) {
			err = errors.Join(err, refreshErr)
		}
	}
	return err
}

func (s *Store) reserveTemplate(ctx context.Context, rec templatebuild.BuildRecord) error {
	rec = templatebuild.SanitizeRecord(rec)
	metadata := rec.Spec
	if !rec.Spec.IsPureOCI() {
		metadata.BaseImage = ""
	}
	metadata.Preset, metadata.Dockerfile = "", ""
	spec, err := json.Marshal(metadata)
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
	_, err = tx.ExecContext(ctx, `INSERT INTO managed_templates(template_id,alias,build_id,status,spec_json,created_at,updated_at,owner_controller,
 base_image,preset,dockerfile,dockerfile_sha256)
 VALUES($1,$2,$3,'building',$4,$5,$6,$7,$8,$9,$10,$11)`, id, alias, rec.BuildID, string(spec), rec.CreatedAt.UnixNano(), rec.UpdatedAt.UnixNano(), s.controller,
		nullableTemplateText(rec.Spec.BaseImage), nullableTemplateText(rec.Spec.Preset),
		nullableTemplateText(rec.Spec.Dockerfile), nullableTemplateText(rec.Spec.DockerfileSHA256))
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

func (s *Store) HeartbeatTemplate(ctx context.Context, templateID, buildID, status string, now time.Time) error {
	// Publication and heartbeat can sample the clock before either update
	// commits. Never replace a newer heartbeat with the earlier sample.
	return templateMutation(s.db.ExecContext(ctx, `UPDATE managed_templates
 SET updated_at=CASE WHEN updated_at<$1 THEN $1 ELSE updated_at END
 WHERE template_id=$2 AND build_id=$3 AND status=$4 AND owner_controller=$5`,
		now.UnixNano(), templateID, buildID, status, s.controller))
}

func (s *Store) FailStaleTemplateBuild(ctx context.Context, templateID, buildID string, staleBefore, now time.Time) (bool, error) {
	rec, owner, err := scanManagedTemplate(s.db.QueryRowContext(ctx, `SELECT `+managedTemplateSummaryColumns+` FROM managed_templates
 WHERE template_id=$1 AND build_id=$2 AND status='building'`, templateID, buildID), false)
	if errors.Is(err, templatebuild.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if owner == s.controller || rec.UpdatedAt.After(staleBefore) {
		return false, nil
	}
	return s.failStaleTemplateBuild(ctx, rec, owner, now.UTC())
}

const abandonedTemplateBuild = "template build abandoned by unresponsive controller"

func (s *Store) failStaleTemplateBuild(ctx context.Context, rec templatebuild.BuildRecord, owner string, now time.Time) (bool, error) {
	err := templateMutation(s.db.ExecContext(ctx, `UPDATE managed_templates
 SET status='error',error_message=$1,updated_at=$2,finished_at=$2
 WHERE template_id=$3 AND build_id=$4 AND status='building' AND owner_controller=$5 AND updated_at=$6`,
		abandonedTemplateBuild, now.UnixNano(), rec.Spec.TemplateID, rec.BuildID, owner, rec.UpdatedAt.UnixNano()))
	if errors.Is(err, templatebuild.ErrConflict) {
		return false, nil
	}
	rec.UpdatedAt, rec.FinishedAt, rec.Error = now, now, abandonedTemplateBuild
	return err == nil, s.templateChanged(rec, templatebuild.StatusError, err)
}

// UpdateTemplateBuild records publication before sync and the final result
// afterwards. Neither update may resurrect a deleted or superseded build.
func (s *Store) UpdateTemplateBuild(ctx context.Context, rec templatebuild.BuildRecord) error {
	rec = templatebuild.SanitizeRecord(rec)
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
 synced_nodes_json=$5,sync_errors_json=$6,error_message=$7,
 updated_at=CASE WHEN updated_at<$8 THEN $8 ELSE updated_at END,finished_at=$9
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

func scanManagedTemplate(row scanner, full bool, extra ...any) (templatebuild.BuildRecord, string, error) {
	var rec templatebuild.BuildRecord
	var id, alias, owner string
	var spec, nodes, failures []byte
	var created, updated, finished int64
	var p managedTemplateProvenance
	dest := [...]any{&id, &alias, &rec.BuildID, &rec.Status, &spec, &rec.ManifestSHA256, &rec.BundleSHA256, &rec.BundleBytes,
		&nodes, &failures, &rec.Error, &created, &updated, &finished, &owner, &p.baseImage, &p.preset, &p.digest, &p.body, nil}
	n := len(dest) - 1
	if !full {
		n--
	}
	err := row.Scan(append(dest[:n], extra...)...)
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
	p.apply(&rec.Spec)
	rec.CreatedAt, rec.UpdatedAt = time.Unix(0, created).UTC(), time.Unix(0, updated).UTC()
	if finished != 0 {
		rec.FinishedAt = time.Unix(0, finished).UTC()
	}
	rec = templatebuild.SanitizeRecord(rec)
	if !full {
		// A pre-upgrade writer may still have put a body in spec_json.
		rec.Spec.Dockerfile = ""
	}
	return rec, owner, nil
}

func (s *Store) LookupTemplate(ctx context.Context, name string) (templatebuild.BuildRecord, error) {
	return s.lookupTemplate(ctx, name, true)
}

// LookupTemplateWithAliases resolves a name and returns the full canonical
// record and its sorted non-canonical names from the same read snapshot.
func (s *Store) LookupTemplateWithAliases(ctx context.Context, name string) (templatebuild.BuildRecord, []string, error) {
	var rawAliases []byte
	aggregate := "json_agg"
	if s.local {
		aggregate = "json_group_array"
	}
	columns := managedTemplateFullColumns + `, (SELECT COALESCE(` + aggregate + `(name),'[]')
 FROM managed_template_names n WHERE n.template_id=t.template_id AND n.name<>n.template_id)`
	rec, err := s.readTemplate(ctx, name, columns, true, &rawAliases)
	if err != nil {
		return rec, nil, err
	}
	var aliases []string
	if err := json.Unmarshal(rawAliases, &aliases); err != nil {
		return templatebuild.BuildRecord{}, nil, errors.New("invalid managed template aliases")
	}
	slices.Sort(aliases)
	return rec, aliases, nil
}

func (s *Store) lookupTemplate(ctx context.Context, name string, full bool) (templatebuild.BuildRecord, error) {
	columns := managedTemplateSummaryColumns
	if full {
		columns = managedTemplateFullColumns
	}
	return s.readTemplate(ctx, name, columns, full)
}

func (s *Store) readTemplate(ctx context.Context, name, columns string, full bool, extra ...any) (templatebuild.BuildRecord, error) {
	query := `SELECT ` + columns + ` FROM managed_templates t
 WHERE t.template_id=(SELECT template_id FROM managed_template_names WHERE name=$1)`
	rec, owner, err := scanManagedTemplate(s.db.QueryRowContext(ctx, query, name), full, extra...)
	if err != nil || rec.Status != templatebuild.StatusBuilding || owner == s.controller {
		return rec, err
	}
	now := s.templateNow()
	if rec.UpdatedAt.After(now.Add(-s.templateStaleTTL())) {
		return rec, nil
	}
	if _, err := s.failStaleTemplateBuild(ctx, rec, owner, now); err != nil {
		return templatebuild.BuildRecord{}, err
	}
	// A heartbeat, publication, or replacement may have won the CAS.
	rec, _, err = scanManagedTemplate(s.db.QueryRowContext(ctx, query, name), full, extra...)
	return rec, err
}

// RefreshStaleTemplateBuilds processes an observed list, without holding its
// query or relying on a local builder. A true result calls for a fresh list
// even if another controller won the CAS.
func (s *Store) RefreshStaleTemplateBuilds(ctx context.Context, records []templatebuild.BuildRecord) (bool, error) {
	now := s.templateNow()
	cutoff := now.Add(-s.templateStaleTTL())
	var reread bool
	for _, rec := range records {
		if rec.Status != templatebuild.StatusBuilding || rec.UpdatedAt.After(cutoff) {
			continue
		}
		reread = true
		if _, err := s.FailStaleTemplateBuild(ctx, rec.Spec.TemplateID, rec.BuildID, cutoff, now); err != nil {
			return false, err
		}
	}
	return reread, nil
}

func (s *Store) ListManagedTemplates(ctx context.Context) ([]templatebuild.BuildRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+managedTemplateSummaryColumns+` FROM managed_templates ORDER BY template_id`)
	if err != nil {
		return nil, databaseError(err)
	}
	defer rows.Close()
	var list []templatebuild.BuildRecord
	for rows.Next() {
		rec, _, err := scanManagedTemplate(rows, false)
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
	rec, owner, err := scanManagedTemplate(tx.QueryRowContext(ctx, `SELECT `+managedTemplateSummaryColumns+` FROM managed_templates WHERE template_id=$1`+s.forUpdate(), id), false)
	if err != nil {
		return templatebuild.BuildRecord{}, err
	}
	now := s.templateNow()
	fresh := rec.UpdatedAt.After(now.Add(-s.templateStaleTTL()))
	switch rec.Status {
	case templatebuild.StatusBuilding:
		if owner == s.controller || fresh {
			return templatebuild.BuildRecord{}, templatebuild.ErrBuildInProgress
		}
	case templatebuild.StatusDeleting:
		if owner != "" && (owner == s.controller || fresh) {
			return templatebuild.BuildRecord{}, templatebuild.ErrConflict
		}
	}
	const takenOver = "stale template build taken over for deletion"
	err = templateMutation(tx.ExecContext(ctx, `UPDATE managed_templates
 SET status='deleting',updated_at=$1,owner_controller=$2,
 error_message=CASE WHEN status='building' THEN $3 ELSE error_message END
 WHERE template_id=$4 AND build_id=$5 AND status=$6 AND owner_controller=$7 AND updated_at=$8`,
		now.UnixNano(), s.controller, takenOver, id, rec.BuildID, rec.Status, owner, rec.UpdatedAt.UnixNano()))
	if err != nil {
		return templatebuild.BuildRecord{}, err
	}
	updated := rec
	updated.UpdatedAt = now
	if rec.Status == templatebuild.StatusBuilding {
		updated.Error = takenOver
	}
	return rec, s.templateChanged(updated, templatebuild.StatusDeleting, databaseError(tx.Commit()))
}

func (s *Store) AbortTemplateDelete(ctx context.Context, rec templatebuild.BuildRecord) error {
	const abandonedDuringDelete = "stale template build aborted during delete"
	owner := s.controller
	now := s.templateNow()
	abandonedBuild := rec.Status == templatebuild.StatusBuilding
	switch rec.Status {
	case templatebuild.StatusBuilding:
		rec.Status, rec.FinishedAt = templatebuild.StatusError, now
		rec.Error = abandonedDuringDelete
	case templatebuild.StatusDeleting:
		owner = ""
	}
	rec.UpdatedAt = now
	err := templateMutation(s.db.ExecContext(ctx, `UPDATE managed_templates
 SET status=$1,updated_at=$2,owner_controller=$3,
 finished_at=CASE WHEN $4 THEN $2 ELSE finished_at END,
 error_message=CASE WHEN $4 THEN $5 ELSE error_message END
 WHERE template_id=$6 AND build_id=$7 AND status='deleting' AND owner_controller=$8`,
		rec.Status, now.UnixNano(), owner, abandonedBuild, abandonedDuringDelete, rec.Spec.TemplateID, rec.BuildID, s.controller))
	return s.templateChanged(rec, rec.Status, err)
}

func (s *Store) CompleteTemplateDelete(ctx context.Context, rec templatebuild.BuildRecord) error {
	defer s.lockLocalWrite()()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return databaseError(err)
	}
	defer tx.Rollback()
	id := rec.Spec.TemplateID
	if _, err := tx.ExecContext(ctx, `DELETE FROM managed_template_node_work
 WHERE template_id=$1 AND build_id=$2 AND NOT remove_pending`, id, rec.BuildID); err != nil {
		return databaseError(err)
	}
	if err := templateMutation(tx.ExecContext(ctx, `DELETE FROM managed_templates
 WHERE template_id=$1 AND build_id=$2 AND status='deleting' AND owner_controller=$3`, id, rec.BuildID, s.controller)); err != nil {
		return err
	}
	return s.templateChanged(rec, "", databaseError(tx.Commit()))
}

// RecordTemplateInstall pins an attempted installation before contacting the
// node. It remembers nodes decommissioned after catch-up, and refuses stale work
// once a delete or replacement owns the canonical name.
func (s *Store) RecordTemplateInstall(ctx context.Context, rec templatebuild.BuildRecord, nodeID string) error {
	defer s.lockLocalWrite()()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return databaseError(err)
	}
	defer tx.Rollback()
	id := rec.Spec.TemplateID
	var build string
	err = tx.QueryRowContext(ctx, `SELECT build_id FROM managed_templates
 WHERE template_id=$1 AND build_id=$2 AND (manifest_sha256=$3 OR (status='building' AND $4))
 AND status IN ('building','ready')`+s.forUpdate(), id, rec.BuildID, rec.ManifestSHA256, rec.Status == templatebuild.StatusBuilding && rec.ManifestSHA256 == "").Scan(&build)
	if errors.Is(err, sql.ErrNoRows) {
		return templatebuild.ErrConflict
	}
	if err != nil {
		return databaseError(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO managed_template_node_work(node_id,template_id,build_id,remove_pending)
 VALUES($1,$2,$3,false) ON CONFLICT(node_id,template_id,build_id) DO NOTHING`, nodeID, id, build); err != nil {
		return databaseError(err)
	}
	return databaseError(tx.Commit())
}

// TemplateInstallHistory returns only the current generation of each template
// already offered to this node. A retired name can be reused by a later build.
func (s *Store) TemplateInstallHistory(ctx context.Context, node string) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT w.template_id,w.build_id FROM managed_template_node_work w
 JOIN managed_templates t ON t.template_id=w.template_id AND t.build_id=w.build_id
 WHERE w.node_id=$1 AND NOT w.remove_pending`, node)
	if err != nil {
		return nil, databaseError(err)
	}
	defer rows.Close()
	history := make(map[string]string)
	for rows.Next() {
		var id, build string
		if err := rows.Scan(&id, &build); err != nil {
			return nil, databaseError(err)
		}
		history[id] = build
	}
	return history, databaseError(rows.Err())
}

// LookupTemplateInstall recovers the immutable publication recorded before
// dispatch. Neither a mutable tag nor a new build of the same ID can match.
func (s *Store) LookupTemplateInstall(ctx context.Context, node, build string) (templatebuild.BuildRecord, error) {
	rec, _, err := scanManagedTemplate(s.db.QueryRowContext(ctx, `SELECT `+managedTemplateSummaryColumns+` FROM managed_templates t
 WHERE t.build_id=$1 AND EXISTS (SELECT 1 FROM managed_template_node_work w
 WHERE w.node_id=$2 AND w.template_id=t.template_id AND w.build_id=t.build_id AND NOT w.remove_pending)`, build, node), false)
	return rec, err
}

// RecordTemplateRemovals converts skipped nodes to durable replay work while
// the deleting build still owns the name. Already decommissioned nodes are
// recovered from installation attempts and pre-upgrade sync receipts.
func (s *Store) RecordTemplateRemovals(ctx context.Context, rec templatebuild.BuildRecord, reachable map[string]bool, skipped []string) ([]string, error) {
	defer s.lockLocalWrite()()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, databaseError(err)
	}
	defer tx.Rollback()
	id := rec.Spec.TemplateID
	var owner string
	err = tx.QueryRowContext(ctx, `SELECT owner_controller FROM managed_templates
 WHERE template_id=$1 AND build_id=$2 AND status='deleting'`+s.forUpdate(), id, rec.BuildID).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) || err == nil && owner != s.controller {
		return nil, templatebuild.ErrConflict
	}
	if err != nil {
		return nil, databaseError(err)
	}

	pending := make(map[string]struct{}, len(skipped))
	for _, node := range skipped {
		pending[node] = struct{}{}
	}
	add := func(node string) {
		if !reachable[node] {
			pending[node] = struct{}{}
		}
	}
	for _, node := range rec.SyncedNodes {
		add(node)
	}
	for node := range rec.SyncErrors {
		add(node)
	}
	rows, err := tx.QueryContext(ctx, `SELECT node_id,remove_pending FROM managed_template_node_work WHERE template_id=$1 AND build_id=$2`, id, rec.BuildID)
	if err != nil {
		return nil, databaseError(err)
	}
	for rows.Next() {
		var node string
		var alreadyPending bool
		if err := rows.Scan(&node, &alreadyPending); err != nil {
			rows.Close()
			return nil, databaseError(err)
		}
		if alreadyPending {
			pending[node] = struct{}{}
		} else {
			add(node)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, databaseError(err)
	}
	if err := rows.Close(); err != nil {
		return nil, databaseError(err)
	}
	nodes := make([]string, 0, len(pending))
	for node := range pending {
		if _, err := tx.ExecContext(ctx, `INSERT INTO managed_template_node_work(node_id,template_id,build_id,remove_pending)
 VALUES($1,$2,$3,true) ON CONFLICT(node_id,template_id,build_id) DO UPDATE SET remove_pending=true`, node, id, rec.BuildID); err != nil {
			return nil, databaseError(err)
		}
		nodes = append(nodes, node)
	}
	return nodes, databaseError(tx.Commit())
}

// PendingTemplateNodes avoids a per-node startup query and a temporary
// scheduling outage for owners that have no outstanding deletion work.
func (s *Store) PendingTemplateNodes(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT node_id FROM managed_template_node_work WHERE remove_pending`)
	if err != nil {
		return nil, databaseError(err)
	}
	defer rows.Close()
	pending := make(map[string]bool)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, databaseError(err)
		}
		pending[id] = true
	}
	return pending, databaseError(rows.Err())
}

func (s *Store) PendingTemplateRemovals(ctx context.Context, nodeID string) ([]templatebuild.TemplateRemoval, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT template_id,build_id FROM managed_template_node_work
 WHERE node_id=$1 AND remove_pending ORDER BY template_id,build_id`, nodeID)
	if err != nil {
		return nil, databaseError(err)
	}
	defer rows.Close()
	var work []templatebuild.TemplateRemoval
	for rows.Next() {
		var item templatebuild.TemplateRemoval
		if err := rows.Scan(&item.TemplateID, &item.BuildID); err != nil {
			return nil, databaseError(err)
		}
		work = append(work, item)
	}
	return work, databaseError(rows.Err())
}

func (s *Store) AcknowledgeTemplateRemoval(ctx context.Context, nodeID string, item templatebuild.TemplateRemoval) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM managed_template_node_work
 WHERE node_id=$1 AND template_id=$2 AND build_id=$3 AND remove_pending`, nodeID, item.TemplateID, item.BuildID)
	return databaseError(err)
}

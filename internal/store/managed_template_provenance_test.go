package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/templatebuild"
)

func testTemplateProvenanceBackends(t *testing.T, check func(*testing.T, func() *Store, int)) {
	t.Helper()
	t.Run("SQLite", func(t *testing.T) {
		dir := localTestDir(t)
		check(t, func() *Store {
			s, err := OpenLocal(t.Context(), dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			return s
		}, 4)
	})
	t.Run("PostgreSQL", func(t *testing.T) {
		cfg := importConfig(t)
		check(t, func() *Store {
			s, err := Open(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			return s
		}, 7)
	})
}

func TestManagedTemplateProvenanceRoundTrip(t *testing.T) {
	testTemplateProvenanceBackends(t, func(t *testing.T, open func() *Store, version int) {
		ctx := t.Context()
		s := open()
		assertTemplateSchemaVersion(t, s, version)
		var changes []templatebuild.BuildRecord
		s.OnTemplateChange = func(rec templatebuild.BuildRecord) { changes = append(changes, rec) }
		const dockerfile = "FROM alpine\n# naïve\nRUN echo recipe\n"
		const secret = "private-build-value-never-persisted"
		digest := fmt.Sprintf("%x", sha256.Sum256([]byte(dockerfile)))
		rec := templateReservation("provenance", "record")
		rec.Spec.Preset = "desktop"
		rec.Spec.Dockerfile = dockerfile
		rec.Spec.BuildArgs = map[string]string{"TOKEN": secret}
		rec.Spec.StartCmd, rec.Spec.ReadyCmd = "start", "ready"
		rec.Spec.ShmMiB, rec.Spec.ChromiumFlags, rec.Spec.WithS3FS = 128, []string{"--feature"}, true
		want := rec
		want.Spec.BuildArgs = nil
		want.Spec.HasBuildArgs, want.Spec.HasDockerfile, want.Spec.DockerfileSHA256 = true, true, digest
		if err := s.ReserveTemplate(ctx, rec); err != nil {
			t.Fatal(err)
		}
		if len(changes) != 1 || !reflect.DeepEqual(changes[0], want) || rec.Spec.BuildArgs["TOKEN"] != secret {
			t.Fatal("reservation callback was not sanitized or the caller's execution inputs were modified")
		}
		raw, p := readTemplateProvenance(t, s, rec.Spec.TemplateID)
		assertScrubbedTemplateSpec(t, raw, secret, true, true)
		assertJSONOnlyTemplateBase(t, raw, "")
		if p.baseImage.String != "alpine" || p.preset.String != "desktop" || p.body.String != dockerfile || p.digest.String != digest {
			t.Fatal("reservation did not store provenance in the dedicated columns")
		}
		got, err := s.LookupTemplate(ctx, rec.Spec.Alias)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("alias lookup lost reservation metadata: %v", err)
		}
		rec.ManifestSHA256, rec.BundleSHA256 = strings.Repeat("a", 64), strings.Repeat("b", 64)
		rec.BundleBytes = 615
		if err := s.UpdateTemplateBuild(ctx, rec); err != nil {
			t.Fatal(err)
		}
		want.ManifestSHA256, want.BundleSHA256, want.BundleBytes = rec.ManifestSHA256, rec.BundleSHA256, rec.BundleBytes
		if len(changes) != 2 || !reflect.DeepEqual(changes[1], want) {
			t.Fatal("publication callback did not preserve sanitized recipe metadata")
		}
		list, err := s.ListManagedTemplates(ctx)
		wantSummary := want
		wantSummary.Spec.Dockerfile = ""
		if err != nil || !reflect.DeepEqual(list, []templatebuild.BuildRecord{wantSummary}) {
			t.Fatalf("list did not return the published summary: %v", err)
		}
		done := list[0]
		done.Status, done.FinishedAt = templatebuild.StatusReady, done.UpdatedAt
		if err := s.UpdateTemplateBuild(ctx, done); err != nil {
			t.Fatal(err)
		}
		got, err = s.LookupTemplate(ctx, rec.Spec.TemplateID)
		want.Status, want.FinishedAt = done.Status, done.FinishedAt
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("summary-based update lost immutable provenance: %v", err)
		}
		if after, afterP := readTemplateProvenance(t, s, rec.Spec.TemplateID); after != raw || afterP != p {
			t.Fatal("updates rewrote the immutable spec or provenance")
		}
		pinned := "alpine@sha256:" + strings.Repeat("a", 64)
		for _, fixture := range []struct {
			id, wantBase string
			args         map[string]string
		}{
			{id: "pure-oci", wantBase: pinned},
			{id: "args-only", args: rec.Spec.BuildArgs},
		} {
			reserved := templateReservation(fixture.id, fixture.id)
			reserved.Spec.BaseImage = pinned
			reserved.Spec.BuildArgs = fixture.args
			if err := s.ReserveTemplate(ctx, reserved); err != nil {
				t.Fatal(err)
			}
			raw, p := readTemplateProvenance(t, s, reserved.Spec.TemplateID)
			assertScrubbedTemplateSpec(t, raw, secret, fixture.args != nil, false)
			assertJSONOnlyTemplateBase(t, raw, fixture.wantBase)
			if p.baseImage.String != pinned {
				t.Fatalf("reservation for %s did not store additive base_image", fixture.id)
			}
		}
		plain := templateReservation("plain", "plain")
		plain.Spec.BaseImage, plain.Spec.BuildArgs = "", nil
		if err := s.ReserveTemplate(ctx, plain); err != nil {
			t.Fatal(err)
		}
		if raw, p := readTemplateProvenance(t, s, plain.Spec.TemplateID); p != (managedTemplateProvenance{}) {
			t.Fatal("absent provenance must remain SQL NULL")
		} else {
			assertScrubbedTemplateSpec(t, raw, secret, false, false)
		}
	})
}

func TestManagedTemplateDiagnosticsExcludeExecutionValues(t *testing.T) {
	testTemplateProvenanceBackends(t, func(t *testing.T, open func() *Store, _ int) {
		s := open()
		rec := templateReservation("diagnostic", "diagnostic")
		const value = "private-build-input"
		rec.Spec.BuildArgs = map[string]string{"ACCESS_TOKEN": value}
		if err := s.ReserveTemplate(t.Context(), rec); err != nil {
			t.Fatal(err)
		}
		rec.Status, rec.Error = templatebuild.StatusError, "failed to build: "+value
		rec.SyncErrors = map[string]string{"node": "sync failed: " + value}
		if err := s.UpdateTemplateBuild(t.Context(), rec); err != nil {
			t.Fatal(err)
		}
		var message, failures string
		if err := s.db.QueryRowContext(t.Context(), `SELECT error_message,sync_errors_json FROM managed_templates WHERE template_id=$1`,
			rec.Spec.TemplateID).Scan(&message, &failures); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(message, "failed to build") || !strings.Contains(failures, "sync failed") ||
			strings.Contains(message, value) || strings.Contains(failures, value) {
			t.Fatal("persisted diagnostics lost context or leaked execution values")
		}
	})
}

func TestManagedTemplateProvenanceUpgrade(t *testing.T) {
	testTemplateProvenanceBackends(t, func(t *testing.T, open func() *Store, version int) {
		ctx := t.Context()
		s := open()
		const secret = "legacy-private-arg-value"
		const dockerfile = "FROM alpine\nRUN echo retained\n"
		digest := fmt.Sprintf("%x", sha256.Sum256([]byte(dockerfile)))
		type fixture struct {
			id, extras, base, preset, body, digest string
			hasArgs, hasBody, pure                 bool
		}
		const argsField = `, "buildArgs":{"TOKEN":"` + secret + `"}`
		const bodyField = `, "dockerfile":"FROM alpine\nRUN echo retained\n"`
		fixtures := []fixture{
			{id: "both", extras: argsField + bodyField, base: "alpine", preset: "desktop", body: dockerfile, digest: digest, hasArgs: true, hasBody: true},
			{id: "args-only", extras: argsField, base: "alpine", hasArgs: true},
			{id: "body-only", extras: bodyField, base: "alpine", body: dockerfile, digest: digest, hasBody: true},
			{id: "marker-only", extras: `, "buildArgs":{}, "hasBuildArgs":true, "hasDockerfile":true, "dockerfileSHA256":"` + digest + `"`, base: "alpine", digest: digest, hasArgs: true, hasBody: true},
			{id: "pure", base: "alpine@sha256:" + strings.Repeat("b", 64), pure: true},
			{id: "pure-empty-args", extras: `, "buildArgs":{}`, base: "alpine", pure: true},
			{id: "not-pure", extras: `, "startCmd":"dockerfile"`, base: "alpine"},
			{id: "unchanged", extras: `, "startCmd":"dockerfile"`},
		}
		var unchanged string
		for _, f := range fixtures {
			raw := `{"templateID":"` + f.id + `", "alias":"name-` + f.id + `", "cpuCount":2, "tags":["old"], "future":{"keep":true}`
			if f.base != "" {
				raw += `, "baseImage":"` + f.base + `"`
			}
			if f.preset != "" {
				raw += `, "preset":"` + f.preset + `"`
			}
			raw += f.extras + `}`
			message := "builder failed"
			if strings.Contains(f.extras, secret) {
				message += ": " + secret
			}
			execTemplateProvenanceSQL(t, s, `INSERT INTO managed_templates
 (template_id,alias,build_id,status,spec_json,error_message,sync_errors_json,created_at,updated_at,owner_controller)
 VALUES($1,$2,$3,'error',$4,$5,$6,1,2,'legacy')`, f.id, "name-"+f.id, "build-"+f.id, raw, message, `{"node":"`+message+`"}`)
			execTemplateProvenanceSQL(t, s, `INSERT INTO managed_template_names(name,template_id) VALUES($1,$2)`, "name-"+f.id, f.id)
			if f.id == "unchanged" {
				unchanged = raw
			}
		}
		list, err := s.ListManagedTemplates(ctx)
		if err != nil || len(list) != len(fixtures) {
			t.Fatalf("list over an old writer's rows: %d records, %v", len(list), err)
		}
		for _, got := range list {
			if got.Spec.Dockerfile != "" || got.Spec.BuildArgs != nil {
				t.Fatal("a legacy list exposed raw recipe input")
			}
			if got.Spec.TemplateID == "both" && (!got.Spec.HasBuildArgs || !got.Spec.HasDockerfile || got.Spec.DockerfileSHA256 != digest) {
				t.Fatal("list discarded the markers for a legacy recipe")
			}
		}
		for _, column := range []string{"base_image", "preset", "dockerfile", "dockerfile_sha256"} {
			execTemplateProvenanceSQL(t, s, "ALTER TABLE managed_templates DROP COLUMN "+column)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s = open()
		assertTemplateSchemaVersion(t, s, version)
		firstPass := make(map[string]string, len(fixtures))
		for _, f := range fixtures {
			raw, p := readTemplateProvenance(t, s, f.id)
			fields := assertScrubbedTemplateSpec(t, raw, secret, f.hasArgs, f.hasBody)
			if f.digest != "" && string(fields["dockerfileSHA256"]) != `"`+f.digest+`"` {
				t.Fatalf("migration lost the recipe digest for %s", f.id)
			}
			if string(fields["future"]) != `{"keep":true}` || string(fields["tags"]) != `["old"]` {
				t.Fatalf("migration lost unrelated metadata for %s", f.id)
			}
			wantJSONBase := ""
			if f.pure {
				wantJSONBase = f.base
			}
			assertJSONOnlyTemplateBase(t, raw, wantJSONBase)
			if f.id == "unchanged" && raw != unchanged {
				t.Fatal("migration rewrote a row merely mentioning a trigger key as a string value")
			}
			if p.baseImage.String != f.base || p.preset.String != f.preset || p.body.String != f.body || p.digest.String != f.digest {
				t.Fatalf("incorrect migrated provenance for %s", f.id)
			}
			got, err := s.LookupTemplate(ctx, "name-"+f.id)
			if err != nil || got.BuildID != "build-"+f.id || got.Status != "error" || got.Spec.Dockerfile != f.body ||
				got.Spec.DockerfileSHA256 != f.digest || got.Spec.BuildArgs != nil || got.Spec.BaseImage != f.base || got.Spec.Preset != f.preset ||
				got.Spec.HasBuildArgs != f.hasArgs || got.Spec.HasDockerfile != f.hasBody || got.Spec.CPUCount != 2 {
				t.Fatalf("incorrect migrated lookup for %s: %v", f.id, err)
			}
			var message string
			if err := s.db.QueryRowContext(ctx, `SELECT error_message FROM managed_templates WHERE template_id=$1`, f.id).Scan(&message); err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(message, "builder failed") || strings.Contains(message, secret) || got.Error != message || got.SyncErrors["node"] != message {
				t.Fatalf("migration leaked a legacy argument or lost its diagnostic for %s", f.id)
			}
			firstPass[f.id] = raw
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s = open()
		assertTemplateSchemaVersion(t, s, version)
		for _, f := range fixtures {
			if raw, p := readTemplateProvenance(t, s, f.id); raw != firstPass[f.id] || p.body.String != f.body || p.digest.String != f.digest {
				t.Fatalf("repeated startup changed migrated template %s", f.id)
			}
		}
	})
}

func TestManagedTemplateProvenanceRepairsProjectedBaseImage(t *testing.T) {
	testTemplateProvenanceBackends(t, func(t *testing.T, open func() *Store, version int) {
		s := open()
		const body = "FROM alpine\nRUN echo retained\n"
		digest := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
		fixtures := []struct {
			id, metadata, preset, body, digest, wantBase string
		}{
			{id: "projected-pure", wantBase: "alpine"},
			{id: "scrubbed-args", metadata: `,"baseImage":"alpine","hasBuildArgs":true`},
			{id: "scrubbed-body", metadata: `,"baseImage":"alpine"`, body: body, digest: digest},
			{id: "projected-preset", metadata: `,"baseImage":"alpine"`, preset: "desktop"},
			{id: "projected-start", metadata: `,"baseImage":"alpine","startCmd":"start"`},
		}
		for _, f := range fixtures {
			raw := `{"templateID":"` + f.id + `","alias":"` + f.id + `","future":{"keep":true}` + f.metadata + `}`
			execTemplateProvenanceSQL(t, s, `INSERT INTO managed_templates
 (template_id,alias,build_id,status,spec_json,base_image,preset,dockerfile,dockerfile_sha256,created_at,updated_at,owner_controller)
 VALUES($1,$1,$1,'error',$2,'alpine',$3,$4,$5,1,2,'legacy')`, f.id, raw,
				nullableTemplateText(f.preset), nullableTemplateText(f.body), nullableTemplateText(f.digest))
			execTemplateProvenanceSQL(t, s, `INSERT INTO managed_template_names(name,template_id) VALUES($1,$1)`, f.id)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s = open()
		assertTemplateSchemaVersion(t, s, version)
		for _, f := range fixtures {
			raw, p := readTemplateProvenance(t, s, f.id)
			assertJSONOnlyTemplateBase(t, raw, f.wantBase)
			if !strings.Contains(raw, `"future":{"keep":true}`) || p.baseImage.String != "alpine" || p.preset.String != f.preset ||
				p.body.String != f.body || p.digest.String != f.digest {
				t.Fatalf("backfill discarded existing provenance for %s", f.id)
			}
			got, err := s.LookupTemplate(t.Context(), f.id)
			if err != nil || got.Spec.BaseImage != "alpine" || got.Spec.IsPureOCI() != (f.wantBase != "") ||
				got.Spec.Dockerfile != f.body || got.Spec.Preset != f.preset {
				t.Fatalf("backfill changed the canonical recipe for %s: %v", f.id, err)
			}
		}
	})
}

type templateScrubCounter struct {
	*sql.Tx
	updateRows []int64
}

func (tx *templateScrubCounter) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	result, err := tx.Tx.ExecContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	n, err := result.RowsAffected()
	tx.updateRows = append(tx.updateRows, n)
	return result, err
}

func TestManagedTemplateProvenanceScrubBatches(t *testing.T) {
	testTemplateProvenanceBackends(t, func(t *testing.T, open func() *Store, _ int) {
		s := open()
		const rows = 1025
		execTemplateProvenanceSQL(t, s, `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<$1)
 INSERT INTO managed_templates(template_id,alias,build_id,status,spec_json,created_at,updated_at,owner_controller)
 SELECT 'legacy-'||n,'legacy-'||n,'legacy-'||n,'error',
 '{"templateID":"legacy-'||n||'","alias":"legacy-'||n||'","baseImage":"alpine"'||
 (CASE WHEN n%3=0 THEN '' WHEN n%2=0 THEN ',"dockerfile":"FROM alpine"' ELSE ',"buildArgs":{"TOKEN":"batch-secret"}' END)||'}',
 1, 2, 'legacy' FROM seq`, rows)

		scrub := func() []int64 {
			t.Helper()
			ctx, cancel := WithMigrationTimeout(t.Context())
			defer cancel()
			tx, err := s.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			counter := templateScrubCounter{Tx: tx}
			if err := scrubManagedTemplateSpecs(ctx, &counter, s.forUpdate()); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			return counter.updateRows
		}
		if got := scrub(); !reflect.DeepEqual(got, []int64{256, 256, 256, 256, 1}) {
			t.Fatalf("migration should update each page in a single statement, got %v rows by statement", got)
		}
		var remaining int
		if err := s.db.QueryRowContext(t.Context(), `SELECT count(*) FROM managed_templates
 WHERE ((spec_json LIKE '%"hasBuildArgs"%' OR spec_json LIKE '%"hasDockerfile"%') AND spec_json LIKE '%"baseImage"%')
 OR spec_json LIKE '%batch-secret%' OR spec_json LIKE '%"dockerfile"%'
 OR base_image IS NULL OR base_image<>'alpine'`).Scan(&remaining); err != nil || remaining != 0 {
			t.Fatalf("migration left %d unprojected recipes: %v", remaining, err)
		}
		if got := scrub(); len(got) != 0 {
			t.Fatalf("idempotent migration issued %d updates", len(got))
		}
	})
}

func TestManagedTemplateListOmitsBulkDockerfiles(t *testing.T) {
	testTemplateProvenanceBackends(t, func(t *testing.T, open func() *Store, _ int) {
		s := open()
		ctx := t.Context()
		const prefix = "FROM alpine\n#"
		body := prefix + strings.Repeat("x", (256<<10)-len(prefix))
		digest := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
		execTemplateProvenanceSQL(t, s, `WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<1000)
 INSERT INTO managed_templates(template_id,alias,build_id,status,spec_json,dockerfile,dockerfile_sha256,created_at,updated_at,owner_controller)
 SELECT 'bulk-'||n,'bulk-'||n,'build-'||n,'error',
 '{"templateID":"bulk-'||n||'","alias":"bulk-'||n||'","hasDockerfile":true}', $1, $2, 1, 2, 'legacy' FROM seq`, body, digest)
		execTemplateProvenanceSQL(t, s, `INSERT INTO managed_template_names(name,template_id) VALUES('bulk-1000','bulk-1000')`)
		if got, err := s.LookupTemplate(ctx, "bulk-1000"); err != nil || got.Spec.Dockerfile != body || got.Spec.DockerfileSHA256 != digest {
			t.Fatalf("detail lookup did not load the full recipe: %v", err)
		}
		// Have the real DB fail if the list evaluates the body column at all,
		// so fetching it and merely clearing the result cannot pass.
		execTemplateProvenanceSQL(t, s, `ALTER TABLE managed_templates RENAME TO template_list_fixture`)
		execTemplateProvenanceSQL(t, s, `CREATE VIEW managed_templates AS SELECT `+managedTemplateSummaryColumns+`,
 CAST(abs(CAST('-9223372036854775808' AS BIGINT) + length(dockerfile) - length(dockerfile)) AS TEXT) AS dockerfile
 FROM template_list_fixture`)
		list, err := s.ListManagedTemplates(ctx)
		if err != nil || len(list) != 1000 {
			t.Fatalf("large list fetched bodies or lost records: %d records, %v", len(list), err)
		}
		for _, rec := range list {
			if rec.Spec.Dockerfile != "" || !rec.Spec.HasDockerfile || rec.Spec.DockerfileSHA256 != digest {
				t.Fatalf("incorrect bulk summary for %s", rec.Spec.TemplateID)
			}
		}
	})
}

func execTemplateProvenanceSQL(t *testing.T, s *Store, query string, args ...any) {
	t.Helper()
	if _, err := s.db.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func assertTemplateSchemaVersion(t *testing.T, s *Store, want int) {
	t.Helper()
	var got int
	if err := s.db.QueryRowContext(t.Context(), `SELECT version FROM schema_version WHERE singleton=1`).Scan(&got); err != nil || got != want {
		t.Fatalf("schema version: got %d, %v; want %d", got, err, want)
	}
}

func readTemplateProvenance(t *testing.T, s *Store, id string) (string, managedTemplateProvenance) {
	t.Helper()
	var raw string
	var p managedTemplateProvenance
	if err := s.db.QueryRowContext(t.Context(), `SELECT spec_json,base_image,preset,dockerfile_sha256,dockerfile
 FROM managed_templates WHERE template_id=$1`, id).Scan(&raw, &p.baseImage, &p.preset, &p.digest, &p.body); err != nil {
		t.Fatal(err)
	}
	return raw, p
}

// An old reader has no additive columns or recipe markers.
func assertJSONOnlyTemplateBase(t *testing.T, raw, want string) {
	t.Helper()
	var old struct {
		BaseImage json.RawMessage `json:"baseImage"`
	}
	if err := json.Unmarshal([]byte(raw), &old); err != nil {
		t.Fatal(err)
	}
	if want == "" {
		if old.BaseImage != nil {
			t.Fatal("legacy JSON-only reader can see baseImage on a non-OCI recipe")
		}
		return
	}
	var got string
	if err := json.Unmarshal(old.BaseImage, &got); err != nil || got != want {
		t.Fatalf("legacy JSON-only base image = %q, %v; want %q", got, err, want)
	}
}

func assertScrubbedTemplateSpec(t *testing.T, raw, secret string, hasArgs, hasBody bool) map[string]json.RawMessage {
	t.Helper()
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &fields) != nil || fields["buildArgs"] != nil || fields["dockerfile"] != nil || strings.Contains(raw, secret) {
		t.Fatal("spec_json is invalid or contains raw build inputs")
	}
	if (string(fields["hasBuildArgs"]) == "true") != hasArgs || (string(fields["hasDockerfile"]) == "true") != hasBody {
		t.Fatal("spec_json has incorrect recipe markers")
	}
	return fields
}

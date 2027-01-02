package store

import (
	"crypto/sha256"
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

func TestManagedTemplateProvenanceUpgrade(t *testing.T) {
	testTemplateProvenanceBackends(t, func(t *testing.T, open func() *Store, version int) {
		ctx := t.Context()
		s := open()
		const secret = "legacy-private-arg-value"
		const dockerfile = "FROM alpine\nRUN echo retained\n"
		digest := fmt.Sprintf("%x", sha256.Sum256([]byte(dockerfile)))
		type fixture struct {
			id, extras, body, digest string
			hasArgs, hasBody         bool
		}
		fixtures := []fixture{
			{id: "both", extras: `, "buildArgs":{"TOKEN":"` + secret + `"}, "dockerfile":"FROM alpine\nRUN echo retained\n"`, body: dockerfile, digest: digest, hasArgs: true, hasBody: true},
			{id: "marker-only", extras: `, "buildArgs":{}, "hasBuildArgs":true, "hasDockerfile":true, "dockerfileSHA256":"` + digest + `"`, digest: digest, hasArgs: true, hasBody: true},
			{id: "unchanged", extras: `, "startCmd":"dockerfile"`},
		}
		// Exercise mixed inputs across more than one scrub page. A body-only
		// record must be visited even though there is no buildArgs key.
		for i := range 40 {
			f := fixture{id: fmt.Sprintf("legacy-%02d", i)}
			if i%2 == 0 {
				f.extras = `, "buildArgs":{"TOKEN":"` + secret + `"}`
				f.hasArgs = true
			} else {
				f.extras = `, "dockerfile":"FROM alpine\nRUN echo retained\n"`
				f.body, f.digest, f.hasBody = dockerfile, digest, true
			}
			fixtures = append(fixtures, f)
		}
		unchanged := make(map[string]string)
		for _, f := range fixtures {
			raw := `{"templateID":"` + f.id + `", "alias":"name-` + f.id + `", "baseImage":"alpine", "preset":"desktop", "cpuCount":2, "tags":["old"], "future":{"keep":true}` + f.extras + `}`
			execTemplateProvenanceSQL(t, s, `INSERT INTO managed_templates
 (template_id,alias,build_id,status,spec_json,created_at,updated_at,owner_controller)
 VALUES($1,$2,$3,'error',$4,1,2,'legacy')`, f.id, "name-"+f.id, "build-"+f.id, raw)
			execTemplateProvenanceSQL(t, s, `INSERT INTO managed_template_names(name,template_id) VALUES($1,$2)`, "name-"+f.id, f.id)
			if f.id == "unchanged" {
				unchanged[f.id] = raw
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
			if before, ok := unchanged[f.id]; ok {
				if raw != before || p != (managedTemplateProvenance{}) {
					t.Fatal("migration rewrote a row merely mentioning a trigger key as a string value")
				}
			} else if p.baseImage.String != "alpine" || p.preset.String != "desktop" || p.body.String != f.body || p.digest.String != f.digest {
				t.Fatalf("incorrect migrated provenance for %s", f.id)
			}
			got, err := s.LookupTemplate(ctx, "name-"+f.id)
			if err != nil || got.BuildID != "build-"+f.id || got.Status != "error" || got.Spec.Dockerfile != f.body ||
				got.Spec.DockerfileSHA256 != f.digest || got.Spec.BuildArgs != nil || got.Spec.BaseImage != "alpine" || got.Spec.Preset != "desktop" ||
				got.Spec.HasBuildArgs != f.hasArgs || got.Spec.HasDockerfile != f.hasBody || got.Spec.CPUCount != 2 {
				t.Fatalf("incorrect migrated lookup for %s: %v", f.id, err)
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

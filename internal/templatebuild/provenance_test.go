package templatebuild

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"
)

func TestSanitizeRecordPreservesRecipeIdentity(t *testing.T) {
	const recipe = "FROM alpine\nRUN echo ok\n"
	for _, tc := range []struct {
		name string
		args map[string]string
		body string
		pure bool
	}{
		{"plain image", nil, "", true},
		{"empty arguments", map[string]string{}, "", true},
		{"arguments", map[string]string{"APP": "private"}, "", false},
		{"Dockerfile", nil, recipe, false},
		{"both", map[string]string{"APP": "private"}, recipe, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := BuildRecord{Spec: BuildSpec{BaseImage: "alpine", Dockerfile: tc.body, BuildArgs: tc.args}}
			full := SanitizeRecord(input)
			summary := full
			summary.Spec.Dockerfile = ""
			summary = SanitizeRecord(summary)
			if full.Spec.Dockerfile != tc.body || input.Spec.IsPureOCI() != tc.pure {
				t.Fatal("changed execution recipe")
			}
			var digest string
			if tc.body != "" {
				digest = fmt.Sprintf("%x", sha256.Sum256([]byte(tc.body)))
			}
			for _, spec := range []BuildSpec{full.Spec, summary.Spec} {
				if spec.BuildArgs != nil || spec.HasBuildArgs != (len(tc.args) > 0) || spec.HasDockerfile != (tc.body != "") ||
					spec.DockerfileSHA256 != digest || spec.IsPureOCI() != tc.pure {
					t.Fatalf("lost recipe identity: %+v", spec)
				}
			}
		})
	}
}

func TestMemoryMetadataScrubsArgumentsBeforeStorage(t *testing.T) {
	m := &memoryMetadata{names: make(map[string]*BuildRecord)}
	rec := BuildRecord{BuildID: "first", Status: StatusBuilding, Spec: BuildSpec{
		TemplateID: "app", Alias: "alias", Dockerfile: "FROM alpine", BuildArgs: map[string]string{"APP": "private"},
	}}
	if err := m.ReserveTemplate(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	if m.names["app"].Spec.BuildArgs != nil {
		t.Fatal("reservation retained execution arguments")
	}
	rec.Status = StatusReady
	if err := m.UpdateTemplateBuild(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	if m.names["alias"].Spec.BuildArgs != nil {
		t.Fatal("completion retained execution arguments")
	}
	rows, err := m.ListManagedTemplates(t.Context())
	if err != nil || len(rows) != 1 || rows[0].Spec.Dockerfile != "" || !rows[0].Spec.HasBuildArgs || !rows[0].Spec.HasDockerfile {
		t.Fatalf("summary: %+v, %v", rows, err)
	}
	got, err := m.LookupTemplate(t.Context(), "alias")
	if err != nil || got.Spec.Dockerfile != rec.Spec.Dockerfile || got.Spec.BuildArgs != nil || !got.Spec.HasBuildArgs {
		t.Fatalf("detail: %+v, %v", got, err)
	}
}

func TestRemoteBuildWireRequestContainsOnlyExecutionInputs(t *testing.T) {
	req := RemoteBuildWireRequest{BuildID: "build", Spec: BuildSpec{
		TemplateID: "app", Dockerfile: "FROM alpine", BuildArgs: map[string]string{"FLAG": "value"},
		HasBuildArgs: true, HasDockerfile: true, DockerfileSHA256: "metadata",
	}}
	payload, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var legacy struct {
		BuildID string
		Spec    struct {
			TemplateID, Dockerfile string
			BuildArgs              map[string]string
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&legacy); err != nil || legacy.Spec.BuildArgs["FLAG"] != "value" || legacy.Spec.Dockerfile != req.Spec.Dockerfile {
		t.Fatalf("incompatible builder request: %s, %v", payload, err)
	}
}

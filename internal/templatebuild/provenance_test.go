package templatebuild

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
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

func TestSanitizeRecordRedactsLegacyDiagnostics(t *testing.T) {
	const raw = "abc123 abc ! xy 42 éé ##"
	const safe = "[REDACTED] [REDACTED] [REDACTED] [REDACTED] 42 éé [REDACTED]"
	rec := BuildRecord{
		Spec: BuildSpec{TemplateID: "abc123", BuildArgs: map[string]string{
			"OPTION": "abc123", "OTHER": "abc", "api_key": "!", "MiXeD_PaSsWoRd": "xy",
			"VERSION": "42", "LOCALE": "éé", "EMPTY_TOKEN": "", "DB_PASS": "##",
		}},
		Error: raw, Logs: []string{"no match", raw}, SyncErrors: map[string]string{"abc123": raw, "other": "no match"},
	}
	got := SanitizeRecord(rec)
	if got.Error != safe || !slices.Equal(got.Logs, []string{"no match", safe}) ||
		got.SyncErrors["abc123"] != safe || got.SyncErrors["other"] != "no match" ||
		got.Spec.TemplateID != rec.Spec.TemplateID || got.Spec.BuildArgs != nil || !got.Spec.HasBuildArgs {
		t.Fatalf("unexpected sanitized record: %+v", got)
	}
	if rec.Error != raw || rec.Logs[1] != raw || rec.SyncErrors["abc123"] != raw || rec.Spec.BuildArgs["OPTION"] != "abc123" {
		t.Fatalf("sanitization mutated its input: %+v", rec)
	}
}

func TestBuildArgRedactionShortPIN(t *testing.T) {
	redact := newBuildArgRedactor(map[string]string{"PIN": "42", "VERSION": "12"})
	if got := redact.replace("PIN=42 VERSION=12"); got != "PIN=[REDACTED] VERSION=12" {
		t.Fatalf("unexpected redaction: %q", got)
	}
}

func TestBuildArgRedactionDoesNotExposeShortValueInMarker(t *testing.T) {
	redact := newBuildArgRedactor(map[string]string{"TOKEN": "A"})
	got := redact.replace("received A")
	if !strings.HasPrefix(got, "received ") || strings.Contains(got, "A") || got == "received " || redact.replace(got) != got {
		t.Fatalf("redaction marker was unsafe or unstable: %q", got)
	}
}

func TestLineWriterRedactsSplitArgumentsBeforeTruncating(t *testing.T) {
	var lines []string
	w := lineWriter{
		logf:   func(line string) { lines = append(lines, line) },
		redact: newBuildArgRedactor(map[string]string{"OPTION": "abcDEFG", "OTHER": "abc"}),
	}
	prefix := string(bytes.Repeat([]byte("."), maxBuildLogBytes-2))
	for _, chunk := range []string{prefix + "a", "bc", "DE", "FG\nabc", "\nabc", "DEFG"} {
		_, _ = w.Write([]byte(chunk))
	}
	w.flush()
	if want := []string{prefix + "[R", "[REDACTED]", "[REDACTED]"}; !slices.Equal(lines, want) {
		t.Fatalf("streamed diagnostics = %q; want %q", lines, want)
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
	rec.Status = StatusError
	rec.Error = "build failed using private"
	rec.SyncErrors = map[string]string{"node": "refused private"}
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
	if err != nil || got.Spec.Dockerfile != rec.Spec.Dockerfile || got.Spec.BuildArgs != nil || !got.Spec.HasBuildArgs ||
		got.Error != "build failed using [REDACTED]" || got.SyncErrors["node"] != "refused [REDACTED]" {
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

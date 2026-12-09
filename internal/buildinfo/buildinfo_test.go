package buildinfo_test

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/buildinfo"
)

func compiledInfo() *debug.BuildInfo {
	return &debug.BuildInfo{
		GoVersion: "go1.26.0",
		Path:      "github.com/cwj2001/cellglen/cmd/cellglen",
		Main: debug.Module{
			Path:    "github.com/cwj2001/cellglen",
			Version: "(devel)",
			Replace: &debug.Module{Path: "/private/replacement"},
		},
		Deps: []*debug.Module{{Path: "private.example/dependency", Version: "v1.0.0"}},
		Settings: []debug.BuildSetting{
			{Key: "GOOS", Value: "linux"},
			{Key: "GOARCH", Value: "amd64"},
			{Key: "vcs", Value: "git"},
			{Key: "vcs.revision", Value: strings.Repeat("a", 40)},
			{Key: "vcs.time", Value: "2026-10-21T12:34:56Z"},
			{Key: "vcs.modified", Value: "false"},
			{Key: "-ldflags", Value: "private-build-secret"},
			{Key: "CGO_CFLAGS", Value: "/private/compiler/path"},
		},
	}
}

func TestFromExcludesPrivateBuildInputs(t *testing.T) {
	encoded, err := json.Marshal(buildinfo.From(compiledInfo(), "cellglen"))
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"private-build-secret", "/private/replacement", "/private/compiler/path", "private.example/dependency"} {
		if bytes.Contains(encoded, []byte(private)) {
			t.Fatal("identity disclosed a private build input")
		}
	}
}

func TestFromPreservesUnknownFacts(t *testing.T) {
	for _, info := range []*debug.BuildInfo{nil, {}} {
		identity := buildinfo.From(info, "cellglen")
		if identity.GOOS != "" || identity.GOARCH != "" || identity.VCS.Modified != nil {
			t.Fatal("missing metadata appeared to identify a known target or source")
		}
		if err := buildinfo.Validate(identity, "cellglen"); err == nil {
			t.Fatal("missing build metadata qualified for a manifest")
		}
	}
	info := compiledInfo()
	info.Settings = nil
	identity := buildinfo.From(info, "cellglen")
	if identity.GOOS != "" || identity.GOARCH != "" || identity.VCS != (buildinfo.VCS{}) {
		t.Fatalf("missing compiled settings were synthesized: %#v", identity)
	}
	encoded, err := json.Marshal(identity)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(encoded, []byte(`"modified":null`)) {
		t.Fatalf("unknown modified state is not explicit: %s", encoded)
	}
}

func TestFromRejectsContradictoryVCSSettings(t *testing.T) {
	for _, setting := range []debug.BuildSetting{
		{Key: "vcs", Value: "hg"},
		{Key: "vcs.revision", Value: strings.Repeat("b", 40)},
		{Key: "vcs.time", Value: "2026-10-20T12:34:56Z"},
		{Key: "vcs.modified", Value: "true"},
	} {
		t.Run(setting.Key, func(t *testing.T) {
			info := compiledInfo()
			info.Settings = append(info.Settings, setting)
			identity := buildinfo.From(info, "cellglen")
			if identity.VCS != (buildinfo.VCS{}) {
				t.Fatalf("contradictory metadata appeared trustworthy: %#v", identity.VCS)
			}
			if err := buildinfo.Validate(identity, "cellglen"); err == nil {
				t.Fatal("contradictory metadata qualified for a manifest")
			}
		})
	}
	info := compiledInfo()
	info.Settings = append(info.Settings, debug.BuildSetting{Key: "vcs.modified", Value: "false"})
	if identity := buildinfo.From(info, "cellglen"); identity.VCS.Modified == nil || *identity.VCS.Modified {
		t.Fatal("identical metadata lost its known clean state")
	}
}

func TestFromDoesNotCallMalformedVCSClean(t *testing.T) {
	for _, setting := range []debug.BuildSetting{
		{Key: "vcs", Value: ""},
		{Key: "vcs.revision", Value: "bad"},
		{Key: "vcs.time", Value: "not-a-time"},
		{Key: "vcs.modified", Value: "FALSE"},
		{Key: "vcs.modified", Value: "0"},
		{Key: "vcs.modified", Value: ""},
	} {
		t.Run(setting.Key+"="+setting.Value, func(t *testing.T) {
			info := compiledInfo()
			for i := range info.Settings {
				if info.Settings[i].Key == setting.Key {
					info.Settings[i] = setting
				}
			}
			if identity := buildinfo.From(info, "cellglen"); identity.VCS.Modified != nil {
				t.Fatalf("malformed VCS metadata appeared known: %#v", identity.VCS)
			}
		})
	}
}

func TestValidateManifestIdentity(t *testing.T) {
	valid := buildinfo.From(compiledInfo(), "cellglen")
	cases := []struct {
		name   string
		mutate func(*buildinfo.Identity)
	}{
		{"schema", func(i *buildinfo.Identity) { i.SchemaVersion = 2 }},
		{"command", func(i *buildinfo.Identity) { i.Command = "vmm-helper" }},
		{"package", func(i *buildinfo.Identity) { i.PackagePath = "github.com/cwj2001/cellglen/cmd/vmm-helper" }},
		{"module", func(i *buildinfo.Identity) { i.ModulePath = "example.com/other" }},
		{"vcs-type", func(i *buildinfo.Identity) { i.VCS.Type = "hg" }},
		{"missing-revision", func(i *buildinfo.Identity) { i.VCS.Revision = "" }},
		{"short-revision", func(i *buildinfo.Identity) { i.VCS.Revision = "abcd123" }},
		{"uppercase-revision", func(i *buildinfo.Identity) { i.VCS.Revision = strings.Repeat("A", 40) }},
		{"nonhex-revision", func(i *buildinfo.Identity) { i.VCS.Revision = strings.Repeat("z", 64) }},
		{"unknown-modified", func(i *buildinfo.Identity) { i.VCS.Modified = nil }},
		{"missing-time", func(i *buildinfo.Identity) { i.VCS.Time = "" }},
		{"malformed-time", func(i *buildinfo.Identity) { i.VCS.Time = "2026-02-30T00:00:00Z" }},
		{"missing-toolchain", func(i *buildinfo.Identity) { i.GoVersion = "" }},
		{"malformed-toolchain", func(i *buildinfo.Identity) { i.GoVersion = "not-go" }},
		{"missing-goos", func(i *buildinfo.Identity) { i.GOOS = "" }},
		{"unknown-goos", func(i *buildinfo.Identity) { i.GOOS = "unknown" }},
		{"missing-goarch", func(i *buildinfo.Identity) { i.GOARCH = "" }},
		{"unknown-goarch", func(i *buildinfo.Identity) { i.GOARCH = "unknown" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			identity := valid
			tc.mutate(&identity)
			if err := buildinfo.Validate(identity, "cellglen"); err == nil {
				t.Fatal("invalid manifest identity was accepted")
			}
		})
	}
	if err := buildinfo.Validate(valid, "arbitrary-command"); err == nil {
		t.Fatal("unsupported command was accepted")
	}
	for _, command := range []string{"cellglen", "vmm-helper", "cellglen-envd"} {
		identity := valid
		identity.Command = command
		identity.PackagePath = "github.com/cwj2001/cellglen/cmd/" + command
		identity.VCS.Revision = strings.Repeat("b", 64)
		modified := true
		identity.VCS.Modified = &modified
		if err := buildinfo.Validate(identity, command); err != nil {
			t.Fatalf("known dirty SHA256-source identity rejected for %s: %v", command, err)
		}
	}
}

func versionFlags(t *testing.T, args ...string) *flag.FlagSet {
	t.Helper()
	fs := flag.NewFlagSet("identity-test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Bool("version", false, "compiled identity")
	fs.String("config", "", "private configuration")
	fs.Bool("controller-stopped", false, "operational acknowledgement")
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestWriteVersionRejectsMixedInvocationBeforeOutput(t *testing.T) {
	for _, args := range [][]string{
		{"--version", "--config=private-config"},
		{"--config=", "--version"},
		{"--version", "--controller-stopped=false"},
		{"--version", "positional"},
		{"--version", "--", "--config=private-config"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var out bytes.Buffer
			if err := buildinfo.WriteVersion(&out, versionFlags(t, args...), "cellglen"); err == nil {
				t.Fatal("mixed invocation was accepted")
			}
			if out.Len() != 0 {
				t.Fatal("mixed invocation emitted an identity")
			}
		})
	}
}

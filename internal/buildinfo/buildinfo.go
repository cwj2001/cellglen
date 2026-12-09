// Package buildinfo projects only the compiled facts needed to identify release
// artifacts. Self-reports preserve unknown facts; manifests require Validate.
package buildinfo

import (
	"encoding/json"
	"errors"
	"flag"
	"go/version"
	"io"
	"runtime/debug"
	"strings"
	"time"
)

// Identity is the shared version-one self-report and artifact manifest identity.
// Empty strings and a nil Modified value mean the build did not supply a fact.
type Identity struct {
	SchemaVersion int    `json:"schemaVersion"`
	Command       string `json:"command"`
	PackagePath   string `json:"packagePath"`
	ModulePath    string `json:"modulePath"`
	ModuleVersion string `json:"moduleVersion"`
	GoVersion     string `json:"goVersion"`
	GOOS          string `json:"goos"`
	GOARCH        string `json:"goarch"`
	VCS           VCS    `json:"vcs"`
}

// VCS contains only source identity metadata embedded by the Go toolchain.
type VCS struct {
	Type     string `json:"type"`
	Revision string `json:"revision"`
	Time     string `json:"time"`
	Modified *bool  `json:"modified"`
}

// From projects compiled build metadata without consulting the environment,
// checkout, host platform, replacement modules, or build settings outside the
// identity allowlist. It does not require release-qualified metadata.
func From(info *debug.BuildInfo, command string) Identity {
	identity := Identity{SchemaVersion: 1, Command: command}
	if info == nil {
		return identity
	}
	identity.PackagePath = info.Path
	identity.ModulePath = info.Main.Path
	identity.ModuleVersion = info.Main.Version
	identity.GoVersion = info.GoVersion
	var modifiedValue string
	var seen uint8
	conflicting := false
	for _, setting := range info.Settings {
		var destination *string
		var bit uint8
		switch setting.Key {
		case "GOOS":
			identity.GOOS = setting.Value
		case "GOARCH":
			identity.GOARCH = setting.Value
		case "vcs":
			destination, bit = &identity.VCS.Type, 1
		case "vcs.revision":
			destination, bit = &identity.VCS.Revision, 2
		case "vcs.time":
			destination, bit = &identity.VCS.Time, 4
		case "vcs.modified":
			destination, bit = &modifiedValue, 8
		}
		if destination != nil {
			if seen&bit != 0 && *destination != setting.Value {
				conflicting = true
			}
			*destination = setting.Value
			seen |= bit
		}
	}
	if conflicting {
		// Contradictory settings do not identify one trustworthy source state.
		identity.VCS = VCS{}
		return identity
	}
	_, timeErr := time.Parse(time.RFC3339, identity.VCS.Time)
	if identity.VCS.Type == "git" && canonicalRevision(identity.VCS.Revision) && timeErr == nil &&
		(modifiedValue == "true" || modifiedValue == "false") {
		modified := modifiedValue == "true"
		identity.VCS.Modified = &modified
	}
	return identity
}

// CheckVersionArgs rejects mixed version requests before a parser can stop at
// help, a positional argument, or --. Registered nonboolean flag values remain
// values, even when they look like version flags. It does not parse or mutate
// flags; the caller's parser still handles ordinary invocations and booleans.
func CheckVersionArgs(fs *flag.FlagSet, args []string) error {
	active := true
	for i := 0; i < len(args); i++ {
		arg := args[i]
		name := ""
		if strings.HasPrefix(arg, "--") {
			name = arg[2:]
		} else if strings.HasPrefix(arg, "-") {
			name = arg[1:]
		}
		name, _, inlineValue := strings.Cut(name, "=")
		if name == "version" {
			if len(args) != 1 {
				return errors.New("--version cannot be combined with other flags or positional arguments")
			}
			continue
		}
		if !active {
			continue
		}
		if arg == "--" || len(arg) < 2 || arg[0] != '-' {
			active = false
			continue
		}
		if f := fs.Lookup(name); f != nil && !inlineValue {
			boolean, ok := f.Value.(interface{ IsBoolFlag() bool })
			if !ok || !boolean.IsBoolFlag() {
				i++
			}
		}
	}
	return nil
}

// WriteVersion rejects mixed invocations before reading build metadata or
// writing output. The caller retains its own flag parser and error handling.
func WriteVersion(out io.Writer, fs *flag.FlagSet, command string) error {
	if fs == nil || !fs.Parsed() {
		return errors.New("version requires parsed flags")
	}
	mixed := fs.NArg() != 0
	fs.Visit(func(f *flag.Flag) {
		if f.Name != "version" {
			mixed = true
		}
	})
	if mixed {
		return errors.New("--version cannot be combined with other flags or positional arguments")
	}
	info, _ := debug.ReadBuildInfo()
	return json.NewEncoder(out).Encode(From(info, command))
}

// Validate requires complete source and toolchain facts for static manifest
// inclusion. A self-report may legitimately contain facts rejected here.
func Validate(identity Identity, command string) error {
	switch command {
	case "cellglen", "vmm-helper", "cellglen-envd":
	default:
		return errors.New("unsupported artifact command")
	}
	if identity.SchemaVersion != 1 {
		return errors.New("unsupported identity schema version")
	}
	if identity.Command != command || identity.PackagePath != "github.com/cwj2001/cellglen/cmd/"+command || identity.ModulePath != "github.com/cwj2001/cellglen" {
		return errors.New("artifact command or module identity does not match")
	}
	if identity.VCS.Type != "git" || !canonicalRevision(identity.VCS.Revision) {
		return errors.New("artifact requires a canonical git source revision")
	}
	if identity.VCS.Modified == nil {
		return errors.New("artifact source modification state is unknown")
	}
	if _, err := time.Parse(time.RFC3339, identity.VCS.Time); err != nil {
		return errors.New("artifact source time is missing or malformed")
	}
	if !version.IsValid(identity.GoVersion) {
		return errors.New("artifact Go toolchain version is missing or malformed")
	}
	if !knownGOOS(identity.GOOS) || !knownGOARCH(identity.GOARCH) {
		return errors.New("artifact target platform is missing or unknown")
	}
	return nil
}

func canonicalRevision(revision string) bool {
	if len(revision) != 40 && len(revision) != 64 {
		return false
	}
	for _, c := range revision {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func knownGOOS(goos string) bool {
	switch goos {
	case "aix", "android", "darwin", "dragonfly", "freebsd", "illumos", "ios", "js", "linux", "netbsd", "openbsd", "plan9", "solaris", "wasip1", "windows":
		return true
	default:
		return false
	}
}

func knownGOARCH(goarch string) bool {
	switch goarch {
	case "386", "amd64", "arm", "arm64", "loong64", "mips", "mipsle", "mips64", "mips64le", "ppc64", "ppc64le", "riscv64", "s390x", "wasm":
		return true
	default:
		return false
	}
}

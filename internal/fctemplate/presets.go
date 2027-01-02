package fctemplate

import (
	"errors"
	"regexp"
	"strings"

	"github.com/cwj2001/cellglen/internal/imagespec"
)

const CodeInterpreterPresetName = "code-interpreter"

type PresetSpec struct {
	Name                   string
	DefaultID              string
	BaseImage              string
	Description            string
	IncludeCodeInterpreter bool
	PythonPackages         []string
	RecommendedMemoryMiB   int
	RecommendedDiskMiB     int
}

var presetIdentifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

func (p PresetSpec) Validate() error {
	if !presetIdentifier.MatchString(p.Name) || !presetIdentifier.MatchString(p.DefaultID) || strings.TrimSpace(p.Description) == "" || p.BaseImage == "" {
		return errors.New("invalid template preset metadata")
	}
	if err := ValidateBuildOptions(BuildOptions{BaseImage: p.BaseImage, VCPUs: 1, Memory: p.RecommendedMemoryMiB, DiskMiB: p.RecommendedDiskMiB}); err != nil {
		return err
	}
	if p.IncludeCodeInterpreter != (len(p.PythonPackages) != 0) {
		return errors.New("invalid interpreter package configuration")
	}
	for _, pkg := range p.PythonPackages {
		if !presetIdentifier.MatchString(pkg) {
			return errors.New("invalid Python package name")
		}
	}
	return nil
}

// Presets returns an independent catalog in CLI display order.
func Presets() []PresetSpec {
	return []PresetSpec{
		{Name: "base", DefaultID: "base", BaseImage: "alpine:3.23", Description: "Alpine Linux", RecommendedMemoryMiB: 512, RecommendedDiskMiB: 1024},
		{Name: "python", DefaultID: "python", BaseImage: "python:3.12-alpine", Description: "Python 3.12 on Alpine", RecommendedMemoryMiB: 512, RecommendedDiskMiB: 1024},
		{Name: "node", DefaultID: "node", BaseImage: "node:22-alpine", Description: "Node.js 22 on Alpine", RecommendedMemoryMiB: 512, RecommendedDiskMiB: 1024},
		{
			Name: CodeInterpreterPresetName, DefaultID: CodeInterpreterPresetName, BaseImage: "python:3.12-slim",
			Description:            "Python with preinstalled scientific and plotting packages",
			IncludeCodeInterpreter: true,
			PythonPackages:         []string{"numpy", "pandas", "matplotlib", "pillow"},
			RecommendedMemoryMiB:   1024, RecommendedDiskMiB: 2048,
		},
		{
			Name: BrowserPresetName, DefaultID: BrowserPresetName, BaseImage: browserBaseImage, Description: browserDescription,
			RecommendedMemoryMiB: browserMemoryMiB, RecommendedDiskMiB: browserDiskMiB,
		},
	}
}

func LookupPreset(name string) (PresetSpec, bool) {
	for _, p := range Presets() {
		if p.Name == name {
			return p, true
		}
	}
	return PresetSpec{}, false
}

// ApplyPresetDefaults expands a stock preset without replacing explicit build
// geometry or application commands. The browser recipe has its own options.
func ApplyPresetDefaults(o *BuildOptions, presetName string) {
	if presetName == "" || presetName == BrowserPresetName {
		return
	}
	p, ok := LookupPreset(presetName)
	if !ok {
		return
	}
	if o.BaseImage == "" {
		o.BaseImage = p.BaseImage
	}
	if o.VCPUs == 0 {
		o.VCPUs = 1
	}
	if o.Memory == 0 {
		o.Memory = p.RecommendedMemoryMiB
	}
	if o.DiskMiB == 0 {
		o.DiskMiB = p.RecommendedDiskMiB
	}
	o.WithCodeInterpreter = p.IncludeCodeInterpreter
	if !o.WithCodeInterpreter {
		return
	}
	if o.StartCmd == "" {
		o.StartCmd = "/usr/local/bin/cellglen-code-interpreter"
		o.readiness = imagespec.Probe{Kind: "http", Port: 49999, Path: "/health", TimeoutSeconds: 30}
	}
}

func PresetNames() []string {
	presets := Presets()
	names := make([]string, len(presets))
	for i, p := range presets {
		names[i] = p.Name
	}
	return names
}

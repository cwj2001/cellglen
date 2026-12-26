package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

var templateHelp = `Usage: cellglen template SUBCOMMAND

Manage and inspect Firecracker templates.

Subcommands:
  template list
  template pull IMAGE [--as NAME] [--vcpus N] [--memory N] [--disk-size-mib N] [--no-wait]
  template build --out ABS_DIR [OPTIONS]
  template build --remote [--id ID] [--preset NAME | --image IMAGE] [OPTIONS]
  template delete ID

Remote builds use the active profile's management API and wait for the build
to become ready. Supported options: --id, --preset, --image, --vcpus, --memory,
--disk-size-mib, --with-s3fs, and the browser options --shm-mib and
--chromium-flag. Other build options are local-only.

Local build options:
  --id ID                Logical template identifier (default: preset name, or base)
  --out ABS_DIR          New template output directory; must not already contain template.json (required)
  --manifest-version N   Integrity format: 3 (default, sparse) or 2 (legacy)
  --preset NAME          Built-in recipe preset: ` + templatePresetHelp + `
  --image IMAGE          Optional base Docker/OCI container image (passed as BASE_IMAGE build-arg; conflicts with --preset)
  --with-s3fs            Compile and install s3fs-fuse inside the guest (default: off; incompatible with browser)
  --helper ABS_FILE      Path to root-owned vmm-helper (default: /usr/local/bin/vmm-helper)
  --envd ABS_FILE        Path to native guest envd binary (auto-detected from bundled share/cellglen/envd or /opt/cellglen/envd if omitted)
  --source ABS_DIR       Guest recipe directory containing Dockerfile and init.sh (browser uses only init.sh; auto-detected if omitted)
  --rootfs ABS_FILE      Optional prebuilt ext4 rootfs image (skips container/mkfs build; captures VM snapshot only)
  --slot N               Unused temporary helper network slot 1..32767 (default: 1)
  --port N               Legacy option (0 or 1024..65535); no host port is used
  --vcpus N              Template vCPUs 1..32 (default: 1; browser: 2)
  --memory N             Template memory MiB 128..1048576 (default: 512; code-interpreter: 1024; browser: 4096)
  --disk-size-mib N      Raw rootfs device size MiB (default: 1024; code-interpreter: 2048; browser: 4096)
  --shm-mib N            Browser /dev/shm size MiB (default: 1024; 256 to half of memory)
  --chromium-flag FLAG   Override browser's Chromium flags; repeat for each flag
  --volume-slots N       Writable persistent volume slots captured in the snapshot (default: 4 with --preset, otherwise 0; max: 8)
  --balloon              Capture a balloon device with OOM deflation and statistics enabled
  --group PATH           Optional leaf cgroup beneath helper cgroupRoot
  --dry-run              Validate inputs, resolve recipe/envd, and print plan without executing
`

type templatePreset struct {
	defaultID           string
	baseImage           string
	withCodeInterpreter bool
	memory, diskSizeMiB int
}

func lookupTemplatePreset(name string) (templatePreset, error) {
	// up builds the rootfs separately and then captures it with --rootfs.
	if name == fctemplate.BrowserPresetName {
		return templatePreset{}, hintErr("--preset browser requires cellglen template build")
	}
	p, ok := fctemplate.LookupPreset(name)
	if !ok {
		return templatePreset{}, hintErr("unknown --preset (supported: " + strings.Join(fctemplate.PresetNames(), ", ") + ")")
	}
	return templatePreset{
		defaultID: p.DefaultID, baseImage: p.BaseImage, withCodeInterpreter: p.IncludeCodeInterpreter,
		memory: p.RecommendedMemoryMiB, diskSizeMiB: p.RecommendedDiskMiB,
	}, nil
}

var templateIDPattern = regexp.MustCompile(`^(?:[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}|tpl-[0-9a-f]{64})$`)

type templateBuildOptions struct {
	id                  string
	out                 string
	manifestVersion     int
	preset              string
	image               string
	browser             *fctemplate.BrowserPresetSpec
	withS3FS            bool
	withCodeInterpreter bool
	helper              string
	envd                string
	source              string
	rootfs              string
	slot                int
	port                int
	vcpus               int
	memory              int
	diskSizeMiB         int
	volumeSlots         int
	balloon             bool
	group               string
	dryRun              bool
}

type templateBuildResult struct {
	ID               string                `json:"id"`
	Dir              string                `json:"dir"`
	Preset           string                `json:"preset,omitempty"`
	BaseImage        string                `json:"baseImage,omitempty"`
	WithS3FS         bool                  `json:"withS3FS"`
	CodeInterpreter  bool                  `json:"codeInterpreter,omitempty"`
	ShmMiB           int                   `json:"shmMiB,omitempty"`
	ChromiumFlags    []string              `json:"chromiumFlags,omitempty"`
	VolumeSlots      int                   `json:"volumeSlots,omitempty"`
	Balloon          bool                  `json:"balloon,omitempty"`
	DryRun           bool                  `json:"dryRun"`
	SourceDir        string                `json:"sourceDir"`
	EnvdBinary       string                `json:"envdBinary,omitempty"`
	ManifestSchema   string                `json:"manifestSchema,omitempty"`
	ManifestIdentity string                `json:"manifestIdentity,omitempty"`
	WorkerTemplate   worker.TemplateConfig `json:"workerTemplate"`
}

func validTemplateID(id string) bool {
	return templateIDPattern.MatchString(id) && !core.IsSnapshotID(id)
}

func parseTemplateBuildArgs(args []string) (templateBuildOptions, helpKind, error) {
	var o templateBuildOptions
	if hk := checkSubHelp(args); hk != helpNone {
		return o, hk, nil
	}
	f := flags("template build")
	remote := f.Bool("remote", false, "")
	f.StringVar(&o.id, "id", "", "")
	f.StringVar(&o.out, "out", "", "")
	f.IntVar(&o.manifestVersion, "manifest-version", 3, "")
	f.StringVar(&o.preset, "preset", "", "")
	f.StringVar(&o.image, "image", "", "")
	f.BoolVar(&o.withS3FS, "with-s3fs", false, "")
	f.StringVar(&o.helper, "helper", "/usr/local/bin/vmm-helper", "")
	f.StringVar(&o.envd, "envd", "", "")
	f.StringVar(&o.source, "source", "", "")
	f.StringVar(&o.rootfs, "rootfs", "", "")
	f.IntVar(&o.slot, "slot", 1, "")
	f.IntVar(&o.port, "port", 0, "")
	f.IntVar(&o.vcpus, "vcpus", 1, "")
	f.IntVar(&o.memory, "memory", 512, "")
	f.IntVar(&o.diskSizeMiB, "disk-size-mib", 1024, "")
	var shmMiB int
	var chromiumFlags []string
	f.IntVar(&shmMiB, "shm-mib", 0, "")
	f.Func("chromium-flag", "", func(value string) error {
		if len(chromiumFlags) == 32 {
			return errors.New("too many Chromium flags")
		}
		chromiumFlags = append(chromiumFlags, value)
		return nil
	})
	f.IntVar(&o.volumeSlots, "volume-slots", 0, "")
	f.BoolVar(&o.balloon, "balloon", false, "")
	f.StringVar(&o.group, "group", "", "")
	f.BoolVar(&o.dryRun, "dry-run", false, "")

	if err := f.Parse(args); err != nil {
		return o, helpNone, flagParseHint(err)
	}
	if f.NArg() != 0 {
		return o, helpNone, hintErr("unexpected positional argument")
	}
	if *remote {
		return o, helpNone, hintErr("--remote requires the management API")
	}
	var idSet, presetSet, imageSet, cpuSet, memorySet, diskSet, shmSet, slotsSet bool
	f.Visit(func(fl *flag.Flag) {
		switch fl.Name {
		case "id":
			idSet = true
		case "preset":
			presetSet = true
		case "image":
			imageSet = true
		case "vcpus":
			cpuSet = true
		case "memory":
			memorySet = true
		case "disk-size-mib":
			diskSet = true
		case "shm-mib":
			shmSet = true
		case "volume-slots":
			slotsSet = true
		}
	})
	if presetSet && !slotsSet {
		o.volumeSlots = 4
	}
	if presetSet && imageSet {
		return o, helpNone, hintErr("--preset and --image cannot be used together")
	}
	if o.preset != fctemplate.BrowserPresetName && (shmSet || len(chromiumFlags) != 0) {
		return o, helpNone, hintErr("--shm-mib and --chromium-flag require --preset browser")
	}
	if o.preset == fctemplate.BrowserPresetName {
		if o.rootfs != "" || o.withS3FS {
			return o, helpNone, hintErr("--preset browser cannot be used with --rootfs or --with-s3fs")
		}
		p := fctemplate.DefaultBrowserPreset()
		if cpuSet {
			p.VCPUs = o.vcpus
		}
		if memorySet {
			p.MemoryMiB = o.memory
		}
		if diskSet {
			p.DiskMiB = o.diskSizeMiB
		}
		if shmSet {
			p.ShmMiB = shmMiB
		}
		if len(chromiumFlags) != 0 {
			p.ChromiumFlags = chromiumFlags
		}
		if err := p.Validate(); err != nil {
			return o, helpNone, hintErr(err.Error())
		}
		o.vcpus, o.memory, o.diskSizeMiB = p.VCPUs, p.MemoryMiB, p.DiskMiB
		o.browser = &p
		if !idSet {
			o.id = p.DefaultID
		}
	} else if presetSet {
		p, err := lookupTemplatePreset(o.preset)
		if err != nil {
			return o, helpNone, err
		}
		o.image = p.baseImage
		o.withCodeInterpreter = p.withCodeInterpreter
		if !memorySet {
			o.memory = p.memory
		}
		if !diskSet {
			o.diskSizeMiB = p.diskSizeMiB
		}
		if !idSet {
			o.id = p.defaultID
		}
	} else if !idSet {
		o.id = "base"
	}
	if o.manifestVersion != 2 && o.manifestVersion != 3 {
		return o, helpNone, hintErr("--manifest-version must be 2 or 3")
	}
	if !validTemplateID(o.id) {
		return o, helpNone, hintErr("--id must be a valid template identifier")
	}
	if !isCanonicalAbs(o.out) {
		return o, helpNone, hintErr("--out must be an absolute canonical path")
	}
	if !fctemplate.ValidBaseImageRef(o.image) {
		return o, helpNone, hintErr("invalid --image container reference")
	}
	if !isCanonicalAbs(o.helper) {
		return o, helpNone, hintErr("--helper must be an absolute canonical path")
	}
	if o.envd != "" && !isCanonicalAbs(o.envd) {
		return o, helpNone, errInput
	}
	if o.source != "" && !isCanonicalAbs(o.source) {
		return o, helpNone, errInput
	}
	if o.rootfs != "" && !isCanonicalAbs(o.rootfs) {
		return o, helpNone, hintErr("--rootfs must be an absolute canonical path")
	}
	if o.slot < 1 || o.slot > 32767 || o.port != 0 && (o.port < 1024 || o.port > 65535) {
		return o, helpNone, errInput
	}
	if o.vcpus < 1 || o.vcpus > 32 || o.memory < 128 || o.memory > 1048576 || o.diskSizeMiB < 1 || o.diskSizeMiB > 1048576 {
		return o, helpNone, errInput
	}
	if strings.ContainsAny(o.group, "\x00\r\n") {
		return o, helpNone, errInput
	}
	return o, helpNone, nil
}

func runTemplateBuild(ctx context.Context, args []string, mode string, out, diag io.Writer) int {
	opts, hk, err := parseTemplateBuildArgs(args)
	if hk == helpAdv {
		return writeHelp(out, templateHelp)
	}
	if hk == helpPrimary {
		return writeHelp(out, templatePrimaryHelp)
	}
	emitTemplate := func(data any, code, hint string, exit int) int {
		r := envelope{SchemaVersion: 1, Command: "template build", Status: "succeeded", Data: data}
		if code != "" {
			r.Status = "failed"
			r.Error = &safeError{Code: code}
		}
		var e error
		switch mode {
		case "json":
			e = json.NewEncoder(out).Encode(r)
		case "table":
			if code != "" {
				e = writeDiagError(diag, code, hint)
			} else if res, ok := data.(templateBuildResult); ok {
				e = writeTemplateBuildTable(out, res)
			}
		default:
			_, _ = fmt.Fprintln(diag, "unsupported_output")
			return 2
		}
		if e != nil {
			return 1
		}
		return exit
	}
	if mode != "table" && mode != "json" {
		return emitTemplate(nil, "unsupported_output", "", 2)
	}
	if err != nil {
		return emitTemplate(nil, "invalid_arguments", errorHint(err), 2)
	}
	res, code, exit := executeTemplateBuild(ctx, opts, mode, diag)
	if code != "" {
		return emitTemplate(nil, code, "", exit)
	}
	return emitTemplate(res, "", "", 0)
}

func writeTemplateBuildTable(out io.Writer, res templateBuildResult) error {
	var b strings.Builder
	if res.DryRun {
		fmt.Fprintf(&b, "Dry-run template build plan for %q\n", res.ID)
	} else {
		fmt.Fprintf(&b, "Built and verified template %q in %s\n", res.ID, res.Dir)
		fmt.Fprintf(&b, "  manifest identity: %s\n", res.ManifestIdentity)
	}
	fmt.Fprintf(&b, "  manifest schema:   %s\n", res.ManifestSchema)
	fmt.Fprintf(&b, "  recipe source:     %s\n", res.SourceDir)
	if res.EnvdBinary != "" {
		fmt.Fprintf(&b, "  guest envd:        %s\n", res.EnvdBinary)
	}
	if res.Preset != "" {
		fmt.Fprintf(&b, "  preset:            %s\n", res.Preset)
	}
	if res.BaseImage != "" {
		fmt.Fprintf(&b, "  base image:        %s\n", res.BaseImage)
	}
	fmt.Fprintf(&b, "  s3fs-fuse:         %v\n", res.WithS3FS)
	fmt.Fprintf(&b, "  volume slots:      %d\n", res.VolumeSlots)
	if res.CodeInterpreter {
		fmt.Fprintln(&b, "  code-interpreter:  true")
	}
	if res.ShmMiB != 0 {
		fmt.Fprintf(&b, "  /dev/shm:          %d MiB\n", res.ShmMiB)
		fmt.Fprintf(&b, "  Chromium flags:    %s\n", strings.Join(res.ChromiumFlags, " "))
	}
	snippet, _ := json.MarshalIndent(res.WorkerTemplate, "  ", "  ")
	fmt.Fprintf(&b, "\nAdd to worker.templates in sandboxd.json:\n  %s\n", string(snippet))
	_, err := io.WriteString(out, b.String())
	return err
}

func isRegularExecutable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0
}

func hasRecipeFiles(dir string, names []string) bool {
	for _, name := range names {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() {
			return false
		}
	}
	return true
}

func locateTemplateSourceForExe(explicit, exe string) (string, error) {
	return locateTemplateRecipe(explicit, exe, false)
}

func locateTemplateRecipe(explicit, exe string, browser bool) (string, error) {
	names := []string{"Dockerfile", "init.sh"}
	if browser {
		names = names[1:]
	}
	if explicit != "" {
		if !hasRecipeFiles(explicit, names) {
			return "", errors.New("template recipe directory missing " + strings.Join(names, " or "))
		}
		return explicit, nil
	}
	var candidates []string
	if exe == "" {
		exe, _ = templateExecutableFunc()
	}
	if exe != "" {
		candidates = append(candidates, filepath.Clean(filepath.Join(filepath.Dir(exe), "..", "share", "cellglen", "fc-template")))
	}
	candidates = append(candidates, "/usr/local/share/cellglen/fc-template")
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "scripts", "fc-template"))
	}
	for _, c := range candidates {
		clean := filepath.Clean(c)
		if isCanonicalAbs(clean) && hasRecipeFiles(clean, names) {
			return clean, nil
		}
	}
	return "", errors.New("template recipe directory not found")
}

// templateExecutableFunc is overridden only in unit tests for bundled envd auto-detection.
var templateExecutableFunc = os.Executable

// A non-nil override has no trusted measurement and requires full validation.
var templateBuildFunc func(context.Context, fctemplate.BuildOptions) error

func locateEnvd(explicit string) (string, error) {
	return locateEnvdForExe(explicit, "")
}

func locateEnvdForExe(explicit, exe string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	if exe == "" {
		exe, _ = templateExecutableFunc()
	}
	for _, c := range envdSearchCandidates(exe) {
		clean := filepath.Clean(c)
		if isCanonicalAbs(clean) && isRegularExecutable(clean) {
			return clean, nil
		}
	}
	return "", errors.New("native envd binary not found (pass --envd or install release bundle)")
}

func executeTemplateBuild(ctx context.Context, opts templateBuildOptions, mode string, diag io.Writer) (templateBuildResult, string, int) {
	var res templateBuildResult
	if _, err := os.Lstat(filepath.Join(opts.out, "template.json")); err == nil {
		return res, "template_already_exists", 2
	}
	var sourceDir string
	if opts.rootfs == "" {
		var err error
		sourceDir, err = locateTemplateRecipe(opts.source, "", opts.browser != nil)
		if err != nil {
			return res, "template_source_not_found", 2
		}
	}
	envdPath, err := locateEnvd(opts.envd)
	if err != nil {
		return res, "envd_not_found", 2
	}
	buildOpts := fctemplate.BuildOptions{
		Out:                 opts.out,
		ManifestVersion:     opts.manifestVersion,
		Helper:              opts.helper,
		Envd:                envdPath,
		Source:              sourceDir,
		Rootfs:              opts.rootfs,
		BaseImage:           opts.image,
		Browser:             opts.browser,
		WithS3FS:            opts.withS3FS,
		WithCodeInterpreter: opts.withCodeInterpreter,
		Slot:                opts.slot,
		Port:                opts.port,
		Memory:              opts.memory,
		VCPUs:               opts.vcpus,
		DiskMiB:             opts.diskSizeMiB,
		VolumeSlots:         opts.volumeSlots,
		Group:               opts.group,
	}
	if opts.balloon {
		buildOpts.Balloon = &firecracker.BalloonConfig{DeflateOnOOM: true, StatsPollingIntervalS: 2}
	}
	if err := fctemplate.ValidateBuildOptions(buildOpts); err != nil {
		return res, "invalid_arguments", 2
	}
	workerEntry := worker.TemplateConfig{
		ID:         opts.id,
		Dir:        opts.out,
		CPUCount:   opts.vcpus,
		MemoryMB:   opts.memory,
		DiskSizeMB: opts.diskSizeMiB,
	}
	res = templateBuildResult{
		ID:              opts.id,
		Dir:             opts.out,
		Preset:          opts.preset,
		BaseImage:       opts.image,
		WithS3FS:        opts.withS3FS,
		CodeInterpreter: opts.withCodeInterpreter,
		VolumeSlots:     opts.volumeSlots,
		Balloon:         opts.balloon,
		DryRun:          opts.dryRun,
		SourceDir:       sourceDir,
		EnvdBinary:      envdPath,
		WorkerTemplate:  workerEntry,
		ManifestSchema:  buildOpts.ManifestSchema(),
	}
	if p := opts.browser; p != nil {
		res.BaseImage, res.ShmMiB, res.ChromiumFlags = p.BaseImage, p.ShmMiB, p.ChromiumFlags
	}
	if opts.dryRun {
		return res, "", 0
	}

	for _, reqPath := range []string{opts.helper, envdPath} {
		info, statErr := os.Stat(reqPath)
		if statErr != nil || !info.Mode().IsRegular() {
			return templateBuildResult{}, "missing_build_prerequisite", 2
		}
	}
	if opts.rootfs != "" {
		info, statErr := os.Lstat(opts.rootfs)
		if statErr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return templateBuildResult{}, "missing_build_prerequisite", 2
		}
	}

	if mode == "table" {
		buildOpts.Stdout = diag
		buildOpts.Stderr = diag
	} else {
		buildOpts.Stdout = io.Discard
		buildOpts.Stderr = io.Discard
	}
	var measured *fctemplate.MeasuredTemplate
	if templateBuildFunc == nil {
		measured, err = fctemplate.BuildVerified(ctx, buildOpts)
	} else {
		err = templateBuildFunc(ctx, buildOpts)
	}
	if errors.Is(err, fctemplate.ErrArtifactsChanged) {
		return templateBuildResult{}, "invalid_template_artifacts", 1
	}
	if err != nil {
		return templateBuildResult{}, "template_build_failed", 1
	}

	manifest, code := readBuiltTemplate(opts, measured)
	if code != "" {
		return templateBuildResult{}, code, 1
	}
	identity, err := manifest.Identity()
	if err != nil {
		return templateBuildResult{}, "invalid_template_manifest", 1
	}
	res.ManifestSchema = manifest.Schema
	res.ManifestIdentity = identity
	return res, "", 0
}

func readBuiltTemplate(opts templateBuildOptions, measured *fctemplate.MeasuredTemplate) (fctemplate.Manifest, string) {
	manifest, err := fctemplate.Read(opts.out)
	if err != nil || measured != nil && manifest != measured.Manifest {
		return fctemplate.Manifest{}, "invalid_template_manifest"
	}
	if manifest.VCPUs != opts.vcpus || manifest.MemMiB != opts.memory || manifest.DiskSizeMB != opts.diskSizeMiB {
		return fctemplate.Manifest{}, "template_geometry_mismatch"
	}
	if measured == nil || !measured.ArtifactsUnchanged(opts.out) {
		if err := manifest.ValidateArtifacts(opts.out); err != nil {
			return fctemplate.Manifest{}, "invalid_template_artifacts"
		}
	}
	return manifest, ""
}

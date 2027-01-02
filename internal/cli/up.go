package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

var upPresetNames = slices.DeleteFunc(fctemplate.PresetNames(), func(name string) bool {
	return name == fctemplate.BrowserPresetName
})

const upInterpreterPort = 49999
const upInterpreterReinit = "re-init in an unused directory with 'sudo cellglen up --preset code-interpreter --dir <new-dir>'"

type upOptions struct {
	dir                string
	user               string
	preset             string
	recipe             templatePreset
	listen             string
	sandboxDomain      string
	httpPorts          []int
	memoryPoolMB       int
	memoryPoolExplicit bool
	enableDiskQuota    bool
	withS3FS           bool
	dryRun             bool
}

type upServiceUser struct {
	Username string
	UID      int
	GID      int
	Groups   []uint32
	HomeDir  string
}

type upStepResult struct {
	Step    string `json:"step"`
	RunAs   string `json:"runAs"`
	Status  string `json:"status"` // "planned", "applied", "skipped", "failed"
	Detail  string `json:"detail"`
	Command string `json:"command"`
}

type upResult struct {
	Dir             string         `json:"dir"`
	ServiceUser     string         `json:"serviceUser"`
	ServiceUID      int            `json:"serviceUid"`
	ServiceGID      int            `json:"serviceGid"`
	Preset          string         `json:"preset"`
	TemplateID      string         `json:"templateId"`
	TemplateDir     string         `json:"templateDir"`
	Listen          string         `json:"listen"`
	SandboxDomain   string         `json:"sandboxDomain,omitempty"`
	MemoryPoolMB    int            `json:"memoryPoolMB,omitempty"`
	EnableDiskQuota bool           `json:"enableDiskQuota"`
	WithS3FS        bool           `json:"withS3FS"`
	DryRun          bool           `json:"dryRun"`
	Steps           []upStepResult `json:"steps"`
}

type upEnv struct {
	getuid           func() int
	geteuid          func() int
	getenv           func(string) string
	lookupUser       func(string) (upServiceUser, error)
	currentUser      func() (upServiceUser, error)
	selfExe          func() (string, error)
	lstat            func(string) (fileMeta, error)
	readSafeConfig   func(string, int64) ([]byte, error)
	readKVMACL       func() ([]byte, error)
	ensureDirForUser func(dir string, uid, gid int) error
	fetchArtifacts   func(ctx context.Context, outDir string) (skipped bool, detail string, err error)
	setupHost        func(ctx context.Context, dir string) (skipped bool, detail string, err error)
	buildRootfs      func(ctx context.Context, exePath, deployDir string, preset templatePreset, withS3FS bool, target upServiceUser, out, diag io.Writer) (rootfsPath string, cleanup func(), err error)
	startService     func(ctx context.Context) (detail string, err error)
	runAsUser        func(ctx context.Context, u upServiceUser, exe string, args []string, out, diag io.Writer) error
}

func parseOSUser(u *user.User) (upServiceUser, error) {
	if u == nil {
		return upServiceUser{}, errors.New("user unavailable")
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return upServiceUser{}, errors.New("invalid numeric UID")
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return upServiceUser{}, errors.New("invalid numeric GID")
	}
	var groups []uint32
	if rawGroups, err := u.GroupIds(); err == nil {
		for _, g := range rawGroups {
			if gn, parseErr := strconv.ParseUint(g, 10, 32); parseErr == nil {
				groups = append(groups, uint32(gn))
			}
		}
	}
	return upServiceUser{
		Username: u.Username,
		UID:      uid,
		GID:      gid,
		Groups:   groups,
		HomeDir:  filepath.Clean(u.HomeDir),
	}, nil
}

func defaultUpEnv() upEnv {
	return upEnv{
		getuid:  os.Getuid,
		geteuid: os.Geteuid,
		getenv:  os.Getenv,
		lookupUser: func(name string) (upServiceUser, error) {
			u, err := user.Lookup(name)
			if err != nil {
				return upServiceUser{}, err
			}
			return parseOSUser(u)
		},
		currentUser: func() (upServiceUser, error) {
			u, err := user.Current()
			if err != nil {
				return upServiceUser{}, err
			}
			return parseOSUser(u)
		},
		selfExe:          os.Executable,
		lstat:            osLstatMeta,
		readSafeConfig:   osReadSafeConfigFile,
		readKVMACL:       readKVMAccessACL,
		ensureDirForUser: ensureDeployDirForUser,
		fetchArtifacts: func(ctx context.Context, outDir string) (bool, string, error) {
			res, code, exit := executeArtifactsFetch(ctx, artifactsFetchOptions{out: outDir}, artifactsHTTPClientFactory())
			if exit != 0 || code != "" {
				return false, "", errors.New("artifacts fetch failed: " + code)
			}
			allSkipped := len(res.Items) > 0
			for _, item := range res.Items {
				if item.Action != "skipped" {
					allSkipped = false
					break
				}
			}
			if allSkipped {
				return true, "Firecracker and guest kernel already verified in " + outDir, nil
			}
			return false, "downloaded and SHA-256 verified Firecracker and guest kernel in " + outDir, nil
		},
		setupHost: func(ctx context.Context, dir string) (bool, string, error) {
			return upHostSetupResult(executeHostSetup(ctx, hostSetupOptions{
				dir:            dir,
				installSystemd: true,
				sudoersFile:    "/etc/sudoers.d/cellglen",
			}, defaultHostEnv()))
		},
		buildRootfs: buildRootfsAsRootForUser,
		startService: func(ctx context.Context) (string, error) {
			var outBuf, diagBuf bytes.Buffer
			exit := runServiceWithEnv(ctx, []string{"start", "--name", "local", "--enable"}, "json", &outBuf, &diagBuf, defaultServiceEnv())
			if exit != 0 {
				return "", errors.New("failed starting cellglen-local.service")
			}
			return "enabled and started cellglen-local.service", nil
		},
		runAsUser: runSelfAsDroppedUser,
	}
}

// buildRootfsAsRootForUser builds the ext4 rootfs directly as root (no sudo -n
// for docker/podman/tar/mkfs.ext4) and hands off a 0600 regular file owned by
// target inside a private 0700 staging directory under <deployDir>/templates.
func buildRootfsAsRootForUser(ctx context.Context, exePath, deployDir string, preset templatePreset, withS3FS bool, target upServiceUser, out, diag io.Writer) (string, func(), error) {
	opts := fctemplate.BuildOptions{WithS3FS: withS3FS, Stdout: out, Stderr: diag}
	fctemplate.ApplyPresetDefaults(&opts, preset.name)
	var err error
	opts.Source, err = locateTemplateRecipe("", exePath, false, opts.WithCodeInterpreter)
	if err != nil {
		return "", nil, err
	}
	opts.Envd, err = locateEnvdForExe("", exePath)
	if err != nil {
		return "", nil, err
	}
	templatesParent := filepath.Join(deployDir, "templates")
	st, err := os.Lstat(templatesParent)
	if err != nil || st.Mode()&os.ModeSymlink != 0 || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
		return "", nil, errors.New("templates directory missing or unsafe: " + templatesParent)
	}
	if raw, ok := st.Sys().(*syscall.Stat_t); !ok || (raw.Uid != uint32(target.UID) && raw.Uid != 0) {
		return "", nil, errors.New("templates directory has untrusted owner: " + templatesParent)
	}
	stageDir, err := os.MkdirTemp(templatesParent, ".cellglen-up-rootfs-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(stageDir) }
	if err := os.Chmod(stageDir, 0700); err != nil {
		cleanup()
		return "", nil, err
	}
	diskPath := filepath.Join(stageDir, "rootfs.ext4")
	if err := fctemplate.BuildRootfs(ctx, opts, diskPath); err != nil {
		cleanup()
		return "", nil, err
	}
	if err := os.Chmod(diskPath, 0600); err != nil {
		cleanup()
		return "", nil, err
	}
	if err := os.Chown(diskPath, target.UID, target.GID); err != nil {
		cleanup()
		return "", nil, err
	}
	if err := os.Chown(stageDir, target.UID, target.GID); err != nil {
		cleanup()
		return "", nil, err
	}
	return diskPath, cleanup, nil
}

func ensureDeployDirForUser(dir string, uid, gid int) error {
	if !isCanonicalAbs(dir) || dir == "/" || uid <= 0 || gid <= 0 {
		return errors.New("invalid deployment directory or service user")
	}
	for cur := filepath.Dir(dir); ; cur = filepath.Dir(cur) {
		st, err := os.Lstat(cur)
		if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return errors.New("untrusted or missing parent directory: " + cur)
		}
		raw, ok := st.Sys().(*syscall.Stat_t)
		if !ok || (raw.Uid != 0 && raw.Uid != uint32(uid)) {
			return errors.New("parent directory must be owned by root or target user: " + cur)
		}
		if st.Mode().Perm()&0022 != 0 && st.Mode()&os.ModeSticky == 0 {
			return errors.New("parent directory is group/world writable: " + cur)
		}
		if cur == "/" {
			break
		}
	}
	if st, err := os.Lstat(dir); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return errors.New("deployment directory must be a real directory (not a symlink): " + dir)
		}
		raw, ok := st.Sys().(*syscall.Stat_t)
		if !ok || raw.Uid != uint32(uid) {
			return errors.New("existing deployment directory must be owned by target service user: " + dir)
		}
		if st.Mode().Perm()&0022 != 0 {
			return errors.New("existing deployment directory must not be group/world writable: " + dir)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	if err := os.Chown(dir, uid, gid); err != nil {
		_ = os.Remove(dir)
		return err
	}
	return os.Chmod(dir, 0700)
}

func runSelfAsDroppedUser(ctx context.Context, u upServiceUser, exe string, args []string, out, diag io.Writer) error {
	if u.UID <= 0 || u.GID <= 0 {
		return errors.New("refusing to drop privileges to UID/GID 0")
	}
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Stdout = out
	cmd.Stderr = diag
	pathEnv := os.Getenv("PATH")
	if pathEnv == "" {
		pathEnv = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	cmd.Env = []string{
		"HOME=" + u.HomeDir,
		"USER=" + u.Username,
		"LOGNAME=" + u.Username,
		"PATH=" + pathEnv,
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid:    uint32(u.UID),
			Gid:    uint32(u.GID),
			Groups: u.Groups,
		},
	}
	return cmd.Run()
}

func parseUpArgs(args []string) (upOptions, helpKind, error) {
	var o upOptions
	if hk := checkSubHelp(args); hk != helpNone {
		return o, hk, nil
	}
	f := flags("up")
	f.StringVar(&o.dir, "dir", "", "")
	f.StringVar(&o.user, "user", "", "")
	f.StringVar(&o.preset, "preset", "base", "")
	f.StringVar(&o.listen, "listen", "127.0.0.1:8443", "")
	f.StringVar(&o.sandboxDomain, "sandbox-domain", "", "")
	var httpPortFlags stringList
	f.Var(&httpPortFlags, "http-port", "")
	f.IntVar(&o.memoryPoolMB, "memory-pool-mb", 0, "")
	f.BoolVar(&o.enableDiskQuota, "enable-disk-quota", false, "")
	f.BoolVar(&o.withS3FS, "with-s3fs", false, "")
	f.BoolVar(&o.dryRun, "dry-run", false, "")

	if err := f.Parse(args); err != nil {
		return o, helpNone, flagParseHint(err)
	}
	if f.NArg() != 0 {
		return o, helpNone, hintErr("up takes no positional arguments")
	}
	if o.dir != "" && !isCanonicalAbs(o.dir) {
		return o, helpNone, hintErr("--dir must be an absolute canonical path")
	}
	// up builds the rootfs separately and then captures it with --rootfs.
	if o.preset == fctemplate.BrowserPresetName {
		return o, helpNone, hintErr("--preset browser requires cellglen template build")
	}
	recipe, ok := lookupTemplatePreset(o.preset)
	if !ok {
		return o, helpNone, hintErr("unknown --preset (supported: " + strings.Join(upPresetNames, ", ") + ")")
	}
	o.recipe = recipe
	domain, err := normalizeSandboxDomainFlag(o.sandboxDomain)
	if err != nil {
		return o, helpNone, err
	}
	o.sandboxDomain = domain
	o.httpPorts, err = parseHTTPPortFlags(httpPortFlags)
	if err != nil {
		return o, helpNone, err
	}
	f.Visit(func(fl *flag.Flag) {
		if fl.Name == "memory-pool-mb" {
			o.memoryPoolExplicit = true
		}
	})
	templateMemoryMB := 512
	if recipe.withCodeInterpreter {
		templateMemoryMB = recipe.memory
	}
	o.memoryPoolMB, err = resolveMemoryPoolMB(o.memoryPoolMB, templateMemoryMB, o.memoryPoolExplicit)
	if err != nil {
		return o, helpNone, err
	}
	if _, _, err := splitValidHostPort(o.listen, true); err != nil {
		return o, helpNone, hintErr("--listen must be a valid host:port")
	}
	if strings.ContainsAny(o.user, "\x00\r\n /:\\") {
		return o, helpNone, hintErr("invalid --user username")
	}
	return o, helpNone, nil
}

func upHostSetupResult(res hostSetupResult, code string, exit int) (bool, string, error) {
	if exit != 0 || code != "" {
		message := "host setup failed: " + code
		for _, step := range res.Steps {
			if step.Status != "failed" {
				continue
			}
			detail := strings.Map(func(r rune) rune {
				if !unicode.IsPrint(r) {
					return ' '
				}
				return r
			}, step.Detail)
			if detail = strings.TrimSpace(detail); detail != "" {
				message += ": " + detail
			}
			break
		}
		return false, "", errors.New(message)
	}
	for _, step := range res.Steps {
		if step.Status != "skipped" {
			return false, "provisioned host privileges and installed cellglen-local.service", nil
		}
	}
	return true, "host privileges and systemd unit already provisioned", nil
}

func resolveUpServiceUser(explicit string, env upEnv) (upServiceUser, string, string, int) {
	var (
		u   upServiceUser
		err error
	)
	switch {
	case explicit != "":
		u, err = env.lookupUser(explicit)
	case strings.TrimSpace(env.getenv("SUDO_USER")) != "":
		u, err = env.lookupUser(strings.TrimSpace(env.getenv("SUDO_USER")))
	default:
		u, err = env.currentUser()
	}
	if err != nil {
		return upServiceUser{}, "invalid_service_user", "cannot resolve target non-root service user (pass --user <username>)", 2
	}
	if u.Username == "" || u.Username == "root" || u.UID <= 0 || u.GID <= 0 {
		return upServiceUser{}, "root_service_user_forbidden", "service user must be non-root (UID > 0); pass --user <username>", 2
	}
	if u.UID == 65535 || u.GID == 65535 {
		return upServiceUser{}, "invalid_service_user", "service user UID/GID 65535 is reserved", 2
	}
	if !isCanonicalAbs(u.HomeDir) {
		return upServiceUser{}, "invalid_service_user", "service user home directory must be a canonical absolute path", 2
	}
	return u, "", "", 0
}

func buildUpSudoHint(opts upOptions, exePath, username string) string {
	cmdName := "cellglen"
	if exePath != "" && exePath != "/usr/local/bin/cellglen" {
		cmdName = exePath
	}
	parts := []string{"sudo", cmdName, "up", "--user", username}
	if opts.dir != "" {
		parts = append(parts, "--dir", opts.dir)
	}
	if opts.preset != "" && opts.preset != "base" {
		parts = append(parts, "--preset", opts.preset)
	}
	if opts.listen != "" && opts.listen != "127.0.0.1:8443" {
		parts = append(parts, "--listen", opts.listen)
	}
	if opts.sandboxDomain != "" {
		parts = append(parts, "--sandbox-domain", opts.sandboxDomain)
	}
	for _, port := range opts.httpPorts {
		parts = append(parts, "--http-port", strconv.Itoa(port))
	}
	if opts.memoryPoolExplicit {
		parts = append(parts, "--memory-pool-mb", strconv.Itoa(opts.memoryPoolMB))
	}
	if opts.enableDiskQuota {
		parts = append(parts, "--enable-disk-quota")
	}
	if opts.withS3FS {
		parts = append(parts, "--with-s3fs")
	}
	return "run with sudo: " + strings.Join(parts, " ")
}

func runUp(ctx context.Context, args []string, mode string, out, diag io.Writer) int {
	return runUpWithEnv(ctx, args, mode, out, diag, defaultUpEnv())
}

func runUpWithEnv(ctx context.Context, args []string, mode string, out, diag io.Writer, env upEnv) int {
	opts, hk, err := parseUpArgs(args)
	if hk != helpNone {
		return writeHelp(out, upPrimaryHelp)
	}
	emitUp := func(data any, code, hint string, exit int) int {
		r := envelope{SchemaVersion: 1, Command: "up", Status: "succeeded", Data: data}
		if code != "" {
			r.Status = "failed"
			r.Error = &safeError{Code: code}
		}
		var e error
		switch mode {
		case "json":
			e = json.NewEncoder(out).Encode(r)
		case "table":
			if res, ok := data.(upResult); ok && len(res.Steps) > 0 {
				e = writeUpTable(out, res)
				if e == nil && code != "" {
					e = writeDiagError(diag, code, hint)
				}
			} else if code != "" {
				e = writeDiagError(diag, code, hint)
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
		return emitUp(nil, "unsupported_output", "", 2)
	}
	if err != nil {
		return emitUp(nil, "invalid_arguments", errorHint(err), 2)
	}
	res, code, hint, exit := executeUp(ctx, opts, mode, diag, env)
	return emitUp(res, code, hint, exit)
}

func upRegularFile(env upEnv, path string) bool {
	m, err := env.lstat(path)
	return err == nil && m.Exists && m.IsReg && !m.IsLink
}

func validateUpInterpreterConfig(env upEnv, path, templateID, templateDir string) error {
	raw, err := env.readSafeConfig(path, 1<<20)
	if err != nil {
		return errors.New("cannot read a safe sandboxd.json")
	}
	cfg, err := server.DecodeConfig(raw)
	if err != nil {
		return errors.New("invalid sandboxd.json")
	}
	if !slices.Contains(cfg.HTTPPorts, upInterpreterPort) || slices.Contains(cfg.PublicAppPorts, upInterpreterPort) {
		return fmt.Errorf("declare authenticated port %d in sandboxd.json httpPorts, never in publicAppPorts", upInterpreterPort)
	}
	if len(cfg.Worker.Templates) == 0 && cfg.TemplateID == templateID && cfg.Worker.TemplateDir == templateDir {
		return nil
	}
	for _, t := range cfg.Worker.Templates {
		if t.ID == templateID && t.Dir == templateDir {
			return nil
		}
	}
	return fmt.Errorf("sandboxd.json does not configure template %q at %s", templateID, safePathForDiag(templateDir))
}

func validateUpInterpreterTemplate(env upEnv, templateDir string) error {
	path := filepath.Join(templateDir, "manifest.json")
	raw, err := env.readSafeConfig(path, 1<<16)
	if err != nil {
		return fmt.Errorf("cannot read a safe application manifest at %s", safePathForDiag(path))
	}
	var app imagespec.Manifest
	if err := json.Unmarshal(raw, &app); err != nil {
		return fmt.Errorf("invalid application manifest at %s", safePathForDiag(path))
	}
	var build fctemplate.BuildOptions
	fctemplate.ApplyPresetDefaults(&build, fctemplate.CodeInterpreterPresetName)
	plan := app.Launch
	if app.Version == 2 && plan != nil && plan.Mode == imagespec.ApplicationMode && plan.User == "user" &&
		plan.WorkingDir == "/" && slices.Equal(plan.Command, []string{"/bin/sh", "-c", build.StartCmd}) {
		r := plan.Readiness
		if r != nil && r.Kind == "http" && r.Port == upInterpreterPort && r.Path == "/health" &&
			len(r.Command) == 0 && r.TimeoutSeconds >= 1 && r.TimeoutSeconds <= 120 {
			return nil
		}
	}
	return fmt.Errorf("application manifest at %s does not launch the code interpreter with HTTP readiness on port %d", safePathForDiag(path), upInterpreterPort)
}

func executeUp(ctx context.Context, opts upOptions, mode string, diag io.Writer, env upEnv) (upResult, string, string, int) {
	var res upResult
	targetUser, code, hint, exit := resolveUpServiceUser(opts.user, env)
	if code != "" {
		return res, code, hint, exit
	}
	preset := opts.recipe
	deployDir := opts.dir
	if deployDir == "" {
		deployDir = filepath.Join(targetUser.HomeDir, "cellglen-local")
	}
	if !isCanonicalAbs(deployDir) {
		return res, "invalid_arguments", "--dir must be an absolute canonical path", 2
	}
	templateID := preset.defaultID
	templateDir := filepath.Join(deployDir, "templates", templateID)

	exePath := "/usr/local/bin/cellglen"
	if rawExe, err := env.selfExe(); err == nil && isCanonicalAbs(filepath.Clean(rawExe)) {
		exePath = filepath.Clean(rawExe)
	} else if !opts.dryRun {
		return res, "self_executable_unavailable", "cannot resolve cellglen executable path", 1
	}
	binDir := filepath.Dir(exePath)
	helperPath := filepath.Join(binDir, "vmm-helper")
	customPrefix := binDir != "/usr/local/bin"

	initArgs := []string{
		"init",
		"--dir", deployDir,
		"--listen", opts.listen,
		"--template-id", templateID,
		"--node-uid", strconv.Itoa(targetUser.UID),
		"--set-default-profile",
	}
	if opts.preset != "base" {
		initArgs = append(initArgs, "--template-alias", "base="+templateID)
	}
	for _, port := range opts.httpPorts {
		initArgs = append(initArgs, "--http-port", strconv.Itoa(port))
	}
	if preset.withCodeInterpreter {
		if !slices.Contains(opts.httpPorts, upInterpreterPort) {
			initArgs = append(initArgs, "--http-port", strconv.Itoa(upInterpreterPort))
		}
		initArgs = append(initArgs, "--memory-mb", strconv.Itoa(preset.memory), "--disk-mb", strconv.Itoa(preset.diskSizeMiB))
	}
	if opts.sandboxDomain != "" {
		initArgs = append(initArgs, "--sandbox-domain", opts.sandboxDomain)
	}
	initArgs = append(initArgs, "--memory-pool-mb", strconv.Itoa(opts.memoryPoolMB))
	if customPrefix {
		initArgs = append(initArgs, "--bin-dir", binDir, "--helper", helperPath)
	}
	if opts.enableDiskQuota {
		initArgs = append(initArgs, "--enable-disk-quota")
	}
	doctorArgs := []string{"doctor", "--dir", deployDir}
	templateArgs := []string{"template", "build", "--preset", opts.preset, "--out", templateDir}
	if customPrefix {
		templateArgs = append(templateArgs, "--helper", helperPath)
	}
	if opts.withS3FS {
		templateArgs = append(templateArgs, "--with-s3fs")
	}

	cliDisplay := "cellglen"
	if customPrefix {
		cliDisplay = exePath
	}
	artifactsCmd := cliDisplay + " artifacts fetch --out /opt/cellglen"
	initCmd := cliDisplay + " " + strings.Join(initArgs, " ")
	hostCmd := cliDisplay + " host setup --dir " + deployDir + " --install-systemd"
	doctorCmd := cliDisplay + " " + strings.Join(doctorArgs, " ")
	templateCmd := cliDisplay + " " + strings.Join(templateArgs, " ")
	serviceCmd := cliDisplay + " service start --name local --enable"

	res = upResult{
		Dir:             deployDir,
		ServiceUser:     targetUser.Username,
		ServiceUID:      targetUser.UID,
		ServiceGID:      targetUser.GID,
		Preset:          opts.preset,
		TemplateID:      templateID,
		TemplateDir:     templateDir,
		Listen:          opts.listen,
		EnableDiskQuota: opts.enableDiskQuota,
		WithS3FS:        opts.withS3FS,
		DryRun:          opts.dryRun,
	}

	if opts.dryRun {
		res.MemoryPoolMB, res.SandboxDomain = opts.memoryPoolMB, opts.sandboxDomain
		res.Steps = []upStepResult{
			{Step: "artifacts_fetch", RunAs: "root", Status: "planned", Detail: "download and SHA-256 verify pinned Firecracker and guest kernel (skips already-verified files)", Command: artifactsCmd},
			{Step: "init", RunAs: targetUser.Username, Status: "planned", Detail: fmt.Sprintf("initialize deployment in %s (skips if config/sandboxd.json exists)", deployDir), Command: initCmd},
			{Step: "kvm_preflight", RunAs: "root", Status: "planned", Detail: "verify /dev/kvm R/W permissions for the service user and all jailed Firecracker UIDs"},
			{Step: "host_setup", RunAs: "root", Status: "planned", Detail: "configure hardlinks, vmm state dir, cgroups, sudoers (vmm-helper only), helper policy, and systemd unit", Command: hostCmd},
			{Step: "doctor", RunAs: targetUser.Username, Status: "planned", Detail: "verify host and deployment readiness", Command: doctorCmd},
			{Step: "template_build", RunAs: "root+" + targetUser.Username, Status: "planned", Detail: fmt.Sprintf("build %q rootfs (%s) as root and capture VM snapshot as %s in %s (skips if template.json exists)", opts.preset, preset.baseImage, targetUser.Username, templateDir), Command: templateCmd},
			{Step: "service_start", RunAs: "root", Status: "planned", Detail: "enable and start cellglen-local.service", Command: serviceCmd},
		}
		return res, "", "", 0
	}

	// Live execution NEVER invokes sudo silently: require explicit root credentials.
	if env.getuid() != 0 || env.geteuid() != 0 {
		return res, "root_required", buildUpSudoHint(opts, exePath, targetUser.Username), 2
	}

	stepOut, stepDiag := io.Discard, io.Discard
	if mode == "table" && diag != nil {
		stepOut = diag
		stepDiag = diag
	}

	// Step 1: artifacts fetch (root)
	skipped, detail, err := env.fetchArtifacts(ctx, "/opt/cellglen")
	if err != nil {
		res.Steps = append(res.Steps, upStepResult{Step: "artifacts_fetch", RunAs: "root", Status: "failed", Detail: err.Error(), Command: artifactsCmd})
		return res, "artifacts_fetch_failed", err.Error(), 1
	}
	st := "applied"
	if skipped {
		st = "skipped"
	}
	res.Steps = append(res.Steps, upStepResult{Step: "artifacts_fetch", RunAs: "root", Status: st, Detail: detail, Command: artifactsCmd})

	// Step 2: validate/prepare deployDir before checking sandboxd.json, then run init as targetUser.
	if env.ensureDirForUser != nil {
		if err := env.ensureDirForUser(deployDir, targetUser.UID, targetUser.GID); err != nil {
			res.Steps = append(res.Steps, upStepResult{Step: "init", RunAs: targetUser.Username, Status: "failed", Detail: err.Error(), Command: initCmd})
			return res, "init_dir_failed", err.Error(), 1
		}
	}
	sandboxdCfgPath := filepath.Join(deployDir, "config", "sandboxd.json")
	if upRegularFile(env, sandboxdCfgPath) {
		if preset.withCodeInterpreter {
			if err := validateUpInterpreterConfig(env, sandboxdCfgPath, templateID, templateDir); err != nil {
				detail := err.Error() + "; " + upInterpreterReinit
				res.Steps = append(res.Steps, upStepResult{Step: "init", RunAs: targetUser.Username, Status: "failed", Detail: detail, Command: initCmd})
				return res, "incompatible_code_interpreter_config", detail, 2
			}
		}
		res.Steps = append(res.Steps, upStepResult{Step: "init", RunAs: targetUser.Username, Status: "skipped", Detail: sandboxdCfgPath + " already exists", Command: initCmd})
	} else {
		if err := env.runAsUser(ctx, targetUser, exePath, initArgs, stepOut, stepDiag); err != nil {
			res.Steps = append(res.Steps, upStepResult{Step: "init", RunAs: targetUser.Username, Status: "failed", Detail: "cellglen init failed", Command: initCmd})
			return res, "init_failed", "cellglen init failed as user " + targetUser.Username, 1
		}
		res.Steps = append(res.Steps, upStepResult{Step: "init", RunAs: targetUser.Username, Status: "applied", Detail: "initialized local deployment in " + deployDir, Command: initCmd})
		res.MemoryPoolMB, res.SandboxDomain = opts.memoryPoolMB, opts.sandboxDomain
	}

	tplManifestPath := filepath.Join(templateDir, "template.json")
	reuseTemplate := preset.withCodeInterpreter && upRegularFile(env, tplManifestPath)
	if reuseTemplate {
		if err := validateUpInterpreterTemplate(env, templateDir); err != nil {
			detail := err.Error() + "; rebuild the code-interpreter template in its configured directory or " + upInterpreterReinit
			res.Steps = append(res.Steps, upStepResult{Step: "template_build", RunAs: "root+" + targetUser.Username, Status: "failed", Detail: detail, Command: templateCmd})
			return res, "incompatible_code_interpreter_template", detail, 2
		}
	}

	// Host setup installs the deployment's helper policy. Inspect that exact
	// UID range first, including when up reuses an existing custom deployment.
	preflight := upStepResult{Step: "kvm_preflight", RunAs: "root", Status: "failed"}
	helperConfigPath := filepath.Join(deployDir, "config", "vmm-helper.json")
	rawJail, err := env.readSafeConfig(helperConfigPath, 512<<10)
	if err != nil {
		preflight.Detail = "cannot read a safe helper policy at " + helperConfigPath
		res.Steps = append(res.Steps, preflight)
		return res, "invalid_helper_config", preflight.Detail, 2
	}
	jail, err := firecracker.DecodeJailConfig(rawJail)
	if err != nil {
		preflight.Detail = "invalid helper policy at " + helperConfigPath
		res.Steps = append(res.Steps, preflight)
		return res, "invalid_helper_config", preflight.Detail, 2
	}
	if jail.NodeUID != targetUser.UID {
		preflight.Detail = fmt.Sprintf("helper nodeUID %d differs from service UID %d; pass --user for the configured service account", jail.NodeUID, targetUser.UID)
		res.Steps = append(res.Steps, preflight)
		return res, "invalid_helper_config", preflight.Detail, 2
	}
	kvmMeta, kvmCheck := checkDoctorKVMDevice(env.lstat)
	if kvmCheck.Status == "pass" {
		kvmCheck = checkKVMAccess(kvmMeta, jail.UIDBase, jail.Slots, env.readKVMACL, &targetUser)
	}
	preflight.Detail = kvmCheck.Detail
	if kvmCheck.Status != "pass" {
		preflight.Detail += "; " + kvmCheck.Fix
		res.Steps = append(res.Steps, preflight)
		return res, "kvm_preflight_failed", kvmCheck.Fix, 1
	}
	preflight.Status = "applied"
	res.Steps = append(res.Steps, preflight)

	// Step 3: host setup --install-systemd (root; idempotent)
	hostSkipped, hostDetail, err := env.setupHost(ctx, deployDir)
	if err != nil {
		res.Steps = append(res.Steps, upStepResult{Step: "host_setup", RunAs: "root", Status: "failed", Detail: err.Error(), Command: hostCmd})
		return res, "host_setup_failed", err.Error(), 1
	}
	hostStatus := "applied"
	if hostSkipped {
		hostStatus = "skipped"
	}
	res.Steps = append(res.Steps, upStepResult{Step: "host_setup", RunAs: "root", Status: hostStatus, Detail: hostDetail, Command: hostCmd})

	// Step 4: doctor (dropped to target service user UID/GID)
	if err := env.runAsUser(ctx, targetUser, exePath, doctorArgs, stepOut, stepDiag); err != nil {
		res.Steps = append(res.Steps, upStepResult{Step: "doctor", RunAs: targetUser.Username, Status: "failed", Detail: "cellglen doctor reported host readiness failure", Command: doctorCmd})
		return res, "doctor_failed", "run 'cellglen doctor --dir " + deployDir + "' to inspect host readiness failures", 1
	}
	res.Steps = append(res.Steps, upStepResult{Step: "doctor", RunAs: targetUser.Username, Status: "applied", Detail: "host and deployment readiness verified", Command: doctorCmd})

	// Step 5: template build — build rootfs directly as root (no sudo -n for
	// docker/podman/tar/mkfs.ext4), hand off 0600 ext4 to targetUser, and drop
	// to targetUser for VM snapshot capture (which uses ONLY sudo -n vmm-helper).
	if reuseTemplate || (!preset.withCodeInterpreter && upRegularFile(env, tplManifestPath)) {
		res.Steps = append(res.Steps, upStepResult{Step: "template_build", RunAs: "root+" + targetUser.Username, Status: "skipped", Detail: tplManifestPath + " already exists", Command: templateCmd})
	} else {
		diskPath, cleanupRootfs, err := env.buildRootfs(ctx, exePath, deployDir, preset, opts.withS3FS, targetUser, stepOut, stepDiag)
		if err != nil {
			res.Steps = append(res.Steps, upStepResult{Step: "template_build", RunAs: "root+" + targetUser.Username, Status: "failed", Detail: "rootfs build failed: " + err.Error(), Command: templateCmd})
			return res, "template_build_failed", "template rootfs build failed for preset " + opts.preset, 1
		}
		if cleanupRootfs != nil {
			defer cleanupRootfs()
		}
		captureArgs := append(append([]string{}, templateArgs...), "--rootfs", diskPath)
		if err := env.runAsUser(ctx, targetUser, exePath, captureArgs, stepOut, stepDiag); err != nil {
			res.Steps = append(res.Steps, upStepResult{Step: "template_build", RunAs: "root+" + targetUser.Username, Status: "failed", Detail: "cellglen template build snapshot capture failed", Command: templateCmd})
			return res, "template_build_failed", "template snapshot capture failed for preset " + opts.preset, 1
		}
		res.Steps = append(res.Steps, upStepResult{Step: "template_build", RunAs: "root+" + targetUser.Username, Status: "applied", Detail: fmt.Sprintf("built preset %q (%s) in %s", opts.preset, preset.baseImage, templateDir), Command: templateCmd})
	}

	// Step 6: service start --name local --enable (root)
	svcDetail, err := env.startService(ctx)
	if err != nil {
		res.Steps = append(res.Steps, upStepResult{Step: "service_start", RunAs: "root", Status: "failed", Detail: err.Error(), Command: serviceCmd})
		return res, "service_start_failed", err.Error(), 1
	}
	res.Steps = append(res.Steps, upStepResult{Step: "service_start", RunAs: "root", Status: "applied", Detail: svcDetail, Command: serviceCmd})

	return res, "", "", 0
}

func writeUpTable(out io.Writer, res upResult) error {
	var b strings.Builder
	title := "CellGlen single-host bootstrap ready"
	if res.DryRun {
		title = "Dry-run single-host bootstrap plan"
	} else if len(res.Steps) > 0 && res.Steps[len(res.Steps)-1].Status == "failed" {
		title = "CellGlen single-host bootstrap failed"
	}
	fmt.Fprintf(&b, "%s (service user: %s [%d:%d], dir: %s, preset: %s)\n",
		title, res.ServiceUser, res.ServiceUID, res.ServiceGID, res.Dir, res.Preset)
	if res.MemoryPoolMB > 0 {
		fmt.Fprintf(&b, "  RAM pool: %d MiB\n", res.MemoryPoolMB)
	}
	if res.SandboxDomain != "" {
		fmt.Fprintf(&b, "  Sandbox domain: %s\n", res.SandboxDomain)
	}
	for i, s := range res.Steps {
		fmt.Fprintf(&b, "  %d. [%-7s] %-16s (%s) %s\n", i+1, strings.ToUpper(s.Status), s.Step, s.RunAs, s.Detail)
		if s.Command != "" {
			fmt.Fprintf(&b, "               cmd: %s\n", s.Command)
		}
	}
	_, err := io.WriteString(out, b.String())
	return err
}

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/helperpolicy"
	"github.com/cwj2001/cellglen/internal/hostboot"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

const hostHelp = `Usage: cellglen host SUBCOMMAND

Provision or update Linux host privileges, root helper policy, and systemd
units for local, node-agent, controller, or data-gateway deployment directories.
Use --dry-run to inspect the setup plan or classify a policy transition without
writing. Policy inspection may require sudo to read root-owned helper custody.

Subcommands:
  host setup --dir DEPLOY_DIR [--dry-run] [--install-systemd] [--sudoers-file PATH] [--skip-sudoers] [--replace]
  host policy-apply --file FILE [--initial] [--dry-run]
  host boot-verify -config CONFIG_PATH  (read-only, run as the node service user)

Workload memory options for host setup (Linux KVM):
  --parent-memory-max-bytes N   Set a hard ceiling; alone, this resets memory.high=max.
  --parent-memory-high-bytes N  Set a throttle threshold below an explicit ceiling.
  --parent-memory-unlimited    Explicitly clear both limits instead of autosizing.
  --force-memory-limit         Permit a live reduction that could reclaim or OOM-kill workloads.
  Finite values must be page-aligned. Automatic sizing leaves limits untouched
  below 5 GiB RAM. Otherwise it sets memory.high=max without swap, or a finite
  threshold with swap. Changing saved limits requires --replace.
  Memory isolation requires delegated runtimeCPU.

Security invariants:
  - Sudoers drop-in grants NOPASSWD ONLY to the exact vmm-helper path (NEVER cellglen or any other binary)
    and is validated with visudo -cf BEFORE atomic installation (mode 0440).
  - /etc/cellglen/vmm-helper.json is validated locally with DecodeJailConfig and published
    atomically in-process via helperpolicy.Replace under root (UID 0 / EUID 0).
  - KVM hosts persist kernel tunings and install a udev rule for temporary cgv* and tap*
    interfaces without triggering events for existing devices.
  - The root helper service restores the KVM mount and workload cgroup limits after reboot.
    The unprivileged service verifies these prerequisites before starting.
  - Stateless controller/data-gateway directories skip KVM, cgroup, sudoers, and helper-policy
    steps and install only their hardened systemd unit when --install-systemd is passed.
`

type hostSetupOptions struct {
	dir                   string
	dryRun                bool
	installSystemd        bool
	sudoersFile           string
	skipSudoers           bool
	replace               bool
	parentMemoryMaxBytes  uint64
	parentMemoryHighBytes uint64
	parentMemoryUnlimited bool
	forceMemoryLimit      bool
}

type hostPolicyApplyOptions struct {
	file    string
	initial bool
	dryRun  bool
}

type hostStepResult struct {
	Step    string `json:"step"`
	Status  string `json:"status"` // "planned", "applied", "skipped", "failed"
	Detail  string `json:"detail"`
	Command string `json:"command,omitempty"`
}

type hostSetupResult struct {
	Dir    string           `json:"dir"`
	Role   string           `json:"role,omitempty"`
	DryRun bool             `json:"dryRun"`
	Steps  []hostStepResult `json:"steps"`
}

type hostPolicyApplyResult struct {
	File    string `json:"file"`
	Initial bool   `json:"initial"`
	DryRun  bool   `json:"dryRun"`
	Action  string `json:"action"` // "live", "drain-required", "rejected", "applied"
	Detail  string `json:"detail,omitempty"`
}

type hostPolicyUpdate interface {
	io.Closer
	Prepare(io.Reader, bool) (func() error, error)
}

type hostEnv struct {
	getuid            func() int
	geteuid           func() int
	lstat             func(string) (fileMeta, error)
	prepareState      func(string) (bool, error)
	prepareCgroup     func(string, int, int, hostboot.Config, hostboot.PrepareCgroupOptions) (bool, error)
	verifyBoot        func(firecracker.JailConfig, int, string) error
	readBootPolicy    func(string) (firecracker.JailConfig, error)
	readFile          func(string) ([]byte, error)
	readSafeFile      func(string, hostFileRules) ([]byte, error)
	writeFile         func(string, []byte, os.FileMode) error
	mkdirAll          func(string, os.FileMode) error
	chown             func(string, int, int) error
	chmod             func(string, os.FileMode) error
	rename            func(string, string) error
	remove            func(string) error
	createTemp        func(dir, pattern string) (string, error)
	runCmd            func(ctx context.Context, name string, args []string, stdin []byte) ([]byte, []byte, error)
	beginPolicyUpdate func(string) (hostPolicyUpdate, error)
	replacePolicy     func(path string, input io.Reader, initial bool) error
	lookTool          func(string) (string, error)
	lookupGID         func(uid int) int
	jailConfigPath    string
	sysctlConfPath    string
	kvmHaltPollPath   string
	kvmModprobePath   string
	sudoConfPath      string
	systemdUnitDst    string
}

func requireAdministratorRoot(uid, euid int) error {
	if uid != 0 || euid != 0 {
		return errors.New("real UID and effective UID 0 required")
	}
	return nil
}

func defaultHostEnv() hostEnv {
	return hostEnv{
		getuid:         os.Getuid,
		geteuid:        os.Geteuid,
		lstat:          osLstatMeta,
		prepareState:   hostboot.PrepareState,
		prepareCgroup:  hostboot.PrepareCgroupWithOptions,
		verifyBoot:     hostboot.VerifyWithConfig,
		readBootPolicy: hostboot.ReadPolicy,
		readFile:       os.ReadFile,
		readSafeFile:   osReadHostFile,
		writeFile:      os.WriteFile,
		mkdirAll:       os.MkdirAll,
		chown:          os.Chown,
		chmod:          os.Chmod,
		rename:         os.Rename,
		remove:         os.Remove,
		createTemp: func(dir, pattern string) (string, error) {
			f, err := os.CreateTemp(dir, pattern)
			if err != nil {
				return "", err
			}
			name := f.Name()
			if err := f.Close(); err != nil {
				_ = os.Remove(name)
				return "", err
			}
			return name, nil
		},
		runCmd: func(ctx context.Context, name string, args []string, stdin []byte) ([]byte, []byte, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			if stdin != nil {
				cmd.Stdin = bytes.NewReader(stdin)
			}
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			return stdout.Bytes(), stderr.Bytes(), err
		},
		beginPolicyUpdate: func(path string) (hostPolicyUpdate, error) {
			return helperpolicy.BeginUpdate(path)
		},
		replacePolicy: func(path string, input io.Reader, initial bool) error {
			if err := requireAdministratorRoot(os.Getuid(), os.Geteuid()); err != nil {
				return err
			}
			return helperpolicy.Replace(path, input, initial)
		},
		lookTool: locateSystemTool,
		lookupGID: func(uid int) int {
			u, err := user.LookupId(strconv.Itoa(uid))
			if err == nil {
				if gid, err := strconv.Atoi(u.Gid); err == nil && gid > 0 {
					return gid
				}
			}
			return uid
		},
		jailConfigPath:  firecracker.JailConfigPath,
		sysctlConfPath:  hostSysctlConfPath,
		kvmHaltPollPath: "/sys/module/kvm/parameters/halt_poll_ns",
		kvmModprobePath: "/etc/modprobe.d/cellglen-kvm.conf",
		sudoConfPath:    "/etc/sudo.conf",
		systemdUnitDst:  "/etc/systemd/system/cellglen-local.service",
	}
}

type sudoConfLogicalLine struct {
	text      string
	startLine int
	endLine   int
}

func stripSudoConfComment(line string) string {
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		return line[:idx]
	}
	return line
}

func hasSudoContinuationBackslash(s string) bool {
	return len(s) >= 1 && s[len(s)-1] == '\\' && (len(s) < 2 || s[len(s)-2] != '\\')
}

// sudoConfLogicalLines mirrors sudo's parseln() behavior: strips '#' comments
// (comments do not continue across lines) and joins logical lines ending in an
// unescaped trailing backslash.
func sudoConfLogicalLines(raw []byte) []sudoConfLogicalLine {
	phys := strings.Split(string(raw), "\n")
	if len(phys) > 0 && phys[len(phys)-1] == "" {
		phys = phys[:len(phys)-1]
	}
	var out []sudoConfLogicalLine
	var cur strings.Builder
	start := -1
	for i, line := range phys {
		clean := strings.TrimSuffix(line, "\r")
		if start < 0 {
			if idx := strings.IndexByte(clean, '#'); idx >= 0 {
				before := clean[:idx]
				if strings.TrimSpace(before) == "" {
					continue
				}
				out = append(out, sudoConfLogicalLine{text: before, startLine: i, endLine: i})
				continue
			}
			if hasSudoContinuationBackslash(clean) {
				start = i
				cur.WriteString(clean[:len(clean)-1])
				continue
			}
			if strings.TrimSpace(clean) != "" {
				out = append(out, sudoConfLogicalLine{text: clean, startLine: i, endLine: i})
			}
			continue
		}
		// Inside a backslash continuation: sudo strips leading whitespace per parseln().
		cont := strings.TrimLeft(clean, " \t")
		if idx := strings.IndexByte(cont, '#'); idx >= 0 {
			cur.WriteString(cont[:idx])
			out = append(out, sudoConfLogicalLine{text: cur.String(), startLine: start, endLine: i})
			cur.Reset()
			start = -1
			continue
		}
		if hasSudoContinuationBackslash(cont) {
			cur.WriteString(cont[:len(cont)-1])
			continue
		}
		cur.WriteString(cont)
		out = append(out, sudoConfLogicalLine{text: cur.String(), startLine: start, endLine: i})
		cur.Reset()
		start = -1
	}
	if start >= 0 {
		out = append(out, sudoConfLogicalLine{text: cur.String(), startLine: start, endLine: len(phys) - 1})
	}
	return out
}

func parseSudoConfProbeInterfacesDirective(text string) (isDirective bool, disabled bool, valid bool) {
	fields := strings.Fields(stripSudoConfComment(text))
	if len(fields) < 2 || !strings.EqualFold(fields[0], "Set") || fields[1] != "probe_interfaces" {
		return false, false, false
	}
	if len(fields) != 3 {
		return true, false, false
	}
	switch strings.ToLower(fields[2]) {
	case "false", "no", "off", "0":
		return true, true, true
	case "true", "yes", "on", "1":
		return true, false, true
	default:
		return true, false, false
	}
}

func sudoConfDisablesProbeInterfaces(raw []byte) bool {
	disabled := false
	for _, ll := range sudoConfLogicalLines(raw) {
		if isDir, isFalse, valid := parseSudoConfProbeInterfacesDirective(ll.text); isDir && valid {
			disabled = isFalse
		}
	}
	return disabled
}

func rewriteSudoConfDisableProbeInterfaces(raw []byte) []byte {
	if sudoConfDisablesProbeInterfaces(raw) {
		return raw
	}
	eol := "\n"
	cr := ""
	if bytes.Contains(raw, []byte("\r\n")) {
		eol = "\r\n"
		cr = "\r"
	}
	if len(raw) == 0 {
		return []byte("# Managed by cellglen host setup: avoid O(N) getifaddrs() netlink scan per vmm-helper call" + eol + "Set probe_interfaces false" + eol)
	}
	phys := strings.Split(string(raw), "\n")
	if len(phys) > 0 && phys[len(phys)-1] == "" {
		phys = phys[:len(phys)-1]
	}
	// Normalize final line CR when preserving CRLF on a file lacking a trailing newline.
	if cr != "" && len(phys) > 0 && !strings.HasSuffix(phys[len(phys)-1], "\r") {
		phys[len(phys)-1] += "\r"
	}
	replacedSingleLine := false
	hasMultilineDirective := false
	for _, ll := range sudoConfLogicalLines(raw) {
		if isDir, isFalse, valid := parseSudoConfProbeInterfacesDirective(ll.text); isDir && valid && !isFalse {
			if ll.startLine == ll.endLine {
				orig := strings.TrimSuffix(phys[ll.startLine], "\r")
				lineCR := ""
				if strings.HasSuffix(phys[ll.startLine], "\r") {
					lineCR = "\r"
				}
				indent := orig[:len(orig)-len(strings.TrimLeft(orig, " \t"))]
				comment := ""
				if idx := strings.IndexByte(orig, '#'); idx >= 0 {
					comment = " " + strings.TrimSpace(orig[idx:])
				}
				phys[ll.startLine] = indent + "Set probe_interfaces false" + comment + lineCR
				replacedSingleLine = true
			} else {
				hasMultilineDirective = true
			}
		}
	}
	if !replacedSingleLine || hasMultilineDirective {
		phys = append(phys,
			"# Managed by cellglen host setup: avoid O(N) getifaddrs() netlink scan per vmm-helper call"+cr,
			"Set probe_interfaces false"+cr,
		)
	}
	return []byte(strings.Join(phys, "\n") + "\n")
}

func validSudoersHelperPath(p string) bool {
	if !isCanonicalAbs(p) {
		return false
	}
	if filepath.Base(p) != "vmm-helper" {
		return false
	}
	if strings.ContainsAny(p, " \t\r\n*?[]:=,!\\#\"';|&<>()$`") {
		return false
	}
	return true
}

func verifyTrustedRootHelperBinary(p string, env hostEnv) error {
	if !validSudoersHelperPath(p) {
		return errors.New("invalid vmm-helper path")
	}
	for dir := filepath.Dir(p); ; dir = filepath.Dir(dir) {
		m, err := env.lstat(dir)
		if err != nil || !m.Exists || !m.IsDir || m.IsLink || m.UID != 0 || m.Mode&0022 != 0 {
			return fmt.Errorf("untrusted vmm-helper parent directory %s (must be root-owned non-writable directory)", dir)
		}
		if dir == "/" {
			break
		}
	}
	m, err := env.lstat(p)
	if err != nil || !m.Exists || !m.IsReg || m.IsLink || m.UID != 0 || m.Mode&0022 != 0 || m.Mode&0111 == 0 {
		return fmt.Errorf("untrusted vmm-helper binary %s (must exist as root-owned executable file without group/world write)", p)
	}
	return nil
}

type hostFileRules struct {
	limit   int64
	private bool
	owner   int // positive when the service UID is known
}

func (r hostFileRules) permits(mode os.FileMode, uid uint32, links uint64) bool {
	return mode.Perm()&0022 == 0 && links == 1 && (!r.private || mode.Perm() == 0600) &&
		(r.owner == 0 || uid == uint32(r.owner))
}

func osReadSafeConfigFile(path string, limit int64) ([]byte, error) {
	return osReadHostFile(path, hostFileRules{limit: limit})
}

func osReadHostFile(path string, rules hostFileRules) ([]byte, error) {
	if !isCanonicalAbs(path) {
		return nil, errors.New("configuration path must be canonical and absolute")
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		st, err := os.Lstat(dir)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() || st.Mode().Perm()&0022 != 0 && st.Mode()&os.ModeSticky == 0 {
			return nil, fmt.Errorf("unsafe configuration directory: %s", dir)
		}
		if dir == "/" {
			break
		}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	raw, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || !rules.permits(st.Mode(), raw.Uid, uint64(raw.Nlink)) {
		return nil, errors.New("unsafe configuration file type, owner, permissions or link count")
	}
	limit := rules.limit
	if st.Size() > limit {
		return nil, errors.New("configuration file exceeds size limit")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("configuration file exceeds size limit")
	}
	return b, nil
}

func readSafeConfigBytes(path string, env hostEnv, limit int64) ([]byte, error) {
	return readHostInput(path, env, hostFileRules{limit: limit})
}

const maxHostServiceConfigBytes = 2 << 20

func readServiceConfig(path string, env hostEnv, uid int, limit int64) ([]byte, error) {
	return readHostInput(path, env, hostFileRules{limit: limit, private: true, owner: uid})
}

func readHostInput(path string, env hostEnv, rules hostFileRules) ([]byte, error) {
	if !isCanonicalAbs(path) {
		return nil, errInput
	}
	if env.readSafeFile != nil {
		return env.readSafeFile(path, rules)
	}
	m, err := env.lstat(path)
	if err != nil || !m.Exists || !m.IsReg || m.IsLink || !rules.permits(m.Mode, m.UID, m.Nlink) || m.Size > rules.limit {
		return nil, errInput
	}
	data, err := env.readFile(path)
	if err != nil || int64(len(data)) > rules.limit {
		return nil, errInput
	}
	return data, nil
}

func parseHostSetupArgs(args []string) (hostSetupOptions, helpKind, error) {
	var o hostSetupOptions
	if hk := checkSubHelp(args); hk != helpNone {
		return o, hk, nil
	}
	f := flags("host setup")
	f.StringVar(&o.dir, "dir", "", "")
	f.BoolVar(&o.dryRun, "dry-run", false, "")
	f.BoolVar(&o.installSystemd, "install-systemd", false, "")
	f.StringVar(&o.sudoersFile, "sudoers-file", "/etc/sudoers.d/cellglen", "")
	f.BoolVar(&o.skipSudoers, "skip-sudoers", false, "")
	f.BoolVar(&o.replace, "replace", false, "")
	f.Uint64Var(&o.parentMemoryMaxBytes, "parent-memory-max-bytes", 0, "")
	f.Uint64Var(&o.parentMemoryHighBytes, "parent-memory-high-bytes", 0, "")
	f.BoolVar(&o.parentMemoryUnlimited, "parent-memory-unlimited", false, "")
	f.BoolVar(&o.forceMemoryLimit, "force-memory-limit", false, "")
	if err := f.Parse(args); err != nil {
		return o, helpNone, flagParseHint(err)
	}
	if f.NArg() != 0 {
		return o, helpNone, hintErr("host setup takes no positional arguments")
	}
	var zeroFlag string
	f.Visit(func(f *flag.Flag) {
		switch {
		case f.Name == "parent-memory-max-bytes" && o.parentMemoryMaxBytes == 0,
			f.Name == "parent-memory-high-bytes" && o.parentMemoryHighBytes == 0:
			zeroFlag = f.Name
		}
	})
	if zeroFlag != "" {
		return o, helpNone, hintErr("--" + zeroFlag + " must be positive")
	}
	if o.parentMemoryHighBytes != 0 && o.parentMemoryMaxBytes == 0 {
		return o, helpNone, hintErr("--parent-memory-high-bytes requires --parent-memory-max-bytes")
	}
	if o.parentMemoryUnlimited && (o.parentMemoryMaxBytes != 0 || o.parentMemoryHighBytes != 0) {
		return o, helpNone, hintErr("--parent-memory-unlimited cannot be combined with finite limits")
	}
	if !isCanonicalAbs(o.dir) {
		return o, helpNone, hintErr("--dir must be a canonical absolute path")
	}
	if !o.skipSudoers && !isCanonicalAbs(o.sudoersFile) {
		return o, helpNone, hintErr("--sudoers-file must be a canonical absolute path")
	}
	return o, helpNone, nil
}

func parseHostPolicyApplyArgs(args []string) (hostPolicyApplyOptions, helpKind, error) {
	var o hostPolicyApplyOptions
	if hk := checkSubHelp(args); hk != helpNone {
		return o, hk, nil
	}
	f := flags("host policy-apply")
	f.StringVar(&o.file, "file", "", "")
	f.BoolVar(&o.initial, "initial", false, "")
	f.BoolVar(&o.dryRun, "dry-run", false, "")
	if err := f.Parse(args); err != nil {
		return o, helpNone, flagParseHint(err)
	}
	if f.NArg() != 0 {
		return o, helpNone, hintErr("host policy-apply takes no positional arguments")
	}
	if !isCanonicalAbs(o.file) {
		return o, helpNone, hintErr("--file must be a canonical absolute path")
	}
	return o, helpNone, nil
}

func runHost(ctx context.Context, args []string, mode string, out, diag io.Writer) int {
	return runHostWithEnv(ctx, args, mode, out, diag, defaultHostEnv())
}

func runHostWithEnv(ctx context.Context, args []string, mode string, out, diag io.Writer, env hostEnv) int {
	emitHostHint := func(cmd string, data any, code, hint string, exit int) int {
		r := envelope{SchemaVersion: 1, Command: cmd, Status: "succeeded", Data: data}
		if code != "" {
			r.Status = "failed"
			r.Error = &safeError{Code: code}
		}
		var e error
		switch mode {
		case "json":
			e = json.NewEncoder(out).Encode(r)
		case "table":
			if res, ok := data.(hostSetupResult); ok && len(res.Steps) > 0 {
				e = writeHostSetupTable(out, res)
				if e == nil && code != "" {
					e = writeDiagError(diag, code, hint)
				}
			} else if res, ok := data.(hostPolicyApplyResult); ok && (res.DryRun || code == "") {
				e = writeHostPolicyApplyTable(out, res)
				if e == nil && code != "" {
					e = writeDiagError(diag, code, "")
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
	emitHost := func(cmd string, data any, code string, exit int) int {
		return emitHostHint(cmd, data, code, "", exit)
	}
	if len(args) == 0 {
		return writeHelp(out, hostPrimaryHelp)
	}
	if hk := checkSubHelp(args); hk != helpNone {
		if hk == helpAdv {
			return writeHelp(out, hostHelp)
		}
		return writeHelp(out, hostPrimaryHelp)
	}
	switch args[0] {
	case "setup":
		opts, hk, err := parseHostSetupArgs(args[1:])
		if hk == helpAdv {
			return writeHelp(out, hostHelp)
		}
		if hk == helpPrimary {
			return writeHelp(out, hostPrimaryHelp)
		}
		if mode != "table" && mode != "json" {
			return emitHost("host setup", nil, "unsupported_output", 2)
		}
		if err != nil {
			return emitHostHint("host setup", nil, "invalid_arguments", errorHint(err), 2)
		}
		res, code, exit := executeHostSetup(ctx, opts, env)
		return emitHost("host setup", res, code, exit)
	case "policy-apply":
		opts, hk, err := parseHostPolicyApplyArgs(args[1:])
		if hk == helpAdv {
			return writeHelp(out, hostHelp)
		}
		if hk == helpPrimary {
			return writeHelp(out, hostPrimaryHelp)
		}
		if mode != "table" && mode != "json" {
			return emitHost("host policy-apply", nil, "unsupported_output", 2)
		}
		if err != nil {
			return emitHostHint("host policy-apply", nil, "invalid_arguments", errorHint(err), 2)
		}
		res, code, exit := executeHostPolicyApply(ctx, opts, env)
		return emitHostHint("host policy-apply", res, code, res.Detail, exit)
	case "boot-verify":
		if hk := checkSubHelp(args[1:]); hk != helpNone {
			return writeHelp(out, hostHelp)
		}
		const cmd = "host boot-verify"
		f := flags(cmd)
		config := f.String("config", "", "")
		if err := f.Parse(args[1:]); err != nil {
			return emitHostHint(cmd, nil, "invalid_arguments", errorHint(flagParseHint(err)), 2)
		}
		if f.NArg() != 0 || !isCanonicalAbs(*config) || *config == "/" {
			return emitHostHint(cmd, nil, "invalid_arguments", "-config must be a canonical absolute file path", 2)
		}
		if mode != "table" && mode != "json" {
			return emitHost(cmd, nil, "unsupported_output", 2)
		}
		if err := executeHostBootVerify(*config, env); err != nil {
			return emitHostHint(cmd, nil, "boot_verification_failed", err.Error()+"; run cellglen host setup --install-systemd", 1)
		}
		return emitHost(cmd, nil, "", 0)
	default:
		return emitHost("host", nil, "unsupported_command", 7)
	}
}

func writeHostSetupTable(out io.Writer, res hostSetupResult) error {
	var b strings.Builder
	if res.DryRun {
		fmt.Fprintf(&b, "Dry-run host setup plan for %s (no changes applied)\n", res.Dir)
	} else {
		fmt.Fprintf(&b, "Host setup for %s\n", res.Dir)
	}
	for i, s := range res.Steps {
		fmt.Fprintf(&b, "  %d. [%-7s] %-20s %s\n", i+1, strings.ToUpper(s.Status), s.Step, s.Detail)
		if s.Command != "" {
			fmt.Fprintf(&b, "               cmd: %s\n", s.Command)
		}
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func writeHostPolicyApplyTable(out io.Writer, res hostPolicyApplyResult) error {
	if res.DryRun {
		_, err := fmt.Fprintf(out, "Dry-run policy-apply for %s: %s — %s\n", res.File, res.Action, res.Detail)
		return err
	}
	flag := ""
	if res.Initial {
		flag = " --initial"
	}
	_, err := fmt.Fprintf(out, "Applied %s to %s%s\n", res.File, firecracker.JailConfigPath, flag)
	return err
}

func detectDeploymentRole(dir string, lstat func(string) (fileMeta, error)) (string, string, string, string) {
	candidates := []struct {
		role     string
		cfgFile  string
		unitName string
	}{
		{"local", "sandboxd.json", "cellglen-local.service"},
		{"node-agent", "node-agent.json", "cellglen-node-agent.service"},
		{"controller", "controller.json", "cellglen-controller.service"},
		{"data-gateway", "data-gateway.json", "cellglen-data-gateway.service"},
	}
	var matched int
	var role, cfgPath, unitName string
	for _, c := range candidates {
		p := filepath.Join(dir, "config", c.cfgFile)
		if m, err := lstat(p); err == nil && m.Exists && !m.IsDir {
			matched++
			role = c.role
			cfgPath = p
			unitName = c.unitName
		}
	}
	if matched == 0 {
		return "", "", "", "invalid_init_config"
	}
	if matched > 1 {
		return "", "", "", "ambiguous_role"
	}
	return role, cfgPath, unitName, ""
}

func computeNodeParentCPUMax(rt *worker.RuntimeCPUConfig, maxInstances, vcpus int) (uint64, uint64) {
	quota, period := uint64(100000), uint64(100000)
	if rt != nil {
		quota, period = rt.QuotaUS, rt.PeriodUS
		if !rt.ScaleByVCPU {
			vcpus = 1
		}
	}
	// Size the parent for maxInstances of the default template, not just
	// maxInstances single-vCPU runs when the configured quota is per vCPU.
	for _, factor := range [...]int{max(1, vcpus), max(1, maxInstances)} {
		if quota > math.MaxInt64/uint64(factor) {
			return math.MaxInt64, period
		}
		quota *= uint64(factor)
	}
	return quota, period
}

func resolveHostSystemdDst(env hostEnv, unitName string) string {
	if env.systemdUnitDst != "" {
		return filepath.Join(filepath.Dir(env.systemdUnitDst), unitName)
	}
	return filepath.Join("/etc/systemd/system", unitName)
}

func checkHostRootParents(env hostEnv, path string) error {
	if !isCanonicalAbs(path) || path == "/" {
		return errors.New("expected canonical absolute host file path")
	}
	return checkHostRootDirectory(env, filepath.Dir(path))
}

func checkHostRootDirectory(env hostEnv, dir string) error {
	if dir == "/" {
		return nil
	}
	if err := checkHostRootDirectory(env, filepath.Dir(dir)); err != nil {
		return err
	}
	m, err := env.lstat(dir)
	if err != nil {
		return fmt.Errorf("lstat failed: %s", dir)
	}
	if m.Exists && (m.IsLink || !m.IsDir || m.UID != 0 || m.Mode&0022 != 0) {
		return fmt.Errorf("unsafe parent directory: %s", dir)
	}
	return nil
}

// Stage in the trusted destination directory; never truncate an existing
// root configuration file in place or follow a link during installation.
func writeHostFile(env hostEnv, dst string, data []byte, failure string) (bool, string, string, int) {
	if err := checkHostRootParents(env, dst); err != nil {
		return false, err.Error(), failure, 1
	}
	dir := filepath.Dir(dst)
	m, err := env.lstat(dst)
	if err != nil {
		return false, "lstat failed: " + dst, failure, 1
	}
	if m.Exists && (m.IsLink || !m.IsReg) {
		return false, "unsafe non-regular file or symlink at " + dst, failure, 1
	}
	if m.Exists && m.UID == 0 && m.GID == 0 && m.Mode == 0644 && m.Nlink <= 1 {
		if cur, err := env.readFile(dst); err == nil && bytes.Equal(cur, data) {
			return false, dst + " already matches candidate", "", 0
		}
	}
	if err := env.mkdirAll(dir, 0755); err != nil {
		return false, "mkdir " + dir + " failed", failure, 1
	}
	tmp, err := env.createTemp(dir, ".cellglen-*")
	if err != nil {
		return false, "create temp file for " + dst + " failed", failure, 1
	}
	if err = env.writeFile(tmp, data, 0644); err == nil {
		err = env.chown(tmp, 0, 0)
	}
	if err == nil {
		err = env.chmod(tmp, 0644)
	}
	if err == nil {
		err = env.rename(tmp, dst)
	}
	if err != nil {
		_ = env.remove(tmp)
		return false, "atomic installation failed: " + dst, failure, 1
	}
	return true, dst + " installed (0644)", "", 0
}

func installHostKVMHaltPoll(env hostEnv, dryRun bool, res *hostSetupResult) (string, int) {
	const config = "options kvm halt_poll_ns=0\n"
	step := hostStepResult{Step: "kvm_halt_poll"}
	if dryRun {
		step.Status = "planned"
		step.Detail = "persist KVM halt_poll_ns=0 in " + env.kvmModprobePath + " and apply to " + env.kvmHaltPollPath + " when present"
		res.Steps = append(res.Steps, step)
		return "", 0
	}

	changed, detail, code, exit := writeHostFile(env, env.kvmModprobePath, []byte(config), "kvm_modprobe_install_failed")
	step.Detail = detail
	if code == "" {
		raw, err := env.readFile(env.kvmHaltPollPath)
		if err == nil && strings.TrimSpace(string(raw)) != "0" {
			err = env.writeFile(env.kvmHaltPollPath, []byte("0\n"), 0644)
			changed = changed || err == nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			step.Detail += fmt.Sprintf("; %s: %v", env.kvmHaltPollPath, err)
			code, exit = "kvm_halt_poll_apply_failed", 1
		}
	}
	step.Status = hostChangeStatus(changed)
	if code != "" {
		step.Status = "failed"
	}
	res.Steps = append(res.Steps, step)
	return code, exit
}

const udevNetRulesPath = "/etc/udev/rules.d/99-cellglen-net.rules"

// systemd-udevd ignores the legacy ignore_device option. Finalize RUN with
// an in-process builtin before 99-systemd.rules can enqueue systemd-sysctl.
const udevNetRules = `SUBSYSTEM=="net", ACTION=="add|change|move|remove", KERNEL=="cgv*", ENV{NM_UNMANAGED}="1", ENV{SYSTEMD_READY}="0", OPTIONS+="ignore_device"
SUBSYSTEM=="net", ACTION=="add", KERNEL=="cgv*", RUN{builtin}:="net_id"
`

func installUdevNetRules(ctx context.Context, env hostEnv, res *hostSetupResult) (string, int) {
	changed, detail, code, exit := writeHostFile(env, udevNetRulesPath, []byte(udevNetRules), "udev_install_failed")
	step := hostStepResult{Step: "udev_net_rules", Status: "skipped", Detail: detail}
	if changed {
		bin, err := env.lookTool("udevadm")
		switch bin {
		case "/usr/bin/udevadm", "/usr/sbin/udevadm", "/bin/udevadm", "/sbin/udevadm":
			if err == nil {
				_, _, err = env.runCmd(ctx, bin, []string{"control", "--reload-rules"}, nil)
			}
		default:
			err = errors.New("udevadm not found in a system directory")
		}
		if err != nil {
			step.Detail = detail + "; reload failed, run udevadm control --reload-rules"
			code, exit = "udev_reload_failed", 1
		} else {
			step.Status, step.Detail = "applied", detail+" and udev rules reloaded"
		}
	}
	if code != "" {
		step.Status = "failed"
	}
	res.Steps = append(res.Steps, step)
	return code, exit
}

func reloadSystemdDaemon(ctx context.Context, env hostEnv) (string, string, int) {
	systemctlBin, err := env.lookTool("systemctl")
	if err != nil {
		return "systemctl not found", "systemd_reload_failed", 1
	}
	if _, _, err := env.runCmd(ctx, systemctlBin, []string{"daemon-reload"}, nil); err != nil {
		return "systemctl daemon-reload failed", "systemd_reload_failed", 1
	}
	return "", "", 0
}

func installSystemdUnitStep(ctx context.Context, env hostEnv, unitDst string, unitBytes []byte, res *hostSetupResult) (string, int) {
	changed, detail, code, exit := writeHostFile(env, unitDst, unitBytes, "systemd_install_failed")
	if code != "" {
		res.Steps = append(res.Steps, hostStepResult{Step: "systemd_unit", Status: "failed", Detail: detail})
		return code, exit
	}
	if !changed {
		res.Steps = append(res.Steps, hostStepResult{Step: "systemd_unit", Status: "skipped", Detail: detail})
		return "", 0
	}
	if reloadDetail, reloadCode, reloadExit := reloadSystemdDaemon(ctx, env); reloadCode != "" {
		res.Steps = append(res.Steps, hostStepResult{Step: "systemd_unit", Status: "failed", Detail: reloadDetail})
		return reloadCode, reloadExit
	}
	res.Steps = append(res.Steps, hostStepResult{Step: "systemd_unit", Status: "applied", Detail: detail + " and systemd reloaded"})
	return "", 0
}

func installKVMSystemdUnitsSteps(ctx context.Context, env hostEnv, helperBinPath, helperUnitDst, unitDst string, unitBytes []byte, res *hostSetupResult) (string, int) {
	if err := verifyTrustedRootHelperBinary(helperBinPath, env); err != nil {
		res.Steps = append(res.Steps, hostStepResult{Step: "helper_systemd_unit", Status: "failed", Detail: err.Error()})
		return "unsafe_helper_binary", 2
	}
	helperUnitBytes := renderVMMHelperSystemdUnit(helperBinPath)
	helperChanged, helperDetail, code, exit := writeHostFile(env, helperUnitDst, helperUnitBytes, "systemd_install_failed")
	if code != "" {
		res.Steps = append(res.Steps, hostStepResult{Step: "helper_systemd_unit", Status: "failed", Detail: helperDetail})
		return code, exit
	}
	helperStep := hostStepResult{Step: "helper_systemd_unit", Status: "skipped", Detail: helperDetail}
	if helperChanged {
		helperStep.Status = "applied"
	}

	roleChanged, roleDetail, code, exit := writeHostFile(env, unitDst, unitBytes, "systemd_install_failed")
	if code != "" {
		res.Steps = append(res.Steps, helperStep, hostStepResult{Step: "systemd_unit", Status: "failed", Detail: roleDetail})
		return code, exit
	}
	roleStep := hostStepResult{Step: "systemd_unit", Status: "skipped", Detail: roleDetail}
	if roleChanged {
		roleStep.Status = "applied"
	}

	if helperChanged || roleChanged {
		if reloadDetail, reloadCode, reloadExit := reloadSystemdDaemon(ctx, env); reloadCode != "" {
			if roleChanged {
				roleStep.Status = "failed"
				roleStep.Detail = reloadDetail
			} else {
				helperStep.Status = "failed"
				helperStep.Detail = reloadDetail
			}
			res.Steps = append(res.Steps, helperStep, roleStep)
			return reloadCode, reloadExit
		}
		if roleChanged {
			roleStep.Detail += " and systemd reloaded"
		} else {
			helperStep.Detail += " and systemd reloaded"
		}
	}
	res.Steps = append(res.Steps, helperStep, roleStep)
	return "", 0
}

func readHostInstallUnit(path, role, cfgPath string, uid int, env hostEnv) ([]byte, error) {
	raw, err := readSafeConfigBytes(path, env, 64<<10)
	if err != nil {
		return nil, err
	}
	return validateAndRenderBundledSystemdUnit(raw, role, cfgPath, cfgPath, uid)
}

func hostSetupMemoryLimits(c *hostboot.Config, opts hostSetupOptions, poolBytes int64, env hostEnv) error {
	c.ParentMemoryMaxBytes = opts.parentMemoryMaxBytes
	c.ParentMemoryHighBytes = opts.parentMemoryHighBytes
	c.ParentMemoryUnlimited = opts.parentMemoryUnlimited
	if c.ParentMemoryMaxBytes == 0 && c.ParentMemoryHighBytes == 0 && !c.ParentMemoryUnlimited {
		total, swap, err := hostboot.ReadMemInfo(env.readFile)
		if err != nil {
			return fmt.Errorf("%w; supply --parent-memory-max-bytes or --parent-memory-unlimited to override discovery", err)
		}
		c.ParentMemoryMaxBytes, c.ParentMemoryHighBytes = hostboot.ComputeNodeParentMemoryLimits(total, swap, uint64(poolBytes), uint64(os.Getpagesize()))
	}
	return c.Validate()
}

func hostMemoryPlan(c hostboot.Config, force bool) string {
	if c.ParentMemoryUnlimited {
		return "memory.max=max, memory.high=max (when the memory controller is available)"
	}
	if c.ParentMemoryMaxBytes == 0 {
		return "leave memory.max and memory.high unchanged"
	}
	high := "max"
	if c.ParentMemoryHighBytes != 0 {
		high = strconv.FormatUint(c.ParentMemoryHighBytes, 10)
	}
	plan := fmt.Sprintf("memory.max=%d, memory.high=%s", c.ParentMemoryMaxBytes, high)
	if force {
		plan += " (live reduction forced)"
	}
	return plan
}

// Inspect the policy publication target before applying live workload limits.
func preflightHostPolicy(env hostEnv, path string, candidate []byte) (exists, unchanged bool, err error) {
	if err := checkHostRootParents(env, path); err != nil {
		return false, false, err
	}
	policy, err := env.lstat(path)
	if err != nil {
		return false, false, fmt.Errorf("lstat failed: %s: %w", path, err)
	}
	if policy.Exists && (policy.IsLink || !policy.IsReg || policy.UID != 0 || policy.Mode&0022 != 0 || policy.Nlink > 1) {
		return false, false, fmt.Errorf("unsafe root configuration at %s", path)
	}
	if !policy.Exists {
		return false, false, nil
	}
	current, err := env.readFile(path)
	if err != nil {
		return true, false, fmt.Errorf("read existing %s: %w", path, err)
	}
	return true, bytes.Equal(current, candidate), nil
}

func preflightHostPublication(env hostEnv, res *hostSetupResult, helperRaw []byte, bootPath string, bootJSON []byte, replace bool) (exists, unchanged bool, code string, exit int) {
	check := func(step, path string, candidate []byte) (bool, bool, string, int) {
		found, same, err := preflightHostPolicy(env, path, candidate)
		if err != nil {
			res.Steps = append(res.Steps, hostStepResult{Step: step, Status: "failed", Detail: err.Error()})
			return false, false, step + "_failed", 1
		}
		if found && !same && !replace {
			hint := "re-run with --replace while drained"
			if step == "host_boot_config" {
				hint = "review the saved limits and re-run with --replace to overwrite"
			}
			res.Steps = append(res.Steps, hostStepResult{Step: step, Status: "failed", Detail: path + " already exists with different content (" + hint + ")"})
			return false, false, step + "_exists_differs", 2
		}
		return found, same, "", 0
	}
	exists, unchanged, code, exit = check("helper_policy", env.jailConfigPath, helperRaw)
	if code == "" {
		_, _, code, exit = check("host_boot_config", bootPath, bootJSON)
	}
	return
}

func executeHostSetup(ctx context.Context, opts hostSetupOptions, env hostEnv) (hostSetupResult, string, int) {
	res := hostSetupResult{Dir: opts.dir, DryRun: opts.dryRun}

	if !opts.dryRun && (env.geteuid() != 0 || env.getuid() != 0) {
		return res, "root_required", 3
	}

	role, cfgPath, unitName, roleErr := detectDeploymentRole(opts.dir, env.lstat)
	if roleErr != "" {
		return res, roleErr, 2
	}
	res.Role = role
	unitSrc := filepath.Join(opts.dir, "config", unitName)
	unitDst := resolveHostSystemdDst(env, unitName)

	configLimit := int64(1 << 20)
	if role == "node-agent" || role == "data-gateway" {
		configLimit = maxHostServiceConfigBytes
	}

	// Stateless controller and data-gateway hosts need no KVM, vmm-helper, cgroup, or sudoers setup.
	if role == "controller" || role == "data-gateway" {
		rawCfg, err := readServiceConfig(cfgPath, env, 0, configLimit)
		if err != nil {
			return res, "invalid_init_config", 2
		}
		if role == "controller" {
			cfg, err := server.DecodeConfig(rawCfg)
			if err != nil {
				return res, "invalid_init_config", 2
			}
			if _, err := server.NormalizeConfigFields(cfg); err != nil {
				return res, "invalid_init_config", 2
			}
		} else {
			var cfg datagateway.Config
			dec := json.NewDecoder(bytes.NewReader(rawCfg))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&cfg); err != nil || dec.Decode(new(any)) != io.EOF {
				return res, "invalid_init_config", 2
			}
			if _, err := datagateway.NormalizeConfigFields(cfg); err != nil {
				return res, "invalid_init_config", 2
			}
		}
		if !opts.installSystemd {
			res.Steps = append(res.Steps, hostStepResult{
				Step:   "systemd_unit",
				Status: "skipped",
				Detail: fmt.Sprintf("stateless %s host requires no KVM/helper privileges (pass --install-systemd to install %s)", role, unitName),
			})
			return res, "", 0
		}
		unitBytes, err := readHostInstallUnit(unitSrc, role, cfgPath, 0, env)
		if err != nil {
			return res, "invalid_systemd_unit", 2
		}
		if opts.dryRun {
			res.Steps = append(res.Steps, hostStepResult{
				Step:    "systemd_unit",
				Status:  "planned",
				Detail:  fmt.Sprintf("install %s -> %s (0644) and reload systemd", unitSrc, unitDst),
				Command: "install -o root -g root -m 0644 " + unitSrc + " " + unitDst + " && systemctl daemon-reload",
			})
			return res, "", 0
		}
		if code, exit := installSystemdUnitStep(ctx, env, unitDst, unitBytes, &res); code != "" {
			return res, code, exit
		}
		return res, "", 0
	}

	// KVM host setup: local sandboxd OR cluster node-agent.
	helperCfgSrc := filepath.Join(opts.dir, "config", "vmm-helper.json")
	var execution *worker.Config
	var resources *worker.NodeResourceConfig
	var maxInstances int

	helperRaw, err := readSafeConfigBytes(helperCfgSrc, env, 512<<10)
	if err != nil {
		return res, "invalid_helper_config", 2
	}
	jailCfg, err := firecracker.DecodeJailConfig(helperRaw)
	if err != nil || !strings.HasPrefix(jailCfg.CgroupRoot, "/sys/fs/cgroup/") {
		return res, "invalid_helper_config", 2
	}
	rawCfg, err := readServiceConfig(cfgPath, env, jailCfg.NodeUID, configLimit)
	if err != nil {
		return res, "invalid_init_config", 2
	}
	if role == "local" {
		sandboxdCfg, err := server.DecodeConfig(rawCfg)
		if err != nil {
			return res, "invalid_init_config", 2
		}
		sandboxdCfg, err = server.NormalizeConfigFields(sandboxdCfg)
		if err != nil {
			return res, "invalid_init_config", 2
		}
		execution, resources = &sandboxdCfg.Worker, &sandboxdCfg.NodeResources
		maxInstances = sandboxdCfg.MaxInstances
	} else {
		var nodeCfg nodeagent.Config
		dec := json.NewDecoder(bytes.NewReader(rawCfg))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&nodeCfg); err != nil || dec.Decode(new(any)) != io.EOF {
			return res, "invalid_init_config", 2
		}
		nodeCfg, err = nodeagent.NormalizeConfigFields(nodeCfg, false)
		if err != nil {
			return res, "invalid_init_config", 2
		}
		execution, resources = &nodeCfg.Worker, &nodeCfg.NodeResources
		maxInstances = nodeCfg.MaxInstances
	}
	helperBinPath := execution.Helper
	if helperBinPath == "" || !validSudoersHelperPath(helperBinPath) || !validSystemdExecPath(helperBinPath) {
		return res, "unsafe_helper_path", 2
	}
	if err := worker.ValidateConfigFields(*execution); err != nil {
		return res, "invalid_init_config", 2
	}
	if _, err := worker.NormalizeResourceConfigFields(*resources); err != nil {
		return res, "invalid_init_config", 2
	}

	if !matchesHelperAuthority(execution, resources, jailCfg) {
		return res, "config_mismatch", 2
	}

	var unitBytes []byte
	if opts.installSystemd {
		unitBytes, err = readHostInstallUnit(unitSrc, role, cfgPath, jailCfg.NodeUID, env)
		if err != nil {
			return res, "invalid_systemd_unit", 2
		}
	}

	parentQuotaUS, periodUS := computeNodeParentCPUMax(resources.RuntimeCPU, maxInstances, execution.CPUCount)
	bootCfg := hostboot.Config{Version: 1, ParentQuotaUS: parentQuotaUS, PeriodUS: periodUS}
	if err := hostSetupMemoryLimits(&bootCfg, opts, resources.MemoryPoolBytes, env); err != nil {
		res.Steps = append(res.Steps, hostStepResult{Step: "cgroup_v2", Status: "failed", Detail: err.Error()})
		return res, "invalid_workload_limits", 2
	}
	bootCfgPath := env.bootConfigPath()
	cpuMaxLine := fmt.Sprintf("%d %d", parentQuotaUS, periodUS)
	memoryPlan := hostMemoryPlan(bootCfg, opts.forceMemoryLimit)
	backingParent := jailCfg.StateDir + "-private"
	backingState := filepath.Join(backingParent, "state")
	sudoersRule := fmt.Sprintf("# Managed by cellglen host setup: NOPASSWD ONLY for vmm-helper (never cellglen)\nDefaults:#%d !fqdn, !syslog, !pam_session, !use_pty\n#%d ALL=(root) NOPASSWD: NOSETENV: %[3]s, !%[3]s boot-prepare, !%[3]s boot-prepare *\n", jailCfg.NodeUID, jailCfg.NodeUID, helperBinPath)
	sudoConfPath := env.sudoConfPath
	if sudoConfPath == "" {
		sudoConfPath = "/etc/sudo.conf"
	}

	policyActionDesc := "publish " + env.jailConfigPath + " atomically in-process (drained policy-replace)"
	policyCmd := "cellglen host policy-apply --file " + helperCfgSrc
	if !opts.replace {
		policyActionDesc += " --initial"
		policyCmd += " --initial"
	}

	if opts.dryRun {
		res.Steps = append(res.Steps,
			hostStepResult{
				Step:    "sysctl",
				Status:  "planned",
				Detail:  "persist host kernel settings in " + env.sysctlConfPath + " and apply live floors",
				Command: "install -o root -g root -m 0644 <rendered> " + env.sysctlConfPath,
			},
		)
		installHostKVMHaltPoll(env, true, &res)
		res.Steps = append(res.Steps,
			hostStepResult{
				Step:    "vmm_state_dir",
				Status:  "planned",
				Detail:  fmt.Sprintf("ensure root-owned 0711 nosuid,noexec bind mount at %s (backing %s)", jailCfg.StateDir, backingState),
				Command: fmt.Sprintf("mount --bind %s %s && mount -o remount,bind,nosuid,noexec %s", backingState, jailCfg.StateDir, jailCfg.StateDir),
			},
			hostStepResult{
				Step:   "cgroup_v2",
				Status: "planned",
				Detail: fmt.Sprintf("delegate %s to UID %d with +cpu and +memory (when available), cpu.max=%s; %s", jailCfg.CgroupRoot, jailCfg.NodeUID, cpuMaxLine, memoryPlan),
			},
		)
		if opts.skipSudoers {
			res.Steps = append(res.Steps,
				hostStepResult{Step: "sudoers", Status: "skipped", Detail: "--skip-sudoers specified"},
				hostStepResult{Step: "sudo_conf", Status: "skipped", Detail: "--skip-sudoers specified"},
			)
		} else {
			res.Steps = append(res.Steps,
				hostStepResult{
					Step:    "sudoers",
					Status:  "planned",
					Detail:  fmt.Sprintf("write mode 0440 %s granting UID %d NOPASSWD ONLY for %s (validated via visudo -cf before rename)", opts.sudoersFile, jailCfg.NodeUID, helperBinPath),
					Command: "visudo -cf <tmp> && mv <tmp> " + opts.sudoersFile,
				},
				hostStepResult{
					Step:    "sudo_conf",
					Status:  "planned",
					Detail:  fmt.Sprintf("ensure %s sets host-wide 'Set probe_interfaces false' (requires sudo >= 1.8.10; avoids O(N) getifaddrs() netlink scans; pass --skip-sudoers if host uses IP-based sudoers rules)", sudoConfPath),
					Command: fmt.Sprintf("printf '\\nSet probe_interfaces false\\n' >> %s", sudoConfPath),
				},
			)
		}
		res.Steps = append(res.Steps, hostStepResult{
			Step:    "helper_policy",
			Status:  "planned",
			Detail:  policyActionDesc,
			Command: policyCmd,
		}, hostStepResult{
			Step:    "host_boot_config",
			Status:  "planned",
			Detail:  "store root-owned reboot settings in " + bootCfgPath + " (cpu.max=" + cpuMaxLine + "; " + hostMemoryPlan(bootCfg, false) + ")",
			Command: "install -o root -g root -m 0644 <rendered> " + bootCfgPath,
		}, hostStepResult{
			Step:    "udev_net_rules",
			Status:  "planned",
			Detail:  "install " + udevNetRulesPath + " (0644) for cgv* and tap* interfaces and reload udev rules",
			Command: "install -o root -g root -m 0644 <rendered> " + udevNetRulesPath + " && udevadm control --reload-rules",
		})
		if opts.installSystemd {
			helperUnitDst := resolveHostSystemdDst(env, vmmHelperSystemdUnitName)
			res.Steps = append(res.Steps,
				hostStepResult{
					Step:    "helper_systemd_unit",
					Status:  "planned",
					Detail:  fmt.Sprintf("install hardened %s (0644) for %s daemon", helperUnitDst, helperBinPath),
					Command: "install -o root -g root -m 0644 <rendered> " + helperUnitDst,
				},
				hostStepResult{
					Step:    "systemd_unit",
					Status:  "planned",
					Detail:  fmt.Sprintf("install %s -> %s (0644) and reload systemd", unitSrc, unitDst),
					Command: "install -o root -g root -m 0644 " + unitSrc + " " + unitDst + " && systemctl daemon-reload",
				},
			)
		}
		return res, "", 0
	}

	if !opts.skipSudoers || opts.installSystemd {
		if err := verifyTrustedRootHelperBinary(helperBinPath, env); err != nil {
			step := "sudoers"
			if opts.skipSudoers {
				step = "helper_systemd_unit"
			}
			res.Steps = append(res.Steps, hostStepResult{Step: step, Status: "failed", Detail: err.Error()})
			return res, "unsafe_helper_binary", 2
		}
	}
	bootJSON, err := json.Marshal(bootCfg)
	if err != nil {
		return res, "host_boot_config_failed", 1
	}
	bootJSON = append(bootJSON, '\n')
	if _, _, code, exit := preflightHostPublication(env, &res, helperRaw, bootCfgPath, bootJSON, opts.replace); code != "" {
		return res, code, exit
	}

	if code, exit := installHostSysctls(env, maxInstances, &res); code != "" {
		return res, code, exit
	}
	if code, exit := installHostKVMHaltPoll(env, false, &res); code != "" {
		return res, code, exit
	}

	changed, err := env.prepareState(jailCfg.StateDir)
	if err != nil {
		res.Steps = append(res.Steps, hostStepResult{Step: "vmm_state_dir", Status: "failed", Detail: err.Error()})
		return res, "state_dir_setup_failed", 1
	}
	res.Steps = append(res.Steps, hostStepResult{Step: "vmm_state_dir", Status: hostChangeStatus(changed), Detail: jailCfg.StateDir + " mounted nosuid,noexec"})

	// Sudoers drop-in (0440, visudo -cf validated BEFORE atomic rename)
	if opts.skipSudoers {
		res.Steps = append(res.Steps, hostStepResult{Step: "sudoers", Status: "skipped", Detail: "--skip-sudoers specified"})
	} else {
		sudoersDir := filepath.Dir(opts.sudoersFile)
		if err := checkHostRootParents(env, opts.sudoersFile); err != nil {
			res.Steps = append(res.Steps, hostStepResult{Step: "sudoers", Status: "failed", Detail: err.Error()})
			return res, "sudoers_write_failed", 1
		}
		existingMeta, _ := env.lstat(opts.sudoersFile)
		if existingMeta.Exists && (existingMeta.IsLink || !existingMeta.IsReg) {
			res.Steps = append(res.Steps, hostStepResult{Step: "sudoers", Status: "failed", Detail: "unsafe non-regular file or symlink at " + opts.sudoersFile})
			return res, "sudoers_write_failed", 1
		}
		existingOK := false
		if existingMeta.Exists && existingMeta.UID == 0 && existingMeta.GID == 0 && existingMeta.Mode == 0440 && existingMeta.Nlink <= 1 {
			if cur, err := env.readFile(opts.sudoersFile); err == nil && string(cur) == sudoersRule {
				existingOK = true
			}
		}
		if existingOK {
			res.Steps = append(res.Steps, hostStepResult{Step: "sudoers", Status: "skipped", Detail: opts.sudoersFile + " already matches exact vmm-helper rule"})
		} else {
			visudoBin, err := env.lookTool("visudo")
			if err != nil {
				res.Steps = append(res.Steps, hostStepResult{Step: "sudoers", Status: "failed", Detail: "visudo not found"})
				return res, "sudoers_validation_failed", 1
			}
			if err := env.mkdirAll(sudoersDir, 0750); err != nil {
				res.Steps = append(res.Steps, hostStepResult{Step: "sudoers", Status: "failed", Detail: "mkdir sudoers dir failed"})
				return res, "sudoers_write_failed", 1
			}
			tmpPath, err := env.createTemp(sudoersDir, ".cellglen-sudoers-*")
			if err != nil {
				res.Steps = append(res.Steps, hostStepResult{Step: "sudoers", Status: "failed", Detail: "create temp sudoers failed"})
				return res, "sudoers_write_failed", 1
			}
			if err := env.writeFile(tmpPath, []byte(sudoersRule), 0440); err != nil {
				_ = env.remove(tmpPath)
				res.Steps = append(res.Steps, hostStepResult{Step: "sudoers", Status: "failed", Detail: "write temp sudoers failed"})
				return res, "sudoers_write_failed", 1
			}
			if err := env.chown(tmpPath, 0, 0); err != nil {
				_ = env.remove(tmpPath)
				res.Steps = append(res.Steps, hostStepResult{Step: "sudoers", Status: "failed", Detail: "chown temp sudoers failed"})
				return res, "sudoers_write_failed", 1
			}
			if err := env.chmod(tmpPath, 0440); err != nil {
				_ = env.remove(tmpPath)
				res.Steps = append(res.Steps, hostStepResult{Step: "sudoers", Status: "failed", Detail: "chmod temp sudoers failed"})
				return res, "sudoers_write_failed", 1
			}
			if _, _, err := env.runCmd(ctx, visudoBin, []string{"-cf", tmpPath}, nil); err != nil {
				_ = env.remove(tmpPath)
				res.Steps = append(res.Steps, hostStepResult{Step: "sudoers", Status: "failed", Detail: "visudo -cf rejected candidate rule; target untouched"})
				return res, "sudoers_validation_failed", 1
			}
			if err := env.rename(tmpPath, opts.sudoersFile); err != nil {
				_ = env.remove(tmpPath)
				res.Steps = append(res.Steps, hostStepResult{Step: "sudoers", Status: "failed", Detail: "atomic rename sudoers failed"})
				return res, "sudoers_write_failed", 1
			}
			res.Steps = append(res.Steps, hostStepResult{Step: "sudoers", Status: "applied", Detail: fmt.Sprintf("%s installed (0440, visudo OK, vmm-helper only)", opts.sudoersFile)})
		}
	}

	// Step 4b: Disable sudo probe_interfaces in /etc/sudo.conf to avoid O(N) getifaddrs() rtnl_lock storms.
	if opts.skipSudoers {
		res.Steps = append(res.Steps, hostStepResult{Step: "sudo_conf", Status: "skipped", Detail: "--skip-sudoers specified"})
	} else {
		sudoConfDir := filepath.Dir(sudoConfPath)
		if err := checkHostRootParents(env, sudoConfPath); err != nil {
			res.Steps = append(res.Steps, hostStepResult{Step: "sudo_conf", Status: "failed", Detail: err.Error()})
			return res, "sudo_conf_write_failed", 1
		}
		confMeta, confErr := env.lstat(sudoConfPath)
		if confErr != nil {
			res.Steps = append(res.Steps, hostStepResult{Step: "sudo_conf", Status: "failed", Detail: "lstat failed: " + sudoConfPath})
			return res, "sudo_conf_write_failed", 1
		}
		if confMeta.Exists && (confMeta.IsLink || !confMeta.IsReg || confMeta.UID != 0 || confMeta.Mode&0022 != 0 || confMeta.Nlink > 1) {
			res.Steps = append(res.Steps, hostStepResult{Step: "sudo_conf", Status: "failed", Detail: "unsafe root configuration: " + sudoConfPath})
			return res, "sudo_conf_write_failed", 1
		}
		var existingConf []byte
		if confMeta.Exists {
			var err error
			existingConf, err = env.readFile(sudoConfPath)
			if err != nil {
				res.Steps = append(res.Steps, hostStepResult{Step: "sudo_conf", Status: "failed", Detail: "failed reading " + sudoConfPath})
				return res, "sudo_conf_write_failed", 1
			}
		}
		if confMeta.Exists && sudoConfDisablesProbeInterfaces(existingConf) {
			res.Steps = append(res.Steps, hostStepResult{Step: "sudo_conf", Status: "skipped", Detail: sudoConfPath + " already disables probe_interfaces"})
		} else {
			updated := rewriteSudoConfDisableProbeInterfaces(existingConf)
			if err := env.mkdirAll(sudoConfDir, 0755); err != nil {
				res.Steps = append(res.Steps, hostStepResult{Step: "sudo_conf", Status: "failed", Detail: "mkdir sudo.conf dir failed"})
				return res, "sudo_conf_write_failed", 1
			}
			tmpPath, err := env.createTemp(sudoConfDir, ".cellglen-sudo-conf-*")
			if err != nil {
				res.Steps = append(res.Steps, hostStepResult{Step: "sudo_conf", Status: "failed", Detail: "create temp sudo.conf failed"})
				return res, "sudo_conf_write_failed", 1
			}
			if err := env.writeFile(tmpPath, updated, 0644); err != nil {
				_ = env.remove(tmpPath)
				res.Steps = append(res.Steps, hostStepResult{Step: "sudo_conf", Status: "failed", Detail: "write temp sudo.conf failed"})
				return res, "sudo_conf_write_failed", 1
			}
			if err := env.chown(tmpPath, 0, 0); err != nil {
				_ = env.remove(tmpPath)
				res.Steps = append(res.Steps, hostStepResult{Step: "sudo_conf", Status: "failed", Detail: "chown temp sudo.conf failed"})
				return res, "sudo_conf_write_failed", 1
			}
			if err := env.chmod(tmpPath, 0644); err != nil {
				_ = env.remove(tmpPath)
				res.Steps = append(res.Steps, hostStepResult{Step: "sudo_conf", Status: "failed", Detail: "chmod temp sudo.conf failed"})
				return res, "sudo_conf_write_failed", 1
			}
			if err := env.rename(tmpPath, sudoConfPath); err != nil {
				_ = env.remove(tmpPath)
				res.Steps = append(res.Steps, hostStepResult{Step: "sudo_conf", Status: "failed", Detail: "atomic rename sudo.conf failed"})
				return res, "sudo_conf_write_failed", 1
			}
			res.Steps = append(res.Steps, hostStepResult{Step: "sudo_conf", Status: "applied", Detail: sudoConfPath + " configured with Set probe_interfaces false"})
		}
	}

	// Prepare the trusted directory for the policy and host boot settings.
	policyDir := filepath.Dir(env.jailConfigPath)
	if err := checkHostRootParents(env, env.jailConfigPath); err != nil {
		res.Steps = append(res.Steps, hostStepResult{Step: "helper_policy", Status: "failed", Detail: err.Error()})
		return res, "helper_policy_failed", 1
	}
	if err := env.mkdirAll(policyDir, 0755); err != nil {
		res.Steps = append(res.Steps, hostStepResult{Step: "helper_policy", Status: "failed", Detail: "mkdir " + policyDir + " failed"})
		return res, "helper_policy_failed", 1
	}
	if m, err := env.lstat(policyDir); err != nil || !m.Exists || m.IsLink || !m.IsDir {
		res.Steps = append(res.Steps, hostStepResult{Step: "helper_policy", Status: "failed", Detail: "unsafe non-directory or symlink at " + policyDir})
		return res, "helper_policy_failed", 1
	}
	if err := env.chown(policyDir, 0, 0); err != nil {
		res.Steps = append(res.Steps, hostStepResult{Step: "helper_policy", Status: "failed", Detail: "chown " + policyDir + " failed"})
		return res, "helper_policy_failed", 1
	}
	if err := env.chmod(policyDir, 0755); err != nil {
		res.Steps = append(res.Steps, hostStepResult{Step: "helper_policy", Status: "failed", Detail: "chmod " + policyDir + " failed"})
		return res, "helper_policy_failed", 1
	}

	if code, exit := publishHostWorkload(env, &res, opts, jailCfg, helperRaw, bootCfg, bootCfgPath, bootJSON); code != "" {
		return res, code, exit
	}

	if code, exit := installUdevNetRules(ctx, env, &res); code != "" {
		return res, code, exit
	}

	// Optional systemd unit installation (idempotent; installs vmm-helper daemon + role unit)
	if opts.installSystemd {
		helperUnitDst := resolveHostSystemdDst(env, vmmHelperSystemdUnitName)
		if code, exit := installKVMSystemdUnitsSteps(ctx, env, helperBinPath, helperUnitDst, unitDst, unitBytes, &res); code != "" {
			return res, code, exit
		}
	}

	return res, "", 0
}

func publishHostWorkload(env hostEnv, res *hostSetupResult, opts hostSetupOptions, jailCfg firecracker.JailConfig, helperRaw []byte, bootCfg hostboot.Config, bootCfgPath string, bootJSON []byte) (string, int) {
	nodeGID := env.lookupGID(jailCfg.NodeUID)
	update, err := env.beginPolicyUpdate(env.jailConfigPath)
	if err != nil {
		res.Steps = append(res.Steps, hostStepResult{Step: "helper_policy", Status: "failed", Detail: err.Error()})
		return "helper_policy_failed", 1
	}
	defer update.Close()

	// The early preflight avoids unrelated host changes on invalid input. Only
	// this locked recheck decides bootstrap, replacement or an idempotent skip.
	policyExists, policySkipped, code, exit := preflightHostPublication(env, res, helperRaw, bootCfgPath, bootJSON, opts.replace)
	if code != "" {
		return code, exit
	}
	var publish func() error
	if !policySkipped {
		publish, err = update.Prepare(bytes.NewReader(helperRaw), !policyExists)
		if err != nil {
			res.Steps = append(res.Steps, hostStepResult{Step: "helper_policy", Status: "failed", Detail: err.Error()})
			return "helper_policy_failed", 1
		}
	}
	liveChanged, err := env.prepareCgroup(jailCfg.CgroupRoot, jailCfg.NodeUID, nodeGID, bootCfg, hostboot.PrepareCgroupOptions{AllowUnsafeLiveReduction: opts.forceMemoryLimit})
	liveDetail := ""
	if liveChanged {
		liveDetail = "; live cgroup changes were not rolled back"
	}
	if err != nil {
		res.Steps = append(res.Steps, hostStepResult{Step: "cgroup_v2", Status: "failed", Detail: err.Error() + "; boot settings and helper policy were not published" + liveDetail})
		return "cgroup_setup_failed", 1
	}
	res.Steps = append(res.Steps, hostStepResult{Step: "cgroup_v2", Status: hostChangeStatus(liveChanged), Detail: fmt.Sprintf("%s delegated to %d:%d (cpu.max=%d %d; %s)", jailCfg.CgroupRoot, jailCfg.NodeUID, nodeGID, bootCfg.ParentQuotaUS, bootCfg.PeriodUS, hostMemoryPlan(bootCfg, opts.forceMemoryLimit))})

	if policySkipped {
		res.Steps = append(res.Steps, hostStepResult{Step: "helper_policy", Status: "skipped", Detail: env.jailConfigPath + " already matches candidate"})
	} else {
		if err := publish(); err != nil {
			res.Steps = append(res.Steps, hostStepResult{Step: "helper_policy", Status: "failed", Detail: "helper policy replacement failed: " + err.Error() + "; verify the active policy before retrying; " + bootCfgPath + " was not updated" + liveDetail})
			return "helper_policy_failed", 1
		}
		res.Steps = append(res.Steps, hostStepResult{Step: "helper_policy", Status: "applied", Detail: env.jailConfigPath + " published atomically"})
	}

	changed, detail, code, exit := writeHostFile(env, bootCfgPath, bootJSON, "host_boot_config_failed")
	status := hostChangeStatus(changed)
	if code != "" {
		status = "failed"
		if !policySkipped {
			detail += "; " + env.jailConfigPath + " was already published"
		}
		detail += liveDetail
	}
	res.Steps = append(res.Steps, hostStepResult{Step: "host_boot_config", Status: status, Detail: detail})
	return code, exit
}

func executeHostPolicyApply(_ context.Context, opts hostPolicyApplyOptions, env hostEnv) (hostPolicyApplyResult, string, int) {
	res := hostPolicyApplyResult{
		File:    opts.file,
		Initial: opts.initial,
		DryRun:  opts.dryRun,
	}
	data, err := readSafeConfigBytes(opts.file, env, 512<<10)
	if err != nil {
		if opts.dryRun {
			res.Action = string(helperpolicy.Rejected)
			res.Detail = "unable to safely read helper policy candidate: " + err.Error()
		}
		return res, "invalid_helper_config", 2
	}
	proposed, err := firecracker.DecodeJailConfig(data)
	if err != nil {
		if opts.dryRun {
			res.Action = string(helperpolicy.Rejected)
			res.Detail = err.Error()
		}
		return res, "invalid_helper_config", 2
	}
	if opts.dryRun {
		tier, reason, err := helperpolicy.Plan(env.jailConfigPath, proposed, opts.initial)
		res.Action, res.Detail = string(tier), reason
		if err != nil {
			if reason == "" {
				res.Detail = err.Error()
			} else {
				res.Detail += ": " + err.Error()
			}
			return res, "helper_policy_failed", 1
		}
		return res, "", 0
	}
	if err := requireAdministratorRoot(env.getuid(), env.geteuid()); err != nil {
		return res, "root_required", 3
	}
	policyDir := filepath.Dir(env.jailConfigPath)
	if m, err := env.lstat(policyDir); err != nil || (m.Exists && (m.IsLink || !m.IsDir)) {
		return res, "helper_policy_failed", 1
	}
	if err := env.mkdirAll(policyDir, 0755); err != nil {
		return res, "helper_policy_failed", 1
	}
	if m, err := env.lstat(policyDir); err != nil || !m.Exists || m.IsLink || !m.IsDir {
		return res, "helper_policy_failed", 1
	}
	if err := env.chown(policyDir, 0, 0); err != nil {
		return res, "helper_policy_failed", 1
	}
	if err := env.chmod(policyDir, 0755); err != nil {
		return res, "helper_policy_failed", 1
	}
	if err := env.replacePolicy(env.jailConfigPath, bytes.NewReader(data), opts.initial); err != nil {
		res.Detail = err.Error()
		return res, "helper_policy_failed", 1
	}
	res.Action = "applied"
	return res, "", 0
}

// Keep syscall referenced on Linux builds even if osLstatMeta is shared from doctor.go.
var _ = syscall.O_RDONLY

package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/deploymentcheck"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/hostboot"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

const doctorHelp = `Usage: cellglen doctor [OPTIONS]

Run unprivileged read-only host and deployment readiness checks.
Automatically adapts to the role detected in --dir:
  - local (sandboxd.json) & node-agent (node-agent.json): service and jailed /dev/kvm access,
    RAM pool, disk quota compatibility, nftables, fs.protected_hardlinks,
    reflink CoW, vmm-helper policy, nosuid/noexec stateDir, delegated cgroup v2,
    pinned Firecracker/vmlinux/envd, host FORWARD policy, and offline config validation.
  - controller (controller.json) & data-gateway (data-gateway.json): skips KVM
    checks and validates role config, TLS material, binaries, and systemd unit.

Options:
  --dir ABS_DIR            Optional deployment directory (local, node-agent, controller, or data-gateway)
  --helper ABS_FILE        vmm-helper binary path (default: from config or /usr/local/bin/vmm-helper)
  --helper-config ABS_FILE Installed helper policy JSON (default: /etc/cellglen/vmm-helper.json)
  --firecracker ABS_FILE   Firecracker binary path (default: from config or /opt/cellglen/firecracker)
  --kernel ABS_FILE        Guest vmlinux kernel path (default: from config or /opt/cellglen/vmlinux)
  --envd ABS_FILE          Native envd binary path (auto-detected if omitted)
`

type doctorOptions struct {
	dir          string
	helper       string
	helperConfig string
	firecracker  string
	kernel       string
	envd         string
}

type doctorCheck struct {
	Name     string `json:"name"`
	Status   string `json:"status"` // "pass", "warn", "fail"
	Required bool   `json:"required"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix,omitempty"`
}

type doctorResult struct {
	OK     bool          `json:"ok"`
	Role   string        `json:"role,omitempty"`
	Passed int           `json:"passed"`
	Warned int           `json:"warned"`
	Failed int           `json:"failed"`
	Dir    string        `json:"dir,omitempty"`
	Checks []doctorCheck `json:"checks"`
}

type fileMeta struct {
	Exists bool
	IsDir  bool
	IsReg  bool
	IsChar bool
	IsSock bool
	IsLink bool
	Mode   os.FileMode
	UID    uint32
	GID    uint32
	Nlink  uint64
	Size   int64
}

type doctorEnv struct {
	lstat                func(string) (fileMeta, error)
	statfsFlags          func(string) (int64, error)
	statfsType           func(string) (int64, error)
	readFile             func(string) ([]byte, error)
	readVaultKey         func(string) ([]byte, error)
	getenv               func(string) string
	accessRW             func(string) error
	readKVMACL           func() ([]byte, error)
	lookTool             func(string) (string, error)
	probeReflink         func(string) error
	sha256File           func(string) (string, error)
	geteuid              func() int
	executable           func() (string, error)
	checkDeploy          func(deploymentcheck.Options) deploymentcheck.Result
	inspectForwardPolicy func() (string, bool)
	readPostgresConfig   func(path, policy string) error
	sysctlConfPath       string
}

func defaultDoctorEnv() doctorEnv {
	return doctorEnv{
		lstat:       osLstatMeta,
		statfsFlags: osStatfsFlags,
		statfsType: func(path string) (int64, error) {
			var st unix.Statfs_t
			err := unix.Statfs(path, &st)
			return int64(st.Type), err
		},
		readFile:     os.ReadFile,
		readVaultKey: store.ReadPrivateSecretsKeyBytes,
		getenv:       os.Getenv,
		accessRW:     func(p string) error { return unix.Access(p, unix.R_OK|unix.W_OK) },
		readKVMACL:   readKVMAccessACL,
		lookTool:     locateSystemTool,
		probeReflink: osProbeReflink,
		sha256File: func(p string) (string, error) {
			sum, _, exists, err := fileSHA256(p)
			if err != nil {
				return "", err
			}
			if !exists {
				return "", os.ErrNotExist
			}
			return sum, nil
		},
		geteuid:              os.Geteuid,
		executable:           os.Executable,
		checkDeploy:          deploymentcheck.Check,
		inspectForwardPolicy: osInspectForwardPolicy,
		sysctlConfPath:       hostSysctlConfPath,
		readPostgresConfig: func(path, policy string) error {
			_, err := store.ReadPostgresConfigWithPolicy(path, policy)
			return err
		},
	}
}

func osInspectForwardPolicy() (string, bool) {
	runQuick := func(bin string, args ...string) (string, bool) {
		p, err := locateSystemTool(bin)
		if err != nil {
			return "", false
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, p, args...).Output()
		if err != nil {
			return "", false
		}
		return string(out), true
	}
	sawAccept := false
	if out, ok := runQuick("iptables", "-S", "FORWARD"); ok {
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) >= 3 && f[0] == "-P" && f[1] == "FORWARD" {
				if strings.EqualFold(f[2], "DROP") {
					return "DROP", true
				}
				if strings.EqualFold(f[2], "ACCEPT") {
					sawAccept = true
				}
			}
		}
	}
	for _, args := range [][]string{
		{"list", "chain", "ip", "filter", "FORWARD"},
		{"list", "chain", "inet", "filter", "forward"},
	} {
		if out, ok := runQuick("nft", args...); ok {
			lower := strings.ToLower(out)
			if strings.Contains(lower, "policy drop") {
				return "DROP", true
			}
			if strings.Contains(lower, "policy accept") {
				sawAccept = true
			}
		}
	}
	if sawAccept {
		return "ACCEPT", true
	}
	return "", false
}

func osLstatMeta(path string) (fileMeta, error) {
	st, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fileMeta{}, nil
		}
		return fileMeta{}, err
	}
	var uid, gid uint32
	var nlink uint64
	if raw, ok := st.Sys().(*syscall.Stat_t); ok {
		uid, gid = raw.Uid, raw.Gid
		nlink = uint64(raw.Nlink)
	}
	mode := st.Mode()
	return fileMeta{
		Exists: true,
		IsDir:  mode.IsDir(),
		IsReg:  mode.IsRegular(),
		IsChar: mode&os.ModeCharDevice != 0,
		IsSock: mode&os.ModeSocket != 0,
		IsLink: mode&os.ModeSymlink != 0,
		Mode:   mode.Perm(),
		UID:    uid,
		GID:    gid,
		Nlink:  nlink,
		Size:   st.Size(),
	}, nil
}

func osStatfsFlags(path string) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(st.Flags), nil
}

func locateSystemTool(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		cand := filepath.Join(dir, name)
		if isRegularExecutable(cand) {
			return cand, nil
		}
	}
	return "", fmt.Errorf("%s not found", name)
}

var errReflinkUnsupported = errors.New("filesystem lacks CoW reflink")

func isReflinkUnsupportedErrno(err error) bool {
	return errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.ENOTTY) ||
		errors.Is(err, syscall.EXDEV) ||
		errors.Is(err, syscall.ENOSYS)
}

func osProbeReflink(dir string) error {
	base := dir
	for base != "/" && base != "." {
		if st, err := os.Stat(base); err == nil && st.IsDir() {
			break
		}
		base = filepath.Dir(base)
	}
	probeDir, err := os.MkdirTemp(base, ".cellglen-reflink-probe-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(probeDir)
	srcPath := filepath.Join(probeDir, "src")
	dstPath := filepath.Join(probeDir, "dst")
	payload := []byte("cellglen-reflink-probe\n")
	src, err := os.OpenFile(srcPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := src.Write(payload); err != nil {
		_ = src.Close()
		return err
	}
	dst, err := os.OpenFile(dstPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		_ = src.Close()
		return err
	}
	cloneErr := unix.IoctlFileClone(int(dst.Fd()), int(src.Fd()))
	_ = dst.Close()
	_ = src.Close()
	if cloneErr == nil {
		return nil
	}
	if !isReflinkUnsupportedErrno(cloneErr) {
		return cloneErr
	}
	// Verify sparse copy fallback succeeds so unwritable/broken filesystems still fail hard.
	fallbackPath := filepath.Join(probeDir, "fallback")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "cp", "--reflink=auto", "--sparse=always", "--", srcPath, fallbackPath).Run(); err != nil {
		return fmt.Errorf("sparse copy fallback failed: %w", err)
	}
	got, err := os.ReadFile(fallbackPath)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, payload) {
		return errors.New("sparse copy fallback verification mismatch")
	}
	return fmt.Errorf("%w: %v", errReflinkUnsupported, cloneErr)
}

func parseDoctorArgs(args []string) (doctorOptions, helpKind, error) {
	var o doctorOptions
	if hk := checkSubHelp(args); hk != helpNone {
		return o, hk, nil
	}
	f := flags("doctor")
	f.StringVar(&o.dir, "dir", "", "")
	f.StringVar(&o.helper, "helper", "", "")
	f.StringVar(&o.helperConfig, "helper-config", firecracker.JailConfigPath, "")
	f.StringVar(&o.firecracker, "firecracker", "", "")
	f.StringVar(&o.kernel, "kernel", "", "")
	f.StringVar(&o.envd, "envd", "", "")
	if err := f.Parse(args); err != nil {
		return o, helpNone, flagParseHint(err)
	}
	if f.NArg() != 0 {
		return o, helpNone, hintErr("unexpected positional argument")
	}
	for _, p := range []string{o.dir, o.helper, o.helperConfig, o.firecracker, o.kernel, o.envd} {
		if p != "" && !isCanonicalAbs(p) {
			return o, helpNone, hintErr("path flags must be absolute canonical paths")
		}
	}
	return o, helpNone, nil
}

func runDoctor(_ context.Context, args []string, mode string, out, diag io.Writer) int {
	opts, hk, err := parseDoctorArgs(args)
	if hk == helpAdv {
		return writeHelp(out, doctorHelp)
	}
	if hk == helpPrimary {
		return writeHelp(out, doctorPrimaryHelp)
	}
	emitDoc := func(data any, code, hint string, exit int) int {
		r := envelope{SchemaVersion: 1, Command: "doctor", Status: "succeeded", Data: data}
		if code != "" {
			r.Status = "failed"
			r.Error = &safeError{Code: code}
		}
		var e error
		switch mode {
		case "json":
			e = json.NewEncoder(out).Encode(r)
		case "table":
			if res, ok := data.(doctorResult); ok {
				e = writeDoctorTable(out, res)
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
		return emitDoc(nil, "unsupported_output", "", 2)
	}
	if err != nil {
		return emitDoc(nil, "invalid_arguments", errorHint(err), 2)
	}
	res := executeDoctor(opts, defaultDoctorEnv())
	if !res.OK {
		return emitDoc(res, "host_not_ready", "", 1)
	}
	return emitDoc(res, "", "", 0)
}

func writeDoctorTable(out io.Writer, res doctorResult) error {
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	for _, c := range res.Checks {
		tag := "[PASS]"
		switch c.Status {
		case "warn":
			tag = "[WARN]"
		case "fail":
			tag = "[FAIL]"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", tag, c.Name, c.Detail)
		if c.Fix != "" && c.Status != "pass" {
			fmt.Fprintf(tw, "\t\tfix: %s\n", c.Fix)
		}
	}
	_ = tw.Flush()
	fmt.Fprintf(&b, "\nDoctor summary: %d passed, %d warnings, %d failed\n", res.Passed, res.Warned, res.Failed)
	_, err := io.WriteString(out, b.String())
	return err
}

func parseFiniteCPUMax(raw string) (uint64, uint64, bool) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) != 2 || fields[0] == "max" {
		return 0, 0, false
	}
	quota, err1 := strconv.ParseUint(fields[0], 10, 64)
	period, err2 := strconv.ParseUint(fields[1], 10, 64)
	if err1 != nil || err2 != nil || quota < 1000 || period < 1000 || period > 1000000 {
		return 0, 0, false
	}
	return quota, period, true
}

func detectDoctorRole(dir string, env doctorEnv) (string, string, string, []string) {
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
	var roles []string
	var role, cfgPath, unitName string
	for _, c := range candidates {
		p := filepath.Join(dir, "config", c.cfgFile)
		exists := false
		if m, err := env.lstat(p); err == nil && m.Exists && !m.IsDir {
			exists = true
		} else if _, err := env.readFile(p); err == nil {
			exists = true
		}
		if exists {
			roles = append(roles, c.role)
			role = c.role
			cfgPath = p
			unitName = c.unitName
		}
	}
	if len(roles) == 1 {
		return role, cfgPath, unitName, roles
	}
	if len(roles) > 1 {
		return "", "", "", roles
	}
	return "local", filepath.Join(dir, "config", "sandboxd.json"), "cellglen-local.service", nil
}

func summarizeDoctor(dir, role string, checks []doctorCheck) doctorResult {
	res := doctorResult{OK: true, Role: role, Dir: dir, Checks: checks}
	for _, c := range checks {
		switch c.Status {
		case "pass":
			res.Passed++
		case "warn":
			res.Warned++
		case "fail":
			res.Failed++
			if c.Required {
				res.OK = false
			}
		}
	}
	return res
}

const doctorForwardPolicyFix = "Keep FORWARD policy DROP; allow cgv+ egress and established/related return traffic before the dropping rules " +
	"(for Docker's iptables backend, use DOCKER-USER if hooked before those rules). " +
	"For example, without Docker: sudo iptables -I FORWARD -i cgv+ -j ACCEPT && sudo iptables -I FORWARD -o cgv+ -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT. " +
	"For native nftables, match iifname \"cgv*\" for egress and oifname \"cgv*\" with ct state established,related for return traffic in the active forward chains. " +
	"Persist through the host firewall configuration and recheck after Docker/firewall restarts."

func checkDoctorForwardPolicy(env doctorEnv) doctorCheck {
	if env.inspectForwardPolicy != nil {
		if policy, ok := env.inspectForwardPolicy(); ok {
			if strings.EqualFold(policy, "DROP") {
				return doctorCheck{
					Name:     "host_forward_policy",
					Status:   "warn",
					Required: false,
					Detail:   "host FORWARD chain policy is DROP (common when Docker is installed); permitted N1 sandbox egress may be dropped (see Issue #158)",
					Fix:      doctorForwardPolicyFix,
				}
			}
			return doctorCheck{
				Name:     "host_forward_policy",
				Status:   "pass",
				Required: false,
				Detail:   "host FORWARD chain policy is " + strings.ToUpper(policy),
			}
		}
	}
	if m, err := env.lstat("/sys/class/net/docker0"); err == nil && m.Exists {
		return doctorCheck{
			Name:     "host_forward_policy",
			Status:   "warn",
			Required: false,
			Detail:   "docker0 bridge detected and host FORWARD policy unreadable without root; Docker commonly sets FORWARD policy to DROP, which can drop permitted N1 sandbox egress (see Issue #158)",
			Fix:      "Verify with sudo iptables -S FORWARD or sudo nft list ruleset. If policy is DROP: " + doctorForwardPolicyFix,
		}
	}
	return doctorCheck{
		Name:     "host_forward_policy",
		Status:   "pass",
		Required: false,
		Detail:   "host FORWARD policy not observable without root (no docker0 bridge detected)",
	}
}

func checkDoctorIPForward(env doctorEnv) doctorCheck {
	raw, err := env.readFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return doctorCheck{
			Name:     "host_ip_forward",
			Status:   "warn",
			Required: false,
			Detail:   "unable to read /proc/sys/net/ipv4/ip_forward",
			Fix:      "Verify net.ipv4.ip_forward = 1 (sudo sysctl -w net.ipv4.ip_forward=1)",
		}
	}
	val := strings.TrimSpace(string(raw))
	if val != "1" {
		return doctorCheck{
			Name:     "host_ip_forward",
			Status:   "warn",
			Required: false,
			Detail:   fmt.Sprintf("net.ipv4.ip_forward=%s — guest outbound routing requires IPv4 forwarding", val),
			Fix:      "sudo sysctl -w net.ipv4.ip_forward=1",
		}
	}
	return doctorCheck{
		Name:     "host_ip_forward",
		Status:   "pass",
		Required: false,
		Detail:   "net.ipv4.ip_forward = 1",
	}
}

func parseReservedPortSet(raw string) func(int) bool {
	type portSpan struct{ lo, hi int }
	var spans []portSpan
	for part := range strings.SplitSeq(strings.TrimSpace(raw), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if a, b, ok := strings.Cut(part, "-"); ok {
			lo, err1 := strconv.Atoi(strings.TrimSpace(a))
			hi, err2 := strconv.Atoi(strings.TrimSpace(b))
			if err1 == nil && err2 == nil && lo > 0 && hi >= lo {
				spans = append(spans, portSpan{lo: lo, hi: hi})
			}
			continue
		}
		if p, err := strconv.Atoi(part); err == nil && p > 0 {
			spans = append(spans, portSpan{lo: p, hi: p})
		}
	}
	return func(port int) bool {
		for _, s := range spans {
			if port >= s.lo && port <= s.hi {
				return true
			}
		}
		return false
	}
}

func checkDoctorPortRange(portMin, portMax int, env doctorEnv) doctorCheck {
	raw, err := env.readFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return doctorCheck{
			Name:     "port_range_overlap",
			Status:   "warn",
			Required: false,
			Detail:   "unable to read /proc/sys/net/ipv4/ip_local_port_range",
			Fix:      fmt.Sprintf("Verify forwarding port range %d..%d does not overlap net.ipv4.ip_local_port_range", portMin, portMax),
		}
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 2 {
		return doctorCheck{
			Name:     "port_range_overlap",
			Status:   "warn",
			Required: false,
			Detail:   fmt.Sprintf("unexpected ip_local_port_range value %q", strings.TrimSpace(string(raw))),
		}
	}
	low, err1 := strconv.Atoi(fields[0])
	high, err2 := strconv.Atoi(fields[1])
	if err1 != nil || err2 != nil || low <= 0 || high < low {
		return doctorCheck{
			Name:     "port_range_overlap",
			Status:   "warn",
			Required: false,
			Detail:   fmt.Sprintf("unparseable ip_local_port_range value %q", strings.TrimSpace(string(raw))),
		}
	}
	if portMin <= high && portMax >= low {
		return doctorCheck{
			Name:     "port_range_overlap",
			Status:   "warn",
			Required: false,
			Detail:   fmt.Sprintf("forwarding port range %d..%d overlaps host ephemeral ports %d..%d (may cause EADDRINUSE under load)", portMin, portMax, low, high),
			Fix:      fmt.Sprintf("Configure portMin/portMax outside %d..%d (e.g. 6000..6999) or adjust net.ipv4.ip_local_port_range", low, high),
		}
	}
	var reservedRaw string
	if b, rerr := env.readFile("/proc/sys/net/ipv4/ip_local_reserved_ports"); rerr == nil {
		reservedRaw = strings.TrimSpace(string(b))
	}
	isReserved := parseReservedPortSet(reservedRaw)
	var unreserved []string
	for _, slotPort := range []int{int(firecracker.DomainDNSListenerPort), int(firecracker.CredentialBrokerPort)} {
		if slotPort >= low && slotPort <= high && !isReserved(slotPort) {
			unreserved = append(unreserved, strconv.Itoa(slotPort))
		}
	}
	if len(unreserved) > 0 {
		suggested := strings.Join(unreserved, ",")
		if reservedRaw != "" {
			suggested = reservedRaw + "," + suggested
		}
		return doctorCheck{
			Name:     "port_range_overlap",
			Status:   "warn",
			Required: false,
			Detail:   fmt.Sprintf("host ephemeral ports %d..%d include unreserved slot DNS/broker listener ports (%s); outbound host sockets on slot veths may transiently collide", low, high, strings.Join(unreserved, ", ")),
			Fix:      "sudo sysctl -w net.ipv4.ip_local_reserved_ports=" + suggested,
		}
	}
	return doctorCheck{
		Name:     "port_range_overlap",
		Status:   "pass",
		Required: false,
		Detail:   fmt.Sprintf("forwarding port range %d..%d and slot DNS/broker ports are clear of host ephemeral ports %d..%d", portMin, portMax, low, high),
	}
}

func hasHypervisorFlag(cpuinfo []byte) bool {
	for line := range bytes.Lines(cpuinfo) {
		key, flags, ok := bytes.Cut(line, []byte(":"))
		if !ok || string(bytes.TrimSpace(key)) != "flags" {
			continue
		}
		for flag := range bytes.FieldsSeq(flags) {
			if string(flag) == "hypervisor" {
				return true
			}
		}
	}
	return false
}

func checkDoctorNestedKVMDensity(maxInstances int, env doctorEnv) doctorCheck {
	const limit = 900
	check := doctorCheck{Name: "nested_kvm_density", Status: "pass", Required: false}
	if maxInstances <= limit {
		check.Detail = fmt.Sprintf("maxInstances=%d is within the nested KVM recommendation", maxInstances)
		return check
	}
	cpuinfo, err := env.readFile("/proc/cpuinfo")
	switch {
	case err != nil:
		check.Status = "warn"
		check.Detail = "unable to read /proc/cpuinfo to assess nested KVM density"
	case hasHypervisorFlag(cpuinfo):
		check.Status = "warn"
		check.Detail = fmt.Sprintf("maxInstances=%d on nested KVM: cloud L0 hypervisors can experience shadow-EPT/VMCS thrashing around 1,000 L2 microVMs per host", maxInstances)
		check.Fix = fmt.Sprintf("Set maxInstances <= %d on nested KVM or use bare-metal KVM for higher per-host density", limit)
	default:
		check.Detail = "no hypervisor CPU flag detected"
	}
	return check
}

func checkDoctorNeighborTable(maxInstances int, env doctorEnv) doctorCheck {
	const sysctlPath = "/proc/sys/net/ipv4/neigh/default/gc_thresh3"
	raw, err := env.readFile(sysctlPath)
	if err != nil {
		return doctorCheck{
			Name:     "arp_neighbor_table",
			Status:   "warn",
			Required: false,
			Detail:   "unable to read " + sysctlPath,
			Fix:      "Ensure net.ipv4.neigh.default.gc_thresh3 exceeds 3x maxInstances + 128 on high-density nodes",
		}
	}
	thresh3, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || thresh3 <= 0 {
		return doctorCheck{
			Name:     "arp_neighbor_table",
			Status:   "warn",
			Required: false,
			Detail:   fmt.Sprintf("unparseable gc_thresh3 value %q", strings.TrimSpace(string(raw))),
		}
	}
	// Each microVM uses ~3 entries in Linux's global IPv4 ARP table (host veth,
	// netns veth, and guest tap); default gc_thresh3=1024 overflows around ~340 VMs.
	needed := maxInstances*3 + 128
	if thresh3 < needed {
		t1, t2, t3 := neighborSysctlFloors(maxInstances)
		return doctorCheck{
			Name:     "arp_neighbor_table",
			Status:   "warn",
			Required: false,
			Detail:   fmt.Sprintf("net.ipv4.neigh.default.gc_thresh3=%d may overflow at maxInstances=%d (~%d global ARP entries across host+netns+tap)", thresh3, maxInstances, maxInstances*3),
			Fix:      fmt.Sprintf("sudo sysctl -w net.ipv4.neigh.default.gc_thresh1=%d net.ipv4.neigh.default.gc_thresh2=%d net.ipv4.neigh.default.gc_thresh3=%d", t1, t2, t3),
		}
	}
	return doctorCheck{
		Name:     "arp_neighbor_table",
		Status:   "pass",
		Required: false,
		Detail:   fmt.Sprintf("net.ipv4.neigh.default.gc_thresh3=%d (sufficient for maxInstances=%d)", thresh3, maxInstances),
	}
}

func checkDoctorRoleBinary(name, binName, defaultPath string, env doctorEnv) doctorCheck {
	binPath := defaultPath
	m, err := env.lstat(binPath)
	if err != nil || !m.Exists {
		if found, lerr := env.lookTool(binName); lerr == nil && found != "" {
			binPath = found
			m, err = env.lstat(binPath)
		}
	}
	if err != nil || !m.Exists || !m.IsReg || m.IsLink {
		return doctorCheck{
			Name:     name,
			Status:   "warn",
			Required: false,
			Detail:   binPath + " not found",
			Fix:      "Install CellGlen binaries via scripts/install.sh",
		}
	}
	if m.Mode&0111 == 0 {
		return doctorCheck{
			Name:     name,
			Status:   "fail",
			Required: true,
			Detail:   binPath + " is not executable",
			Fix:      "sudo chmod 0755 " + binPath,
		}
	}
	return doctorCheck{
		Name:     name,
		Status:   "pass",
		Required: true,
		Detail:   binPath + " available",
	}
}

const doctorCertWarnWindow = 30 * 24 * time.Hour

func checkDoctorCertExpiry(paths []string, env doctorEnv, now time.Time) (status, detail string) {
	var earliest time.Time
	var warnDetail string
	for _, p := range paths {
		raw, err := env.readFile(p)
		if err != nil {
			return "fail", p + " unreadable"
		}
		found := false
		rest := raw
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return "fail", filepath.Base(p) + " contains invalid X.509 certificate"
			}
			found = true
			if now.After(cert.NotAfter) {
				return "fail", fmt.Sprintf("%s expired at %s", filepath.Base(p), cert.NotAfter.UTC().Format(time.RFC3339))
			}
			if now.Before(cert.NotBefore) {
				return "fail", fmt.Sprintf("%s is not valid until %s", filepath.Base(p), cert.NotBefore.UTC().Format(time.RFC3339))
			}
			if earliest.IsZero() || cert.NotAfter.Before(earliest) {
				earliest = cert.NotAfter
			}
			if rem := cert.NotAfter.Sub(now); rem < doctorCertWarnWindow {
				days := int(rem / (24 * time.Hour))
				msg := fmt.Sprintf("%s expires in %d day(s) (%s)", filepath.Base(p), days, cert.NotAfter.UTC().Format("2006-01-02"))
				if warnDetail == "" {
					warnDetail = msg
				}
			}
		}
		if !found {
			return "fail", filepath.Base(p) + " contains no X.509 certificate"
		}
	}
	if warnDetail != "" {
		return "warn", warnDetail
	}
	return "pass", fmt.Sprintf("valid until %s", earliest.UTC().Format("2006-01-02"))
}

func checkDoctorTLSFiles(name string, files nodeagent.TLSFiles, expectedCN string, env doctorEnv) doctorCheck {
	for _, p := range []string{files.CertFile, files.KeyFile, files.CAFile} {
		m, err := env.lstat(p)
		if err != nil || !m.Exists || !m.IsReg || m.IsLink {
			return doctorCheck{
				Name:     name,
				Status:   "fail",
				Required: true,
				Detail:   p + " missing or not a regular file",
				Fix:      "Regenerate deployment TLS files via cellglen cluster init/controller-bundle/node-bundle/gateway-bundle",
			}
		}
	}
	km, _ := env.lstat(files.KeyFile)
	if km.Mode&0077 != 0 {
		return doctorCheck{
			Name:     name,
			Status:   "fail",
			Required: true,
			Detail:   fmt.Sprintf("%s must be mode 0600 (got %04o)", files.KeyFile, km.Mode),
			Fix:      "chmod 0600 " + files.KeyFile,
		}
	}
	if expectedCN != "" {
		if _, err := nodeagent.ClientTLS(files, expectedCN); err != nil {
			return doctorCheck{
				Name:     name,
				Status:   "fail",
				Required: true,
				Detail:   "TLS client identity validation failed for " + expectedCN,
				Fix:      "Verify certificate CN, key permissions (0600), and CA chain",
			}
		}
	}
	status, detail := checkDoctorCertExpiry([]string{files.CertFile, files.CAFile}, env, time.Now())
	switch status {
	case "fail":
		return doctorCheck{
			Name:     name,
			Status:   "fail",
			Required: true,
			Detail:   "TLS certificate invalid/expired: " + detail,
			Fix:      "Renew via 'cellglen cluster renew-certs --dir <dir>' (primary/local) or 'cellglen cluster *-bundle' + 'cluster join --update' (workers/replicas/gateways)",
		}
	case "warn":
		return doctorCheck{
			Name:     name,
			Status:   "warn",
			Required: false,
			Detail:   "TLS certificate expiring soon: " + detail,
			Fix:      "Renew via 'cellglen cluster renew-certs --dir <dir>' (primary/local) or 'cellglen cluster *-bundle' + 'cluster join --update' (workers/replicas/gateways)",
		}
	default:
		return doctorCheck{
			Name:     name,
			Status:   "pass",
			Required: true,
			Detail:   "TLS cert, 0600 key, and CA valid (" + detail + ")",
		}
	}
}

func checkDoctorControllerDataDir(path string, env doctorEnv) doctorCheck {
	check := doctorCheck{Name: "controller_data_dir", Status: "fail", Required: true}
	check.Fix = "Set dataDir to a canonical absolute path for a caller-owned 0700 directory"
	if !isCanonicalAbs(path) {
		check.Detail = "controller dataDir must be a canonical absolute path"
		return check
	}
	m, err := env.lstat(path)
	if err != nil || (m.Exists && (!m.IsDir || m.IsLink || m.Mode != 0700 || m.UID != uint32(env.geteuid()))) {
		check.Detail = path + " must be a real 0700 directory owned by the current user"
		return check
	}
	check.Status, check.Fix = "pass", ""
	if m.Exists {
		check.Detail = path + " valid (private 0700)"
	} else {
		check.Detail = path + " not yet created"
	}
	return check
}

func checkDoctorSecretsVaultKey(dir, dataDir, configured string, env doctorEnv) doctorCheck {
	const keyEnv = "CELLGLEN_SECRETS_KEY_FILE"
	getenv := env.getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	override := strings.TrimSpace(getenv(keyEnv))
	path := override
	if path == "" {
		path = configured
	}
	explicit := path != ""
	if !explicit {
		path = filepath.Join(dataDir, "secrets.key")
	}
	check := doctorCheck{
		Name: "secrets_vault_key", Status: "fail", Required: true,
		Fix: "Restore the original vault key or keyring as an owned 0600 file. HA controllers must share it.",
	}
	label := path
	if override != "" {
		label = keyEnv
		check.Fix = "Set " + keyEnv + " to the original private key or keyring and configure the same variable in the controller's systemd service"
	} else if configured != "" {
		label = "secretsKeyFile"
	}
	if !isCanonicalAbs(path) || (!explicit && !isCanonicalAbs(dataDir)) {
		check.Detail = label + " must use a canonical absolute path"
		return check
	}
	m, err := env.lstat(path)
	switch {
	case err != nil:
		check.Detail = label + " cannot be inspected"
	case !m.Exists:
		check.Detail = label + " missing"
		if explicit {
			break
		}
		for _, marker := range []string{filepath.Join(dir, "bundle-manifest.json"), filepath.Join(dataDir, "postgres-state.json")} {
			m, err := env.lstat(marker)
			if err != nil || m.Exists {
				check.Detail += "; refusing to recommend startup with a new key on a joined or initialized controller"
				return check
			}
		}
		check.Status, check.Required = "warn", false
		check.Detail += "; startup can auto-generate it only for an empty vault when secretsKeyFile and " + keyEnv + " are unset"
		check.Fix = "HA replicas must share one vault key or keyring via cluster controller-bundle, secretsKeyFile, or " + keyEnv
	case !m.IsReg || m.IsLink || m.Nlink > 1 || m.Mode != 0600 || m.UID != uint32(env.geteuid()):
		check.Detail = label + " must be a single-link regular 0600 file owned by the current user"
	case m.Size > store.SecretsKeyFileLimit:
		check.Detail = label + " exceeds the vault key file size limit"
	default:
		readKey := env.readVaultKey
		// The default environment uses the runtime's bounded, no-follow reader.
		if readKey == nil {
			readKey = env.readFile
		}
		raw, err := readKey(path)
		defer clear(raw)
		if err != nil || server.ValidateSecretsKeyBytes(raw) != nil {
			check.Detail = label + " unreadable or not a valid 256-bit AES key or keyring"
			break
		}
		check.Status, check.Fix = "pass", ""
		check.Detail = label + " valid (private 0600, 256-bit AES key or keyring)"
		if override != "" {
			check.Detail += "; ensure the controller's systemd service has the same " + keyEnv
		}
	}
	return check
}

func executeControllerDoctor(dir, cfgPath, unitName string, env doctorEnv) doctorResult {
	var checks []doctorCheck
	add := func(c doctorCheck) { checks = append(checks, c) }

	raw, err := env.readFile(cfgPath)
	if err != nil {
		add(doctorCheck{
			Name:     "controller_config",
			Status:   "fail",
			Required: true,
			Detail:   cfgPath + " unreadable",
			Fix:      "Run cellglen cluster init --dir " + dir + " ...",
		})
		return summarizeDoctor(dir, "controller", checks)
	}
	var cfg server.Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		add(doctorCheck{
			Name:     "controller_config",
			Status:   "fail",
			Required: true,
			Detail:   cfgPath + " failed strict JSON decode",
			Fix:      "Inspect controller.json schema",
		})
		return summarizeDoctor(dir, "controller", checks)
	}
	cfg, err = server.NormalizeConfigFields(cfg)
	if err != nil {
		add(doctorCheck{
			Name:     "controller_config",
			Status:   "fail",
			Required: true,
			Detail:   cfgPath + " failed field validation: " + err.Error(),
			Fix:      "Correct controller.json fields",
		})
		return summarizeDoctor(dir, "controller", checks)
	}
	add(doctorCheck{
		Name:     "controller_config",
		Status:   "pass",
		Required: true,
		Detail:   fmt.Sprintf("%s valid (cluster=%s, listen=%s)", cfgPath, cfg.ClusterID, cfg.Listen),
	})

	add(checkDoctorControllerDataDir(cfg.DataDir, env))
	add(checkDoctorSecretsVaultKey(dir, cfg.DataDir, cfg.SecretsKeyFile, env))

	if cfg.TLS == nil {
		add(doctorCheck{Name: "tls_material", Status: "fail", Required: true, Detail: "controller.json missing tls section", Fix: "Configure TLS in controller.json"})
	} else {
		if err := cfg.BindControllerTLS(); err != nil {
			add(doctorCheck{Name: "tls_material", Status: "fail", Required: true, Detail: "TLS identity does not match controller roles", Fix: "Check controller CN or SPIFFE URI SAN, key permissions and CA trust"})
		} else {
			add(checkDoctorTLSFiles("tls_material", *cfg.TLS, cfg.ControllerIdentity, env))
		}
	}

	if cfg.PostgresDSNFile == "" && cfg.NodeRegistry != nil && cfg.NodeRegistry.Enabled && len(cfg.Nodes) == 0 {
		add(doctorCheck{Name: "node_registry", Status: "warn", Detail: "in-memory registry is not shared across controllers or persisted across restarts", Fix: "Configure PostgreSQL for a durable multi-controller registry"})
	} else if cfg.PostgresDSNFile == "" {
		add(doctorCheck{Name: "postgres_dsn_file", Status: "fail", Required: true, Detail: "controller.json missing postgresDsnFile", Fix: "Set postgresDsnFile in controller.json"})
	} else {
		pgPolicy, _ := store.NormalizeTLSPolicy(cfg.PostgresTLSPolicy)
		readPG := env.readPostgresConfig
		if readPG == nil {
			readPG = func(path, policy string) error {
				_, err := store.ReadPostgresConfigWithPolicy(path, policy)
				return err
			}
		}
		if err := readPG(cfg.PostgresDSNFile, pgPolicy); err != nil {
			add(doctorCheck{
				Name:     "postgres_dsn_file",
				Status:   "fail",
				Required: true,
				Detail:   cfg.PostgresDSNFile + ": " + err.Error(),
				Fix:      "Store a valid PostgreSQL URI matching postgresTlsPolicy=" + pgPolicy + " (strict: sslmode=verify-full remotely, or sslmode=disable strictly on loopback) in a caller-owned 0600 file inside a 0700 directory at " + cfg.PostgresDSNFile,
			})
		} else {
			detail := cfg.PostgresDSNFile + " valid (private 0600, URI/TLS verified)"
			if pgPolicy == store.PostgresTLSVerifyCA {
				detail = cfg.PostgresDSNFile + " valid (private 0600, policy=verify-ca: verifies CA without hostname check)"
			} else if pgPolicy == store.PostgresTLSInsecure {
				detail = cfg.PostgresDSNFile + " valid under opt-in policy=insecure (private 0600)"
			}
			add(doctorCheck{Name: "postgres_dsn_file", Status: "pass", Required: true, Detail: detail})
		}
		if pgPolicy == store.PostgresTLSInsecure {
			add(doctorCheck{
				Name:     "postgres_tls_policy",
				Status:   "warn",
				Required: false,
				Detail:   "postgresTlsPolicy is set to insecure (weakened PostgreSQL TLS verification; suitable only for temporary LAN testing/benchmarks, never production)",
				Fix:      "Configure PostgreSQL TLS certificates and set postgresTlsPolicy to strict (default) or verify-ca in controller.json",
			})
		}
	}

	if len(cfg.Nodes) == 0 {
		add(doctorCheck{
			Name:     "cluster_nodes",
			Status:   "warn",
			Required: false,
			Detail:   "no worker nodes registered yet in controller.json",
			Fix:      "Run: cellglen cluster node-bundle --cluster-dir " + dir + " --node-id worker-1 --advertise <IP>:9443 --out /tmp/worker-1.tar.gz",
		})
	} else {
		add(doctorCheck{
			Name:     "cluster_nodes",
			Status:   "pass",
			Required: true,
			Detail:   fmt.Sprintf("%d worker node(s) registered in controller.json", len(cfg.Nodes)),
		})
	}

	add(checkDoctorRoleBinary("controller_binary", "cellglen", "/usr/local/bin/cellglen", env))
	unitPath := filepath.Join(dir, "config", unitName)
	if m, err := env.lstat(unitPath); err != nil || !m.Exists || !m.IsReg || m.IsLink {
		add(doctorCheck{Name: "systemd_unit", Status: "warn", Required: false, Detail: unitPath + " not found", Fix: "Run cellglen cluster init"})
	} else {
		add(doctorCheck{Name: "systemd_unit", Status: "pass", Required: false, Detail: unitPath + " present"})
	}

	return summarizeDoctor(dir, "controller", checks)
}

func executeGatewayDoctor(dir, cfgPath, unitName string, env doctorEnv) doctorResult {
	var checks []doctorCheck
	add := func(c doctorCheck) { checks = append(checks, c) }

	raw, err := env.readFile(cfgPath)
	if err != nil {
		add(doctorCheck{
			Name:     "gateway_config",
			Status:   "fail",
			Required: true,
			Detail:   cfgPath + " unreadable",
			Fix:      "Run cellglen cluster join --bundle <gateway-bundle.tar.gz> --dir " + dir,
		})
		return summarizeDoctor(dir, "data-gateway", checks)
	}
	var cfg datagateway.Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		add(doctorCheck{Name: "gateway_config", Status: "fail", Required: true, Detail: cfgPath + " failed strict JSON decode", Fix: "Inspect data-gateway.json"})
		return summarizeDoctor(dir, "data-gateway", checks)
	}
	cfg, err = datagateway.NormalizeConfigFields(cfg)
	if err != nil {
		add(doctorCheck{Name: "gateway_config", Status: "fail", Required: true, Detail: cfgPath + " failed field validation: " + err.Error(), Fix: "Inspect data-gateway.json"})
		return summarizeDoctor(dir, "data-gateway", checks)
	}
	add(doctorCheck{
		Name:     "gateway_config",
		Status:   "pass",
		Required: true,
		Detail:   fmt.Sprintf("%s valid (cluster=%s, listen=%s, nodes=%d)", cfgPath, cfg.ClusterID, cfg.Listen, len(cfg.Nodes)),
	})

	// Verify both internal mTLS and public TLS material.
	tlsChk := checkDoctorTLSFiles("tls_material", cfg.TLS, cfg.GatewayIdentity, env)
	if tlsChk.Status != "fail" {
		for _, p := range []string{cfg.PublicTLS.CertFile, cfg.PublicTLS.KeyFile} {
			m, err := env.lstat(p)
			if err != nil || !m.Exists || !m.IsReg || m.IsLink {
				tlsChk = doctorCheck{Name: "tls_material", Status: "fail", Required: true, Detail: p + " missing or not a regular file", Fix: "Re-extract gateway bundle"}
				break
			}
		}
		if tlsChk.Status != "fail" {
			if km, _ := env.lstat(cfg.PublicTLS.KeyFile); km.Mode&0077 != 0 {
				tlsChk = doctorCheck{Name: "tls_material", Status: "fail", Required: true, Detail: fmt.Sprintf("%s must be mode 0600 (got %04o)", cfg.PublicTLS.KeyFile, km.Mode), Fix: "chmod 0600 " + cfg.PublicTLS.KeyFile}
			} else if _, err := tls.LoadX509KeyPair(cfg.PublicTLS.CertFile, cfg.PublicTLS.KeyFile); err != nil {
				tlsChk = doctorCheck{Name: "tls_material", Status: "fail", Required: true, Detail: "gateway publicTls cert/key pair invalid", Fix: "Regenerate gateway bundle"}
			} else if pubSt, pubDetail := checkDoctorCertExpiry([]string{cfg.PublicTLS.CertFile}, env, time.Now()); pubSt == "fail" {
				tlsChk = doctorCheck{Name: "tls_material", Status: "fail", Required: true, Detail: "gateway publicTls expired/invalid: " + pubDetail, Fix: "Renew via 'cellglen cluster gateway-bundle' and apply with 'cellglen cluster join --update'"}
			} else if pubSt == "warn" && tlsChk.Status == "pass" {
				tlsChk = doctorCheck{Name: "tls_material", Status: "warn", Required: false, Detail: "gateway publicTls expiring soon: " + pubDetail, Fix: "Renew via 'cellglen cluster gateway-bundle' and apply with 'cellglen cluster join --update'"}
			}
		}
	}
	add(tlsChk)

	if cfg.DirectoryMode == "postgres" {
		readPG := env.readPostgresConfig
		if readPG == nil {
			readPG = func(path, policy string) error {
				_, err := store.ReadPostgresConfigWithPolicy(path, policy)
				return err
			}
		}
		check := doctorCheck{Name: "postgres_dsn_file", Status: "pass", Required: true, Detail: "node registry DSN file valid (URI/TLS policy checked offline)"}
		if err := readPG(cfg.PostgresDSNFile, cfg.PostgresTLSPolicy); err != nil {
			check.Status, check.Detail = "fail", err.Error()
			check.Fix = "Store a valid PostgreSQL URI matching postgresTlsPolicy=" + cfg.PostgresTLSPolicy + " in the private postgresDsnFile"
		}
		add(check)
		if cfg.PostgresTLSPolicy == store.PostgresTLSInsecure {
			add(doctorCheck{
				Name:   "postgres_tls_policy",
				Status: "warn",
				Detail: "postgresTlsPolicy is set to insecure (for temporary LAN testing only)",
				Fix:    "Use strict (default) or verify-ca with PostgreSQL TLS certificates",
			})
		}
	}
	var pending []string
	for _, n := range cfg.Nodes {
		if strings.HasPrefix(n.Incarnation, "pending-") {
			pending = append(pending, n.ID)
		}
	}
	if len(pending) > 0 {
		add(doctorCheck{
			Name:     "gateway_nodes",
			Status:   "warn",
			Required: false,
			Detail:   fmt.Sprintf("node(s) [%s] still have pending incarnations (fail-closed until pinned)", strings.Join(pending, ", ")),
			Fix:      "After worker nodes are registered, get incarnations via 'cellglen node list' and regenerate gateway-bundle with --node-incarnation <id>=<incarnation>",
		})
	} else {
		detail := fmt.Sprintf("%d pinned node incarnation(s) configured", len(cfg.Nodes))
		if cfg.DirectoryMode == "controller" {
			detail = "signed controller directory configured; live membership is not checked offline"
		} else if cfg.DirectoryMode == "postgres" {
			detail += "; dynamic registry entries are not checked offline"
		}
		add(doctorCheck{Name: "gateway_nodes", Status: "pass", Required: true, Detail: detail})
	}

	add(checkDoctorRoleBinary("gateway_binary", "cellglen", "/usr/local/bin/cellglen", env))
	unitPath := filepath.Join(dir, "config", unitName)
	if m, err := env.lstat(unitPath); err != nil || !m.Exists || !m.IsReg || m.IsLink {
		add(doctorCheck{Name: "systemd_unit", Status: "warn", Required: false, Detail: unitPath + " not found", Fix: "Re-extract gateway bundle"})
	} else {
		add(doctorCheck{Name: "systemd_unit", Status: "pass", Required: false, Detail: unitPath + " present"})
	}

	return summarizeDoctor(dir, "data-gateway", checks)
}

func executeDoctor(opts doctorOptions, env doctorEnv) doctorResult {
	role := ""
	var roleCfgPath string
	if opts.dir != "" {
		var unitName string
		var matchedRoles []string
		role, roleCfgPath, unitName, matchedRoles = detectDoctorRole(opts.dir, env)
		if len(matchedRoles) > 1 {
			return summarizeDoctor(opts.dir, "", []doctorCheck{{
				Name:     "deployment_role",
				Status:   "fail",
				Required: true,
				Detail:   fmt.Sprintf("ambiguous deployment directory %s contains multiple role configs (%s)", opts.dir, strings.Join(matchedRoles, ", ")),
				Fix:      "Keep exactly one role config (sandboxd.json, node-agent.json, controller.json, or data-gateway.json) per deployment directory",
			}})
		}
		if role == "controller" {
			return executeControllerDoctor(opts.dir, roleCfgPath, unitName, env)
		}
		if role == "data-gateway" {
			return executeGatewayDoctor(opts.dir, roleCfgPath, unitName, env)
		}
	}

	pinned, _ := decodePinnedArtifacts(embeddedArtifactsJSON)

	helperPath := "/usr/local/bin/vmm-helper"
	stateDir := "/var/lib/cellglen-vmm"
	cgroupRoot := "/sys/fs/cgroup/cellglen-workload"
	expectedNodeUID := uint32(env.geteuid())
	fcPath := "/opt/cellglen/firecracker"
	kernelPath := "/opt/cellglen/vmlinux"
	reflinkTarget := os.TempDir()
	if reflinkTarget == "" {
		reflinkTarget = "/tmp"
	}

	// Read candidate deployment config from --dir if present (best-effort to select exact target paths).
	var initSandboxd server.Config
	var hasInitSandboxd bool
	var initNode nodeagent.Config
	var hasInitNode bool
	var jailUIDBase, jailSlots int
	if opts.dir != "" {
		reflinkTarget = filepath.Join(opts.dir, "home")
		if role == "node-agent" {
			if raw, err := env.readFile(roleCfgPath); err == nil {
				if json.Unmarshal(raw, &initNode) == nil {
					hasInitNode = true
					if isCanonicalAbs(initNode.Worker.Helper) {
						helperPath = initNode.Worker.Helper
					}
					if isCanonicalAbs(initNode.Worker.Firecracker) {
						fcPath = initNode.Worker.Firecracker
					}
					if isCanonicalAbs(initNode.Worker.Kernel) {
						kernelPath = initNode.Worker.Kernel
					}
					if isCanonicalAbs(initNode.Worker.Home) {
						reflinkTarget = initNode.Worker.Home
					}
					if initNode.NodeResources.RuntimeCPU != nil && isCanonicalAbs(initNode.NodeResources.RuntimeCPU.Root) {
						cgroupRoot = initNode.NodeResources.RuntimeCPU.Root
					}
				}
			}
		} else {
			if raw, err := env.readFile(filepath.Join(opts.dir, "config", "sandboxd.json")); err == nil {
				if json.Unmarshal(raw, &initSandboxd) == nil {
					hasInitSandboxd = true
					if isCanonicalAbs(initSandboxd.Worker.Helper) {
						helperPath = initSandboxd.Worker.Helper
					}
					if isCanonicalAbs(initSandboxd.Worker.Firecracker) {
						fcPath = initSandboxd.Worker.Firecracker
					}
					if isCanonicalAbs(initSandboxd.Worker.Kernel) {
						kernelPath = initSandboxd.Worker.Kernel
					}
					if isCanonicalAbs(initSandboxd.Worker.Home) {
						reflinkTarget = initSandboxd.Worker.Home
					}
					if initSandboxd.NodeResources.RuntimeCPU != nil && isCanonicalAbs(initSandboxd.NodeResources.RuntimeCPU.Root) {
						cgroupRoot = initSandboxd.NodeResources.RuntimeCPU.Root
					}
				}
			}
		}
		if raw, err := env.readFile(filepath.Join(opts.dir, "config", "vmm-helper.json")); err == nil {
			if jc, err := firecracker.DecodeJailConfig(raw); err == nil {
				stateDir = jc.StateDir
				jailUIDBase, jailSlots = jc.UIDBase, jc.Slots
				cgroupRoot = jc.CgroupRoot
				expectedNodeUID = uint32(jc.NodeUID)
				fcPath = jc.Firecracker
				kernelPath = jc.Kernel
				reflinkTarget = jc.Home
			}
		}
	}

	hostSetupFix := "sudo cellglen host setup --dir <INIT_DIR>"
	if opts.dir != "" {
		hostSetupFix = "sudo cellglen host setup --dir " + opts.dir
	}

	// Inspect installed /etc/cellglen/vmm-helper.json first so its fields guide stateDir/cgroup/home checks.
	helperCfgPath := opts.helperConfig
	var helperCfgCheck doctorCheck
	var jail *firecracker.JailConfig
	if m, err := env.lstat(helperCfgPath); err != nil || !m.Exists || !m.IsReg || m.IsLink {
		helperCfgCheck = doctorCheck{
			Name:     "vmm_helper_config",
			Status:   "fail",
			Required: true,
			Detail:   helperCfgPath + " missing or not a regular file",
			Fix:      hostSetupFix,
		}
	} else if m.UID != 0 || m.Mode&0022 != 0 {
		helperCfgCheck = doctorCheck{
			Name:     "vmm_helper_config",
			Status:   "fail",
			Required: true,
			Detail:   fmt.Sprintf("%s must be root-owned and not group/world writable (uid=%d mode=%04o)", helperCfgPath, m.UID, m.Mode),
			Fix:      hostSetupFix,
		}
	} else if raw, err := env.readFile(helperCfgPath); err != nil {
		helperCfgCheck = doctorCheck{
			Name:     "vmm_helper_config",
			Status:   "fail",
			Required: true,
			Detail:   helperCfgPath + " unreadable",
			Fix:      "sudo chmod 0644 " + helperCfgPath,
		}
	} else if jc, err := firecracker.DecodeJailConfig(raw); err != nil {
		helperCfgCheck = doctorCheck{
			Name:     "vmm_helper_config",
			Status:   "fail",
			Required: true,
			Detail:   helperCfgPath + " failed strict jail schema validation",
			Fix:      "sudo cellglen host policy-apply --file <vmm-helper.json>",
		}
	} else {
		stateDir = jc.StateDir
		cgroupRoot = jc.CgroupRoot
		expectedNodeUID = uint32(jc.NodeUID)
		fcPath = jc.Firecracker
		kernelPath = jc.Kernel
		jail = &jc
		jailUIDBase, jailSlots = jc.UIDBase, jc.Slots
		if opts.dir == "" {
			reflinkTarget = jc.Home
		}
		helperCfgCheck = doctorCheck{Name: "vmm_helper_config", Status: "pass", Required: true, Detail: helperCfgPath + " valid (root-owned)"}
	}

	var checks []doctorCheck
	add := func(c doctorCheck) { checks = append(checks, c) }

	// The CLI/service user's groups are not inherited by jailed Firecracker.
	kvmMeta, kvmCheck := checkDoctorKVMDevice(env.lstat)
	if kvmCheck.Status == "pass" {
		if err := env.accessRW(kvmDevicePath); err != nil {
			kvmCheck.Status = "fail"
			kvmCheck.Detail = "/dev/kvm exists but the current user lacks R/W access"
			kvmCheck.Fix = `sudo setfacl -m "u:$USER:rw" /dev/kvm`
		} else {
			kvmCheck.Detail = "/dev/kvm present and R/W accessible"
		}
		add(kvmCheck)
		add(checkDoctorKVMJailAccess(kvmMeta, jailUIDBase, jailSlots, env.readKVMACL))
	} else {
		add(kvmCheck)
	}

	var nodeResources worker.NodeResourceConfig
	var templateMemoryMB int
	if hasInitSandboxd {
		nodeResources, templateMemoryMB = initSandboxd.NodeResources, initSandboxd.Worker.MemoryMB
	} else if hasInitNode {
		nodeResources, templateMemoryMB = initNode.NodeResources, initNode.Worker.MemoryMB
	}
	if nodeResources.MemoryPoolBytes > 0 {
		add(checkDoctorMemoryPool(nodeResources.MemoryPoolBytes, templateMemoryMB, readMemTotal(env.readFile)))
	}
	if check, failed := checkDoctorDiskQuotaFS(nodeResources, env.statfsType); failed {
		add(check)
	}

	// 2. nft binary
	if nftPath, err := env.lookTool("nft"); err != nil {
		add(doctorCheck{
			Name:     "nftables",
			Status:   "fail",
			Required: true,
			Detail:   "nft binary not found in PATH or /usr/sbin",
			Fix:      "sudo apt-get install -y nftables  # or: sudo dnf install -y nftables",
		})
	} else {
		add(doctorCheck{Name: "nftables", Status: "pass", Required: true, Detail: "nft available at " + nftPath})
	}

	// 3. fs.protected_hardlinks
	if raw, err := env.readFile("/proc/sys/fs/protected_hardlinks"); err != nil {
		if errors.Is(err, os.ErrPermission) {
			add(doctorCheck{
				Name:     "protected_hardlinks",
				Status:   "warn",
				Required: false,
				Detail:   "/proc/sys/fs/protected_hardlinks unreadable without root",
				Fix:      "sudo sysctl fs.protected_hardlinks (must equal 1; set via " + hostSetupFix + ")",
			})
		} else {
			add(doctorCheck{
				Name:     "protected_hardlinks",
				Status:   "fail",
				Required: true,
				Detail:   "failed to read /proc/sys/fs/protected_hardlinks",
				Fix:      "sudo sysctl -w fs.protected_hardlinks=1",
			})
		}
	} else if strings.TrimSpace(string(raw)) != "1" {
		add(doctorCheck{
			Name:     "protected_hardlinks",
			Status:   "fail",
			Required: true,
			Detail:   "fs.protected_hardlinks=" + strings.TrimSpace(string(raw)) + " (must be 1)",
			Fix:      "sudo sysctl -w fs.protected_hardlinks=1  # or: " + hostSetupFix,
		})
	} else {
		add(doctorCheck{Name: "protected_hardlinks", Status: "pass", Required: true, Detail: "fs.protected_hardlinks=1"})
	}

	// 4. Reflink CoW support (uses jc.Home when --dir is omitted and helper config is valid)
	if err := env.probeReflink(reflinkTarget); err != nil {
		if errors.Is(err, errReflinkUnsupported) {
			add(doctorCheck{
				Name:     "reflink",
				Status:   "warn",
				Required: false,
				Detail:   "filesystem lacks CoW reflink; rootfs clones fall back to sparse copy — XFS reflink=1 recommended for instant clones",
				Fix:      "Place deployment directory / worker.home on XFS (reflink=1) for instant zero-copy clones",
			})
		} else {
			add(doctorCheck{
				Name:     "reflink",
				Status:   "fail",
				Required: true,
				Detail:   "cannot clone rootfs files on " + reflinkTarget + " (" + err.Error() + ")",
				Fix:      "Ensure deployment directory / worker.home is writable and has sufficient free space",
			})
		}
	} else {
		add(doctorCheck{Name: "reflink", Status: "pass", Required: true, Detail: "reflink CoW supported on " + reflinkTarget})
	}

	// 5. Installed /etc/cellglen/vmm-helper.json
	add(helperCfgCheck)

	// Apply explicit CLI overrides after config inference.
	if opts.helper != "" {
		helperPath = opts.helper
	}
	if opts.firecracker != "" {
		fcPath = opts.firecracker
	}
	if opts.kernel != "" {
		kernelPath = opts.kernel
	}

	// 6. vmm-helper binary
	if m, err := env.lstat(helperPath); err != nil || !m.Exists || !m.IsReg || m.IsLink {
		add(doctorCheck{
			Name:     "vmm_helper_binary",
			Status:   "fail",
			Required: true,
			Detail:   helperPath + " missing or not a regular file",
			Fix:      "sudo install -o root -g root -m 0755 vmm-helper " + helperPath,
		})
	} else if m.UID != 0 || m.Mode&0022 != 0 || m.Mode&0111 == 0 {
		add(doctorCheck{
			Name:     "vmm_helper_binary",
			Status:   "fail",
			Required: true,
			Detail:   fmt.Sprintf("%s must be root-owned executable mode 0755 (uid=%d mode=%04o)", helperPath, m.UID, m.Mode),
			Fix:      "sudo chown root:root " + helperPath + " && sudo chmod 0755 " + helperPath,
		})
	} else {
		add(doctorCheck{Name: "vmm_helper_binary", Status: "pass", Required: true, Detail: helperPath + " root-owned executable"})
	}

	// 7. vmm-helper stateDir (root-owned mode 0711 or stricter + nosuid,noexec mount)
	if m, err := env.lstat(stateDir); err != nil || !m.Exists || !m.IsDir || m.IsLink {
		add(doctorCheck{
			Name:     "vmm_state_dir",
			Status:   "fail",
			Required: true,
			Detail:   stateDir + " missing or not a directory",
			Fix:      hostSetupFix,
		})
	} else if m.UID != 0 || m.Mode&0066 != 0 {
		add(doctorCheck{
			Name:     "vmm_state_dir",
			Status:   "fail",
			Required: true,
			Detail:   fmt.Sprintf("%s must be root-owned mode 0711 or stricter (uid=%d mode=%04o)", stateDir, m.UID, m.Mode),
			Fix:      hostSetupFix,
		})
	} else if flags, err := env.statfsFlags(stateDir); err != nil || flags&(unix.ST_NOSUID|unix.ST_NOEXEC) != (unix.ST_NOSUID|unix.ST_NOEXEC) {
		add(doctorCheck{
			Name:     "vmm_state_dir",
			Status:   "fail",
			Required: true,
			Detail:   stateDir + " is not mounted with both nosuid and noexec",
			Fix:      hostSetupFix,
		})
	} else {
		add(doctorCheck{Name: "vmm_state_dir", Status: "pass", Required: true, Detail: stateDir + " root-owned on nosuid,noexec mount"})
	}

	// 8. Delegated cgroup v2 subtree (+cpu in parent & subtree, finite cpu.max, nodeUID ownership)
	add(checkDoctorCgroup(cgroupRoot, expectedNodeUID, hostSetupFix, env))
	add(checkDoctorCgroupMemoryIsolation(cgroupRoot, nodeResources.MemoryPoolBytes, hostSetupFix, env))

	// 9. Pinned Firecracker binary (must be root-owned per cmd/vmm-helper/authority.go)
	add(checkDoctorArtifact("firecracker", fcPath, true, pinned.FirecrackerSHA256, "sudo cellglen artifacts fetch --out "+filepath.Dir(fcPath), env))

	// 10. Pinned vmlinux kernel (must be root-owned per cmd/vmm-helper/authority.go)
	add(checkDoctorArtifact("kernel", kernelPath, false, pinned.KernelSHA256, "sudo cellglen artifacts fetch --out "+filepath.Dir(kernelPath), env))

	// 11. Native envd binary
	add(checkDoctorEnvd(opts.envd, env))

	// 12. Host FORWARD policy warning (Issue #158: Docker sets FORWARD DROP), IPv4 forwarding, sudo probe_interfaces, and resident vmm-helper daemon check
	add(checkDoctorForwardPolicy(env))
	add(checkDoctorIPForward(env))
	maxInstances := initSandboxd.MaxInstances
	if hasInitNode {
		maxInstances = initNode.MaxInstances
	}
	add(checkDoctorConntrackMax(maxInstances, hostSetupFix, env))
	add(checkDoctorSysctlPersistence(maxInstances, hostSetupFix, env))
	add(checkDoctorSudoProbeInterfaces(hostSetupFix, env))
	add(checkDoctorVMMHelperDaemon(env))

	// 13. Optional --dir offline deployment / role config check
	if opts.dir != "" {
		if role == "node-agent" {
			raw, err := env.readFile(roleCfgPath)
			if err != nil {
				add(doctorCheck{Name: "deployment_config", Status: "fail", Required: true, Detail: roleCfgPath + " unreadable", Fix: "Run cellglen cluster join"})
			} else {
				var cfg nodeagent.Config
				dec := json.NewDecoder(bytes.NewReader(raw))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&cfg); err != nil {
					add(doctorCheck{Name: "deployment_config", Status: "fail", Required: true, Detail: roleCfgPath + " failed strict JSON decode", Fix: "Inspect node-agent.json"})
				} else if normalized, err := nodeagent.NormalizeConfigFields(cfg, false); err != nil {
					add(doctorCheck{Name: "deployment_config", Status: "fail", Required: true, Detail: roleCfgPath + " invalid fields: " + err.Error(), Fix: "Inspect node-agent.json"})
				} else if err := worker.ValidateConfigFields(cfg.Worker); err != nil {
					add(doctorCheck{Name: "deployment_config", Status: "fail", Required: true, Detail: roleCfgPath + " invalid worker config: " + err.Error(), Fix: "Inspect node-agent.json"})
				} else if _, err := worker.NormalizeResourceConfigFields(cfg.NodeResources); err != nil {
					add(doctorCheck{Name: "deployment_config", Status: "fail", Required: true, Detail: roleCfgPath + " invalid nodeResources: " + err.Error(), Fix: "Inspect node-agent.json"})
				} else {
					detail := roleCfgPath + " passed offline node-agent validation"
					if hasInitNode && initNode.ID != "" {
						detail += " (node=" + initNode.ID + ", template=" + initNode.TemplateID + ")"
					}
					add(doctorCheck{Name: "deployment_config", Status: "pass", Required: true, Detail: detail})
					add(checkDoctorTLSFiles("tls_material", cfg.TLS, cfg.ID, env))
					if cfg.PortMin > 0 && cfg.PortMax >= cfg.PortMin {
						add(checkDoctorPortRange(cfg.PortMin, cfg.PortMax, env))
					}
					if cfg.MaxInstances > 0 {
						add(checkDoctorNeighborTable(cfg.MaxInstances, env))
					}
					add(checkDoctorNestedKVMDensity(normalized.MaxInstances, env))
					if cfg.EgressBroker != nil {
						add(checkDoctorEgressBroker(*cfg.EgressBroker, expectedNodeUID, jail, helperCfgPath, env))
					}
				}
			}
		} else {
			sandboxdPath := filepath.Join(opts.dir, "config", "sandboxd.json")
			chk := env.checkDeploy(deploymentcheck.Options{Controller: sandboxdPath, Local: true})
			if chk.OK {
				detail := sandboxdPath + " passed offline local deployment check"
				if hasInitSandboxd && initSandboxd.TemplateID != "" {
					detail += " (template=" + initSandboxd.TemplateID + ")"
				}
				add(doctorCheck{Name: "deployment_config", Status: "pass", Required: true, Detail: detail})
				if hasInitSandboxd && initSandboxd.PortMin > 0 && initSandboxd.PortMax >= initSandboxd.PortMin {
					add(checkDoctorPortRange(initSandboxd.PortMin, initSandboxd.PortMax, env))
				}
				if hasInitSandboxd && initSandboxd.MaxInstances > 0 {
					add(checkDoctorNeighborTable(initSandboxd.MaxInstances, env))
					add(checkDoctorNestedKVMDensity(initSandboxd.MaxInstances, env))
				}
				if hasInitSandboxd && initSandboxd.EgressBroker != nil {
					add(checkDoctorEgressBroker(*initSandboxd.EgressBroker, expectedNodeUID, jail, helperCfgPath, env))
				}
			} else {
				codes := make([]string, 0, len(chk.Problems))
				for _, pr := range chk.Problems {
					codes = append(codes, pr.Role+":"+pr.Code)
				}
				add(doctorCheck{
					Name:     "deployment_config",
					Status:   "fail",
					Required: true,
					Detail:   fmt.Sprintf("%s failed deployment check (%s)", sandboxdPath, strings.Join(codes, ", ")),
					Fix:      "cellglen config check --local --controller " + sandboxdPath,
				})
			}
		}
	}

	return summarizeDoctor(opts.dir, role, checks)
}

func checkDoctorEgressBroker(cfg egressbroker.Config, expectedNodeUID uint32, jail *firecracker.JailConfig, helperCfgPath string, env doctorEnv) doctorCheck {
	norm, err := egressbroker.NormalizeConfig(cfg)
	if err != nil {
		return doctorCheck{
			Name:     "egress_broker",
			Status:   "fail",
			Required: true,
			Detail:   "egressBroker config invalid: " + err.Error(),
			Fix:      "Review egressBroker routes in node-agent.json / sandboxd.json",
		}
	}
	for _, r := range norm.Routes {
		if r.SecretFile != "" {
			m, lerr := env.lstat(r.SecretFile)
			if lerr != nil || !m.Exists || !m.IsReg || m.IsLink {
				return doctorCheck{
					Name:     "egress_broker",
					Status:   "fail",
					Required: true,
					Detail:   fmt.Sprintf("egressBroker route %q secretFile missing or not a regular non-symlink file", r.Name),
					Fix:      "Create private 0600 secret file owned by node UID",
				}
			}
			if m.UID != expectedNodeUID {
				return doctorCheck{
					Name:     "egress_broker",
					Status:   "fail",
					Required: true,
					Detail:   fmt.Sprintf("egressBroker route %q secretFile uid %d must match node UID %d", r.Name, m.UID, expectedNodeUID),
					Fix:      fmt.Sprintf("chown %d on the route secretFile", expectedNodeUID),
				}
			}
			if m.Mode&0o777 != 0o600 {
				return doctorCheck{
					Name:     "egress_broker",
					Status:   "fail",
					Required: true,
					Detail:   fmt.Sprintf("egressBroker route %q secretFile mode %04o must be 0600", r.Name, m.Mode&0o777),
					Fix:      "chmod 0600 on the route secretFile",
				}
			}
		}
		if r.CAFile != "" {
			cm, cerr := env.lstat(r.CAFile)
			if cerr != nil || !cm.Exists || !cm.IsReg || cm.IsLink || cm.Mode&0o022 != 0 {
				return doctorCheck{
					Name:     "egress_broker",
					Status:   "fail",
					Required: true,
					Detail:   fmt.Sprintf("egressBroker route %q caFile missing or writable by group/others", r.Name),
					Fix:      "Install regular non-symlink caFile with mode 0644 or stricter",
				}
			}
		}
		if jail == nil {
			continue
		}
		if len(jail.CredentialBrokerPorts) != 0 {
			u, _ := url.Parse(r.Origin) // NormalizeConfig already validated the HTTPS origin.
			port := 443
			if u.Port() != "" {
				port, _ = strconv.Atoi(u.Port())
			}
			if !slices.Contains(jail.CredentialBrokerPorts, uint16(port)) {
				return doctorCheck{Name: "egress_broker", Status: "fail", Required: true, Detail: fmt.Sprintf("egressBroker route %q uses port %d outside credentialBrokerPorts", r.Name, port), Fix: "Review the broker port bounds in " + helperCfgPath}
			}
		}
		if jail.AllowCredentialBroker != nil && !*jail.AllowCredentialBroker && !slices.Contains(jail.Egress.CredentialRoutes, r.Name) {
			return doctorCheck{
				Name:     "egress_broker",
				Status:   "fail",
				Required: true,
				Detail:   fmt.Sprintf("egressBroker route %q is missing from %s egress.credentialRoutes", r.Name, helperCfgPath),
				Fix:      "Add route to egress.credentialRoutes and run sudo cellglen host policy-apply",
			}
		}
	}
	return doctorCheck{
		Name:     "egress_broker",
		Status:   "pass",
		Required: true,
		Detail:   fmt.Sprintf("egressBroker validated (%d route(s), local secret files checked)", len(norm.Routes)),
	}
}

func checkDoctorCgroup(cgroupRoot string, nodeUID uint32, fix string, env doctorEnv) doctorCheck {
	if !strings.HasPrefix(cgroupRoot, "/sys/fs/cgroup/") {
		return doctorCheck{
			Name:     "cgroup_v2",
			Status:   "fail",
			Required: true,
			Detail:   cgroupRoot + " is not beneath /sys/fs/cgroup/",
			Fix:      fix,
		}
	}
	m, err := env.lstat(cgroupRoot)
	if err != nil || !m.Exists || !m.IsDir || m.IsLink {
		return doctorCheck{
			Name:     "cgroup_v2",
			Status:   "fail",
			Required: true,
			Detail:   cgroupRoot + " does not exist",
			Fix:      fix,
		}
	}
	if m.UID != nodeUID {
		return doctorCheck{
			Name:     "cgroup_v2",
			Status:   "fail",
			Required: true,
			Detail:   fmt.Sprintf("%s owned by UID %d, expected node UID %d", cgroupRoot, m.UID, nodeUID),
			Fix:      fix,
		}
	}
	parentControl, err := env.readFile(filepath.Join(filepath.Dir(cgroupRoot), "cgroup.subtree_control"))
	if err != nil || !slices.Contains(strings.Fields(string(parentControl)), "cpu") {
		return doctorCheck{
			Name:     "cgroup_v2",
			Status:   "fail",
			Required: true,
			Detail:   filepath.Join(filepath.Dir(cgroupRoot), "cgroup.subtree_control") + " missing +cpu delegation",
			Fix:      fix,
		}
	}
	subControl, err := env.readFile(filepath.Join(cgroupRoot, "cgroup.subtree_control"))
	if err != nil || !slices.Contains(strings.Fields(string(subControl)), "cpu") {
		return doctorCheck{
			Name:     "cgroup_v2",
			Status:   "fail",
			Required: true,
			Detail:   filepath.Join(cgroupRoot, "cgroup.subtree_control") + " missing +cpu controller",
			Fix:      fix,
		}
	}
	cpuMaxRaw, err := env.readFile(filepath.Join(cgroupRoot, "cpu.max"))
	if err != nil {
		return doctorCheck{
			Name:     "cgroup_v2",
			Status:   "fail",
			Required: true,
			Detail:   filepath.Join(cgroupRoot, "cpu.max") + " unreadable",
			Fix:      fix,
		}
	}
	quota, period, ok := parseFiniteCPUMax(string(cpuMaxRaw))
	if !ok {
		return doctorCheck{
			Name:     "cgroup_v2",
			Status:   "fail",
			Required: true,
			Detail:   fmt.Sprintf("%s/cpu.max must be finite (got %q)", cgroupRoot, strings.TrimSpace(string(cpuMaxRaw))),
			Fix:      fix,
		}
	}
	return doctorCheck{
		Name:     "cgroup_v2",
		Status:   "pass",
		Required: true,
		Detail:   fmt.Sprintf("%s delegated to UID %d (+cpu, cpu.max=%d %d)", cgroupRoot, nodeUID, quota, period),
	}
}

func checkDoctorCgroupMemoryIsolation(cgroupRoot string, poolBytes int64, fix string, env doctorEnv) doctorCheck {
	check := doctorCheck{Name: "cgroup_memory_isolation", Status: "warn", Fix: fix}
	control := filepath.Join(cgroupRoot, "cgroup.subtree_control")
	raw, err := env.readFile(control)
	if err != nil || !slices.Contains(strings.Fields(string(raw)), "memory") {
		check.Detail = control + " is unreadable or missing memory delegation"
		return check
	}
	path := filepath.Join(cgroupRoot, "memory.max")
	raw, err = env.readFile(path)
	if err != nil {
		check.Detail = path + " is unreadable"
		return check
	}
	limit, ok := hostboot.ParseFiniteMemoryMax(string(raw))
	if !ok {
		check.Detail = fmt.Sprintf("%s must be a positive finite limit (got %q)", path, strings.TrimSpace(string(raw)))
		return check
	}
	// The host reserve is checked against MemTotal, not deducted again from
	// the dedicated workload limit.
	if poolBytes > 0 && uint64(poolBytes) > limit {
		check.Status, check.Required = "fail", true
		check.Detail = fmt.Sprintf("nodeResources.memoryPoolBytes=%d exceeds dedicated %s=%d", poolBytes, path, limit)
		check.Fix = "Reduce the configured pool or raise the workload memory.max with " + fix
		return check
	}
	check.Status, check.Fix = "pass", ""
	check.Detail = fmt.Sprintf("%s delegates memory with memory.max=%d", cgroupRoot, limit)
	return check
}

func checkDoctorArtifact(name, path string, needExec bool, pinnedSHA, fix string, env doctorEnv) doctorCheck {
	m, err := env.lstat(path)
	if err != nil || !m.Exists || !m.IsReg || m.IsLink {
		return doctorCheck{
			Name:     name,
			Status:   "fail",
			Required: true,
			Detail:   path + " missing or not a regular file",
			Fix:      fix,
		}
	}
	if m.UID != 0 || m.Mode&0022 != 0 {
		modeStr := "0644"
		if needExec {
			modeStr = "0755"
		}
		return doctorCheck{
			Name:     name,
			Status:   "fail",
			Required: true,
			Detail:   fmt.Sprintf("%s must be root-owned and not group/world writable (uid=%d mode=%04o)", path, m.UID, m.Mode),
			Fix:      "sudo chown root:root " + path + " && sudo chmod " + modeStr + " " + path,
		}
	}
	if needExec && m.Mode&0111 == 0 {
		return doctorCheck{
			Name:     name,
			Status:   "fail",
			Required: true,
			Detail:   path + " is not executable",
			Fix:      "sudo chmod 0755 " + path,
		}
	}
	sum, err := env.sha256File(path)
	if err != nil {
		return doctorCheck{
			Name:     name,
			Status:   "fail",
			Required: true,
			Detail:   path + " unreadable",
			Fix:      fix,
		}
	}
	if pinnedSHA != "" && sum != pinnedSHA {
		return doctorCheck{
			Name:     name,
			Status:   "warn",
			Required: false,
			Detail:   fmt.Sprintf("%s present (sha256=%s.. differs from default pinned %s..)", path, sum[:12], pinnedSHA[:12]),
			Fix:      fix,
		}
	}
	return doctorCheck{
		Name:     name,
		Status:   "pass",
		Required: true,
		Detail:   fmt.Sprintf("%s verified (sha256=%s..)", path, sum[:12]),
	}
}

func envdSearchCandidates(exePath string) []string {
	var out []string
	if exePath != "" {
		out = append(out, filepath.Clean(filepath.Join(filepath.Dir(exePath), "..", "share", "cellglen", "envd")))
	}
	out = append(out, "/usr/local/share/cellglen/envd", "/opt/cellglen/envd")
	return out
}

func checkDoctorEnvd(explicit string, env doctorEnv) doctorCheck {
	fix := "Install release bundle with bundled envd (scripts/install.sh) or build native envd: CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags '-s -w' -o /usr/local/share/cellglen/envd ./cmd/cellglen-envd"
	candidates := []string{explicit}
	if explicit == "" {
		exe, _ := env.executable()
		candidates = envdSearchCandidates(exe)
	}
	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		m, err := env.lstat(cand)
		if err != nil || !m.Exists {
			continue
		}
		if !m.IsReg || m.IsLink || m.Mode&0022 != 0 || m.Mode&0111 == 0 {
			return doctorCheck{
				Name:     "envd",
				Status:   "fail",
				Required: true,
				Detail:   fmt.Sprintf("%s must be a non-writable regular executable (mode=%04o)", cand, m.Mode),
				Fix:      "sudo chmod 0755 " + cand,
			}
		}
		return doctorCheck{
			Name:     "envd",
			Status:   "pass",
			Required: true,
			Detail:   "native envd available at " + cand,
		}
	}
	return doctorCheck{
		Name:     "envd",
		Status:   "fail",
		Required: true,
		Detail:   "native envd binary not found in standard paths",
		Fix:      fix,
	}
}

func checkDoctorMemoryPool(poolBytes int64, templateMB int, memTotal uint64) doctorCheck {
	check := doctorCheck{Name: "memory_pool", Status: "pass", Required: true}
	if memTotal == 0 {
		check.Status, check.Required = "warn", false
		check.Detail = "cannot read MemTotal from /proc/meminfo; cannot verify the configured RAM pool"
		return check
	}
	const reserveBytes = memoryReserveMiB << 20
	usableBytes := memTotal - min(memTotal, reserveBytes)
	if uint64(poolBytes) <= usableBytes {
		check.Detail = fmt.Sprintf("configured RAM pool (%d bytes) fits MemTotal with a 4 GiB system reserve", poolBytes)
		return check
	}
	check.Status = "fail"
	check.Detail = fmt.Sprintf("nodeResources.memoryPoolBytes=%d exceeds %d bytes available after the 4 GiB reserve (MemTotal=%d bytes)", poolBytes, usableBytes, memTotal)
	minPoolMB := max(templateMB, 128)
	usableMiB := int64(usableBytes >> 20)
	if usableMiB >= int64(minPoolMB) {
		suggested := max(minPoolMB, int(min(maxAutoMemoryPoolMB, usableMiB)))
		check.Fix = fmt.Sprintf("Use --memory-pool-mb %d when generating the deployment config", suggested)
	} else {
		check.Fix = "Add RAM or reduce template memory; MemTotal must fit both the template and the 4 GiB system reserve"
	}
	return check
}

func checkDoctorDiskQuotaFS(cfg worker.NodeResourceConfig, statfsType func(string) (int64, error)) (doctorCheck, bool) {
	if cfg.Disk == nil {
		return doctorCheck{}, false
	}
	for _, path := range [...]string{cfg.Disk.Root, cfg.StateDir} {
		fsType, err := statfsType(path)
		if err == nil && worker.SupportedDiskFilesystem(fsType) {
			continue
		}
		check := doctorCheck{Name: "disk_quota_filesystem", Status: "fail", Required: true}
		if err != nil {
			check.Detail = "cannot verify disk quota filesystem at " + path + ": " + err.Error()
			check.Fix = "Ensure both quota directories exist and are accessible to the service user"
		} else {
			name := fmt.Sprintf("filesystem type %#x", fsType)
			if fsType == unix.BTRFS_SUPER_MAGIC {
				name = "btrfs"
			}
			check.Detail = "disk quota is enabled, but " + path + " is on unsupported " + name
			check.Fix = "Move the disk pool and resource state directories to XFS, ext4 or tmpfs, or disable disk quota"
		}
		return check, true
	}
	return doctorCheck{}, false
}

func checkDoctorSudoProbeInterfaces(hostSetupFix string, env doctorEnv) doctorCheck {
	raw, err := env.readFile("/etc/sudo.conf")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return doctorCheck{
				Name:     "sudo_probe_interfaces",
				Status:   "warn",
				Required: false,
				Detail:   "/etc/sudo.conf missing; sudo defaults to probe_interfaces=true, causing O(N) getifaddrs() netlink scans across all cgv* veths on every vmm-helper call (host-wide setting; skip if host relies on IP-based sudoers rules)",
				Fix:      "printf '\\nSet probe_interfaces false\\n' | sudo tee -a /etc/sudo.conf  # or: " + hostSetupFix,
			}
		}
		return doctorCheck{
			Name:     "sudo_probe_interfaces",
			Status:   "warn",
			Required: false,
			Detail:   "/etc/sudo.conf unreadable; cannot verify Set probe_interfaces false",
			Fix:      "Verify 'Set probe_interfaces false' is set in /etc/sudo.conf (or: " + hostSetupFix + ")",
		}
	}
	if sudoConfDisablesProbeInterfaces(raw) {
		return doctorCheck{
			Name:     "sudo_probe_interfaces",
			Status:   "pass",
			Required: false,
			Detail:   "/etc/sudo.conf disables probe_interfaces (Set probe_interfaces false)",
		}
	}
	return doctorCheck{
		Name:     "sudo_probe_interfaces",
		Status:   "warn",
		Required: false,
		Detail:   "/etc/sudo.conf does not set 'Set probe_interfaces false'; sudo probes all cgv* interfaces via getifaddrs() on every vmm-helper call (O(N^2) slowdown above ~300 sandboxes; host-wide setting)",
		Fix:      "printf '\\nSet probe_interfaces false\\n' | sudo tee -a /etc/sudo.conf  # or: " + hostSetupFix,
	}
}

func checkDoctorVMMHelperDaemon(env doctorEnv) doctorCheck {
	sockPath := firecracker.DefaultHelperDaemonSocket
	m, err := env.lstat(sockPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return doctorCheck{
			Name:     "vmm_helper_daemon",
			Status:   "warn",
			Required: false,
			Detail:   fmt.Sprintf("unable to inspect %s (%v)", sockPath, err),
			Fix:      "sudo systemctl enable --now cellglen-vmm-helper.service",
		}
	}
	if err != nil || !m.Exists {
		return doctorCheck{
			Name:     "vmm_helper_daemon",
			Status:   "warn",
			Required: false,
			Detail:   "resident vmm-helper daemon socket absent; falling back to sudo per call",
			Fix:      "sudo systemctl enable --now cellglen-vmm-helper.service",
		}
	}
	if m.IsLink || !m.IsSock {
		return doctorCheck{
			Name:     "vmm_helper_daemon",
			Status:   "warn",
			Required: false,
			Detail:   fmt.Sprintf("%s is not a Unix domain socket (symlink or unexpected file type)", sockPath),
			Fix:      "sudo rm -f " + sockPath + " && sudo systemctl restart cellglen-vmm-helper.service",
		}
	}
	if m.UID != 0 || m.Mode&0o007 != 0 || m.Mode&0o060 != 0o060 {
		return doctorCheck{
			Name:     "vmm_helper_daemon",
			Status:   "warn",
			Required: false,
			Detail:   fmt.Sprintf("%s must be root-owned with group rw and no world access (uid=%d mode=%04o)", sockPath, m.UID, m.Mode&0o777),
			Fix:      "sudo systemctl restart cellglen-vmm-helper.service",
		}
	}
	return doctorCheck{
		Name:     "vmm_helper_daemon",
		Status:   "pass",
		Required: false,
		Detail:   fmt.Sprintf("%s present (root-owned socket, mode %04o)", sockPath, m.Mode&0o777),
	}
}

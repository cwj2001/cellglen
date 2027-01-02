package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/deploymentcheck"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

const initHelp = `Usage: cellglen init [OPTIONS]

Generate a complete, private, ready-to-run single-host local CellGlen
deployment directory (no Kubernetes, no PostgreSQL, no MinIO required).
Refuses to overwrite any non-empty target directory.

Options:
  --dir ABS_PATH                Target deployment directory (default: ~/cellglen-local)
  --listen HOST:PORT            HTTPS listen address (default: 127.0.0.1:8443)
  --cluster-id ID               Cluster identifier (default: local)
  --controller-identity ID      Controller TLS role CN (default: controller)
  --profile-name NAME           Generated cellglen CLI profile name (default: local)
  --template-id ID              Default logical template ID (default: base)
  --template-dir ABS_PATH       Template directory (default: <dir>/templates/<template-id>)
  --template-alias ALIAS=ID     User-facing template alias (repeatable)
  --http-port PORT              Declare an authenticated sandbox HTTP port (repeatable)
  --vcpus N                     Default template vCPUs (default: 1)
  --memory-mb N                 Default template memory MiB (default: 512)
  --disk-mb N                   Default template raw disk MiB (default: 1024)
  --max-instances N             Max concurrent sandboxes (default: 8)
  --max-snapshots N             Max local snapshots (default: 32)
  --memory-pool-mb N            Guaranteed RAM pool MiB (default: auto from MemTotal, up to 4096)
  --port-min N                  Start of legacy host port range (default: 6000)
  --port-max N                  End of legacy host port range (default: 6999)
  --bin-dir ABS_PATH            Directory containing cellglen/vmm-helper (default: /usr/local/bin)
  --firecracker ABS_PATH        Pinned Firecracker binary path (default: /opt/cellglen/firecracker)
  --kernel ABS_PATH             Pinned FUSE-capable guest kernel path (default: /opt/cellglen/vmlinux)
  --helper ABS_PATH             Root-owned vmm-helper path (default: <bin-dir>/vmm-helper)
  --node-uid N                  Non-root numeric UID running sandboxd (default: current euid)
  --uid-base N                  Jailed VMM UID range base >= 100000 (default: 2000000)
  --slots N                     Jailed VMM network/UID slots (default: 64)
  --vmm-state-dir ABS_PATH      Root-owned nosuid,noexec helper stateDir (default: /var/lib/cellglen-vmm)
  --cgroup-root ABS_PATH        Delegated cgroup v2 subtree (default: /sys/fs/cgroup/cellglen-workload)
  --cpu-quota-us N              Fixed quota us per sandbox (omit: one CPU period per vCPU;
                                0: fixed quota based on the default template's vCPUs)
  --cpu-period-us N             Per-sandbox cgroup v2 cpu.max period us 1000..1000000 (default: 100000)
  --cpu-weight N                Per-sandbox cgroup v2 cpu.weight 1..10000 (default: 100)
  --control-address IP          Control-plane IP for vmm-helper.json (repeatable, up to 256)
  --control-cidr CIDR           Canonical control-plane CIDR (repeatable, up to 64)
                                Without either flag, protect loopback and any specific listen IP
  --tls-host HOST               Repeatable extra SAN DNS name or IP for server cert
  --sandbox-domain DOMAIN       Sandbox DNS suffix with a wildcard TLS SAN (e.g. localhost)
  --enable-disk-quota           Enroll R1 physical disk byte & inode quota on nodeResources.disk
  --disk-pool-gb N              R1 disk pool GiB when --enable-disk-quota is set (default: 20)
  --disk-headroom-gb N          R1 disk headroom GiB (default: 4)
  --disk-recovery-gb N          R1 disk recovery reserve GiB (default: 2)
  --disk-cache-gb N             R1 host cache budget GiB (default: 8)
  --disk-inode-pool N           R1 disk inode pool (default: 200000)
  --disk-max-sandbox-inodes N   R1 per-sandbox guest inode ceiling (default: 65536)
  --egress-audit-group N        N1 NFLOG audit group 1..65535 (default: 42)
  --egress-audit-rate N         N1 denied audit events/sec 1..10000 (default: 100)
  --cert-days N                 Self-signed local TLS validity days 1..3650 (default: 365)
  --systemd-stop-timeout N      systemd TimeoutStopSec >= 31 (default: 31)
  --set-default-profile         Write/update ~/.config/cellglen/config.json as default profile
`

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	if strings.TrimSpace(v) == "" {
		return errInput
	}
	*s = append(*s, v)
	return nil
}

func parseControlInventory(addresses, cidrs []string) ([]netip.Addr, []netip.Prefix, error) {
	cfg := firecracker.JailConfig{
		ControlAddresses: make([]netip.Addr, 0, len(addresses)),
		ControlCIDRs:     make([]netip.Prefix, 0, len(cidrs)),
	}
	for _, raw := range addresses {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return nil, nil, hintErr("--control-address requires a numeric IP")
		}
		cfg.ControlAddresses = append(cfg.ControlAddresses, addr)
	}
	for _, raw := range cidrs {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, nil, hintErr("--control-cidr requires a numeric CIDR")
		}
		cfg.ControlCIDRs = append(cfg.ControlCIDRs, prefix)
	}
	controls, err := cfg.ControlInventory()
	if err != nil {
		return nil, nil, hintErr(err.Error())
	}
	slices.SortFunc(cfg.ControlCIDRs, netip.Prefix.Compare)
	return controls, slices.Compact(cfg.ControlCIDRs), nil
}

func defaultControlAddresses(hosts ...string) []netip.Addr {
	addresses := make([]netip.Addr, 1, 1+len(hosts))
	addresses[0] = netip.MustParseAddr("127.0.0.1")
	for _, host := range hosts {
		if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() == "" {
			addr = addr.Unmap()
			if !addr.IsUnspecified() && !addr.IsMulticast() {
				addresses = append(addresses, addr)
			}
		}
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	return slices.Compact(addresses)
}

type initOptions struct {
	dir                string
	listen             string
	sandboxDomain      string
	clusterID          string
	controllerIdentity string
	profileName        string
	templateID         string
	templateDir        string
	templateAliases    map[string]string
	httpPorts          []int
	vcpus              int
	memoryMB           int
	diskMB             int
	maxInstances       int
	maxSnapshots       int
	memoryPoolMB       int
	portMin            int
	portMax            int
	binDir             string
	firecrackerPath    string
	kernelPath         string
	helperPath         string
	nodeUID            int
	uidBase            int
	slots              int
	vmmStateDir        string
	cgroupRoot         string
	cpuQuotaUS         uint64
	cpuQuotaExplicit   bool
	cpuPeriodUS        uint64
	cpuWeight          uint64
	controlAddresses   []netip.Addr
	controlCIDRs       []netip.Prefix
	extraDNS           []string
	extraIPs           []net.IP
	enableDiskQuota    bool
	diskPoolGB         int
	diskHeadroomGB     int
	diskRecoveryGB     int
	diskCacheGB        int
	diskInodePool      int64
	diskMaxInodes      int64
	egressAuditGroup   int
	egressAuditRate    int
	certDays           int
	systemdStopTimeout int
	setDefaultProfile  bool
}

type initResult struct {
	Dir                string   `json:"dir"`
	ClusterID          string   `json:"clusterId"`
	Listen             string   `json:"listen"`
	SandboxDomain      string   `json:"sandboxDomain,omitempty"`
	MemoryPoolMB       int      `json:"memoryPoolMB"`
	ManagementOrigin   string   `json:"managementOrigin"`
	TemplateID         string   `json:"templateId"`
	TemplateDir        string   `json:"templateDir"`
	SandboxdConfig     string   `json:"sandboxdConfig"`
	VMMHelperCandidate string   `json:"vmmHelperCandidate"`
	SystemdUnit        string   `json:"systemdUnit"`
	ClientProfile      string   `json:"clientProfile"`
	DefaultProfilePath string   `json:"defaultProfilePath,omitempty"`
	APIKeyFile         string   `json:"apiKeyFile"`
	APIKeySHA256       string   `json:"apiKeySha256"`
	CAFile             string   `json:"caFile"`
	ServerCertFile     string   `json:"serverCertFile"`
	CgroupRoot         string   `json:"cgroupRoot"`
	CPUQuotaUS         uint64   `json:"cpuQuotaUS"`
	CPUPeriodUS        uint64   `json:"cpuPeriodUS"`
	CPUWeight          uint64   `json:"cpuWeight"`
	DiskQuotaEnabled   bool     `json:"diskQuotaEnabled"`
	EgressMode         string   `json:"egressMode"`
	EgressAuditGroup   uint16   `json:"egressAuditGroup"`
	NextSteps          []string `json:"nextSteps"`
}

func isCanonicalAbs(p string) bool {
	return p != "" && filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/" && !strings.ContainsAny(p, "\x00\r\n")
}

func validSystemdExecPath(p string) bool {
	if !isCanonicalAbs(p) || strings.ContainsAny(p, "'\"\\") || len(p) > 4095 {
		return false
	}
	for _, r := range p {
		if r < 32 || (r >= 127 && r <= 159) {
			return false
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if len(seg) > 255 {
			return false
		}
	}
	return true
}

// Omission selects a per-vCPU base. An explicit zero keeps the old
// auto-sized, but flat, quota for the deployment's default template.
func resolveCPUQuota(quota, period uint64, vcpus int, explicit bool) uint64 {
	if !explicit {
		return period
	}
	if quota == 0 {
		return uint64(vcpus) * period
	}
	return quota
}

func parseHTTPPortFlags(values []string) ([]int, error) {
	if len(values) == 0 {
		return nil, nil
	}
	ports := make([]int, len(values))
	for i, value := range values {
		port, err := strconv.Atoi(value)
		if err != nil || strconv.Itoa(port) != value {
			return nil, hintErr("--http-port must be an integer in 1..65535")
		}
		ports[i] = port
	}
	if _, err := core.DeclaredGuestPorts(ports); err != nil {
		return nil, hintErr("--http-port must be unique, in 1..65535, and not the reserved envd port")
	}
	return ports, nil
}

func parseTemplateAliasFlags(values []string) (map[string]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	aliases := make(map[string]string, len(values))
	for _, value := range values {
		alias, id, ok := strings.Cut(value, "=")
		if !ok {
			return nil, hintErr("--template-alias must be ALIAS=ID")
		}
		if _, duplicate := aliases[alias]; duplicate {
			return nil, hintErr("--template-alias must not repeat an alias")
		}
		aliases[alias] = id
	}
	if err := server.ValidateTemplateAliases(aliases); err != nil {
		return nil, hintErr("--template-alias requires up to 64 valid aliases, without self-maps or chains")
	}
	return aliases, nil
}

func parseInitArgs(args []string) (initOptions, helpKind, error) {
	var o initOptions
	if hk := checkSubHelp(args); hk != helpNone {
		return o, hk, nil
	}
	f := flags("init")
	dir := f.String("dir", "", "")
	listen := f.String("listen", "127.0.0.1:8443", "")
	clusterID := f.String("cluster-id", "local", "")
	controllerIdentity := f.String("controller-identity", "controller", "")
	profileName := f.String("profile-name", "local", "")
	templateID := f.String("template-id", "base", "")
	templateDir := f.String("template-dir", "", "")
	var httpPortFlags, aliasFlags stringList
	f.Var(&httpPortFlags, "http-port", "")
	f.Var(&aliasFlags, "template-alias", "")
	vcpus := f.Int("vcpus", 1, "")
	memoryMB := f.Int("memory-mb", 512, "")
	diskMB := f.Int("disk-mb", 1024, "")
	maxInstances := f.Int("max-instances", 8, "")
	maxSnapshots := f.Int("max-snapshots", 32, "")
	memoryPoolMB := f.Int("memory-pool-mb", 0, "")
	portMin := f.Int("port-min", 6000, "")
	portMax := f.Int("port-max", 6999, "")
	binDir := f.String("bin-dir", "/usr/local/bin", "")
	fcPath := f.String("firecracker", "/opt/cellglen/firecracker", "")
	kernelPath := f.String("kernel", "/opt/cellglen/vmlinux", "")
	helperPath := f.String("helper", "", "")
	nodeUID := f.Int("node-uid", os.Geteuid(), "")
	uidBase := f.Int("uid-base", defaultJailUIDBase, "")
	slots := f.Int("slots", defaultJailSlots, "")
	vmmStateDir := f.String("vmm-state-dir", "/var/lib/cellglen-vmm", "")
	cgroupRoot := f.String("cgroup-root", "/sys/fs/cgroup/cellglen-workload", "")
	cpuQuotaUS := f.Uint64("cpu-quota-us", 0, "")
	cpuPeriodUS := f.Uint64("cpu-period-us", 100000, "")
	cpuWeight := f.Uint64("cpu-weight", 100, "")
	var controlAddrs, controlCIDRs stringList
	f.Var(&controlAddrs, "control-address", "")
	f.Var(&controlCIDRs, "control-cidr", "")
	var tlsHosts stringList
	f.Var(&tlsHosts, "tls-host", "")
	sandboxDomain := f.String("sandbox-domain", "", "")
	enableDiskQuota := f.Bool("enable-disk-quota", false, "")
	diskPoolGB := f.Int("disk-pool-gb", 20, "")
	diskHeadroomGB := f.Int("disk-headroom-gb", 4, "")
	diskRecoveryGB := f.Int("disk-recovery-gb", 2, "")
	diskCacheGB := f.Int("disk-cache-gb", 8, "")
	diskInodePool := f.Int64("disk-inode-pool", 200000, "")
	diskMaxInodes := f.Int64("disk-max-sandbox-inodes", 65536, "")
	egressAuditGroup := f.Int("egress-audit-group", 42, "")
	egressAuditRate := f.Int("egress-audit-rate", 100, "")
	certDays := f.Int("cert-days", 365, "")
	stopTimeout := f.Int("systemd-stop-timeout", 31, "")
	setDefaultProfile := f.Bool("set-default-profile", false, "")

	if err := f.Parse(args); err != nil {
		return o, helpNone, flagParseHint(err)
	}
	if f.NArg() != 0 {
		return o, helpNone, hintErr("unexpected positional argument")
	}
	httpPorts, err := parseHTTPPortFlags(httpPortFlags)
	if err != nil {
		return o, helpNone, err
	}
	templateAliases, err := parseTemplateAliasFlags(aliasFlags)
	if err != nil {
		return o, helpNone, err
	}

	targetDir := *dir
	if targetDir == "" {
		home, err := os.UserHomeDir()
		if err != nil || !isCanonicalAbs(home) {
			return o, helpNone, hintErr("cannot determine home directory; pass --dir")
		}
		targetDir = filepath.Join(home, "cellglen-local")
	}
	if !isCanonicalAbs(targetDir) {
		return o, helpNone, hintErr("--dir must be an absolute canonical path")
	}

	host, portStr, err := net.SplitHostPort(*listen)
	if err != nil || host == "" {
		return o, helpNone, hintErr("--listen must be a valid host:port")
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 || portStr != strconv.Itoa(portNum) {
		return o, helpNone, hintErr("--listen port must be 1..65535")
	}

	if !identifier(*clusterID) || !identifier(*controllerIdentity) || !identifier(*profileName) || !identifier(*templateID) {
		return o, helpNone, hintErr("invalid identifier for --cluster-id, --controller-identity, --profile-name, or --template-id")
	}

	tplDir := *templateDir
	if tplDir == "" {
		tplDir = filepath.Join(targetDir, "templates", *templateID)
	}
	if !isCanonicalAbs(tplDir) {
		return o, helpNone, hintErr("--template-dir must be an absolute canonical path")
	}
	if !validSystemdExecPath(*binDir) || !validSystemdExecPath(filepath.Join(*binDir, "cellglen")) {
		return o, helpNone, errInput
	}
	resolvedHelper := *helperPath
	if resolvedHelper == "" {
		resolvedHelper = filepath.Join(*binDir, "vmm-helper")
	}
	if !validSudoersHelperPath(resolvedHelper) {
		return o, helpNone, hintErr("--helper must be a canonical absolute path to vmm-helper")
	}
	for _, p := range []string{*fcPath, *kernelPath, resolvedHelper, *vmmStateDir, *cgroupRoot} {
		if !isCanonicalAbs(p) {
			return o, helpNone, errInput
		}
	}
	if !strings.HasPrefix(*cgroupRoot, "/sys/fs/cgroup/") {
		return o, helpNone, hintErr("--cgroup-root must be under /sys/fs/cgroup/")
	}

	if *vcpus < 1 || *vcpus > 32 || *memoryMB < 128 || *memoryMB > 1048576 || *diskMB < 1 || *diskMB > 1048576 {
		return o, helpNone, errInput
	}
	if *maxInstances < 1 || *maxInstances > 1024 || *maxSnapshots < 1 || *maxSnapshots > 1024 {
		return o, helpNone, errInput
	}
	memoryPoolExplicit := false
	f.Visit(func(fl *flag.Flag) {
		if fl.Name == "memory-pool-mb" {
			memoryPoolExplicit = true
		}
	})
	resolvedMemoryPoolMB, err := resolveMemoryPoolMB(*memoryPoolMB, *memoryMB, memoryPoolExplicit)
	if err != nil {
		return o, helpNone, err
	}
	domain, err := normalizeSandboxDomainFlag(*sandboxDomain)
	if err != nil {
		return o, helpNone, err
	}
	if *portMin < 1024 || *portMax > 65535 || *portMax < *portMin {
		return o, helpNone, errInput
	}
	if *nodeUID <= 0 || *nodeUID == 65535 {
		return o, helpNone, errInput
	}
	if *uidBase < 100000 || *slots < 1 || *slots > 32767 || *slots < *maxInstances || *uidBase > (1<<31-2)-*slots {
		return o, helpNone, errInput
	}
	if int64(*nodeUID) > int64(*uidBase) && int64(*nodeUID) <= int64(*uidBase)+int64(*slots) {
		return o, helpNone, errInput
	}
	if *egressAuditGroup < 1 || *egressAuditGroup > 65535 || *egressAuditRate < 1 || *egressAuditRate > 10000 {
		return o, helpNone, errInput
	}
	if *certDays < 1 || *certDays > 3650 || *stopTimeout < 31 {
		return o, helpNone, errInput
	}
	if *cpuPeriodUS < 1000 || *cpuPeriodUS > 1000000 || *cpuWeight < 1 || *cpuWeight > 10000 {
		return o, helpNone, errInput
	}
	cpuQuotaExplicit := false
	f.Visit(func(fl *flag.Flag) {
		if fl.Name == "cpu-quota-us" {
			cpuQuotaExplicit = true
		}
	})
	resolvedCPUQuota := resolveCPUQuota(*cpuQuotaUS, *cpuPeriodUS, *vcpus, cpuQuotaExplicit)
	if resolvedCPUQuota < 1000 || resolvedCPUQuota > math.MaxInt64 {
		return o, helpNone, errInput
	}

	var controls []netip.Addr
	var prefixes []netip.Prefix
	if len(controlAddrs)+len(controlCIDRs) == 0 {
		controls = defaultControlAddresses(host)
	} else {
		controls, prefixes, err = parseControlInventory(controlAddrs, controlCIDRs)
		if err != nil {
			return o, helpNone, err
		}
	}

	// Build SANs (always includes localhost, 127.0.0.1, ::1, plus listen host and --tls-host).
	dnsSet := map[string]bool{"localhost": true}
	ipSet := map[string]net.IP{
		"127.0.0.1": net.ParseIP("127.0.0.1"),
		"::1":       net.ParseIP("::1"),
	}
	addSAN := func(h string) error {
		h = strings.TrimSpace(h)
		if h == "" || strings.ContainsAny(h, " \t\r\n/\\@") {
			return errInput
		}
		if ip := net.ParseIP(h); ip != nil {
			if ip.IsUnspecified() || ip.IsMulticast() {
				return errInput
			}
			ipSet[ip.String()] = ip
			return nil
		}
		if strings.ContainsRune(h, ':') {
			return errInput
		}
		dnsSet[strings.ToLower(h)] = true
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsMulticast() {
			return o, helpNone, errInput
		}
		if !ip.IsUnspecified() {
			ipSet[ip.String()] = ip
		}
	} else if host != "" {
		if err := addSAN(host); err != nil {
			return o, helpNone, errInput
		}
	}
	for _, h := range tlsHosts {
		if err := addSAN(h); err != nil {
			return o, helpNone, errInput
		}
	}
	extraDNS := make([]string, 0, len(dnsSet))
	for d := range dnsSet {
		extraDNS = append(extraDNS, d)
	}
	slices.Sort(extraDNS)
	ipKeys := make([]string, 0, len(ipSet))
	for k := range ipSet {
		ipKeys = append(ipKeys, k)
	}
	slices.Sort(ipKeys)
	extraIPs := make([]net.IP, 0, len(ipKeys))
	for _, k := range ipKeys {
		extraIPs = append(extraIPs, ipSet[k])
	}

	if *enableDiskQuota {
		const maxDiskGB = math.MaxInt64 / (1 << 30) / 4
		if *diskPoolGB < 1 || *diskPoolGB > maxDiskGB ||
			*diskHeadroomGB < 1 || *diskHeadroomGB > maxDiskGB ||
			*diskRecoveryGB < 1 || *diskRecoveryGB > maxDiskGB ||
			*diskCacheGB < 1 || *diskCacheGB > maxDiskGB ||
			*diskInodePool < 64 || *diskInodePool > math.MaxInt64/4 ||
			*diskMaxInodes < 1 || *diskMaxInodes > math.MaxUint32 {
			return o, helpNone, errInput
		}
		if int64(*diskPoolGB)*1024 < int64(*diskMB) {
			return o, helpNone, errInput
		}
	}

	// Ensure templateDir does not collide with any authority directory under targetDir.
	for _, reserved := range []string{
		targetDir,
		filepath.Join(targetDir, "data"),
		filepath.Join(targetDir, "data", "execution"),
		filepath.Join(targetDir, "resources"),
		filepath.Join(targetDir, "home"),
		filepath.Join(targetDir, "config"),
		filepath.Join(targetDir, "tls"),
		filepath.Join(targetDir, "client"),
	} {
		if tplDir == reserved {
			return o, helpNone, errInput
		}
	}

	o = initOptions{
		dir:                targetDir,
		listen:             *listen,
		sandboxDomain:      domain,
		clusterID:          *clusterID,
		controllerIdentity: *controllerIdentity,
		profileName:        *profileName,
		templateID:         *templateID,
		templateDir:        tplDir,
		templateAliases:    templateAliases,
		httpPorts:          httpPorts,
		vcpus:              *vcpus,
		memoryMB:           *memoryMB,
		diskMB:             *diskMB,
		maxInstances:       *maxInstances,
		maxSnapshots:       *maxSnapshots,
		memoryPoolMB:       resolvedMemoryPoolMB,
		portMin:            *portMin,
		portMax:            *portMax,
		binDir:             *binDir,
		firecrackerPath:    *fcPath,
		kernelPath:         *kernelPath,
		helperPath:         resolvedHelper,
		nodeUID:            *nodeUID,
		uidBase:            *uidBase,
		slots:              *slots,
		vmmStateDir:        *vmmStateDir,
		cgroupRoot:         *cgroupRoot,
		cpuQuotaUS:         resolvedCPUQuota,
		cpuQuotaExplicit:   cpuQuotaExplicit,
		cpuPeriodUS:        *cpuPeriodUS,
		cpuWeight:          *cpuWeight,
		controlAddresses:   controls,
		controlCIDRs:       prefixes,
		extraDNS:           extraDNS,
		extraIPs:           extraIPs,
		enableDiskQuota:    *enableDiskQuota,
		diskPoolGB:         *diskPoolGB,
		diskHeadroomGB:     *diskHeadroomGB,
		diskRecoveryGB:     *diskRecoveryGB,
		diskCacheGB:        *diskCacheGB,
		diskInodePool:      *diskInodePool,
		diskMaxInodes:      *diskMaxInodes,
		egressAuditGroup:   *egressAuditGroup,
		egressAuditRate:    *egressAuditRate,
		certDays:           *certDays,
		systemdStopTimeout: *stopTimeout,
		setDefaultProfile:  *setDefaultProfile,
	}
	if _, err := buildInitNodeResources(o, filepath.Join(targetDir, "resources"), filepath.Join(targetDir, "home")); err != nil {
		return initOptions{}, helpNone, errInput
	}
	return o, helpNone, nil
}

func defaultStartupCPUWeight(steadyWeight uint64) uint64 {
	return min(uint64(10000), max(steadyWeight*10, uint64(1000)))
}

func buildInitNodeResources(opts initOptions, resourcesDir, homeDir string) (worker.NodeResourceConfig, error) {
	nodeRes := worker.NodeResourceConfig{
		StateDir:               resourcesDir,
		MemoryPolicy:           worker.Guaranteed,
		MemoryPoolBytes:        int64(opts.memoryPoolMB) * fctemplate.MiB,
		StartupCPUMilliPerVCPU: 1000,
		StartupMemoryPercent:   100,
		RuntimeCPU: &worker.RuntimeCPUConfig{
			Root:          opts.cgroupRoot,
			QuotaUS:       opts.cpuQuotaUS,
			PeriodUS:      opts.cpuPeriodUS,
			Weight:        opts.cpuWeight,
			StartupWeight: defaultStartupCPUWeight(opts.cpuWeight),
			ScaleByVCPU:   !opts.cpuQuotaExplicit,
		},
	}
	if opts.enableDiskQuota {
		const giB = int64(1 << 30)
		poolBytes := int64(opts.diskPoolGB) * giB
		maxSandboxBytes := max(int64(opts.diskMB)*fctemplate.MiB, min(4*giB, poolBytes))
		nodeRes.Disk = &worker.DiskQuotaConfig{
			Root:                  homeDir,
			PoolBytes:             poolBytes,
			HeadroomBytes:         int64(opts.diskHeadroomGB) * giB,
			RecoveryReserveBytes:  int64(opts.diskRecoveryGB) * giB,
			InodePool:             opts.diskInodePool,
			HeadroomInodes:        max(int64(1000), opts.diskInodePool/20),
			RecoveryReserveInodes: max(int64(500), opts.diskInodePool/40),
			MaxSandboxDiskBytes:   maxSandboxBytes,
			MaxSandboxInodes:      opts.diskMaxInodes,
			PerSandboxHostInodes:  32,
			CacheBudgetBytes:      int64(opts.diskCacheGB) * giB,
			CacheBudgetInodes:     max(int64(1000), opts.diskInodePool/10),
		}
	}
	return worker.NormalizeResourceConfigFields(nodeRes)
}

func runInit(args []string, mode string, out, diag io.Writer) int {
	opts, hk, err := parseInitArgs(args)
	if hk == helpAdv {
		return writeHelp(out, initHelp)
	}
	if hk == helpPrimary {
		return writeHelp(out, initPrimaryHelp)
	}
	emitInit := func(data any, code, hint string, exit int) int {
		r := envelope{SchemaVersion: 1, Command: "init", Status: "succeeded", Data: data}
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
			} else if res, ok := data.(initResult); ok {
				e = writeInitTable(out, res)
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
		return emitInit(nil, "unsupported_output", "", 2)
	}
	if err != nil {
		return emitInit(nil, "invalid_arguments", errorHint(err), 2)
	}
	res, code, hint, exit := executeInit(opts)
	if code != "" {
		return emitInit(nil, code, hint, exit)
	}
	return emitInit(res, "", "", 0)
}

func writeInitTable(out io.Writer, res initResult) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Initialized single-host local CellGlen deployment in %s\n", res.Dir)
	fmt.Fprintf(&b, "  sandboxd config:      %s\n", res.SandboxdConfig)
	fmt.Fprintf(&b, "  vmm-helper candidate: %s\n", res.VMMHelperCandidate)
	fmt.Fprintf(&b, "  systemd unit:         %s\n", res.SystemdUnit)
	fmt.Fprintf(&b, "  client profile:       %s\n", res.ClientProfile)
	if res.DefaultProfilePath != "" {
		fmt.Fprintf(&b, "  default profile:      %s\n", res.DefaultProfilePath)
	}
	fmt.Fprintf(&b, "  private API key file: %s (mode 0600; not printed)\n", res.APIKeyFile)
	fmt.Fprintf(&b, "  API key SHA-256:      %s\n", res.APIKeySHA256)
	fmt.Fprintf(&b, "  local CA certificate: %s\n", res.CAFile)
	fmt.Fprintf(&b, "  management origin:    %s\n", res.ManagementOrigin)
	fmt.Fprintf(&b, "  default template:     %s (%s)\n", res.TemplateID, res.TemplateDir)
	if res.SandboxDomain != "" {
		fmt.Fprintf(&b, "  sandbox domain:       %s\n", res.SandboxDomain)
	}
	fmt.Fprintf(&b, "  RAM pool:             %d MiB\n", res.MemoryPoolMB)
	fmt.Fprintf(&b, "  runtime CPU cgroup:   %s (default template cpu.max=%d %d, weight=%d)\n", res.CgroupRoot, res.CPUQuotaUS, res.CPUPeriodUS, res.CPUWeight)
	fmt.Fprintf(&b, "  egress policy:        %s (NFLOG audit group %d)\n", res.EgressMode, res.EgressAuditGroup)
	fmt.Fprintf(&b, "  R1 disk quota:        %t\n", res.DiskQuotaEnabled)
	fmt.Fprintln(&b, "\nNext steps (run privileged host steps explicitly as root):")
	for i, step := range res.NextSteps {
		fmt.Fprintf(&b, "  %d. %s\n", i+1, step)
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func executeInit(opts initOptions) (initResult, string, string, int) {
	var res initResult
	if err := prepareEmptyTargetDir(opts.dir); err != nil {
		if errors.Is(err, errTargetNotEmpty) {
			return res, "target_dir_not_empty", "target directory is not empty: " + opts.dir, 2
		}
		if errors.Is(err, errUnsafeParent) {
			return res, "untrusted_target_parent", "parent directory has unsafe permissions or ownership", 2
		}
		return res, "init_dir_failed", "", 1
	}

	configDir := filepath.Join(opts.dir, "config")
	tlsDir := filepath.Join(opts.dir, "tls")
	clientDir := filepath.Join(opts.dir, "client")
	dataDir := filepath.Join(opts.dir, "data")
	resourcesDir := filepath.Join(opts.dir, "resources")
	homeDir := filepath.Join(opts.dir, "home")
	templatesParent := filepath.Join(opts.dir, "templates")

	for _, d := range []struct {
		path string
		mode os.FileMode
	}{
		{configDir, 0700},
		{tlsDir, 0700},
		{clientDir, 0700},
		{dataDir, 0700},
		{resourcesDir, 0700},
		{homeDir, 0700},
		{templatesParent, 0755},
	} {
		if err := createExactDir(d.path, d.mode); err != nil {
			return res, "init_dir_failed", "", 1
		}
	}

	// Generate local self-signed TLS CA, server cert/key, and operator client cert/key.
	pki, err := generateLocalPKI(opts)
	if err != nil {
		return res, "tls_generation_failed", "", 1
	}

	caCertPath := filepath.Join(tlsDir, "ca.crt")
	caKeyPath := filepath.Join(tlsDir, "ca.key")
	serverCertPath := filepath.Join(tlsDir, "server.crt")
	serverKeyPath := filepath.Join(tlsDir, "server.key")
	opCertPath := filepath.Join(clientDir, "operator.crt")
	opKeyPath := filepath.Join(clientDir, "operator.key")

	for _, f := range []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{caCertPath, pki.caCertPEM, 0644},
		{caKeyPath, pki.caKeyPEM, 0600},
		{serverCertPath, pki.serverCertPEM, 0644},
		{serverKeyPath, pki.serverKeyPEM, 0600},
		{opCertPath, pki.operatorCertPEM, 0600},
		{opKeyPath, pki.operatorKeyPEM, 0600},
	} {
		if err := writeNewFile(f.path, f.data, f.mode); err != nil {
			return res, "write_failed", "", 1
		}
	}

	// Generate random 256-bit API key; store raw key ONLY in private 0600 file.
	rawSecret := make([]byte, 32)
	if _, err := rand.Read(rawSecret); err != nil {
		return res, "entropy_failed", "", 1
	}
	rawAPIKey := "cg_" + hex.EncodeToString(rawSecret)
	keyDigest := sha256.Sum256([]byte(rawAPIKey))
	apiKeySHA256 := hex.EncodeToString(keyDigest[:])

	apiKeyPath := filepath.Join(clientDir, "api-key")
	if err := writeNewFile(apiKeyPath, []byte(rawAPIKey+"\n"), 0600); err != nil {
		return res, "write_failed", "", 1
	}

	// Build sandboxd.json (single-host local mode, zero PostgreSQL, zero MinIO).
	nodeRes, err := buildInitNodeResources(opts, resourcesDir, homeDir)
	if err != nil {
		return res, "invalid_arguments", "", 2
	}

	sandboxdCfg := server.Config{
		Listen:                       opts.listen,
		SandboxDomain:                opts.sandboxDomain,
		DataDir:                      dataDir,
		TemplateID:                   opts.templateID,
		TemplateAliases:              opts.templateAliases,
		HTTPPorts:                    opts.httpPorts,
		ManagementBodyTimeoutSeconds: 10,
		DefaultTimeoutSeconds:        300,
		MaxTimeoutSeconds:            3600,
		MaxInstances:                 opts.maxInstances,
		MaxSnapshots:                 opts.maxSnapshots,
		PortMin:                      opts.portMin,
		PortMax:                      opts.portMax,
		ClusterID:                    opts.clusterID,
		ControllerIdentity:           opts.controllerIdentity,
		APIKeySHA256:                 apiKeySHA256,
		DefaultStorageMode:           "none",
		TLS: &nodeagent.TLSFiles{
			CertFile: serverCertPath,
			KeyFile:  serverKeyPath,
			CAFile:   caCertPath,
		},
		Worker: worker.Config{
			Firecracker:             opts.firecrackerPath,
			Kernel:                  opts.kernelPath,
			Helper:                  opts.helperPath,
			Home:                    homeDir,
			CPUCount:                opts.vcpus,
			MemoryMB:                opts.memoryMB,
			DiskSizeMB:              opts.diskMB,
			OperationTimeoutSeconds: 60,
			Templates: []worker.TemplateConfig{{
				ID:         opts.templateID,
				Dir:        opts.templateDir,
				CPUCount:   opts.vcpus,
				MemoryMB:   opts.memoryMB,
				DiskSizeMB: opts.diskMB,
			}},
		},
		NodeResources: nodeRes,
	}

	sandboxdBytes, err := json.MarshalIndent(sandboxdCfg, "", "  ")
	if err != nil {
		return res, "encode_failed", "", 1
	}
	sandboxdBytes = append(sandboxdBytes, '\n')
	sandboxdPath := filepath.Join(configDir, "sandboxd.json")
	if err := writeNewFile(sandboxdPath, sandboxdBytes, 0600); err != nil {
		return res, "write_failed", "", 1
	}

	// Self-verify generated sandboxd.json via server.Load + NormalizeConfigFields + deploymentcheck.
	loadedCfg, err := server.Load(sandboxdPath)
	if err != nil {
		return res, "self_check_failed", "", 1
	}
	if _, err := server.NormalizeConfigFields(loadedCfg); err != nil {
		return res, "self_check_failed", "", 1
	}
	if chk := deploymentcheck.Check(deploymentcheck.Options{Controller: sandboxdPath, Local: true}); !chk.OK {
		return res, "self_check_failed", "", 1
	}

	// Build vmm-helper.json candidate (deny-by-default N1 egress + NFLOG audit enabled).
	maxCaptureMiB := max(int64(1024), int64(opts.memoryMB)+512)
	helperCfg := firecracker.JailConfig{
		UIDBase:          opts.uidBase,
		Slots:            opts.slots,
		NodeUID:          opts.nodeUID,
		Home:             homeDir,
		Firecracker:      opts.firecrackerPath,
		Kernel:           opts.kernelPath,
		CgroupRoot:       opts.cgroupRoot,
		StateDir:         opts.vmmStateDir,
		MaxCaptureMiB:    maxCaptureMiB,
		ControlAddresses: opts.controlAddresses,
		ControlCIDRs:     opts.controlCIDRs,
		Egress: egress.Ceiling{
			Version: egress.SchemaVersion,
			Mode:    egress.Deny,
		},
		EgressAudit: &firecracker.EgressAuditConfig{
			Group:                 uint16(opts.egressAuditGroup),
			DeniedEventsPerSecond: uint32(opts.egressAuditRate),
		},
	}
	helperBytes, err := json.MarshalIndent(helperCfg, "", "  ")
	if err != nil {
		return res, "encode_failed", "", 1
	}
	helperBytes = append(helperBytes, '\n')
	if _, err := firecracker.DecodeJailConfig(helperBytes); err != nil {
		return res, "self_check_failed", "", 1
	}
	helperCandidatePath := filepath.Join(configDir, "vmm-helper.json")
	if err := writeNewFile(helperCandidatePath, helperBytes, 0600); err != nil {
		return res, "write_failed", "", 1
	}

	// Render hardened systemd unit for local-mode sandboxd.
	unitContent := renderLocalSystemdUnit(opts, sandboxdPath)
	unitPath := filepath.Join(configDir, "cellglen-local.service")
	if err := writeNewFile(unitPath, unitContent, 0600); err != nil {
		return res, "write_failed", "", 1
	}

	// Build client CLI profile (ready for cellglen --config <dir>/client/config.json ...).
	mgmtOrigin := originForListen(opts.listen, opts.extraDNS)
	prof := profile{
		ClusterID:         opts.clusterID,
		ManagementOrigin:  mgmtOrigin,
		DataOrigin:        mgmtOrigin,
		SandboxDomain:     opts.sandboxDomain,
		CAFile:            caCertPath,
		ManagementKeyFile: apiKeyPath,
		Timeout:           30,
	}
	prof.OperatorTLS.CertFile = opCertPath
	prof.OperatorTLS.KeyFile = opKeyPath
	prof.Defaults.TemplateID = opts.templateID
	prof.Defaults.Timeout = 300
	pf := profileFile{
		Version:  1,
		Current:  opts.profileName,
		Profiles: map[string]profile{opts.profileName: prof},
	}
	profileBytes, err := json.MarshalIndent(pf, "", "  ")
	if err != nil {
		return res, "encode_failed", "", 1
	}
	profileBytes = append(profileBytes, '\n')
	clientProfilePath := filepath.Join(clientDir, "config.json")
	if err := writeNewFile(clientProfilePath, profileBytes, 0600); err != nil {
		return res, "write_failed", "", 1
	}
	if _, err := loadProfile(clientProfilePath, opts.profileName); err != nil {
		return res, "self_check_failed", "", 1
	}

	var defaultProfilePath string
	if opts.setDefaultProfile {
		dp, err := installDefaultProfile(opts.profileName, prof)
		if err != nil {
			return res, "default_profile_failed", errorHint(err), 1
		}
		defaultProfilePath = dp
	}

	rootCellglenBin := filepath.Join(filepath.Dir(opts.helperPath), "cellglen")
	cellglenBin := filepath.Join(opts.binDir, "cellglen")
	artifactsDir := filepath.Dir(opts.firecrackerPath)
	parentQuotaUS, _ := computeNodeParentCPUMax(nodeRes.RuntimeCPU, opts.maxInstances, opts.vcpus)
	defaultQuotaUS, _ := computeNodeParentCPUMax(nodeRes.RuntimeCPU, 1, opts.vcpus)
	createCmd := fmt.Sprintf("%s --config %s sandbox create --template %s --storage-mode none", cellglenBin, clientProfilePath, opts.templateID)
	if defaultProfilePath != "" {
		createCmd = fmt.Sprintf("%s sandbox create --storage-mode none", cellglenBin)
	}
	nextSteps := []string{
		fmt.Sprintf("Fetch and SHA-256 verify pinned Firecracker and FUSE guest kernel (skips files already verified): sudo %s artifacts fetch --out %s", rootCellglenBin, artifactsDir),
		fmt.Sprintf("Provision host privileges (fs.protected_hardlinks=1, nosuid,noexec %s, delegated %s with cgroup.subtree_control +cpu and cpu.max=%d %d, visudo-validated sudoers for ONLY %s never cellglen, /etc/cellglen/vmm-helper.json, and systemd unit): sudo %s host setup --dir %s --install-systemd", opts.vmmStateDir, opts.cgroupRoot, parentQuotaUS, opts.cpuPeriodUS, opts.helperPath, rootCellglenBin, opts.dir),
		fmt.Sprintf("Run read-only host and config readiness checks: %s doctor --dir %s", cellglenBin, opts.dir),
		fmt.Sprintf("Capture your first pristine template using an administrator-prepared --rootfs ext4 image (auto-detects bundled envd): %s template build --id %s --rootfs /path/to/rootfs.ext4 --out %s --helper %s --vcpus %d --memory %d --disk-size-mib %d", cellglenBin, opts.templateID, opts.templateDir, opts.helperPath, opts.vcpus, opts.memoryMB, opts.diskMB),
		fmt.Sprintf("Start local controller (sudo %s service start --enable, or foreground: %s serve controller -config %s) and create your first sandbox: %s", rootCellglenBin, cellglenBin, sandboxdPath, createCmd),
	}

	return initResult{
		Dir:                opts.dir,
		ClusterID:          opts.clusterID,
		Listen:             opts.listen,
		SandboxDomain:      opts.sandboxDomain,
		MemoryPoolMB:       opts.memoryPoolMB,
		ManagementOrigin:   mgmtOrigin,
		TemplateID:         opts.templateID,
		TemplateDir:        opts.templateDir,
		SandboxdConfig:     sandboxdPath,
		VMMHelperCandidate: helperCandidatePath,
		SystemdUnit:        unitPath,
		ClientProfile:      clientProfilePath,
		DefaultProfilePath: defaultProfilePath,
		APIKeyFile:         apiKeyPath,
		APIKeySHA256:       apiKeySHA256,
		CAFile:             caCertPath,
		ServerCertFile:     serverCertPath,
		CgroupRoot:         opts.cgroupRoot,
		CPUQuotaUS:         defaultQuotaUS,
		CPUPeriodUS:        opts.cpuPeriodUS,
		CPUWeight:          opts.cpuWeight,
		DiskQuotaEnabled:   opts.enableDiskQuota,
		EgressMode:         string(egress.Deny),
		EgressAuditGroup:   uint16(opts.egressAuditGroup),
		NextSteps:          nextSteps,
	}, "", "", 0
}

func originForListen(listen string, extraDNS []string) string {
	host, port, _ := net.SplitHostPort(listen)
	ip := net.ParseIP(host)
	if ip != nil && ip.IsUnspecified() {
		if ip.To4() != nil {
			host = "127.0.0.1"
		} else {
			host = "::1"
		}
		for _, d := range extraDNS {
			if d != "localhost" {
				host = d
				break
			}
		}
	}
	return "https://" + net.JoinHostPort(host, port)
}

var (
	errTargetNotEmpty = errors.New("target directory is not empty")
	errUnsafeParent   = errors.New("untrusted target parent")
)

func prepareEmptyTargetDir(dir string) error {
	parent := filepath.Dir(dir)
	for cur := parent; ; cur = filepath.Dir(cur) {
		st, err := os.Lstat(cur)
		if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return errUnsafeParent
		}
		s, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			return errUnsafeParent
		}
		if s.Uid != 0 && s.Uid != uint32(os.Geteuid()) {
			return errUnsafeParent
		}
		if st.Mode().Perm()&0022 != 0 && st.Mode()&os.ModeSticky == 0 {
			return errUnsafeParent
		}
		if cur == "/" {
			break
		}
	}
	st, err := os.Lstat(dir)
	if err == nil {
		if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return errTargetNotEmpty
		}
		s, ok := st.Sys().(*syscall.Stat_t)
		if !ok || s.Uid != uint32(os.Geteuid()) || st.Mode().Perm()&0022 != 0 {
			return errUnsafeParent
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		if len(entries) != 0 {
			return errTargetNotEmpty
		}
		return os.Chmod(dir, 0700)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	return os.Chmod(dir, 0700)
}

func createExactDir(path string, mode os.FileMode) error {
	if err := os.Mkdir(path, mode); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

func writeNewFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

type localPKI struct {
	caCertPEM       []byte
	caKeyPEM        []byte
	serverCertPEM   []byte
	serverKeyPEM    []byte
	operatorCertPEM []byte
	operatorKeyPEM  []byte
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if n.Sign() <= 0 {
		n.SetInt64(1)
	}
	return n, nil
}

func subjectKeyID(pub any) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(spki)
	return sum[:20], nil
}

func encodePrivateKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func generateLocalPKI(opts initOptions) (localPKI, error) {
	var out localPKI
	now := time.Now().UTC()
	notBefore := now.Add(-5 * time.Minute)
	notAfter := now.Add(time.Duration(opts.certDays) * 24 * time.Hour)
	caNotAfter := now.Add(time.Duration(max(3650, opts.certDays)) * 24 * time.Hour)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return out, err
	}
	caSerial, err := randomSerial()
	if err != nil {
		return out, err
	}
	caSKI, err := subjectKeyID(&caKey.PublicKey)
	if err != nil {
		return out, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "cellglen-" + opts.clusterID + "-local-ca", Organization: []string{"CellGlen Local"}},
		NotBefore:             notBefore,
		NotAfter:              caNotAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		SubjectKeyId:          caSKI,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return out, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return out, err
	}
	out.caCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if out.caKeyPEM, err = encodePrivateKeyPEM(caKey); err != nil {
		return out, err
	}

	// Server leaf certificate (used by sandboxd HTTPS listener & controller identity).
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return out, err
	}
	srvSerial, err := randomSerial()
	if err != nil {
		return out, err
	}
	srvSKI, err := subjectKeyID(&srvKey.PublicKey)
	if err != nil {
		return out, err
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          srvSerial,
		Subject:               pkix.Name{CommonName: opts.controllerIdentity, Organization: []string{"CellGlen Local"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          srvSKI,
		AuthorityKeyId:        caCert.SubjectKeyId,
		DNSNames:              withSandboxSAN(opts.extraDNS, opts.sandboxDomain),
		IPAddresses:           opts.extraIPs,
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		return out, err
	}
	out.serverCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	if out.serverKeyPEM, err = encodePrivateKeyPEM(srvKey); err != nil {
		return out, err
	}

	// Separate operator client leaf certificate (used by cellglen mTLS role endpoints).
	opKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return out, err
	}
	opSerial, err := randomSerial()
	if err != nil {
		return out, err
	}
	opSKI, err := subjectKeyID(&opKey.PublicKey)
	if err != nil {
		return out, err
	}
	opTmpl := &x509.Certificate{
		SerialNumber:          opSerial,
		Subject:               pkix.Name{CommonName: opts.controllerIdentity, Organization: []string{"CellGlen Local"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          opSKI,
		AuthorityKeyId:        caCert.SubjectKeyId,
	}
	opDER, err := x509.CreateCertificate(rand.Reader, opTmpl, caCert, &opKey.PublicKey, caKey)
	if err != nil {
		return out, err
	}
	out.operatorCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: opDER})
	if out.operatorKeyPEM, err = encodePrivateKeyPEM(opKey); err != nil {
		return out, err
	}
	return out, nil
}

func quoteSystemdArg(value string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, c := range []byte(value) {
		switch {
		case c == '%':
			b.WriteString("%%")
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 32 || c >= 127:
			fmt.Fprintf(&b, "\\x%02x", c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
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
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/helperpolicy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

const clusterHelp = `Usage: cellglen cluster SUBCOMMAND [OPTIONS]

Bootstrap and join multi-machine production CellGlen clusters (Controller +
N node-agent hosts + optional data-gateway) without hand-crafting OpenSSL CA
chains or multi-node JSON configs. CA private keys stay strictly on the
controller host and never enter node or gateway bundles.

Subcommands:
  cluster init               --dir ABS_DIR --advertise HOST:PORT --postgres-dsn-file ABS_FILE [OPTIONS]
  cluster controller-bundle  --cluster-dir ABS_DIR --advertise HOST:PORT --out ABS_TAR_GZ [OPTIONS]
  cluster node-bundle        --cluster-dir ABS_DIR --node-id ID --advertise HOST:PORT --out ABS_TAR_GZ [OPTIONS]
  cluster gateway-bundle     --cluster-dir ABS_DIR --advertise HOST:PORT --out ABS_TAR_GZ [OPTIONS]
  cluster join               --bundle FILE --dir ABS_DIR [--update [--replace-secrets-key] [--allow-ca-rotation]] [--dry-run]
  cluster status             --dir ABS_DIR
  cluster publish            --dir ABS_DIR [--force-offline-node ID] [--expected-revision N] [--dry-run]
  cluster node-remove        --cluster-dir ABS_DIR --node-id ID [--publish] [--force-offline] [--expected-revision N] [--dry-run]
  cluster renew-certs        --dir ABS_DIR [--cert-days N] [--dry-run]
  cluster rotate-api-key     --dir ABS_DIR [--revoke-previous] [--dry-run]

Run 'cellglen cluster <subcommand> --help' for detailed options.
`

const clusterInitHelp = `Usage: cellglen cluster init [OPTIONS]

Initialize a multi-machine CellGlen Controller directory with Public CA,
Internal Cluster Role CA (private keys remain strictly on the controller),
controller mTLS identity, operator client profile, controller.json, and a
hardened cellglen-controller.service unit. Signed control streams are enabled
automatically; controllers keep the private Ed25519 seed in ` + bundledStreamSigningKey + `.

Options:
  --dir ABS_DIR                 Target controller directory (required; must be empty/new)
  --cluster-id ID               Cluster identifier (default: cellglen)
  --listen HOST:PORT            HTTPS listen address (default: 0.0.0.0:<advertise-port>, 0.0.0.0:8443)
  --advertise HOST:PORT         Controller HTTPS advertise host:port reachable by nodes (required)
  --postgres-dsn-file ABS_FILE  Private 0600 file containing PostgreSQL DSN (required)
  --postgres-schema NAME        Optional PostgreSQL schema name
  --pg-tls-policy POLICY        External PostgreSQL TLS policy: strict | verify-ca | insecure (default: strict)
  --bin-dir ABS_DIR             Directory containing CellGlen binaries (default: /usr/local/bin)
  --controller-uid N            Non-root numeric UID for systemd unit (default: current euid or 1000)
  --tls-host HOST               Repeatable extra SAN DNS name or IP for controller cert
  --sandbox-domain DOMAIN       Sandbox DNS suffix with a wildcard TLS SAN (e.g. localhost)
  --controller-identity NAME    Controller TLS role CN (default: controller-management)
  --gateway-identity NAME       Data gateway TLS role CN (default: gateway-data)
  --template-id ID              Default logical template ID (default: base)
  --vcpus N                     Default template vCPUs (default: 1)
  --memory-mb N                 Default template memory MiB (default: 512)
  --disk-mb N                   Default template raw disk MiB (default: 1024)
  --cert-days N                 Certificate validity days 1..3650 (default: 365)
  --systemd-stop-timeout N      systemd TimeoutStopSec >= 31 (default: 31)
  --set-default-profile         Write/update ~/.config/cellglen/config.json as default profile
  --dry-run                     Validate inputs and show planned outputs without writing files
`

const clusterNodeBundleHelp = `Usage: cellglen cluster node-bundle [OPTIONS]

Sign a worker node mTLS certificate using the Controller's Cluster Role CA
(never copying any CA private key into the bundle), register or update the
node in <cluster-dir>/config/controller.json, and pack a private 0600 .tar.gz
bundle ready for 'cellglen cluster join' on the worker host.

Options:
  --cluster-dir ABS_DIR         Controller cluster directory from 'cluster init' (required)
  --node-id ID                  Canonical node slug (required)
  --listen HOST:PORT            Node agent HTTPS listen address (default: 0.0.0.0:<advertise-port>, 0.0.0.0:9443)
  --advertise HOST:PORT         Node agent HTTPS advertise host:port reachable by controller (required)
  --node-dir ABS_DIR            Default deployment directory on the worker host (default: /srv/cellglen-node)
  --node-uid N                  Non-root numeric UID running node-agent (default: 1000)
  --bin-dir ABS_DIR             Binary directory on the worker host (default: /usr/local/bin)
  --template-id ID              Logical template ID (default: cluster default template)
  --firecracker PATH            Pinned Firecracker binary path (default: /opt/cellglen/firecracker)
  --kernel PATH                 Pinned FUSE guest kernel path (default: /opt/cellglen/vmlinux)
  --helper PATH                 Root-owned vmm-helper path (default: <bin-dir>/vmm-helper)
  --uid-base N                  Jailed VMM UID range base >= 100000 (default: 2000000)
  --slots N                     Jailed VMM network/UID slots (default: 64)
  --vmm-state-dir PATH          Root-owned nosuid,noexec helper stateDir (default: /var/lib/cellglen-vmm)
  --cgroup-root PATH            Delegated cgroup v2 subtree (default: /sys/fs/cgroup/cellglen-workload)
  --cpu-quota-us N              Fixed quota us per sandbox (omit: one CPU period per vCPU;
                                0: fixed quota based on the default template's vCPUs)
  --cpu-period-us N             Per-sandbox cgroup v2 cpu.max period us 1000..1000000 (default: 100000)
  --cpu-weight N                Per-sandbox cgroup v2 cpu.weight 1..10000 (default: 100)
  --memory-pool-mb N            Guaranteed RAM pool MiB (default: auto from this host's MemTotal, up to 4096)
  --enable-disk-quota           Enroll R1 physical disk byte & inode quota on nodeResources.disk
  --disk-pool-gb N              R1 disk pool GiB when --enable-disk-quota is set (default: 20)
  --disk-headroom-gb N          R1 disk headroom GiB (default: 4)
  --disk-recovery-gb N          R1 disk recovery reserve GiB (default: 2)
  --disk-cache-gb N             R1 host cache budget GiB (default: 8)
  --disk-inode-pool N           R1 disk inode pool (default: 200000)
  --disk-max-sandbox-inodes N   R1 per-sandbox guest inode ceiling (default: 65536)
  --port-min N                  Start of legacy host port range (default: 6000)
  --port-max N                  End of legacy host port range (default: 6999)
  --max-instances N             Max concurrent sandboxes on this node (default: 16)
  --max-snapshots N             Max local snapshots on this node (default: 32)
  --egress-audit-group N        N1 NFLOG audit group 1..65535 (default: 42)
  --egress-audit-rate N         N1 denied audit events/sec 1..10000 (default: 100)
  --control-address IP          Control-plane IP for vmm-helper.json (repeatable, up to 256)
  --control-cidr CIDR           Canonical control-plane CIDR (repeatable, up to 64)
                                Without either flag, protect loopback and numeric controller/node endpoints
  --tls-host HOST               Repeatable extra SAN DNS name or IP for node cert
  --cert-days N                 Certificate validity days 1..3650 (default: cluster default)
  --out ABS_TAR_GZ              Output bundle .tar.gz path, written mode 0600 atomically (required)
`

const clusterControllerBundleHelp = `Usage: cellglen cluster controller-bundle [OPTIONS]

Sign a fresh per-replica Controller mTLS certificate using the primary
Controller's Cluster Role CA (never copying any CA private key into the
bundle), and pack the public CA certificates, replica config and systemd unit,
the primary's data/secrets.key, and its tls/stream-signing.key (if signing is
configured) into a private 0600 .tar.gz bundle.
Restore the original vault key before bundling an initialized primary whose
key is missing. Transfer the bundle privately and remove temporary copies.

Options:
  --cluster-dir ABS_DIR         Controller cluster directory from 'cluster init' (required)
  --advertise HOST:PORT         Replica controller HTTPS advertise host:port (required)
  --out ABS_TAR_GZ              Output bundle .tar.gz path, written mode 0600 atomically (required)
  --listen HOST:PORT            Replica controller HTTPS listen address (default: 0.0.0.0:<advertise-port>, 0.0.0.0:8443)
  --controller-dir ABS_DIR      Default deployment directory on replica host (default: /srv/cellglen-controller)
  --controller-uid N            Non-root numeric UID for systemd unit (default: current euid or 1000)
  --bin-dir ABS_DIR             Binary directory on replica host (default: /usr/local/bin)
  --postgres-dsn-file ABS_FILE  Optional PostgreSQL DSN file path on replica host (default: inherited from controller.json)
  --tls-host HOST               Repeatable extra SAN DNS name or IP (e.g. load-balancer hostname/VIP)
  --sandbox-domain DOMAIN       Sandbox DNS suffix with a wildcard TLS SAN (default: inherited)
  --cert-days N                 Certificate validity days 1..3650 (default: cluster default)
`

const clusterGatewayBundleHelp = `Usage: cellglen cluster gateway-bundle [OPTIONS]

Sign a Data Gateway public server certificate (Public CA) and internal mTLS
client certificate (Cluster Role CA) without ever copying CA private keys,
generate config/data-gateway.json and cellglen-data-gateway.service, and pack
a private 0600 .tar.gz bundle ready for 'cellglen cluster join'. Signed
clusters default to the controller directory without PostgreSQL or node pins.
Legacy unsigned clusters and explicit --node-incarnation use static pins.

Options:
  --cluster-dir ABS_DIR                 Controller cluster directory from 'cluster init' (required)
  --listen HOST:PORT                    Gateway public HTTPS listen address (default: 0.0.0.0:<advertise-port>, 0.0.0.0:8444)
  --advertise HOST:PORT                 Gateway public HTTPS advertise host:port (required)
  --gateway-dir ABS_DIR                 Default deployment directory on gateway host (default: /srv/cellglen-gateway)
  --gateway-uid N                       Non-root numeric UID for systemd unit (default: current euid or 1000)
  --bin-dir ABS_DIR                     Binary directory on gateway host (default: /usr/local/bin)
  --tls-host HOST                       Repeatable extra SAN DNS name or IP for gateway public cert
  --sandbox-domain DOMAIN               Sandbox DNS suffix with a wildcard TLS SAN (default: inherited)
  --node-incarnation NODE_ID=INC        Opt into static node pins; repeatable persisted incarnation from 'cellglen node list'
  --cert-days N                         Certificate validity days 1..3650 (default: cluster default)
  --out ABS_TAR_GZ                      Output bundle .tar.gz path, written mode 0600 atomically (required)
`

const clusterJoinHelp = `Usage: cellglen cluster join [OPTIONS]

Verify and extract a controller, node-agent, or data-gateway bundle produced by
'cellglen cluster controller-bundle', 'node-bundle', or 'gateway-bundle'.
Rejects symlinks, hardlinks, path traversal, unexpected entries, or CA private
keys before touching the target directory. Rewrites internal paths cleanly if
--dir differs from the bundle's defaultDir. Regenerate controller bundles
that predate data/secrets.key with the current 'cluster controller-bundle'.
Updates require existing Cluster Role CA trust and cannot add new roots.

Options:
  --bundle FILE          Path to the .tar.gz bundle file (required)
  --dir ABS_DIR          Target deployment directory (required; must be empty/new unless --update)
  --update               In-place refresh of config, TLS, and bundle manifest; preserves runtime data
                         except for explicitly replaced data/secrets.key and bridged stream signer rotation
  --replace-secrets-key  Allow replacing a different or invalid replica vault key (requires --update)
                         Existing vault records are not re-encrypted
  --allow-ca-rotation    Allow a Cluster Role CA change with a shared CA and write an audit receipt (requires --update)
  --dry-run              Validate and show the planned key action without extracting files
`

var clusterSlugRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
var gatewayIncarnationRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,100}$`)

const (
	maxBundleEntries           = 32
	maxBundleEntryBytes        = 4 << 20
	maxBundleUncompressedBytes = 16 << 20
)

type clusterState struct {
	SchemaVersion      int    `json:"schemaVersion"`
	ClusterID          string `json:"clusterId"`
	Listen             string `json:"listen"`
	Advertise          string `json:"advertise"`
	ControllerIdentity string `json:"controllerIdentity"`
	GatewayIdentity    string `json:"gatewayIdentity"`
	TemplateID         string `json:"templateId"`
	VCPUs              int    `json:"vcpus"`
	MemoryMB           int    `json:"memoryMB"`
	DiskMB             int    `json:"diskMB"`
	CertDays           int    `json:"certDays"`
	SystemdStopTimeout int    `json:"systemdStopTimeout"`
	BinDir             string `json:"binDir"`
}

type bundleManifest struct {
	SchemaVersion       int      `json:"schemaVersion"`
	Role                string   `json:"role"` // "controller", "node-agent", or "data-gateway"
	ClusterID           string   `json:"clusterId"`
	NodeID              string   `json:"nodeId,omitempty"`
	ControllerIdentity  string   `json:"controllerIdentity,omitempty"`
	GatewayIdentity     string   `json:"gatewayIdentity,omitempty"`
	DefaultDir          string   `json:"defaultDir"`
	Advertise           string   `json:"advertise"`
	PendingIncarnations []string `json:"pendingIncarnations,omitempty"`
	CreatedAt           string   `json:"createdAt"`
}

type clusterInitOptions struct {
	dir                string
	clusterID          string
	listen             string
	advertise          string
	sandboxDomain      string
	postgresDSNFile    string
	postgresSchema     string
	postgresTLSPolicy  string
	binDir             string
	controllerUID      int
	tlsHosts           []string
	extraDNS           []string
	extraIPs           []net.IP
	controllerIdentity string
	gatewayIdentity    string
	templateID         string
	vcpus              int
	memoryMB           int
	diskMB             int
	certDays           int
	systemdStopTimeout int
	setDefaultProfile  bool
	dryRun             bool
}

type clusterInitResult struct {
	Dir                  string   `json:"dir"`
	ClusterID            string   `json:"clusterId"`
	Listen               string   `json:"listen"`
	Advertise            string   `json:"advertise"`
	SandboxDomain        string   `json:"sandboxDomain,omitempty"`
	ManagementOrigin     string   `json:"managementOrigin"`
	ControllerIdentity   string   `json:"controllerIdentity"`
	GatewayIdentity      string   `json:"gatewayIdentity"`
	PostgresTLSPolicy    string   `json:"postgresTlsPolicy,omitempty"`
	DryRun               bool     `json:"dryRun"`
	ControllerConfig     string   `json:"controllerConfig"`
	SystemdUnit          string   `json:"systemdUnit"`
	ClientProfile        string   `json:"clientProfile"`
	DefaultProfilePath   string   `json:"defaultProfilePath,omitempty"`
	APIKeyFile           string   `json:"apiKeyFile"`
	APIKeySHA256         string   `json:"apiKeySha256,omitempty"`
	StreamSigningKeyFile string   `json:"streamSigningKeyFile"`
	PublicCAFile         string   `json:"publicCaFile"`
	ClusterCAFile        string   `json:"clusterCaFile"`
	ClusterStateFile     string   `json:"clusterStateFile"`
	NextSteps            []string `json:"nextSteps"`
}

type clusterNodeBundleOptions struct {
	clusterDir       string
	nodeID           string
	listen           string
	listenExplicit   bool
	advertise        string
	nodeDir          string
	nodeUID          int
	binDir           string
	templateID       string
	firecrackerPath  string
	kernelPath       string
	helperPath       string
	uidBase          int
	slots            int
	vmmStateDir      string
	cgroupRoot       string
	cpuQuotaUS       uint64
	cpuQuotaExplicit bool
	cpuPeriodUS      uint64
	cpuWeight        uint64
	memoryPoolMB     int
	enableDiskQuota  bool
	diskPoolGB       int
	diskHeadroomGB   int
	diskRecoveryGB   int
	diskCacheGB      int
	diskInodePool    int64
	diskMaxInodes    int64
	portMin          int
	portMax          int
	maxInstances     int
	maxSnapshots     int
	egressAuditGroup int
	egressAuditRate  int
	controlAddrs     []netip.Addr
	controlCIDRs     []netip.Prefix
	tlsHosts         []string
	certDays         int
	outPath          string
}

type clusterNodeBundleResult struct {
	ClusterDir       string   `json:"clusterDir"`
	ClusterID        string   `json:"clusterId"`
	NodeID           string   `json:"nodeId"`
	Listen           string   `json:"listen"`
	Advertise        string   `json:"advertise"`
	DefaultNodeDir   string   `json:"defaultNodeDir"`
	BundleFile       string   `json:"bundleFile"`
	MemoryPoolMB     int      `json:"memoryPoolMB"`
	ControllerConfig string   `json:"controllerConfig"`
	RegisteredNodes  int      `json:"registeredNodes"`
	NextSteps        []string `json:"nextSteps"`
}

type clusterControllerBundleOptions struct {
	clusterDir            string
	listen                string
	listenExplicit        bool
	advertise             string
	sandboxDomain         string
	sandboxDomainExplicit bool
	controllerDir         string
	controllerUID         int
	binDir                string
	postgresDSNFile       string
	tlsHosts              []string
	certDays              int
	outPath               string
}

type clusterControllerBundleResult struct {
	ClusterDir           string   `json:"clusterDir"`
	ClusterID            string   `json:"clusterId"`
	ControllerIdentity   string   `json:"controllerIdentity"`
	Listen               string   `json:"listen"`
	Advertise            string   `json:"advertise"`
	DefaultControllerDir string   `json:"defaultControllerDir"`
	PostgresDSNFile      string   `json:"postgresDsnFile"`
	BundleFile           string   `json:"bundleFile"`
	NodeCount            int      `json:"nodeCount"`
	NextSteps            []string `json:"nextSteps"`
}

type clusterGatewayBundleOptions struct {
	clusterDir            string
	listen                string
	listenExplicit        bool
	advertise             string
	sandboxDomain         string
	sandboxDomainExplicit bool
	gatewayDir            string
	gatewayUID            int
	binDir                string
	tlsHosts              []string
	nodeIncarnations      map[string]string
	certDays              int
	outPath               string
}

type clusterGatewayBundleResult struct {
	ClusterDir             string   `json:"clusterDir"`
	ClusterID              string   `json:"clusterId"`
	GatewayIdentity        string   `json:"gatewayIdentity"`
	Listen                 string   `json:"listen"`
	Advertise              string   `json:"advertise"`
	DefaultGatewayDir      string   `json:"defaultGatewayDir"`
	BundleFile             string   `json:"bundleFile"`
	DirectoryMode          string   `json:"directoryMode"`
	NodeCount              int      `json:"nodeCount"`
	AutoFilledIncarnations []string `json:"autoFilledIncarnations,omitempty"`
	PendingIncarnations    []string `json:"pendingIncarnations,omitempty"`
	NextSteps              []string `json:"nextSteps"`
}

type clusterJoinOptions struct {
	bundle            string
	dir               string
	update            bool
	dryRun            bool
	replaceSecretsKey bool
	allowCARotation   bool
}

type clusterJoinResult struct {
	Role                   string   `json:"role"`
	ClusterID              string   `json:"clusterId"`
	NodeID                 string   `json:"nodeId,omitempty"`
	ControllerIdentity     string   `json:"controllerIdentity,omitempty"`
	GatewayIdentity        string   `json:"gatewayIdentity,omitempty"`
	Dir                    string   `json:"dir"`
	DefaultDir             string   `json:"defaultDir"`
	PathsRewritten         bool     `json:"pathsRewritten"`
	Update                 bool     `json:"update,omitempty"`
	DryRun                 bool     `json:"dryRun"`
	ConfigFile             string   `json:"configFile"`
	SystemdUnit            string   `json:"systemdUnit"`
	Files                  []string `json:"files"`
	PendingIncarnations    []string `json:"pendingIncarnations,omitempty"`
	SecretsKeyAction       string   `json:"secretsKeyAction,omitempty"`
	StreamSigningKeyAction string   `json:"streamSigningKeyAction,omitempty"`
	AllowCARotation        bool     `json:"allowCARotation,omitempty"`
	CARotationAudit        string   `json:"caRotationAudit,omitempty"`
	NextSteps              []string `json:"nextSteps"`
}

func clusterSlug(s string) bool {
	return clusterSlugRe.MatchString(s)
}

func defaultServiceUID() int {
	uid := os.Geteuid()
	if uid > 0 && uid != 65535 {
		return uid
	}
	return 1000
}

func splitValidHostPort(raw string, allowUnspecified bool) (string, int, error) {
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil || host == "" {
		return "", 0, errInput
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 || portStr != strconv.Itoa(portNum) {
		return "", 0, errInput
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsMulticast() || (!allowUnspecified && ip.IsUnspecified()) {
			return "", 0, errInput
		}
		return host, portNum, nil
	}
	if strings.ContainsAny(host, " \t\r\n/\\@:") {
		return "", 0, errInput
	}
	return host, portNum, nil
}

func collectSANs(advertiseHost, listenHost string, tlsHosts []string) ([]string, []net.IP, error) {
	dnsSet := map[string]bool{}
	ipSet := map[string]net.IP{}
	addSAN := func(h string, allowUnspecified bool) error {
		h = strings.TrimSpace(h)
		if h == "" || strings.ContainsAny(h, " \t\r\n/\\@") {
			return errInput
		}
		if ip := net.ParseIP(h); ip != nil {
			if ip.IsMulticast() {
				return errInput
			}
			if ip.IsUnspecified() {
				if !allowUnspecified {
					return errInput
				}
				return nil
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
	if err := addSAN(advertiseHost, false); err != nil {
		return nil, nil, err
	}
	if listenHost != "" {
		if err := addSAN(listenHost, true); err != nil {
			return nil, nil, err
		}
		if ip := net.ParseIP(listenHost); (ip != nil && (ip.IsUnspecified() || ip.IsLoopback())) || strings.EqualFold(listenHost, "localhost") {
			dnsSet["localhost"] = true
			ipSet["127.0.0.1"] = net.ParseIP("127.0.0.1")
			ipSet["::1"] = net.ParseIP("::1")
		}
	}
	for _, h := range tlsHosts {
		if err := addSAN(h, false); err != nil {
			return nil, nil, err
		}
	}
	dnsNames := make([]string, 0, len(dnsSet))
	for d := range dnsSet {
		dnsNames = append(dnsNames, d)
	}
	slices.Sort(dnsNames)
	ipKeys := make([]string, 0, len(ipSet))
	for k := range ipSet {
		ipKeys = append(ipKeys, k)
	}
	slices.Sort(ipKeys)
	ips := make([]net.IP, 0, len(ipKeys))
	for _, k := range ipKeys {
		ips = append(ips, ipSet[k])
	}
	if len(dnsNames) == 0 && len(ips) == 0 {
		return nil, nil, errInput
	}
	return dnsNames, ips, nil
}

func checkTargetDirDryRun(dir string) error {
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
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func privateJoinSubdirs(role string, streamLKG bool) []string {
	if role == "controller" {
		return []string{"config", "tls", "data"}
	}
	if streamLKG {
		return []string{"config", "tls", "state", streamLKGSubdir}
	}
	return []string{"config", "tls"}
}

func verifyExistingJoinDir(dir string, incoming bundleManifest, subdirs []string, incomingNodeCfg *nodeagent.Config, incomingGatewayCfg *datagateway.Config, fileNames []string, files map[string][]byte, rotation *caRotationReceipt) (string, int) {
	parent := filepath.Dir(dir)
	for cur := parent; ; cur = filepath.Dir(cur) {
		st, err := os.Lstat(cur)
		if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return "untrusted_target_parent", 2
		}
		if !trustedClusterAncestor(st) {
			return "untrusted_target_parent", 2
		}
		if cur == "/" {
			break
		}
	}
	st, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "update_target_uninitialized", 2
		}
		return "join_dir_failed", 1
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return "untrusted_target_parent", 2
	}
	if s, ok := st.Sys().(*syscall.Stat_t); !ok || s.Uid != uint32(os.Geteuid()) || st.Mode().Perm()&0022 != 0 {
		return "untrusted_target_parent", 2
	}
	manifestPath := filepath.Join(dir, "bundle-manifest.json")
	raw, _, err := readJoinBackup(manifestPath, maxBundleEntryBytes)
	if err != nil {
		return "update_target_uninitialized", 2
	}
	var existing bundleManifest
	if err := strictJSON(raw, &existing); err != nil || existing.SchemaVersion != 1 {
		return "update_target_uninitialized", 2
	}
	if existing.Role != incoming.Role || existing.ClusterID != incoming.ClusterID ||
		(incoming.Role == "node-agent" && existing.NodeID != incoming.NodeID) ||
		(incoming.Role == "controller" && existing.ControllerIdentity != incoming.ControllerIdentity) ||
		(incoming.Role == "data-gateway" && existing.GatewayIdentity != incoming.GatewayIdentity) {
		return "bundle_identity_mismatch", 2
	}
	for _, sub := range subdirs {
		subPath := filepath.Join(dir, sub)
		if sst, err := os.Lstat(subPath); err == nil {
			s, ok := sst.Sys().(*syscall.Stat_t)
			mode := sst.Mode().Perm()
			private := sub == "data" || sub == "state" || sub == streamLKGSubdir || sub == "tls" && files[bundledStreamSigningKey] != nil
			if !sst.IsDir() || !ok || s.Uid != uint32(os.Geteuid()) || mode&0022 != 0 || (private && mode != 0700) {
				return "untrusted_target_parent", 2
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return "join_dir_failed", 1
		}
	}
	for _, name := range fileNames {
		dest := filepath.Join(dir, filepath.FromSlash(name))
		if dst, err := os.Lstat(dest); err == nil {
			if !trustedJoinFile(dst) {
				return "untrusted_target_parent", 2
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return "join_dir_failed", 1
		}
	}
	// Adding trust requires explicit consent and a dual-CA bridge.
	const clusterCA = "tls/cluster-ca.crt"
	oldCA, caMode, err := readJoinBackup(filepath.Join(dir, clusterCA), maxBundleEntryBytes)
	if err != nil || caMode&0022 != 0 {
		return "bundle_ca_mismatch", 2
	}
	if rotation != nil {
		if !rotation.plan(incoming, oldCA, files[clusterCA]) {
			return "bundle_ca_mismatch", 2
		}
	} else if !joinCASubset(oldCA, files[clusterCA]) {
		return "bundle_ca_mismatch", 2
	}
	switch incoming.Role {
	case "node-agent":
		existingNodeCfg, err := nodeagent.Load(filepath.Join(dir, "config", "node-agent.json"))
		if err != nil {
			return "update_target_uninitialized", 2
		}
		raw, mode, err := readJoinBackup(filepath.Join(dir, "config", "vmm-helper.json"), maxBundleEntryBytes)
		if err != nil || mode&0022 != 0 {
			return "update_target_uninitialized", 2
		}
		oldJail, err := firecracker.DecodeJailConfig(raw)
		if err != nil {
			return "update_target_uninitialized", 2
		}
		// Direct-peer port declarations are settled against the journal at
		// startup. They do not authorize a different slot or resource owner.
		nextJail, err := firecracker.DecodeJailConfig(files["config/vmm-helper.json"])
		if err != nil || oldJail.Slots != nextJail.Slots || !helperpolicy.SameAuthority(oldJail, nextJail) ||
			existingNodeCfg.ID != incomingNodeCfg.ID ||
			existingNodeCfg.ClusterID != incomingNodeCfg.ClusterID ||
			existingNodeCfg.ControllerIdentity != incomingNodeCfg.ControllerIdentity ||
			existingNodeCfg.StateDir != incomingNodeCfg.StateDir ||
			existingNodeCfg.NodeResources.StateDir != incomingNodeCfg.NodeResources.StateDir ||
			existingNodeCfg.Worker.Home != incomingNodeCfg.Worker.Home ||
			!retainsStreamTrust(existingNodeCfg.StreamVerifyKeys, incomingNodeCfg.StreamVerifyKeys) ||
			(existingNodeCfg.LKGDir != "" && existingNodeCfg.LKGDir != incomingNodeCfg.LKGDir) {
			return "bundle_custody_mismatch", 2
		}
	case "data-gateway":
		existingCfg, err := datagateway.Load(filepath.Join(dir, "config", "data-gateway.json"))
		if err != nil {
			return "update_target_uninitialized", 2
		}
		if existingCfg.ClusterID != incomingGatewayCfg.ClusterID || existingCfg.GatewayIdentity != incomingGatewayCfg.GatewayIdentity ||
			!retainsStreamTrust(existingCfg.StreamVerifyKeys, incomingGatewayCfg.StreamVerifyKeys) ||
			(existingCfg.LKGDir != "" && existingCfg.LKGDir != incomingGatewayCfg.LKGDir) {
			return "bundle_custody_mismatch", 2
		}
	}
	return "", 0
}

func generateCA(cn, org string, days int) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte, error) {
	now := time.Now().UTC()
	notBefore := now.Add(-5 * time.Minute)
	notAfter := now.Add(time.Duration(days) * 24 * time.Hour)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	ski, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{org}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM, err := encodePrivateKeyPEM(key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return cert, key, certPEM, keyPEM, nil
}

func loadCA(certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	certPEM, err := trustRead(certPath)
	if err != nil {
		return nil, nil, nil, err
	}
	keyPEM, err := privateRead(keyPath)
	if err != nil {
		return nil, nil, nil, err
	}
	defer clear(keyPEM)
	certs, err := core.ParseTrustBundle(certPEM)
	if err != nil {
		return nil, nil, nil, err
	}
	keyBlk, _ := pem.Decode(keyPEM)
	if keyBlk == nil {
		return nil, nil, nil, errors.New("invalid CA key PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(keyBlk.Bytes)
	if err != nil {
		if ecKey, ecErr := x509.ParseECPrivateKey(keyBlk.Bytes); ecErr == nil {
			parsed = ecKey
		} else {
			return nil, nil, nil, errors.New("invalid CA private key")
		}
	}
	ecKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, nil, errors.New("CA private key must be ECDSA")
	}
	for _, cert := range certs {
		if ecKey.PublicKey.Equal(cert.PublicKey) {
			return cert, ecKey, certPEM, nil
		}
	}
	return nil, nil, nil, errors.New("CA private key does not match a certificate in the trust bundle")
}

func issueCert(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, cn, org string, eku []x509.ExtKeyUsage, dnsNames []string, ips []net.IP, days int) ([]byte, []byte, error) {
	now := time.Now().UTC()
	notBefore := now.Add(-5 * time.Minute)
	notAfter := now.Add(time.Duration(days) * 24 * time.Hour)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	ski, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{org}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           eku,
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        caCert.SubjectKeyId,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM, err := encodePrivateKeyPEM(key)
	if err != nil {
		return nil, nil, err
	}
	return certPEM, keyPEM, nil
}

func writeAtomicFile(dest string, data []byte, mode os.FileMode) error {
	return writeAtomicFileWith(dest, data, mode, os.Rename)
}

func writeAtomicFileWith(dest string, data []byte, mode os.FileMode, publish func(string, string) error) error {
	if !isCanonicalAbs(dest) {
		return errInput
	}
	if st, err := os.Lstat(dest); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return errInput
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(dest)
	pst, err := os.Lstat(parent)
	if err != nil || !pst.IsDir() || pst.Mode()&os.ModeSymlink != 0 {
		return errUnsafeParent
	}
	tmp, err := os.CreateTemp(parent, ".cellglen-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return publish(tmpName, dest)
}

func serveSubcommandForRole(role string) string {
	switch role {
	case "controller":
		return "controller"
	case "node-agent":
		return "node-agent"
	case "data-gateway":
		return "gateway"
	default:
		return ""
	}
}

func parseClusterInitArgs(args []string) (clusterInitOptions, helpKind, error) {
	var o clusterInitOptions
	if h := checkSubHelp(args); h != helpNone {
		return o, h, nil
	}
	f := flags("cluster init")
	f.StringVar(&o.dir, "dir", "", "")
	f.StringVar(&o.clusterID, "cluster-id", "cellglen", "")
	f.StringVar(&o.listen, "listen", "0.0.0.0:8443", "")
	f.StringVar(&o.advertise, "advertise", "", "")
	f.StringVar(&o.postgresDSNFile, "postgres-dsn-file", "", "")
	f.StringVar(&o.postgresSchema, "postgres-schema", "", "")
	f.StringVar(&o.postgresTLSPolicy, "pg-tls-policy", store.PostgresTLSStrict, "")
	f.StringVar(&o.binDir, "bin-dir", "/usr/local/bin", "")
	f.IntVar(&o.controllerUID, "controller-uid", defaultServiceUID(), "")
	var tlsHosts stringList
	f.Var(&tlsHosts, "tls-host", "")
	f.StringVar(&o.sandboxDomain, "sandbox-domain", "", "")
	f.StringVar(&o.controllerIdentity, "controller-identity", "controller-management", "")
	f.StringVar(&o.gatewayIdentity, "gateway-identity", "gateway-data", "")
	f.StringVar(&o.templateID, "template-id", "base", "")
	f.IntVar(&o.vcpus, "vcpus", 1, "")
	f.IntVar(&o.memoryMB, "memory-mb", 512, "")
	f.IntVar(&o.diskMB, "disk-mb", 1024, "")
	f.IntVar(&o.certDays, "cert-days", 365, "")
	f.IntVar(&o.systemdStopTimeout, "systemd-stop-timeout", 31, "")
	f.BoolVar(&o.setDefaultProfile, "set-default-profile", false, "")
	f.BoolVar(&o.dryRun, "dry-run", false, "")

	if err := f.Parse(args); err != nil {
		return o, helpNone, flagParseHint(err)
	}
	if f.NArg() != 0 {
		return o, helpNone, hintErr("unexpected positional argument")
	}
	listenExplicit := false
	f.Visit(func(fl *flag.Flag) {
		if fl.Name == "listen" {
			listenExplicit = true
		}
	})

	if !isCanonicalAbs(o.dir) {
		return o, helpNone, hintErr("--dir must be an absolute canonical path")
	}
	if !isCanonicalAbs(o.postgresDSNFile) {
		return o, helpNone, hintErr("--postgres-dsn-file must be an absolute canonical path")
	}
	if o.postgresSchema != "" {
		if _, err := store.NormalizeSchemaName(o.postgresSchema); err != nil {
			return o, helpNone, hintErr(err.Error())
		}
	}
	normPolicy, err := store.NormalizeTLSPolicy(o.postgresTLSPolicy)
	if err != nil {
		return o, helpNone, hintErr("--pg-tls-policy must be strict, verify-ca, or insecure")
	}
	o.postgresTLSPolicy = normPolicy
	if !clusterSlug(o.clusterID) || !clusterSlug(o.controllerIdentity) || !clusterSlug(o.gatewayIdentity) || !clusterSlug(o.templateID) {
		return o, helpNone, hintErr("invalid identifier for --cluster-id, --controller-identity, --gateway-identity, or --template-id")
	}
	if o.controllerIdentity == o.gatewayIdentity {
		return o, helpNone, hintErr("--controller-identity and --gateway-identity must differ")
	}
	advHost, advPort, err := splitValidHostPort(o.advertise, false)
	if err != nil || !controlstreams.ValidOrigin("https://"+o.advertise) {
		return o, helpNone, hintErr("--advertise must be a valid host:port")
	}
	if !listenExplicit {
		o.listen = net.JoinHostPort("0.0.0.0", strconv.Itoa(advPort))
	}
	listenHost, listenPort, err := splitValidHostPort(o.listen, true)
	if err != nil || listenPort != advPort {
		return o, helpNone, hintErr("--listen must be a valid host:port matching the --advertise port")
	}
	if !validSystemdExecPath(o.binDir) || !validSystemdExecPath(filepath.Join(o.binDir, "cellglen")) {
		return o, helpNone, hintErr("--bin-dir must be a safe absolute path")
	}
	if o.controllerUID <= 0 || o.controllerUID == 65535 {
		return o, helpNone, hintErr("--controller-uid must be a non-root numeric UID")
	}
	if o.vcpus < 1 || o.vcpus > 32 || o.memoryMB < 128 || o.memoryMB > 1048576 || o.diskMB < 1 || o.diskMB > 1048576 {
		return o, helpNone, hintErr("invalid template resource sizing (--vcpus, --memory-mb, or --disk-mb)")
	}
	if o.certDays < 1 || o.certDays > 3650 || o.systemdStopTimeout < 31 {
		return o, helpNone, hintErr("--cert-days must be 1..3650 and --systemd-stop-timeout >= 31")
	}
	o.sandboxDomain, err = normalizeSandboxDomainFlag(o.sandboxDomain)
	if err != nil {
		return o, helpNone, err
	}
	o.tlsHosts = tlsHosts
	o.extraDNS, o.extraIPs, err = collectSANs(advHost, listenHost, o.tlsHosts)
	if err != nil {
		return o, helpNone, hintErr("invalid --tls-host SAN")
	}
	return o, helpNone, nil
}

func executeClusterInit(opts clusterInitOptions) (clusterInitResult, string, string, int) {
	configDir := filepath.Join(opts.dir, "config")
	tlsDir := filepath.Join(opts.dir, "tls")
	clientDir := filepath.Join(opts.dir, "client")
	dataDir := filepath.Join(opts.dir, "data")
	controllerCfgPath := filepath.Join(configDir, "controller.json")
	unitPath := filepath.Join(configDir, "cellglen-controller.service")
	clientProfilePath := filepath.Join(clientDir, "config.json")
	apiKeyPath := filepath.Join(clientDir, "api-key")
	publicCACertPath := filepath.Join(tlsDir, "public-ca.crt")
	clusterCACertPath := filepath.Join(tlsDir, "cluster-ca.crt")
	statePath := filepath.Join(opts.dir, "cluster-state.json")
	mgmtOrigin := "https://" + opts.advertise

	// If the configured PostgreSQL DSN file already exists (including symlinks),
	// validate it immediately against the requested TLS policy before writing anything.
	if _, statErr := os.Lstat(opts.postgresDSNFile); statErr == nil {
		if _, dsnErr := store.ReadPostgresConfigWithPolicy(opts.postgresDSNFile, opts.postgresTLSPolicy); dsnErr != nil {
			return clusterInitResult{}, "invalid_postgres_dsn", dsnErr.Error(), 2
		}
	}

	cellglenBin := filepath.Join(opts.binDir, "cellglen")
	nodeListCmd := fmt.Sprintf("%s --config %s node list", cellglenBin, clientProfilePath)
	if opts.setDefaultProfile {
		nodeListCmd = fmt.Sprintf("%s node list", cellglenBin)
	}
	nextSteps := []string{
		fmt.Sprintf("Ensure PostgreSQL DSN file exists at %s (mode 0600 inside 0700 dir, owned by UID %d)", opts.postgresDSNFile, opts.controllerUID),
		fmt.Sprintf("Generate a bundle for each worker host: %s cluster node-bundle --cluster-dir %s --node-id worker-1 --advertise <WORKER_IP>:9443 --out /tmp/worker-1.tar.gz", cellglenBin, opts.dir),
		"Copy each bundle to its worker host and run 'cellglen cluster join --bundle <bundle> --dir /srv/cellglen-node', then host setup, doctor, template build, and service start",
		fmt.Sprintf("Install controller systemd unit and verify: sudo %s host setup --dir %s --install-systemd && %s doctor --dir %s", cellglenBin, opts.dir, cellglenBin, opts.dir),
		fmt.Sprintf("Publish initial cluster configuration to PostgreSQL once worker nodes are listening: %s cluster publish --dir %s", cellglenBin, opts.dir),
		fmt.Sprintf("Start controller: sudo %s service start --name controller --enable && %s", cellglenBin, nodeListCmd),
	}

	var storedTLSPolicy string
	if opts.postgresTLSPolicy != "" && opts.postgresTLSPolicy != store.PostgresTLSStrict {
		storedTLSPolicy = opts.postgresTLSPolicy
	}

	res := clusterInitResult{
		Dir:                  opts.dir,
		ClusterID:            opts.clusterID,
		Listen:               opts.listen,
		Advertise:            opts.advertise,
		SandboxDomain:        opts.sandboxDomain,
		ManagementOrigin:     mgmtOrigin,
		ControllerIdentity:   opts.controllerIdentity,
		GatewayIdentity:      opts.gatewayIdentity,
		PostgresTLSPolicy:    storedTLSPolicy,
		DryRun:               opts.dryRun,
		ControllerConfig:     controllerCfgPath,
		SystemdUnit:          unitPath,
		ClientProfile:        clientProfilePath,
		APIKeyFile:           apiKeyPath,
		StreamSigningKeyFile: filepath.Join(opts.dir, bundledStreamSigningKey),
		PublicCAFile:         publicCACertPath,
		ClusterCAFile:        clusterCACertPath,
		ClusterStateFile:     statePath,
		NextSteps:            nextSteps,
	}

	if opts.dryRun {
		if opts.setDefaultProfile {
			dp, err := defaultConfigPath()
			if err != nil {
				return res, "default_profile_failed", errorHint(err), 2
			}
			res.DefaultProfilePath = dp
		}
		if err := checkTargetDirDryRun(opts.dir); err != nil {
			if errors.Is(err, errTargetNotEmpty) {
				return res, "target_dir_not_empty", "target directory is not empty: " + opts.dir, 2
			}
			if errors.Is(err, errUnsafeParent) {
				return res, "untrusted_target_parent", "parent directory has unsafe permissions or ownership", 2
			}
			return res, "init_dir_failed", "", 1
		}
		return res, "", "", 0
	}

	if err := prepareEmptyTargetDir(opts.dir); err != nil {
		if errors.Is(err, errTargetNotEmpty) {
			return res, "target_dir_not_empty", "target directory is not empty: " + opts.dir, 2
		}
		if errors.Is(err, errUnsafeParent) {
			return res, "untrusted_target_parent", "parent directory has unsafe permissions or ownership", 2
		}
		return res, "init_dir_failed", "", 1
	}

	for _, d := range []string{configDir, tlsDir, clientDir, dataDir} {
		if err := createExactDir(d, 0700); err != nil {
			return res, "init_dir_failed", "", 1
		}
	}
	rawSecretsKey, err := server.EnsureSecretsKeyInDir(dataDir)
	clear(rawSecretsKey)
	if err != nil {
		return res, "write_failed", "", 1
	}

	// Generate an independent Ed25519 seed; it never enters a consumer bundle.
	streamSeed := make([]byte, ed25519.SeedSize)
	defer clear(streamSeed)
	if _, err := rand.Read(streamSeed); err != nil {
		return res, "entropy_failed", "", 1
	}
	if err := writeNewFile(res.StreamSigningKeyFile, streamSeed, 0600); err != nil {
		return res, "write_failed", "", 1
	}

	// Generate separate Public CA (for gateway public TLS) and Cluster Role CA (internal mTLS).
	// CAs live 10 years (min 3650d) so 1-year leaf certs can be renewed cleanly without replacing trust roots.
	caDays := max(3650, opts.certDays)
	_, _, pubCACertPEM, pubCAKeyPEM, err := generateCA("cellglen-"+opts.clusterID+"-public-ca", "CellGlen Public CA", caDays)
	if err != nil {
		return res, "tls_generation_failed", "", 1
	}
	clusterCACert, clusterCAKey, clusterCACertPEM, clusterCAKeyPEM, err := generateCA("cellglen-"+opts.clusterID+"-cluster-ca", "CellGlen Cluster CA", caDays)
	if err != nil {
		return res, "tls_generation_failed", "", 1
	}
	// Controller cert serves HTTPS (public API + internal mTLS) AND dials node-agents as ControllerIdentity.
	ctrlCertPEM, ctrlKeyPEM, err := issueCert(
		clusterCACert, clusterCAKey,
		opts.controllerIdentity, "CellGlen Cluster",
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		withSandboxSAN(opts.extraDNS, opts.sandboxDomain), opts.extraIPs, opts.certDays,
	)
	if err != nil {
		return res, "tls_generation_failed", "", 1
	}
	// Dedicated operator client-only cert for /internal/nodes* mTLS role endpoints (CN = controllerIdentity).
	opCertPEM, opKeyPEM, err := issueCert(
		clusterCACert, clusterCAKey,
		opts.controllerIdentity, "CellGlen Operator",
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		nil, nil, opts.certDays,
	)
	if err != nil {
		return res, "tls_generation_failed", "", 1
	}

	// Combined client trust bundle (public certs only) trusts both Controller and Data Gateway HTTPS endpoints.
	clientCABundle := append(append([]byte(nil), clusterCACertPEM...), pubCACertPEM...)

	pubCAKeyPath := filepath.Join(tlsDir, "public-ca.key")
	clusterCAKeyPath := filepath.Join(tlsDir, "cluster-ca.key")
	ctrlCertPath := filepath.Join(tlsDir, "controller.crt")
	ctrlKeyPath := filepath.Join(tlsDir, "controller.key")
	clientCAPath := filepath.Join(clientDir, "ca.crt")
	opCertPath := filepath.Join(clientDir, "operator.crt")
	opKeyPath := filepath.Join(clientDir, "operator.key")

	for _, f := range []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{publicCACertPath, pubCACertPEM, 0644},
		{pubCAKeyPath, pubCAKeyPEM, 0600},
		{clusterCACertPath, clusterCACertPEM, 0644},
		{clusterCAKeyPath, clusterCAKeyPEM, 0600},
		{ctrlCertPath, ctrlCertPEM, 0644},
		{ctrlKeyPath, ctrlKeyPEM, 0600},
		{clientCAPath, clientCABundle, 0644},
		{opCertPath, opCertPEM, 0600},
		{opKeyPath, opKeyPEM, 0600},
	} {
		if err := writeNewFile(f.path, f.data, f.mode); err != nil {
			return res, "write_failed", "", 1
		}
	}

	// Generate random 256-bit API key; store raw key ONLY in private 0600 client/api-key.
	rawSecret := make([]byte, 32)
	if _, err := rand.Read(rawSecret); err != nil {
		return res, "entropy_failed", "", 1
	}
	rawAPIKey := "cg_" + hex.EncodeToString(rawSecret)
	keyDigest := sha256.Sum256([]byte(rawAPIKey))
	apiKeySHA256 := hex.EncodeToString(keyDigest[:])
	res.APIKeySHA256 = apiKeySHA256
	if err := writeNewFile(apiKeyPath, []byte(rawAPIKey+"\n"), 0600); err != nil {
		return res, "write_failed", "", 1
	}

	controllerCfg := server.Config{
		Listen:                       opts.listen,
		SandboxDomain:                opts.sandboxDomain,
		DataDir:                      dataDir,
		PostgresDSNFile:              opts.postgresDSNFile,
		PostgresSchema:               opts.postgresSchema,
		PostgresTLSPolicy:            storedTLSPolicy,
		TemplateID:                   opts.templateID,
		ManagementBodyTimeoutSeconds: 10,
		DefaultTimeoutSeconds:        300,
		MaxTimeoutSeconds:            3600,
		MaxInstances:                 16,
		MaxSnapshots:                 32,
		PortMin:                      6000,
		PortMax:                      6999,
		Worker: worker.Config{
			CPUCount:                opts.vcpus,
			MemoryMB:                opts.memoryMB,
			DiskSizeMB:              opts.diskMB,
			OperationTimeoutSeconds: 60,
		},
		APIKeySHA256:       apiKeySHA256,
		DefaultStorageMode: "none",
		ClusterID:          opts.clusterID,
		ControllerIdentity: opts.controllerIdentity,
		TLS: &nodeagent.TLSFiles{
			CertFile: ctrlCertPath,
			KeyFile:  ctrlKeyPath,
			CAFile:   clusterCACertPath,
		},
		Nodes:                 []core.NodeConfig{},
		NodeLeaseSeconds:      15,
		ControlPlaneURLs:      []string{mgmtOrigin},
		DataGatewayIdentities: []controlstreams.RoleIdentity{{CommonName: opts.gatewayIdentity}},
		StreamSigningKeyFile:  res.StreamSigningKeyFile,
		StreamSigningKeyID:    controlstreams.DefaultSignerKeyID,
	}
	controllerBytes, err := json.MarshalIndent(controllerCfg, "", "  ")
	if err != nil {
		return res, "encode_failed", "", 1
	}
	controllerBytes = append(controllerBytes, '\n')
	if err := writeNewFile(controllerCfgPath, controllerBytes, 0600); err != nil {
		return res, "write_failed", "", 1
	}

	// Self-verify controller.json and controller TLS material with the real server/nodeagent loaders.
	loadedCfg, err := server.Load(controllerCfgPath)
	if err != nil {
		return res, "self_check_failed", "", 1
	}
	if _, err := server.NormalizeConfigFields(loadedCfg); err != nil {
		return res, "self_check_failed", "", 1
	}
	if _, err := nodeagent.ClientTLS(*loadedCfg.TLS, loadedCfg.ControllerIdentity); err != nil {
		return res, "self_check_failed", "", 1
	}
	if _, err := nodeagent.ServerTLS(*loadedCfg.TLS); err != nil {
		return res, "self_check_failed", "", 1
	}
	k, err := server.ReadPrivateSecretsKey(filepath.Join(dataDir, "secrets.key"))
	clear(k)
	if err != nil {
		return res, "self_check_failed", "", 1
	}
	seed, err := server.ReadStreamSigningSeed(loadedCfg.StreamSigningKeyFile)
	clear(seed)
	if err != nil {
		return res, "self_check_failed", "", 1
	}

	unitBytes := renderRoleSystemdUnit(
		"controller",
		"CellGlen cluster controller",
		filepath.Join(opts.binDir, "cellglen"),
		controllerCfgPath,
		opts.controllerUID,
		opts.systemdStopTimeout,
	)
	if err := writeNewFile(unitPath, unitBytes, 0600); err != nil {
		return res, "write_failed", "", 1
	}

	prof := profile{
		ClusterID:         opts.clusterID,
		ManagementOrigin:  mgmtOrigin,
		DataOrigin:        mgmtOrigin,
		CAFile:            clientCAPath,
		ManagementKeyFile: apiKeyPath,
		Timeout:           30,
	}
	prof.OperatorTLS.CertFile = opCertPath
	prof.OperatorTLS.KeyFile = opKeyPath
	prof.Defaults.TemplateID = opts.templateID
	prof.Defaults.Timeout = 300
	pf := profileFile{
		Version:  1,
		Current:  opts.clusterID,
		Profiles: map[string]profile{opts.clusterID: prof},
	}
	profileBytes, err := json.MarshalIndent(pf, "", "  ")
	if err != nil {
		return res, "encode_failed", "", 1
	}
	profileBytes = append(profileBytes, '\n')
	if err := writeNewFile(clientProfilePath, profileBytes, 0600); err != nil {
		return res, "write_failed", "", 1
	}
	if _, err := loadProfile(clientProfilePath, opts.clusterID); err != nil {
		return res, "self_check_failed", "", 1
	}

	st := clusterState{
		SchemaVersion:      1,
		ClusterID:          opts.clusterID,
		Listen:             opts.listen,
		Advertise:          opts.advertise,
		ControllerIdentity: opts.controllerIdentity,
		GatewayIdentity:    opts.gatewayIdentity,
		TemplateID:         opts.templateID,
		VCPUs:              opts.vcpus,
		MemoryMB:           opts.memoryMB,
		DiskMB:             opts.diskMB,
		CertDays:           opts.certDays,
		SystemdStopTimeout: opts.systemdStopTimeout,
		BinDir:             opts.binDir,
	}
	stateBytes, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return res, "encode_failed", "", 1
	}
	stateBytes = append(stateBytes, '\n')
	if err := writeNewFile(statePath, stateBytes, 0600); err != nil {
		return res, "write_failed", "", 1
	}

	if opts.setDefaultProfile {
		dp, err := installDefaultProfile(opts.clusterID, prof)
		if err != nil {
			return res, "default_profile_failed", errorHint(err), 1
		}
		res.DefaultProfilePath = dp
	}

	return res, "", "", 0
}

func loadClusterState(clusterDir string) (clusterState, error) {
	var st clusterState
	raw, err := privateRead(filepath.Join(clusterDir, "cluster-state.json"))
	if err != nil {
		return st, err
	}
	if err := strictJSON(raw, &st); err != nil || st.SchemaVersion != 1 {
		return st, errInput
	}
	if !clusterSlug(st.ClusterID) || !clusterSlug(st.ControllerIdentity) || !clusterSlug(st.GatewayIdentity) || !clusterSlug(st.TemplateID) {
		return st, errInput
	}
	if _, _, err := splitValidHostPort(st.Advertise, false); err != nil {
		return st, errInput
	}
	return st, nil
}

func parseClusterNodeBundleArgs(args []string) (clusterNodeBundleOptions, helpKind, error) {
	var o clusterNodeBundleOptions
	if h := checkSubHelp(args); h != helpNone {
		return o, h, nil
	}
	f := flags("cluster node-bundle")
	f.StringVar(&o.clusterDir, "cluster-dir", "", "")
	f.StringVar(&o.nodeID, "node-id", "", "")
	f.StringVar(&o.listen, "listen", "0.0.0.0:9443", "")
	f.StringVar(&o.advertise, "advertise", "", "")
	f.StringVar(&o.nodeDir, "node-dir", "/srv/cellglen-node", "")
	f.IntVar(&o.nodeUID, "node-uid", 1000, "")
	f.StringVar(&o.binDir, "bin-dir", "/usr/local/bin", "")
	f.StringVar(&o.templateID, "template-id", "", "")
	f.StringVar(&o.firecrackerPath, "firecracker", "/opt/cellglen/firecracker", "")
	f.StringVar(&o.kernelPath, "kernel", "/opt/cellglen/vmlinux", "")
	f.StringVar(&o.helperPath, "helper", "", "")
	f.IntVar(&o.uidBase, "uid-base", defaultJailUIDBase, "")
	f.IntVar(&o.slots, "slots", defaultJailSlots, "")
	f.StringVar(&o.vmmStateDir, "vmm-state-dir", "/var/lib/cellglen-vmm", "")
	f.StringVar(&o.cgroupRoot, "cgroup-root", "/sys/fs/cgroup/cellglen-workload", "")
	f.Uint64Var(&o.cpuQuotaUS, "cpu-quota-us", 0, "")
	f.Uint64Var(&o.cpuPeriodUS, "cpu-period-us", 100000, "")
	f.Uint64Var(&o.cpuWeight, "cpu-weight", 100, "")
	f.IntVar(&o.memoryPoolMB, "memory-pool-mb", 0, "")
	f.BoolVar(&o.enableDiskQuota, "enable-disk-quota", false, "")
	f.IntVar(&o.diskPoolGB, "disk-pool-gb", 20, "")
	f.IntVar(&o.diskHeadroomGB, "disk-headroom-gb", 4, "")
	f.IntVar(&o.diskRecoveryGB, "disk-recovery-gb", 2, "")
	f.IntVar(&o.diskCacheGB, "disk-cache-gb", 8, "")
	f.Int64Var(&o.diskInodePool, "disk-inode-pool", 200000, "")
	f.Int64Var(&o.diskMaxInodes, "disk-max-sandbox-inodes", 65536, "")
	f.IntVar(&o.portMin, "port-min", 6000, "")
	f.IntVar(&o.portMax, "port-max", 6999, "")
	f.IntVar(&o.maxInstances, "max-instances", 16, "")
	f.IntVar(&o.maxSnapshots, "max-snapshots", 32, "")
	f.IntVar(&o.egressAuditGroup, "egress-audit-group", 42, "")
	f.IntVar(&o.egressAuditRate, "egress-audit-rate", 100, "")
	var controlAddrs, controlCIDRs stringList
	f.Var(&controlAddrs, "control-address", "")
	f.Var(&controlCIDRs, "control-cidr", "")
	var tlsHosts stringList
	f.Var(&tlsHosts, "tls-host", "")
	f.IntVar(&o.certDays, "cert-days", 0, "")
	f.StringVar(&o.outPath, "out", "", "")

	if err := f.Parse(args); err != nil {
		return o, helpNone, flagParseHint(err)
	}
	if f.NArg() != 0 {
		return o, helpNone, hintErr("unexpected positional argument")
	}
	memoryPoolExplicit := false
	f.Visit(func(fl *flag.Flag) {
		switch fl.Name {
		case "listen":
			o.listenExplicit = true
		case "cpu-quota-us":
			o.cpuQuotaExplicit = true
		case "memory-pool-mb":
			memoryPoolExplicit = true
		}
	})
	var err error
	o.memoryPoolMB, err = resolveMemoryPoolMB(o.memoryPoolMB, 128, memoryPoolExplicit)
	if err != nil {
		return o, helpNone, err
	}

	if !isCanonicalAbs(o.clusterDir) || !clusterSlug(o.nodeID) || !isCanonicalAbs(o.nodeDir) || !isCanonicalAbs(o.outPath) {
		return o, helpNone, hintErr("--cluster-dir, --node-id, --node-dir, and --out are required (absolute paths)")
	}
	if _, advPort, err := splitValidHostPort(o.advertise, false); err != nil {
		return o, helpNone, hintErr("--advertise must be a valid host:port")
	} else {
		if !o.listenExplicit {
			o.listen = net.JoinHostPort("0.0.0.0", strconv.Itoa(advPort))
		}
		if _, listenPort, err := splitValidHostPort(o.listen, true); err != nil || listenPort != advPort {
			return o, helpNone, hintErr("--listen must be a valid host:port matching the --advertise port")
		}
	}
	if !validSystemdExecPath(o.binDir) || !validSystemdExecPath(filepath.Join(o.binDir, "cellglen")) {
		return o, helpNone, errInput
	}
	if o.helperPath == "" {
		o.helperPath = filepath.Join(o.binDir, "vmm-helper")
	}
	for _, p := range []string{o.firecrackerPath, o.kernelPath, o.helperPath, o.vmmStateDir, o.cgroupRoot} {
		if !isCanonicalAbs(p) {
			return o, helpNone, errInput
		}
	}
	if !validSudoersHelperPath(o.helperPath) || !strings.HasPrefix(o.cgroupRoot, "/sys/fs/cgroup/") {
		return o, helpNone, errInput
	}
	if o.templateID != "" && !clusterSlug(o.templateID) {
		return o, helpNone, errInput
	}
	if o.nodeUID <= 0 || o.nodeUID == 65535 {
		return o, helpNone, errInput
	}
	if o.maxInstances < 1 || o.maxInstances > 1024 || o.maxSnapshots < 1 || o.maxSnapshots > 1024 {
		return o, helpNone, errInput
	}
	if o.portMin < 1024 || o.portMax > 65535 || o.portMax < o.portMin {
		return o, helpNone, errInput
	}
	if o.uidBase < 100000 || o.slots < 1 || o.slots > 32767 || o.slots < o.maxInstances || o.uidBase > (1<<31-2)-o.slots {
		return o, helpNone, errInput
	}
	if int64(o.nodeUID) > int64(o.uidBase) && int64(o.nodeUID) <= int64(o.uidBase)+int64(o.slots) {
		return o, helpNone, errInput
	}
	if o.egressAuditGroup < 1 || o.egressAuditGroup > 65535 || o.egressAuditRate < 1 || o.egressAuditRate > 10000 {
		return o, helpNone, errInput
	}
	if o.cpuPeriodUS < 1000 || o.cpuPeriodUS > 1000000 || o.cpuWeight < 1 || o.cpuWeight > 10000 {
		return o, helpNone, errInput
	}
	if o.certDays != 0 && (o.certDays < 1 || o.certDays > 3650) {
		return o, helpNone, errInput
	}
	if len(controlAddrs)+len(controlCIDRs) != 0 {
		addresses, prefixes, err := parseControlInventory(controlAddrs, controlCIDRs)
		if err != nil {
			return o, helpNone, err
		}
		o.controlAddrs, o.controlCIDRs = addresses, prefixes
	}
	o.tlsHosts = tlsHosts
	return o, helpNone, nil
}

type tarEntry struct {
	name string
	data []byte
	mode int64
}

func buildDeterministicTarGz(entries []tarEntry) ([]byte, error) {
	sorted := append([]tarEntry(nil), entries...)
	slices.SortFunc(sorted, func(a, b tarEntry) int {
		return strings.Compare(a.name, b.name)
	})
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.ModTime = time.Unix(0, 0).UTC()
	tw := tar.NewWriter(gz)
	for _, e := range sorted {
		if isCAKeyPath(e.name) {
			return nil, errors.New("refusing to pack CA private key into bundle")
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     e.mode,
			Size:     int64(len(e.data)),
			Typeflag: tar.TypeReg,
			ModTime:  time.Unix(0, 0).UTC(),
			Uid:      0,
			Gid:      0,
			Uname:    "",
			Gname:    "",
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write(e.data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func isCAKeyPath(name string) bool {
	lower := strings.ToLower(path.Base(name))
	return lower == "ca.key" || strings.HasSuffix(lower, "-ca.key") || strings.HasSuffix(lower, "_ca.key")
}

func normalizedOriginKey(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return "", false
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port), true
}

func executeClusterNodeBundle(opts clusterNodeBundleOptions) (clusterNodeBundleResult, string, int) {
	var res clusterNodeBundleResult

	state, err := loadClusterState(opts.clusterDir)
	if err != nil {
		return res, "invalid_cluster_dir", 2
	}
	if opts.nodeID == state.ControllerIdentity || opts.nodeID == state.GatewayIdentity {
		return res, "invalid_arguments", 2
	}
	if opts.templateID == "" {
		opts.templateID = state.TemplateID
	} else if state.TemplateID != "" && opts.templateID != state.TemplateID {
		return res, "template_mismatch", 2
	}
	if opts.certDays == 0 {
		opts.certDays = state.CertDays
	}
	if opts.certDays < 1 || opts.certDays > 3650 {
		opts.certDays = 365
	}
	if opts.memoryPoolMB < state.MemoryMB {
		return res, "invalid_arguments", 2
	}
	resolvedCPUQuota := resolveCPUQuota(opts.cpuQuotaUS, opts.cpuPeriodUS, state.VCPUs, opts.cpuQuotaExplicit)
	if resolvedCPUQuota < 1000 || resolvedCPUQuota > math.MaxInt64 {
		return res, "invalid_arguments", 2
	}
	if opts.enableDiskQuota {
		const maxDiskGB = math.MaxInt64 / (1 << 30) / 4
		if opts.diskPoolGB < 1 || opts.diskPoolGB > maxDiskGB ||
			opts.diskHeadroomGB < 1 || opts.diskHeadroomGB > maxDiskGB ||
			opts.diskRecoveryGB < 1 || opts.diskRecoveryGB > maxDiskGB ||
			opts.diskCacheGB < 1 || opts.diskCacheGB > maxDiskGB ||
			opts.diskInodePool < 64 || opts.diskInodePool > math.MaxInt64/4 ||
			opts.diskMaxInodes < 1 || opts.diskMaxInodes > math.MaxUint32 ||
			int64(opts.diskPoolGB)*1024 < int64(state.DiskMB) {
			return res, "invalid_arguments", 2
		}
	}

	controllerCfgPath := filepath.Join(opts.clusterDir, "config", "controller.json")
	controllerCfg, err := server.Load(controllerCfgPath)
	if err != nil || controllerCfg.ClusterID != state.ClusterID || controllerCfg.ControllerIdentity != state.ControllerIdentity {
		return res, "invalid_cluster_dir", 2
	}
	seed, verifyKeys, err := loadClusterStreamSigning(controllerCfg)
	clear(seed)
	if err != nil {
		return res, "invalid_stream_signing_key", 2
	}
	if len(verifyKeys) != 0 {
		for _, roles := range [][]controlstreams.RoleIdentity{controllerCfg.ControllerIdentities, controllerCfg.DataGatewayIdentities} {
			if slices.ContainsFunc(roles, func(role controlstreams.RoleIdentity) bool { return role.CommonName == opts.nodeID }) {
				return res, "invalid_arguments", 2
			}
		}
		if controllerCfg.MetricsIdentity != nil && controllerCfg.MetricsIdentity.CommonName == opts.nodeID {
			return res, "invalid_arguments", 2
		}
	}

	clusterCACert, clusterCAKey, clusterCACertPEM, err := loadCA(
		filepath.Join(opts.clusterDir, "tls", "cluster-ca.crt"),
		filepath.Join(opts.clusterDir, "tls", "cluster-ca.key"),
	)
	if err != nil {
		return res, "invalid_cluster_ca", 2
	}

	advHost, _, _ := splitValidHostPort(opts.advertise, false)
	listenHost, _, _ := splitValidHostPort(opts.listen, true)
	nodeDNS, nodeIPs, err := collectSANs(advHost, listenHost, opts.tlsHosts)
	if err != nil {
		return res, "invalid_arguments", 2
	}

	controls := opts.controlAddrs
	if len(controls)+len(opts.controlCIDRs) == 0 {
		ctrlAdvHost, _, _ := splitValidHostPort(state.Advertise, false)
		hosts := []string{ctrlAdvHost, advHost, listenHost}
		if len(verifyKeys) != 0 {
			for _, raw := range controllerCfg.ControlPlaneURLs {
				origin, _ := url.Parse(raw) // checked by stream bootstrap validation
				hosts = append(hosts, origin.Hostname())
			}
		}
		controls = defaultControlAddresses(hosts...)
	}

	// Sign node mTLS certificate (ServerAuth + ClientAuth: serves controller/gateway AND sends heartbeats).
	nodeCertPEM, nodeKeyPEM, err := issueCert(
		clusterCACert, clusterCAKey,
		opts.nodeID, "CellGlen Node",
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		nodeDNS, nodeIPs, opts.certDays,
	)
	if err != nil {
		return res, "tls_generation_failed", 1
	}

	stateDir := filepath.Join(opts.nodeDir, "state")
	resourcesDir := filepath.Join(opts.nodeDir, "resources")
	homeDir := filepath.Join(opts.nodeDir, "home")
	templateDir := filepath.Join(opts.nodeDir, "templates", opts.templateID)
	tlsDir := filepath.Join(opts.nodeDir, "tls")
	configDir := filepath.Join(opts.nodeDir, "config")

	nodeRes := worker.NodeResourceConfig{
		StateDir:               resourcesDir,
		MemoryPolicy:           worker.Guaranteed,
		MemoryPoolBytes:        int64(opts.memoryPoolMB) * fctemplate.MiB,
		StartupCPUMilliPerVCPU: 1000,
		StartupMemoryPercent:   100,
		RuntimeCPU: &worker.RuntimeCPUConfig{
			Root:          opts.cgroupRoot,
			QuotaUS:       resolvedCPUQuota,
			PeriodUS:      opts.cpuPeriodUS,
			Weight:        opts.cpuWeight,
			StartupWeight: defaultStartupCPUWeight(opts.cpuWeight),
			ScaleByVCPU:   !opts.cpuQuotaExplicit,
		},
	}
	if opts.enableDiskQuota {
		const giB = int64(1 << 30)
		poolBytes := int64(opts.diskPoolGB) * giB
		maxSandboxBytes := max(int64(state.DiskMB)*fctemplate.MiB, min(4*giB, poolBytes))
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
	nodeRes, err = worker.NormalizeResourceConfigFields(nodeRes)
	if err != nil {
		return res, "invalid_arguments", 2
	}

	nodeCfg := nodeagent.Config{
		ID:                    opts.nodeID,
		StateDir:              stateDir,
		Listen:                opts.listen,
		ControlPlaneURL:       "https://" + state.Advertise,
		ControllerIdentity:    state.ControllerIdentity,
		DataGatewayIdentities: []string{state.GatewayIdentity},
		ClusterID:             state.ClusterID,
		TemplateID:            opts.templateID,
		TLS: nodeagent.TLSFiles{
			CertFile: filepath.Join(tlsDir, "node.crt"),
			KeyFile:  filepath.Join(tlsDir, "node.key"),
			CAFile:   filepath.Join(tlsDir, "cluster-ca.crt"),
		},
		Worker: worker.Config{
			Firecracker:             opts.firecrackerPath,
			Kernel:                  opts.kernelPath,
			Helper:                  opts.helperPath,
			Home:                    homeDir,
			CPUCount:                state.VCPUs,
			MemoryMB:                state.MemoryMB,
			DiskSizeMB:              state.DiskMB,
			OperationTimeoutSeconds: 60,
			Templates: []worker.TemplateConfig{{
				ID:         opts.templateID,
				Dir:        templateDir,
				CPUCount:   state.VCPUs,
				MemoryMB:   state.MemoryMB,
				DiskSizeMB: state.DiskMB,
			}},
		},
		NodeResources:                nodeRes,
		HeartbeatIntervalSeconds:     5,
		ManagementBodyTimeoutSeconds: 10,
		PortMin:                      opts.portMin,
		PortMax:                      opts.portMax,
		MaxInstances:                 opts.maxInstances,
		MaxSnapshots:                 opts.maxSnapshots,
	}
	if len(verifyKeys) != 0 {
		nodeCfg.ControlPlaneURLs = controllerCfg.ControlPlaneURLs
		nodeCfg.ControlPlaneURL = nodeCfg.ControlPlaneURLs[0]
		nodeCfg.ControllerIdentities = controlstreams.Controllers(controllerCfg.ControllerIdentity, controllerCfg.ControllerIdentities)
		nodeCfg.StreamVerifyKeys = verifyKeys
		nodeCfg.LKGDir = filepath.Join(opts.nodeDir, streamLKGSubdir)
		nodeCfg.DataGatewayIdentities = nil
		for _, role := range controllerCfg.DataGatewayIdentities {
			if role.CommonName != "" && role.NotAfter == 0 {
				nodeCfg.DataGatewayIdentities = append(nodeCfg.DataGatewayIdentities, role.CommonName)
			}
		}
		if role := controllerCfg.MetricsIdentity; role != nil && role.NotAfter == 0 {
			nodeCfg.MetricsIdentity = role.CommonName
		}
	}
	nodeBytes, err := json.MarshalIndent(nodeCfg, "", "  ")
	if err != nil {
		return res, "encode_failed", 1
	}
	nodeBytes = append(nodeBytes, '\n')
	if err := verifyNodeConfigBytes(nodeBytes); err != nil {
		return res, "self_check_failed", 1
	}

	maxCaptureMiB := max(int64(1024), int64(state.MemoryMB)+512)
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
		ControlAddresses: controls,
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
		return res, "encode_failed", 1
	}
	helperBytes = append(helperBytes, '\n')
	if _, err := firecracker.DecodeJailConfig(helperBytes); err != nil {
		return res, "self_check_failed", 1
	}

	stopTimeout := state.SystemdStopTimeout
	if stopTimeout < 31 {
		stopTimeout = 31
	}
	unitBytes := renderRoleSystemdUnit(
		"node-agent",
		"CellGlen worker node agent ("+opts.nodeID+")",
		filepath.Join(opts.binDir, "cellglen"),
		filepath.Join(configDir, "node-agent.json"),
		opts.nodeUID,
		stopTimeout,
	)

	// Prepare updated controller.json node entry and verify BEFORE committing anything.
	nodeAddr := "https://" + opts.advertise
	newOriginKey, ok := normalizedOriginKey(nodeAddr)
	if !ok {
		return res, "invalid_arguments", 2
	}
	newNodeEntry := core.NodeConfig{
		ID:           opts.nodeID,
		Address:      nodeAddr,
		TemplateID:   opts.templateID,
		MaxInstances: opts.maxInstances,
		PortMin:      opts.portMin,
		PortMax:      opts.portMax,
		CPUCount:     state.VCPUs,
		MemoryMB:     state.MemoryMB,
		DiskSizeMB:   state.DiskMB,
	}
	updatedNodes := append([]core.NodeConfig(nil), controllerCfg.Nodes...)
	replaced := false
	for i, existing := range updatedNodes {
		if existing.ID == opts.nodeID {
			updatedNodes[i] = newNodeEntry
			replaced = true
		} else if existingKey, ok := normalizedOriginKey(existing.Address); ok && existingKey == newOriginKey {
			return res, "node_address_conflict", 2
		}
	}
	if !replaced {
		if len(updatedNodes) >= 1024 && (controllerCfg.NodeRegistry == nil || !controllerCfg.NodeRegistry.Enabled) {
			return res, "max_nodes_exceeded", 2
		}
		updatedNodes = append(updatedNodes, newNodeEntry)
	}
	totalInstances := 0
	for _, n := range updatedNodes {
		totalInstances += n.MaxInstances
	}
	controllerCfg.Nodes = updatedNodes
	controllerCfg.MaxInstances = max(1, totalInstances)
	controllerBytes, err := json.MarshalIndent(controllerCfg, "", "  ")
	if err != nil {
		return res, "encode_failed", 1
	}
	controllerBytes = append(controllerBytes, '\n')
	if _, err := validateControllerConfigBytes(controllerBytes); err != nil {
		return res, "self_check_failed", 1
	}

	manifest := bundleManifest{
		SchemaVersion: 1,
		Role:          "node-agent",
		ClusterID:     state.ClusterID,
		NodeID:        opts.nodeID,
		DefaultDir:    opts.nodeDir,
		Advertise:     opts.advertise,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return res, "encode_failed", 1
	}
	manifestBytes = append(manifestBytes, '\n')

	bundleTarGz, err := buildDeterministicTarGz([]tarEntry{
		{name: "bundle-manifest.json", data: manifestBytes, mode: 0600},
		{name: "tls/cluster-ca.crt", data: clusterCACertPEM, mode: 0644},
		{name: "tls/node.crt", data: nodeCertPEM, mode: 0644},
		{name: "tls/node.key", data: nodeKeyPEM, mode: 0600},
		{name: "config/node-agent.json", data: nodeBytes, mode: 0600},
		{name: "config/vmm-helper.json", data: helperBytes, mode: 0600},
		{name: "config/cellglen-node-agent.service", data: unitBytes, mode: 0600},
	})
	if err != nil {
		return res, "bundle_pack_failed", 1
	}

	// Write bundle atomically first; only mutate controller.json once bundle succeeds.
	if err := writeAtomicFile(opts.outPath, bundleTarGz, 0600); err != nil {
		return res, "write_failed", 1
	}
	if err := writeAtomicFile(controllerCfgPath, controllerBytes, 0600); err != nil {
		return res, "write_failed", 1
	}

	cellglenBin := filepath.Join(opts.binDir, "cellglen")
	res = clusterNodeBundleResult{
		ClusterDir:       opts.clusterDir,
		ClusterID:        state.ClusterID,
		NodeID:           opts.nodeID,
		Listen:           opts.listen,
		Advertise:        opts.advertise,
		DefaultNodeDir:   opts.nodeDir,
		BundleFile:       opts.outPath,
		MemoryPoolMB:     opts.memoryPoolMB,
		ControllerConfig: controllerCfgPath,
		RegisteredNodes:  len(updatedNodes),
		NextSteps: []string{
			fmt.Sprintf("Copy %s privately (e.g. scp) to worker host %s and remove the temporary copy after join", opts.outPath, opts.nodeID),
			fmt.Sprintf("On worker host %s (as the dedicated CellGlen service user): %s cluster join --bundle <bundle.tar.gz> --dir %s", opts.nodeID, cellglenBin, opts.nodeDir),
			fmt.Sprintf("On worker host %s (as administrator): sudo %s host setup --dir %s --install-systemd", opts.nodeID, cellglenBin, opts.nodeDir),
			fmt.Sprintf("On worker host %s (as the dedicated CellGlen service user): %s doctor --dir %s", opts.nodeID, cellglenBin, opts.nodeDir),
			fmt.Sprintf("On worker host %s (as the dedicated CellGlen service user, using an administrator-prepared --rootfs ext4 image): %s template build --id %s --rootfs /path/to/rootfs.ext4 --out %s --helper %s", opts.nodeID, cellglenBin, opts.templateID, templateDir, opts.helperPath),
			fmt.Sprintf("On worker host %s (as administrator): sudo %s service start --name node-agent --enable", opts.nodeID, cellglenBin),
		},
	}
	return res, "", 0
}

func verifyNodeConfigBytes(raw []byte) error {
	tmpDir, err := os.MkdirTemp("", ".cellglen-node-verify-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	if err := os.Chmod(tmpDir, 0700); err != nil {
		return err
	}
	p := filepath.Join(tmpDir, "node-agent.json")
	if err := writeNewFile(p, raw, 0600); err != nil {
		return err
	}
	cfg, err := nodeagent.Load(p)
	if err != nil {
		return err
	}
	if _, err := nodeagent.NormalizeConfigFields(cfg, false); err != nil {
		return err
	}
	if err := worker.ValidateConfigFields(cfg.Worker); err != nil {
		return err
	}
	_, err = worker.NormalizeResourceConfigFields(cfg.NodeResources)
	return err
}

func verifyGatewayConfigBytes(raw []byte) error {
	tmpDir, err := os.MkdirTemp("", ".cellglen-gw-verify-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	if err := os.Chmod(tmpDir, 0700); err != nil {
		return err
	}
	p := filepath.Join(tmpDir, "data-gateway.json")
	if err := writeNewFile(p, raw, 0600); err != nil {
		return err
	}
	cfg, err := datagateway.Load(p)
	if err != nil {
		return err
	}
	_, err = datagateway.NormalizeConfigFields(cfg)
	return err
}

func validateControllerConfigBytes(raw []byte) (server.Config, error) {
	cfg, err := server.DecodeConfig(raw)
	if err != nil {
		return cfg, err
	}
	return server.NormalizeConfigFields(cfg)
}

func verifyControllerConfigBytes(raw []byte) error {
	cfg, err := validateControllerConfigBytes(raw)
	if err != nil {
		return err
	}
	if cfg.TLS == nil || !isCanonicalAbs(cfg.DataDir) || !isCanonicalAbs(cfg.PostgresDSNFile) {
		return errors.New("controller config requires TLS, canonical dataDir, and postgresDsnFile")
	}
	if !isCanonicalAbs(cfg.TLS.CertFile) || !isCanonicalAbs(cfg.TLS.KeyFile) || !isCanonicalAbs(cfg.TLS.CAFile) {
		return errors.New("controller TLS paths must be canonical absolute paths")
	}
	if cfg.StreamSigningKeyFile != "" && cfg.StreamSigningKeyFile == cfg.PostgresDSNFile {
		return errors.New("controller stream signing seed and PostgreSQL DSN require separate files")
	}
	if _, err := store.NormalizeSchemaName(cfg.PostgresSchema); err != nil {
		return err
	}
	if _, err := store.NormalizeTLSPolicy(cfg.PostgresTLSPolicy); err != nil {
		return err
	}
	for _, b := range cfg.StorageBindings {
		if err := worker.ValidateStorage(b.Storage); err != nil {
			return err
		}
	}
	if cfg.CheckpointStore != nil {
		if err := checkpointstore.ValidateConfigFields(*cfg.CheckpointStore); err != nil {
			return err
		}
	}
	return nil
}

func verifyCACertPEM(caPEM []byte) error {
	_, err := core.ParseTrustBundle(caPEM)
	return err
}

func parseClusterControllerBundleArgs(args []string) (clusterControllerBundleOptions, helpKind, error) {
	var o clusterControllerBundleOptions
	if h := checkSubHelp(args); h != helpNone {
		return o, h, nil
	}
	f := flags("cluster controller-bundle")
	f.StringVar(&o.clusterDir, "cluster-dir", "", "")
	f.StringVar(&o.listen, "listen", "0.0.0.0:8443", "")
	f.StringVar(&o.advertise, "advertise", "", "")
	f.StringVar(&o.controllerDir, "controller-dir", "/srv/cellglen-controller", "")
	f.IntVar(&o.controllerUID, "controller-uid", defaultServiceUID(), "")
	f.StringVar(&o.binDir, "bin-dir", "/usr/local/bin", "")
	f.StringVar(&o.postgresDSNFile, "postgres-dsn-file", "", "")
	var tlsHosts stringList
	f.Var(&tlsHosts, "tls-host", "")
	f.StringVar(&o.sandboxDomain, "sandbox-domain", "", "")
	f.IntVar(&o.certDays, "cert-days", 0, "")
	f.StringVar(&o.outPath, "out", "", "")

	if err := f.Parse(args); err != nil {
		return o, helpNone, flagParseHint(err)
	}
	if f.NArg() != 0 {
		return o, helpNone, hintErr("unexpected positional argument")
	}
	f.Visit(func(fl *flag.Flag) {
		switch fl.Name {
		case "listen":
			o.listenExplicit = true
		case "sandbox-domain":
			o.sandboxDomainExplicit = true
		}
	})
	var err error
	o.sandboxDomain, err = normalizeSandboxDomainFlag(o.sandboxDomain)
	if err != nil {
		return o, helpNone, err
	}

	if !isCanonicalAbs(o.clusterDir) || !isCanonicalAbs(o.controllerDir) || !isCanonicalAbs(o.outPath) {
		return o, helpNone, hintErr("--cluster-dir, --controller-dir, and --out must be absolute canonical paths")
	}
	if o.postgresDSNFile != "" && !isCanonicalAbs(o.postgresDSNFile) {
		return o, helpNone, hintErr("--postgres-dsn-file must be an absolute canonical path")
	}
	if _, advPort, err := splitValidHostPort(o.advertise, false); err != nil {
		return o, helpNone, hintErr("--advertise must be a valid host:port")
	} else {
		if !o.listenExplicit {
			o.listen = net.JoinHostPort("0.0.0.0", strconv.Itoa(advPort))
		}
		if _, listenPort, err := splitValidHostPort(o.listen, true); err != nil || listenPort != advPort {
			return o, helpNone, hintErr("--listen must be a valid host:port matching the --advertise port")
		}
	}
	if !validSystemdExecPath(o.binDir) || !validSystemdExecPath(filepath.Join(o.binDir, "cellglen")) {
		return o, helpNone, hintErr("--bin-dir must be a safe absolute path")
	}
	if o.controllerUID <= 0 || o.controllerUID == 65535 {
		return o, helpNone, hintErr("--controller-uid must be a non-root numeric UID")
	}
	if o.certDays != 0 && (o.certDays < 1 || o.certDays > 3650) {
		return o, helpNone, hintErr("--cert-days must be 1..3650")
	}
	o.tlsHosts = tlsHosts
	return o, helpNone, nil
}

func executeClusterControllerBundle(opts clusterControllerBundleOptions) (clusterControllerBundleResult, string, string, int) {
	var res clusterControllerBundleResult

	state, err := loadClusterState(opts.clusterDir)
	if err != nil {
		return res, "invalid_cluster_dir", "", 2
	}
	if opts.certDays == 0 {
		opts.certDays = state.CertDays
	}
	if opts.certDays < 1 || opts.certDays > 3650 {
		opts.certDays = 365
	}

	controllerCfgPath := filepath.Join(opts.clusterDir, "config", "controller.json")
	controllerCfg, err := server.Load(controllerCfgPath)
	if err != nil {
		return res, "invalid_cluster_dir", "", 2
	}
	if controllerCfg.ClusterID != state.ClusterID || controllerCfg.ControllerIdentity != state.ControllerIdentity {
		return res, "invalid_cluster_dir", "", 2
	}
	if !isCanonicalAbs(controllerCfg.DataDir) {
		return res, "invalid_secrets_key", "controller dataDir must be a canonical absolute path", 2
	}
	streamSeed, _, err := loadClusterStreamSigning(controllerCfg)
	if err != nil {
		return res, "invalid_stream_signing_key", "", 2
	}
	defer clear(streamSeed)

	clusterCACert, clusterCAKey, clusterCACertPEM, err := loadCA(
		filepath.Join(opts.clusterDir, "tls", "cluster-ca.crt"),
		filepath.Join(opts.clusterDir, "tls", "cluster-ca.key"),
	)
	if err != nil {
		return res, "invalid_cluster_ca", "", 2
	}
	pubCACertPEM, err := trustRead(filepath.Join(opts.clusterDir, "tls", "public-ca.crt"))
	if err != nil || verifyCACertPEM(pubCACertPEM) != nil {
		return res, "invalid_public_ca", "", 2
	}

	advHost, _, _ := splitValidHostPort(opts.advertise, false)
	listenHost, _, _ := splitValidHostPort(opts.listen, true)
	ctrlDNS, ctrlIPs, err := collectSANs(advHost, listenHost, opts.tlsHosts)
	if err != nil {
		return res, "invalid_arguments", "invalid --tls-host SAN", 2
	}
	if !opts.sandboxDomainExplicit {
		opts.sandboxDomain = controllerCfg.SandboxDomain
	}

	pgDSNFile := controllerCfg.PostgresDSNFile
	if opts.postgresDSNFile != "" {
		pgDSNFile = opts.postgresDSNFile
		if _, statErr := os.Lstat(pgDSNFile); statErr == nil {
			if _, dsnErr := store.ReadPostgresConfigWithPolicy(pgDSNFile, controllerCfg.PostgresTLSPolicy); dsnErr != nil {
				return res, "invalid_postgres_dsn", dsnErr.Error(), 2
			}
		}
	}
	if !isCanonicalAbs(pgDSNFile) {
		return res, "invalid_cluster_dir", "", 2
	}

	// Sign fresh per-replica controller cert with ServerAuth + ClientAuth EKU (matching cluster init).
	ctrlCertPEM, ctrlKeyPEM, err := issueCert(
		clusterCACert, clusterCAKey,
		state.ControllerIdentity, "CellGlen Cluster",
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		withSandboxSAN(ctrlDNS, opts.sandboxDomain), ctrlIPs, opts.certDays,
	)
	if err != nil {
		return res, "tls_generation_failed", "", 1
	}

	tlsDir := filepath.Join(opts.controllerDir, "tls")
	configDir := filepath.Join(opts.controllerDir, "config")
	dataDir := filepath.Join(opts.controllerDir, "data")

	replicaCfg := controllerCfg
	replicaCfg.Listen = opts.listen
	replicaCfg.SandboxDomain = opts.sandboxDomain
	replicaCfg.DataDir = dataDir
	replicaCfg.SecretsKeyFile = "" // The replica reads its bundled data/secrets.key.
	if streamSeed != nil {
		replicaCfg.StreamSigningKeyFile = filepath.Join(opts.controllerDir, bundledStreamSigningKey)
		replicaCfg.StreamSigningKeyID = streamSignerID(controllerCfg)
	}
	replicaCfg.PostgresDSNFile = pgDSNFile
	replicaCfg.TLS = &nodeagent.TLSFiles{
		CertFile: filepath.Join(tlsDir, "controller.crt"),
		KeyFile:  filepath.Join(tlsDir, "controller.key"),
		CAFile:   filepath.Join(tlsDir, "cluster-ca.crt"),
	}
	replicaCfg.Nodes = append([]core.NodeConfig(nil), controllerCfg.Nodes...)
	if controllerCfg.StorageBindings != nil {
		replicaCfg.StorageBindings = append([]core.StorageBinding(nil), controllerCfg.StorageBindings...)
	}
	if controllerCfg.HTTPPorts != nil {
		replicaCfg.HTTPPorts = append([]int(nil), controllerCfg.HTTPPorts...)
	}

	replicaBytes, err := json.MarshalIndent(replicaCfg, "", "  ")
	if err != nil {
		return res, "encode_failed", "", 1
	}
	replicaBytes = append(replicaBytes, '\n')
	if err := verifyControllerConfigBytes(replicaBytes); err != nil {
		return res, "self_check_failed", "", 1
	}

	stopTimeout := state.SystemdStopTimeout
	if stopTimeout < 31 {
		stopTimeout = 31
	}
	unitBytes := renderRoleSystemdUnit(
		"controller",
		"CellGlen cluster controller",
		filepath.Join(opts.binDir, "cellglen"),
		filepath.Join(configDir, "controller.json"),
		opts.controllerUID,
		stopTimeout,
	)

	manifest := bundleManifest{
		SchemaVersion:      1,
		Role:               "controller",
		ClusterID:          state.ClusterID,
		ControllerIdentity: state.ControllerIdentity,
		DefaultDir:         opts.controllerDir,
		Advertise:          opts.advertise,
		CreatedAt:          time.Now().UTC().Format(time.RFC3339),
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return res, "encode_failed", "", 1
	}
	manifestBytes = append(manifestBytes, '\n')

	var secretsKeyBytes []byte
	defer func() { clear(secretsKeyBytes) }()
	if controllerCfg.SecretsKeyFile != "" {
		secretsKeyBytes, err = store.ReadPrivateSecretsKeyBytes(controllerCfg.SecretsKeyFile)
		if err == nil {
			err = server.ValidateSecretsKeyBytes(secretsKeyBytes)
		}
	} else {
		// Bundle generation deliberately does not depend on the calling shell's
		// runtime override; it uses the deployment's configured key file.
		secretsKeyBytes, err = server.ReadPrivateSecretsKeyFileInDir(controllerCfg.DataDir)
		if errors.Is(err, os.ErrNotExist) {
			for _, name := range []string{"postgres-state.json", "secrets.sqlite", "policy.sqlite"} {
				if _, statErr := os.Lstat(filepath.Join(controllerCfg.DataDir, name)); statErr == nil {
					return res, "missing_secrets_key", "data/secrets.key is missing on an initialized controller; restore the original 0600 key from backup or configure secretsKeyFile before generating replica bundles", 2
				} else if !errors.Is(statErr, os.ErrNotExist) {
					return res, "invalid_secrets_key", "cannot determine whether the controller dataDir is initialized", 2
				}
			}
			key, createErr := server.EnsureSecretsKeyInDir(controllerCfg.DataDir)
			clear(key)
			if createErr != nil {
				err = createErr
			} else {
				secretsKeyBytes, err = server.ReadPrivateSecretsKeyFileInDir(controllerCfg.DataDir)
			}
		}
	}
	if err != nil {
		return res, "invalid_secrets_key", err.Error(), 2
	}

	entries := []tarEntry{
		{name: "bundle-manifest.json", data: manifestBytes, mode: 0600},
		{name: "tls/cluster-ca.crt", data: clusterCACertPEM, mode: 0644},
		{name: "tls/public-ca.crt", data: pubCACertPEM, mode: 0644},
		{name: "tls/controller.crt", data: ctrlCertPEM, mode: 0644},
		{name: "tls/controller.key", data: ctrlKeyPEM, mode: 0600},
		{name: "config/controller.json", data: replicaBytes, mode: 0600},
		{name: "config/cellglen-controller.service", data: unitBytes, mode: 0600},
		{name: bundledSecretsKey, data: secretsKeyBytes, mode: 0600},
	}
	if streamSeed != nil {
		entries = append(entries, tarEntry{name: bundledStreamSigningKey, data: streamSeed, mode: 0600})
	}
	bundleTarGz, err := buildDeterministicTarGz(entries)
	defer clear(bundleTarGz)
	if err != nil {
		return res, "bundle_pack_failed", "", 1
	}
	if err := writeAtomicFile(opts.outPath, bundleTarGz, 0600); err != nil {
		return res, "write_failed", "", 1
	}

	cellglenBin := filepath.Join(opts.binDir, "cellglen")
	res = clusterControllerBundleResult{
		ClusterDir:           opts.clusterDir,
		ClusterID:            state.ClusterID,
		ControllerIdentity:   state.ControllerIdentity,
		Listen:               opts.listen,
		Advertise:            opts.advertise,
		DefaultControllerDir: opts.controllerDir,
		PostgresDSNFile:      pgDSNFile,
		BundleFile:           opts.outPath,
		NodeCount:            len(replicaCfg.Nodes),
		NextSteps: []string{
			fmt.Sprintf("Copy %s privately (e.g. scp) to the replica controller host and remove the temporary copy after join", opts.outPath),
			fmt.Sprintf("Ensure PostgreSQL DSN file exists on replica host at %s (mode 0600 inside 0700 dir, owned by UID %d)", pgDSNFile, opts.controllerUID),
			fmt.Sprintf("On replica controller host: %s cluster join --bundle <bundle.tar.gz> --dir %s", cellglenBin, opts.controllerDir),
			fmt.Sprintf("On replica controller host: sudo %s host setup --dir %s --install-systemd && %s doctor --dir %s && sudo %s service start --name controller --enable", cellglenBin, opts.controllerDir, cellglenBin, opts.controllerDir, cellglenBin),
		},
	}
	return res, "", "", 0
}

func pendingIncarnationForNode(nodeID string) string {
	cand := "pending-" + nodeID
	if len(cand) <= 101 && gatewayIncarnationRe.MatchString(cand) {
		return cand
	}
	sum := sha256.Sum256([]byte(nodeID))
	return "pending-" + hex.EncodeToString(sum[:16])
}

func parseClusterGatewayBundleArgs(args []string) (clusterGatewayBundleOptions, helpKind, error) {
	var o clusterGatewayBundleOptions
	if h := checkSubHelp(args); h != helpNone {
		return o, h, nil
	}
	f := flags("cluster gateway-bundle")
	f.StringVar(&o.clusterDir, "cluster-dir", "", "")
	f.StringVar(&o.listen, "listen", "0.0.0.0:8444", "")
	f.StringVar(&o.advertise, "advertise", "", "")
	f.StringVar(&o.gatewayDir, "gateway-dir", "/srv/cellglen-gateway", "")
	f.IntVar(&o.gatewayUID, "gateway-uid", defaultServiceUID(), "")
	f.StringVar(&o.binDir, "bin-dir", "/usr/local/bin", "")
	var tlsHosts stringList
	f.Var(&tlsHosts, "tls-host", "")
	f.StringVar(&o.sandboxDomain, "sandbox-domain", "", "")
	var incPairs stringList
	f.Var(&incPairs, "node-incarnation", "")
	f.IntVar(&o.certDays, "cert-days", 0, "")
	f.StringVar(&o.outPath, "out", "", "")

	if err := f.Parse(args); err != nil {
		return o, helpNone, flagParseHint(err)
	}
	if f.NArg() != 0 {
		return o, helpNone, hintErr("unexpected positional argument")
	}
	f.Visit(func(fl *flag.Flag) {
		switch fl.Name {
		case "listen":
			o.listenExplicit = true
		case "sandbox-domain":
			o.sandboxDomainExplicit = true
		}
	})
	var err error
	o.sandboxDomain, err = normalizeSandboxDomainFlag(o.sandboxDomain)
	if err != nil {
		return o, helpNone, err
	}

	if !isCanonicalAbs(o.clusterDir) || !isCanonicalAbs(o.gatewayDir) || !isCanonicalAbs(o.outPath) {
		return o, helpNone, hintErr("--cluster-dir, --gateway-dir, and --out must be absolute canonical paths")
	}
	if _, advPort, err := splitValidHostPort(o.advertise, false); err != nil {
		return o, helpNone, hintErr("--advertise must be a valid host:port")
	} else {
		if !o.listenExplicit {
			o.listen = net.JoinHostPort("0.0.0.0", strconv.Itoa(advPort))
		}
		if _, listenPort, err := splitValidHostPort(o.listen, true); err != nil || listenPort != advPort {
			return o, helpNone, hintErr("--listen must be a valid host:port matching the --advertise port")
		}
	}
	if !validSystemdExecPath(o.binDir) || !validSystemdExecPath(filepath.Join(o.binDir, "cellglen")) {
		return o, helpNone, errInput
	}
	if o.gatewayUID <= 0 || o.gatewayUID == 65535 {
		return o, helpNone, errInput
	}
	if o.certDays != 0 && (o.certDays < 1 || o.certDays > 3650) {
		return o, helpNone, errInput
	}
	o.nodeIncarnations = make(map[string]string, len(incPairs))
	for _, pair := range incPairs {
		nodeID, inc, ok := strings.Cut(pair, "=")
		if !ok || !clusterSlug(nodeID) || !gatewayIncarnationRe.MatchString(inc) {
			return o, helpNone, hintErr("--node-incarnation must use NODE_ID=INCARNATION format")
		}
		if _, dup := o.nodeIncarnations[nodeID]; dup {
			return o, helpNone, hintErr("duplicate --node-incarnation for node " + nodeID)
		}
		o.nodeIncarnations[nodeID] = inc
	}
	o.tlsHosts = tlsHosts
	return o, helpNone, nil
}

func executeClusterGatewayBundleWithEnv(ctx context.Context, opts clusterGatewayBundleOptions, env clusterOpsEnv) (clusterGatewayBundleResult, string, int) {
	var res clusterGatewayBundleResult

	state, err := loadClusterState(opts.clusterDir)
	if err != nil {
		return res, "invalid_cluster_dir", 2
	}
	if opts.certDays == 0 {
		opts.certDays = state.CertDays
	}
	if opts.certDays < 1 || opts.certDays > 3650 {
		opts.certDays = 365
	}

	controllerCfgPath := filepath.Join(opts.clusterDir, "config", "controller.json")
	controllerCfg, err := server.Load(controllerCfgPath)
	if err != nil || controllerCfg.ClusterID != state.ClusterID || controllerCfg.ControllerIdentity != state.ControllerIdentity {
		return res, "invalid_cluster_dir", 2
	}
	seed, verifyKeys, err := loadClusterStreamSigning(controllerCfg)
	clear(seed)
	if err != nil {
		return res, "invalid_stream_signing_key", 2
	}
	streamDirectory := len(verifyKeys) != 0 && len(opts.nodeIncarnations) == 0
	if len(verifyKeys) != 0 && !controlstreams.AllowsName(controllerCfg.DataGatewayIdentities, state.GatewayIdentity) {
		return res, "invalid_gateway_identity", 2
	}
	if !streamDirectory && len(controllerCfg.Nodes) == 0 {
		return res, "no_nodes_configured", 2
	}

	// Ensure every explicit --node-incarnation matches a registered node.
	if len(opts.nodeIncarnations) != 0 {
		knownNodes := make(map[string]bool, len(controllerCfg.Nodes))
		for _, n := range controllerCfg.Nodes {
			knownNodes[n.ID] = true
		}
		for id := range opts.nodeIncarnations {
			if !knownNodes[id] {
				return res, "unknown_node_incarnation", 2
			}
		}
	}

	pubCACert, pubCAKey, pubCACertPEM, err := loadCA(
		filepath.Join(opts.clusterDir, "tls", "public-ca.crt"),
		filepath.Join(opts.clusterDir, "tls", "public-ca.key"),
	)
	if err != nil {
		return res, "invalid_public_ca", 2
	}
	clusterCACert, clusterCAKey, clusterCACertPEM, err := loadCA(
		filepath.Join(opts.clusterDir, "tls", "cluster-ca.crt"),
		filepath.Join(opts.clusterDir, "tls", "cluster-ca.key"),
	)
	if err != nil {
		return res, "invalid_cluster_ca", 2
	}

	advHost, _, _ := splitValidHostPort(opts.advertise, false)
	listenHost, _, _ := splitValidHostPort(opts.listen, true)
	gwDNS, gwIPs, err := collectSANs(advHost, listenHost, opts.tlsHosts)
	if err != nil {
		return res, "invalid_arguments", 2
	}
	if !opts.sandboxDomainExplicit {
		opts.sandboxDomain = controllerCfg.SandboxDomain
	}

	// Sign gateway public server cert with Public CA and internal mTLS client cert with Cluster Role CA.
	pubSrvCertPEM, pubSrvKeyPEM, err := issueCert(
		pubCACert, pubCAKey,
		state.GatewayIdentity+"-public", "CellGlen Data Gateway",
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		withSandboxSAN(gwDNS, opts.sandboxDomain), gwIPs, opts.certDays,
	)
	if err != nil {
		return res, "tls_generation_failed", 1
	}
	gwClientCertPEM, gwClientKeyPEM, err := issueCert(
		clusterCACert, clusterCAKey,
		state.GatewayIdentity, "CellGlen Data Gateway",
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		nil, nil, opts.certDays,
	)
	if err != nil {
		return res, "tls_generation_failed", 1
	}

	tlsDir := filepath.Join(opts.gatewayDir, "tls")
	configDir := filepath.Join(opts.gatewayDir, "config")
	gwCfg := datagateway.Config{
		Listen:        opts.listen,
		SandboxDomain: opts.sandboxDomain,
		PublicTLS: datagateway.PublicTLS{
			CertFile: filepath.Join(tlsDir, "public-server.crt"),
			KeyFile:  filepath.Join(tlsDir, "public-server.key"),
		},
		ClusterID:       state.ClusterID,
		GatewayIdentity: state.GatewayIdentity,
		TLS: nodeagent.TLSFiles{
			CertFile: filepath.Join(tlsDir, "gateway.crt"),
			KeyFile:  filepath.Join(tlsDir, "gateway.key"),
			CAFile:   filepath.Join(tlsDir, "cluster-ca.crt"),
		},
	}
	var autoFilled, pending []string
	if streamDirectory {
		gwCfg.DirectoryMode = "controller"
		gwCfg.ControlPlaneURLs = controllerCfg.ControlPlaneURLs
		gwCfg.ControllerIdentities = controlstreams.Controllers(controllerCfg.ControllerIdentity, controllerCfg.ControllerIdentities)
		gwCfg.StreamVerifyKeys = verifyKeys
		gwCfg.LKGDir = filepath.Join(opts.gatewayDir, streamLKGSubdir)
	} else {
		gwCfg.DirectoryMode = "static"
		// Legacy/static mode may look up unpinned incarnations in PostgreSQL.
		var pgIncarnations map[string]string
		if len(opts.nodeIncarnations) < len(controllerCfg.Nodes) {
			pgIncarnations = lookupAutoIncarnations(ctx, controllerCfg, env)
		}
		gwCfg.Nodes = make([]datagateway.Node, 0, len(controllerCfg.Nodes))
		for _, n := range controllerCfg.Nodes {
			inc, ok := opts.nodeIncarnations[n.ID]
			if !ok {
				if inc = pgIncarnations[n.ID]; inc != "" {
					autoFilled = append(autoFilled, n.ID)
				} else {
					inc = pendingIncarnationForNode(n.ID)
					pending = append(pending, n.ID)
				}
			}
			gwCfg.Nodes = append(gwCfg.Nodes, datagateway.Node{ID: n.ID, Incarnation: inc, Identity: n.ID, URL: n.Address})
		}
	}
	gwBytes, err := json.MarshalIndent(gwCfg, "", "  ")
	if err != nil {
		return res, "encode_failed", 1
	}
	gwBytes = append(gwBytes, '\n')
	if err := verifyGatewayConfigBytes(gwBytes); err != nil {
		return res, "self_check_failed", 1
	}

	stopTimeout := state.SystemdStopTimeout
	if stopTimeout < 31 {
		stopTimeout = 31
	}
	unitBytes := renderRoleSystemdUnit(
		"data-gateway",
		"CellGlen data gateway",
		filepath.Join(opts.binDir, "cellglen"),
		filepath.Join(configDir, "data-gateway.json"),
		opts.gatewayUID,
		stopTimeout,
	)

	manifest := bundleManifest{
		SchemaVersion:       1,
		Role:                "data-gateway",
		ClusterID:           state.ClusterID,
		GatewayIdentity:     state.GatewayIdentity,
		DefaultDir:          opts.gatewayDir,
		Advertise:           opts.advertise,
		PendingIncarnations: pending,
		CreatedAt:           time.Now().UTC().Format(time.RFC3339),
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return res, "encode_failed", 1
	}
	manifestBytes = append(manifestBytes, '\n')

	bundleTarGz, err := buildDeterministicTarGz([]tarEntry{
		{name: "bundle-manifest.json", data: manifestBytes, mode: 0600},
		{name: "tls/public-ca.crt", data: pubCACertPEM, mode: 0644},
		{name: "tls/public-server.crt", data: pubSrvCertPEM, mode: 0644},
		{name: "tls/public-server.key", data: pubSrvKeyPEM, mode: 0600},
		{name: "tls/cluster-ca.crt", data: clusterCACertPEM, mode: 0644},
		{name: "tls/gateway.crt", data: gwClientCertPEM, mode: 0644},
		{name: "tls/gateway.key", data: gwClientKeyPEM, mode: 0600},
		{name: "config/data-gateway.json", data: gwBytes, mode: 0600},
		{name: "config/cellglen-data-gateway.service", data: unitBytes, mode: 0600},
	})
	if err != nil {
		return res, "bundle_pack_failed", 1
	}
	if err := writeAtomicFile(opts.outPath, bundleTarGz, 0600); err != nil {
		return res, "write_failed", 1
	}

	cellglenBin := filepath.Join(opts.binDir, "cellglen")
	nextSteps := []string{
		fmt.Sprintf("Copy %s privately (e.g. scp) to the gateway host and remove the temporary copy after join", opts.outPath),
		fmt.Sprintf("On gateway host: %s cluster join --bundle <bundle.tar.gz> --dir %s", cellglenBin, opts.gatewayDir),
		fmt.Sprintf("On gateway host: sudo %s host setup --dir %s --install-systemd && %s doctor --dir %s && sudo %s service start --name data-gateway --enable", cellglenBin, opts.gatewayDir, cellglenBin, opts.gatewayDir, cellglenBin),
	}
	if len(pending) > 0 {
		nextSteps = append(nextSteps, fmt.Sprintf("IMPORTANT: nodes [%s] use pending incarnations (fail-closed until pinned); after worker nodes are published, get incarnations via 'cellglen node list' and regenerate with --node-incarnation <id>=<incarnation>", strings.Join(pending, ", ")))
	}

	res = clusterGatewayBundleResult{
		ClusterDir:             opts.clusterDir,
		ClusterID:              state.ClusterID,
		GatewayIdentity:        state.GatewayIdentity,
		Listen:                 opts.listen,
		Advertise:              opts.advertise,
		DefaultGatewayDir:      opts.gatewayDir,
		BundleFile:             opts.outPath,
		DirectoryMode:          gwCfg.DirectoryMode,
		NodeCount:              len(gwCfg.Nodes),
		AutoFilledIncarnations: autoFilled,
		PendingIncarnations:    pending,
		NextSteps:              nextSteps,
	}
	return res, "", 0
}

func parseClusterJoinArgs(args []string) (clusterJoinOptions, helpKind, error) {
	var o clusterJoinOptions
	if h := checkSubHelp(args); h != helpNone {
		return o, h, nil
	}
	f := flags("cluster join")
	f.StringVar(&o.bundle, "bundle", "", "")
	f.StringVar(&o.dir, "dir", "", "")
	f.BoolVar(&o.update, "update", false, "")
	f.BoolVar(&o.replaceSecretsKey, "replace-secrets-key", false, "")
	f.BoolVar(&o.allowCARotation, "allow-ca-rotation", false, "")
	f.BoolVar(&o.dryRun, "dry-run", false, "")
	if err := f.Parse(args); err != nil {
		return o, helpNone, flagParseHint(err)
	}
	if f.NArg() != 0 {
		return o, helpNone, hintErr("unexpected positional argument")
	}
	if o.replaceSecretsKey && !o.update {
		return o, helpNone, hintErr("--replace-secrets-key requires --update")
	}
	if o.allowCARotation && !o.update {
		return o, helpNone, hintErr("--allow-ca-rotation requires --update")
	}
	if o.bundle == "" || strings.ContainsAny(o.bundle, "\x00\r\n") || !isCanonicalAbs(o.dir) {
		return o, helpNone, hintErr("--bundle and absolute --dir are required")
	}
	if !filepath.IsAbs(o.bundle) {
		abs, err := filepath.Abs(o.bundle)
		if err != nil {
			return o, helpNone, errInput
		}
		o.bundle = abs
	}
	o.bundle = filepath.Clean(o.bundle)
	return o, helpNone, nil
}

func validBundleEntryPath(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "\\") || strings.HasSuffix(name, "/") {
		return false
	}
	if strings.ContainsAny(name, "\\\x00\r\n") {
		return false
	}
	cleaned := path.Clean(name)
	if cleaned != name || cleaned == "." || cleaned == ".." {
		return false
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

var nodeBundleAllowedFiles = map[string]os.FileMode{
	"bundle-manifest.json":               0600,
	"tls/cluster-ca.crt":                 0644,
	"tls/node.crt":                       0644,
	"tls/node.key":                       0600,
	"config/node-agent.json":             0600,
	"config/vmm-helper.json":             0600,
	"config/cellglen-node-agent.service": 0600,
}

var gatewayBundleAllowedFiles = map[string]os.FileMode{
	"bundle-manifest.json":                 0600,
	"tls/public-ca.crt":                    0644,
	"tls/public-server.crt":                0644,
	"tls/public-server.key":                0600,
	"tls/cluster-ca.crt":                   0644,
	"tls/gateway.crt":                      0644,
	"tls/gateway.key":                      0600,
	"config/data-gateway.json":             0600,
	"config/cellglen-data-gateway.service": 0600,
}

var controllerBundleAllowedFiles = map[string]os.FileMode{
	"bundle-manifest.json":               0600,
	"tls/cluster-ca.crt":                 0644,
	"tls/public-ca.crt":                  0644,
	"tls/controller.crt":                 0644,
	"tls/controller.key":                 0600,
	"config/controller.json":             0600,
	"config/cellglen-controller.service": 0600,
	bundledSecretsKey:                    0600,
	bundledStreamSigningKey:              0600,
}

func clearBundleKeys(files map[string][]byte) {
	for name, data := range files {
		if name == bundledSecretsKey || (strings.HasPrefix(name, "tls/") && strings.HasSuffix(name, ".key")) {
			clear(data)
		}
	}
}

func readAndValidateBundle(bundlePath string) (bundleManifest, map[string][]byte, map[string]os.FileMode, string, int) {
	var manifest bundleManifest
	f, err := os.OpenFile(bundlePath, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return manifest, nil, nil, "invalid_bundle", 2
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > maxBundleUncompressedBytes {
		return manifest, nil, nil, "invalid_bundle", 2
	}
	if st.Mode().Perm()&0077 != 0 {
		return manifest, nil, nil, "unsafe_bundle_permissions", 2
	}
	if raw, ok := st.Sys().(*syscall.Stat_t); ok && raw.Nlink != 1 {
		return manifest, nil, nil, "unsafe_bundle_permissions", 2
	}

	gz, err := gzip.NewReader(io.LimitReader(f, maxBundleUncompressedBytes))
	if err != nil {
		return manifest, nil, nil, "invalid_bundle", 2
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	files := make(map[string][]byte, 10)
	valid := false
	defer func() {
		if !valid {
			clearBundleKeys(files)
		}
	}()
	var totalBytes int64
	entryCount := 0

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return manifest, nil, nil, "invalid_bundle", 2
		}
		entryCount++
		if entryCount > maxBundleEntries {
			return manifest, nil, nil, "unsafe_bundle_entry", 2
		}
		// Reject symlinks, hardlinks, directories, devices, FIFOs, etc.
		if hdr.Typeflag != tar.TypeReg {
			return manifest, nil, nil, "unsafe_bundle_entry", 2
		}
		if !validBundleEntryPath(hdr.Name) {
			return manifest, nil, nil, "unsafe_bundle_path", 2
		}
		if isCAKeyPath(hdr.Name) {
			return manifest, nil, nil, "ca_private_key_forbidden", 2
		}
		if _, dup := files[hdr.Name]; dup {
			return manifest, nil, nil, "duplicate_bundle_entry", 2
		}
		if hdr.Name == bundledStreamSigningKey && (hdr.Mode != 0600 || hdr.Size != ed25519.SeedSize) {
			return manifest, nil, nil, "invalid_bundle_stream_signing_key", 2
		}
		if hdr.Size < 0 || hdr.Size > maxBundleEntryBytes {
			return manifest, nil, nil, "invalid_bundle", 2
		}
		totalBytes += hdr.Size
		if totalBytes > maxBundleUncompressedBytes {
			return manifest, nil, nil, "invalid_bundle", 2
		}
		data := make([]byte, hdr.Size)
		files[hdr.Name] = data
		if _, err := io.ReadFull(tr, data); err != nil {
			return manifest, nil, nil, "invalid_bundle", 2
		}
	}

	rawManifest, ok := files["bundle-manifest.json"]
	if !ok {
		return manifest, nil, nil, "invalid_bundle_manifest", 2
	}
	if err := strictJSON(rawManifest, &manifest); err != nil || manifest.SchemaVersion != 1 || !clusterSlug(manifest.ClusterID) || !isCanonicalAbs(manifest.DefaultDir) {
		return manifest, nil, nil, "invalid_bundle_manifest", 2
	}

	var allow map[string]os.FileMode
	switch manifest.Role {
	case "node-agent":
		if !clusterSlug(manifest.NodeID) {
			return manifest, nil, nil, "invalid_bundle_manifest", 2
		}
		allow = nodeBundleAllowedFiles
	case "data-gateway":
		if !clusterSlug(manifest.GatewayIdentity) {
			return manifest, nil, nil, "invalid_bundle_manifest", 2
		}
		allow = gatewayBundleAllowedFiles
	case "controller":
		if !clusterSlug(manifest.ControllerIdentity) {
			return manifest, nil, nil, "invalid_bundle_manifest", 2
		}
		allow = controllerBundleAllowedFiles
	default:
		return manifest, nil, nil, "invalid_bundle_manifest", 2
	}

	expected := len(allow)
	if manifest.Role == "controller" && files[bundledStreamSigningKey] == nil {
		expected--
	}
	if manifest.Role == "controller" && len(files) == expected-1 {
		if _, hasKey := files[bundledSecretsKey]; !hasKey {
			legacy := true
			for name := range allow {
				if _, ok := files[name]; name != bundledSecretsKey && name != bundledStreamSigningKey && !ok {
					legacy = false
					break
				}
			}
			if legacy {
				return manifest, nil, nil, "legacy_controller_bundle", 2
			}
		}
	}
	if len(files) != expected {
		return manifest, nil, nil, "unexpected_bundle_contents", 2
	}
	for name := range allow {
		if _, exists := files[name]; name != bundledStreamSigningKey && !exists {
			return manifest, nil, nil, "unexpected_bundle_contents", 2
		}
	}
	valid = true
	return manifest, files, allow, "", 0
}

func rewriteUnderDir(p, oldDir, newDir string) string {
	if p == oldDir {
		return newDir
	}
	prefix := oldDir + "/"
	if strings.HasPrefix(p, prefix) {
		return filepath.Join(newDir, strings.TrimPrefix(p, prefix))
	}
	return p
}

func unquoteSystemdArg(quoted string) (string, bool) {
	if len(quoted) < 2 || quoted[0] != '"' || quoted[len(quoted)-1] != '"' {
		return "", false
	}
	inner := quoted[1 : len(quoted)-1]
	var b strings.Builder
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c < 32 || c >= 127 {
			return "", false
		}
		switch c {
		case '%':
			if i+1 >= len(inner) || inner[i+1] != '%' {
				return "", false
			}
			b.WriteByte('%')
			i++
		case '\\':
			if i+1 >= len(inner) {
				return "", false
			}
			next := inner[i+1]
			switch next {
			case '"', '\\':
				b.WriteByte(next)
				i++
			case 'x':
				if i+3 >= len(inner) {
					return "", false
				}
				decoded, err := hex.DecodeString(inner[i+2 : i+4])
				if err != nil || len(decoded) != 1 {
					return "", false
				}
				b.WriteByte(decoded[0])
				i += 3
			default:
				return "", false
			}
		case '"':
			return "", false
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), true
}

func validateAndRenderBundledSystemdUnit(unitBytes []byte, role, expectedOldCfgPath, newCfgPath string, expectedUID int) ([]byte, error) {
	if len(unitBytes) == 0 || len(unitBytes) > 64<<10 || bytes.ContainsAny(unitBytes, "\r\x00") {
		return nil, errors.New("invalid systemd unit")
	}
	var description, execStart, userStr, stopStr string
	section := ""
	seenSections := map[string]bool{}
	seenKeys := map[string]bool{}
	for _, line := range strings.Split(string(unitBytes), "\n") {
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			if seenSections[line] {
				return nil, errors.New("duplicate systemd section")
			}
			seenSections[line] = true
			section = line
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || section == "" || k == "" {
			return nil, errors.New("malformed systemd unit directive")
		}
		fullKey := section + "." + k
		if seenKeys[fullKey] {
			return nil, errors.New("duplicate systemd directive")
		}
		seenKeys[fullKey] = true
		switch fullKey {
		case "[Unit].Description":
			if len(v) == 0 || len(v) > 256 || strings.HasSuffix(v, `\`) {
				return nil, errors.New("invalid unit description")
			}
			for _, r := range v {
				if r < 32 || (r >= 127 && r <= 159) {
					return nil, errors.New("invalid unit description")
				}
			}
			description = v
		case "[Service].User":
			userStr = v
		case "[Service].ExecStart":
			execStart = v
		case "[Service].TimeoutStopSec":
			stopStr = v
		}
	}

	uid, err := strconv.Atoi(userStr)
	if err != nil || uid <= 0 || uid == 65535 || strconv.Itoa(uid) != userStr {
		return nil, errors.New("invalid systemd User")
	}
	if expectedUID > 0 && uid != expectedUID {
		return nil, errors.New("systemd User does not match nodeUID")
	}
	if !strings.HasSuffix(stopStr, "s") {
		return nil, errors.New("invalid TimeoutStopSec")
	}
	stopNumStr := strings.TrimSuffix(stopStr, "s")
	stopTimeout, err := strconv.Atoi(stopNumStr)
	if err != nil || stopTimeout < 31 || stopTimeout > 2147483647 || strconv.Itoa(stopTimeout) != stopNumStr {
		return nil, errors.New("invalid TimeoutStopSec")
	}

	sub := serveSubcommandForRole(role)
	if role == "local" {
		sub = "controller"
	}
	if sub == "" {
		return nil, errors.New("unsupported systemd role")
	}
	suffix := " " + quoteSystemdArg("serve") + " " + quoteSystemdArg(sub) + " " + quoteSystemdArg("-config") + " " + quoteSystemdArg(expectedOldCfgPath)
	if !strings.HasPrefix(execStart, ":") || !strings.HasSuffix(execStart, suffix) {
		return nil, errors.New("invalid ExecStart format")
	}
	quotedBin := strings.TrimSuffix(strings.TrimPrefix(execStart, ":"), suffix)
	binPath, ok := unquoteSystemdArg(quotedBin)
	if !ok || !validSystemdExecPath(binPath) || filepath.Base(binPath) != "cellglen" {
		return nil, errors.New("invalid ExecStart binary")
	}

	expectedOriginal := renderRoleSystemdUnit(role, description, binPath, expectedOldCfgPath, uid, stopTimeout)
	if !bytes.Equal(unitBytes, expectedOriginal) && !matchesLegacySystemdUnit(unitBytes, expectedOriginal, role, binPath, expectedOldCfgPath) {
		return nil, errors.New("systemd unit contains unexpected or modified directives")
	}
	if newCfgPath == expectedOldCfgPath {
		return expectedOriginal, nil
	}
	return renderRoleSystemdUnit(role, description, binPath, newCfgPath, uid, stopTimeout), nil
}

// Derive each complete generation backwards from trusted Gen 4 output. Never
// normalize supplied bytes: mixed generations and local edits must not pass.
func matchesLegacySystemdUnit(supplied, current []byte, role, binPath, cfgPath string) bool {
	const wants = "\nWants=network-online.target " + vmmHelperSystemdUnitName + "\n"
	const requires = "\nWants=network-online.target\nRequires=" + vmmHelperSystemdUnitName + "\n"
	needsHelper := role == "local" || role == "node-agent"
	gen3 := bytes.Replace(current, []byte("\nStartLimitIntervalSec=0\n"), []byte("\nStartLimitIntervalSec=300s\nStartLimitBurst=3\n"), 1)
	gen3 = bytes.Replace(gen3, []byte("\nRestart=always\nRestartSec=5s\n"), []byte("\nRestart=on-failure\nRestartSec=2s\n"), 1)
	if needsHelper {
		gen3 = bytes.Replace(gen3, []byte(wants), []byte(requires), 1)
	}
	if bytes.Equal(supplied, gen3) {
		return true
	}

	gen2 := bytes.Replace(gen3, []byte("\n"+systemdOOMScoreAdjust), []byte("\n"), 1)
	if bytes.Equal(supplied, gen2) {
		return true
	}

	gen1 := bytes.Replace(gen2, []byte("\nStartLimitIntervalSec=300s\n"), []byte("\nStartLimitIntervalSec=infinity\n"), 1)
	if needsHelper {
		gen1 = bytes.Replace(gen1, []byte(requires), []byte(wants), 1)
		pre := systemdCommand(binPath, "host", "boot-verify", "-config", cfgPath)
		gen1 = bytes.Replace(gen1, []byte("\nExecStartPre="+pre+"\n"), []byte("\n"), 1)
	}
	return bytes.Equal(supplied, gen1)
}

func isStrictlyUnderDir(p, root string) bool {
	return isCanonicalAbs(p) && isCanonicalAbs(root) && strings.HasPrefix(p, root+"/")
}

func verifyLeafCertAgainstCA(certPEM, keyPEM, caPEM []byte, expectedCN string, keyUsage x509.ExtKeyUsage) error {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		return errors.New("invalid TLS keypair")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.IsCA {
		return errors.New("certificate must be a non-CA leaf")
	}
	if expectedCN != "" && leaf.Subject.CommonName != expectedCN {
		return errors.New("certificate CN mismatch")
	}
	cas, err := core.ParseTrustBundle(caPEM)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	for _, ca := range cas {
		roots.AddCert(ca)
	}
	opts := x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{keyUsage}}
	if len(pair.Certificate) > 1 {
		opts.Intermediates = x509.NewCertPool()
		for _, der := range pair.Certificate[1:] {
			issuer, err := x509.ParseCertificate(der)
			if err != nil {
				return errors.New("invalid TLS certificate chain")
			}
			opts.Intermediates.AddCert(issuer)
		}
	}
	_, err = leaf.Verify(opts)
	return err
}

func executeClusterJoin(opts clusterJoinOptions) (clusterJoinResult, string, int) {
	var res clusterJoinResult

	manifest, files, modes, code, exit := readAndValidateBundle(opts.bundle)
	if code != "" {
		return res, code, exit
	}
	defer clearBundleKeys(files)

	// Verify TLS material and the controller vault key before writing anything to disk.
	switch manifest.Role {
	case "node-agent":
		if err := verifyLeafCertAgainstCA(files["tls/node.crt"], files["tls/node.key"], files["tls/cluster-ca.crt"], manifest.NodeID, x509.ExtKeyUsageServerAuth); err != nil {
			return res, "invalid_bundle_tls", 2
		}
		if err := verifyLeafCertAgainstCA(files["tls/node.crt"], files["tls/node.key"], files["tls/cluster-ca.crt"], manifest.NodeID, x509.ExtKeyUsageClientAuth); err != nil {
			return res, "invalid_bundle_tls", 2
		}
	case "data-gateway":
		if err := verifyLeafCertAgainstCA(files["tls/public-server.crt"], files["tls/public-server.key"], files["tls/public-ca.crt"], "", x509.ExtKeyUsageServerAuth); err != nil {
			return res, "invalid_bundle_tls", 2
		}
		if err := verifyLeafCertAgainstCA(files["tls/gateway.crt"], files["tls/gateway.key"], files["tls/cluster-ca.crt"], manifest.GatewayIdentity, x509.ExtKeyUsageClientAuth); err != nil {
			return res, "invalid_bundle_tls", 2
		}
	case "controller":
		if err := server.ValidateSecretsKeyBytes(files[bundledSecretsKey]); err != nil {
			return res, "invalid_bundle_secrets_key", 2
		}
		if err := verifyLeafCertAgainstCA(files["tls/controller.crt"], files["tls/controller.key"], files["tls/cluster-ca.crt"], manifest.ControllerIdentity, x509.ExtKeyUsageServerAuth); err != nil {
			return res, "invalid_bundle_tls", 2
		}
		if err := verifyLeafCertAgainstCA(files["tls/controller.crt"], files["tls/controller.key"], files["tls/cluster-ca.crt"], manifest.ControllerIdentity, x509.ExtKeyUsageClientAuth); err != nil {
			return res, "invalid_bundle_tls", 2
		}
		if err := verifyCACertPEM(files["tls/public-ca.crt"]); err != nil {
			return res, "invalid_bundle_tls", 2
		}
	}

	rewritten := opts.dir != manifest.DefaultDir
	var nodeCfg nodeagent.Config
	var gwCfg datagateway.Config
	var ctrlCfg server.Config

	switch manifest.Role {
	case "node-agent":
		if err := strictJSON(files["config/node-agent.json"], &nodeCfg); err != nil {
			return res, "invalid_bundle_config", 2
		}
		nodeLKG := filepath.Join(manifest.DefaultDir, streamLKGSubdir)
		if nodeCfg.ID != manifest.NodeID || nodeCfg.ClusterID != manifest.ClusterID ||
			(nodeCfg.LKGDir != "" && nodeCfg.LKGDir != nodeLKG) || (len(nodeCfg.StreamVerifyKeys) != 0 && nodeCfg.LKGDir == "") {
			return res, "invalid_bundle_config", 2
		}
		jailCfg, err := firecracker.DecodeJailConfig(files["config/vmm-helper.json"])
		if err != nil {
			return res, "invalid_bundle_config", 2
		}
		if rewritten {
			oldDir, newDir := manifest.DefaultDir, opts.dir
			nodeCfg.StateDir = rewriteUnderDir(nodeCfg.StateDir, oldDir, newDir)
			nodeCfg.LKGDir = rewriteUnderDir(nodeCfg.LKGDir, oldDir, newDir)
			nodeCfg.TLS.CertFile = rewriteUnderDir(nodeCfg.TLS.CertFile, oldDir, newDir)
			nodeCfg.TLS.KeyFile = rewriteUnderDir(nodeCfg.TLS.KeyFile, oldDir, newDir)
			nodeCfg.TLS.CAFile = rewriteUnderDir(nodeCfg.TLS.CAFile, oldDir, newDir)
			nodeCfg.Worker.Home = rewriteUnderDir(nodeCfg.Worker.Home, oldDir, newDir)
			if nodeCfg.Worker.TemplateDir != "" {
				nodeCfg.Worker.TemplateDir = rewriteUnderDir(nodeCfg.Worker.TemplateDir, oldDir, newDir)
			}
			for i := range nodeCfg.Worker.Templates {
				nodeCfg.Worker.Templates[i].Dir = rewriteUnderDir(nodeCfg.Worker.Templates[i].Dir, oldDir, newDir)
			}
			nodeCfg.NodeResources.StateDir = rewriteUnderDir(nodeCfg.NodeResources.StateDir, oldDir, newDir)
			if nodeCfg.NodeResources.Disk != nil {
				nodeCfg.NodeResources.Disk.Root = rewriteUnderDir(nodeCfg.NodeResources.Disk.Root, oldDir, newDir)
			}
			jailCfg.Home = rewriteUnderDir(jailCfg.Home, oldDir, newDir)

			nodeOut, err := json.MarshalIndent(nodeCfg, "", "  ")
			if err != nil {
				return res, "encode_failed", 1
			}
			files["config/node-agent.json"] = append(nodeOut, '\n')

			helperOut, err := json.MarshalIndent(jailCfg, "", "  ")
			if err != nil {
				return res, "encode_failed", 1
			}
			files["config/vmm-helper.json"] = append(helperOut, '\n')
		}
		oldCfgPath := filepath.Join(manifest.DefaultDir, "config", "node-agent.json")
		newCfgPath := filepath.Join(opts.dir, "config", "node-agent.json")
		unitOut, err := validateAndRenderBundledSystemdUnit(files["config/cellglen-node-agent.service"], "node-agent", oldCfgPath, newCfgPath, jailCfg.NodeUID)
		if err != nil {
			return res, "invalid_bundle_systemd", 2
		}
		files["config/cellglen-node-agent.service"] = unitOut

		templatesRoot := filepath.Join(opts.dir, "templates")
		if nodeCfg.StateDir != filepath.Join(opts.dir, "state") ||
			nodeCfg.TLS.CertFile != filepath.Join(opts.dir, "tls", "node.crt") ||
			nodeCfg.TLS.KeyFile != filepath.Join(opts.dir, "tls", "node.key") ||
			nodeCfg.TLS.CAFile != filepath.Join(opts.dir, "tls", "cluster-ca.crt") ||
			nodeCfg.Worker.Home != filepath.Join(opts.dir, "home") ||
			nodeCfg.NodeResources.StateDir != filepath.Join(opts.dir, "resources") ||
			jailCfg.Home != filepath.Join(opts.dir, "home") ||
			!validSudoersHelperPath(nodeCfg.Worker.Helper) ||
			jailCfg.Firecracker != nodeCfg.Worker.Firecracker ||
			jailCfg.Kernel != nodeCfg.Worker.Kernel ||
			!strings.HasPrefix(jailCfg.CgroupRoot, "/sys/fs/cgroup/") ||
			nodeCfg.NodeResources.RuntimeCPU == nil ||
			nodeCfg.NodeResources.RuntimeCPU.Root != jailCfg.CgroupRoot ||
			(nodeCfg.NodeResources.Disk != nil && nodeCfg.NodeResources.Disk.Root != filepath.Join(opts.dir, "home")) ||
			(nodeCfg.Worker.TemplateDir != "" && !isStrictlyUnderDir(nodeCfg.Worker.TemplateDir, templatesRoot)) {
			return res, "invalid_bundle_config", 2
		}
		for _, tpl := range nodeCfg.Worker.Templates {
			if !isStrictlyUnderDir(tpl.Dir, templatesRoot) {
				return res, "invalid_bundle_config", 2
			}
		}
		if err := verifyNodeConfigBytes(files["config/node-agent.json"]); err != nil {
			return res, "invalid_bundle_config", 2
		}
		if _, err := firecracker.DecodeJailConfig(files["config/vmm-helper.json"]); err != nil {
			return res, "invalid_bundle_config", 2
		}

	case "data-gateway":
		if err := strictJSON(files["config/data-gateway.json"], &gwCfg); err != nil {
			return res, "invalid_bundle_config", 2
		}
		if gwCfg.GatewayIdentity != manifest.GatewayIdentity || gwCfg.ClusterID != manifest.ClusterID ||
			(gwCfg.DirectoryMode == "controller" && (gwCfg.LKGDir != filepath.Join(manifest.DefaultDir, streamLKGSubdir) || len(manifest.PendingIncarnations) != 0)) {
			return res, "invalid_bundle_config", 2
		}
		if rewritten {
			oldDir, newDir := manifest.DefaultDir, opts.dir
			gwCfg.LKGDir = rewriteUnderDir(gwCfg.LKGDir, oldDir, newDir)
			gwCfg.PublicTLS.CertFile = rewriteUnderDir(gwCfg.PublicTLS.CertFile, oldDir, newDir)
			gwCfg.PublicTLS.KeyFile = rewriteUnderDir(gwCfg.PublicTLS.KeyFile, oldDir, newDir)
			gwCfg.TLS.CertFile = rewriteUnderDir(gwCfg.TLS.CertFile, oldDir, newDir)
			gwCfg.TLS.KeyFile = rewriteUnderDir(gwCfg.TLS.KeyFile, oldDir, newDir)
			gwCfg.TLS.CAFile = rewriteUnderDir(gwCfg.TLS.CAFile, oldDir, newDir)

			gwOut, err := json.MarshalIndent(gwCfg, "", "  ")
			if err != nil {
				return res, "encode_failed", 1
			}
			files["config/data-gateway.json"] = append(gwOut, '\n')
		}
		oldCfgPath := filepath.Join(manifest.DefaultDir, "config", "data-gateway.json")
		newCfgPath := filepath.Join(opts.dir, "config", "data-gateway.json")
		unitOut, err := validateAndRenderBundledSystemdUnit(files["config/cellglen-data-gateway.service"], "data-gateway", oldCfgPath, newCfgPath, 0)
		if err != nil {
			return res, "invalid_bundle_systemd", 2
		}
		files["config/cellglen-data-gateway.service"] = unitOut
		if gwCfg.PublicTLS.CertFile != filepath.Join(opts.dir, "tls", "public-server.crt") ||
			gwCfg.PublicTLS.KeyFile != filepath.Join(opts.dir, "tls", "public-server.key") ||
			gwCfg.TLS.CertFile != filepath.Join(opts.dir, "tls", "gateway.crt") ||
			gwCfg.TLS.KeyFile != filepath.Join(opts.dir, "tls", "gateway.key") ||
			gwCfg.TLS.CAFile != filepath.Join(opts.dir, "tls", "cluster-ca.crt") {
			return res, "invalid_bundle_config", 2
		}
		if err := verifyGatewayConfigBytes(files["config/data-gateway.json"]); err != nil {
			return res, "invalid_bundle_config", 2
		}

	case "controller":
		if err := strictJSON(files["config/controller.json"], &ctrlCfg); err != nil {
			return res, "invalid_bundle_config", 2
		}
		if ctrlCfg.ClusterID != manifest.ClusterID || ctrlCfg.ControllerIdentity != manifest.ControllerIdentity ||
			ctrlCfg.TLS == nil || !isCanonicalAbs(ctrlCfg.PostgresDSNFile) || ctrlCfg.SecretsKeyFile != "" {
			return res, "invalid_bundle_config", 2
		}
		if seed := files[bundledStreamSigningKey]; (seed != nil) != (ctrlCfg.StreamSigningKeyFile != "") ||
			(ctrlCfg.StreamSigningKeyFile != "" && ctrlCfg.StreamSigningKeyFile != filepath.Join(manifest.DefaultDir, bundledStreamSigningKey)) {
			return res, "invalid_bundle_stream_signing_key", 2
		}
		if _, err := streamVerificationKeys(ctrlCfg, files[bundledStreamSigningKey]); err != nil {
			return res, "invalid_bundle_stream_signing_key", 2
		}
		if rewritten {
			oldDir, newDir := manifest.DefaultDir, opts.dir
			ctrlCfg.DataDir = rewriteUnderDir(ctrlCfg.DataDir, oldDir, newDir)
			ctrlCfg.StreamSigningKeyFile = rewriteUnderDir(ctrlCfg.StreamSigningKeyFile, oldDir, newDir)
			ctrlCfg.TLS.CertFile = rewriteUnderDir(ctrlCfg.TLS.CertFile, oldDir, newDir)
			ctrlCfg.TLS.KeyFile = rewriteUnderDir(ctrlCfg.TLS.KeyFile, oldDir, newDir)
			ctrlCfg.TLS.CAFile = rewriteUnderDir(ctrlCfg.TLS.CAFile, oldDir, newDir)

			ctrlOut, err := json.MarshalIndent(ctrlCfg, "", "  ")
			if err != nil {
				return res, "encode_failed", 1
			}
			files["config/controller.json"] = append(ctrlOut, '\n')
		}
		oldCfgPath := filepath.Join(manifest.DefaultDir, "config", "controller.json")
		newCfgPath := filepath.Join(opts.dir, "config", "controller.json")
		unitOut, err := validateAndRenderBundledSystemdUnit(files["config/cellglen-controller.service"], "controller", oldCfgPath, newCfgPath, 0)
		if err != nil {
			return res, "invalid_bundle_systemd", 2
		}
		files["config/cellglen-controller.service"] = unitOut
		if ctrlCfg.DataDir != filepath.Join(opts.dir, "data") ||
			ctrlCfg.TLS.CertFile != filepath.Join(opts.dir, "tls", "controller.crt") ||
			ctrlCfg.TLS.KeyFile != filepath.Join(opts.dir, "tls", "controller.key") ||
			ctrlCfg.TLS.CAFile != filepath.Join(opts.dir, "tls", "cluster-ca.crt") {
			return res, "invalid_bundle_config", 2
		}
		if err := verifyControllerConfigBytes(files["config/controller.json"]); err != nil {
			return res, "invalid_bundle_config", 2
		}
	}

	fileNames := make([]string, 0, len(files))
	for name := range files {
		fileNames = append(fileNames, name)
	}
	slices.Sort(fileNames)

	var cfgFile, unitFile string
	var nextSteps []string
	switch manifest.Role {
	case "node-agent":
		cfgFile = filepath.Join(opts.dir, "config", "node-agent.json")
		unitFile = filepath.Join(opts.dir, "config", "cellglen-node-agent.service")
		artifactsDir := filepath.Dir(nodeCfg.Worker.Firecracker)
		tplID := nodeCfg.TemplateID
		tplDir := filepath.Join(opts.dir, "templates", tplID)
		if len(nodeCfg.Worker.Templates) > 0 {
			tplDir = nodeCfg.Worker.Templates[0].Dir
		}
		nextSteps = []string{
			fmt.Sprintf("Fetch and verify pinned Firecracker and kernel (skips if already present): sudo cellglen artifacts fetch --out %s", artifactsDir),
			fmt.Sprintf("Provision worker host privileges and systemd unit: sudo cellglen host setup --dir %s --install-systemd", opts.dir),
			fmt.Sprintf("Run read-only readiness check: cellglen doctor --dir %s", opts.dir),
			fmt.Sprintf("Capture default template using an administrator-prepared --rootfs ext4 image: cellglen template build --id %s --rootfs /path/to/rootfs.ext4 --out %s --helper %s --vcpus %d --memory %d --disk-size-mib %d", tplID, tplDir, nodeCfg.Worker.Helper, nodeCfg.Worker.CPUCount, nodeCfg.Worker.MemoryMB, nodeCfg.Worker.DiskSizeMB),
			"Start worker node-agent: sudo cellglen service start --name node-agent --enable",
		}
	case "controller":
		cfgFile = filepath.Join(opts.dir, "config", "controller.json")
		unitFile = filepath.Join(opts.dir, "config", "cellglen-controller.service")
		nextSteps = []string{
			fmt.Sprintf("Ensure PostgreSQL DSN file exists at %s (mode 0600 inside 0700 dir)", ctrlCfg.PostgresDSNFile),
			fmt.Sprintf("Install controller systemd unit: sudo cellglen host setup --dir %s --install-systemd", opts.dir),
			fmt.Sprintf("Run read-only readiness check: cellglen doctor --dir %s", opts.dir),
			"Start replica controller: sudo cellglen service start --name controller --enable",
		}
	default:
		cfgFile = filepath.Join(opts.dir, "config", "data-gateway.json")
		unitFile = filepath.Join(opts.dir, "config", "cellglen-data-gateway.service")
		nextSteps = []string{
			fmt.Sprintf("Install data-gateway systemd unit: sudo cellglen host setup --dir %s --install-systemd", opts.dir),
			fmt.Sprintf("Run read-only readiness check: cellglen doctor --dir %s", opts.dir),
			"Start data-gateway: sudo cellglen service start --name data-gateway --enable",
		}
	}

	if opts.update {
		switch manifest.Role {
		case "node-agent":
			nextSteps = []string{
				fmt.Sprintf("If vmm-helper policy or systemd unit changed, apply in place: sudo cellglen host setup --dir %s --install-systemd --replace", opts.dir),
				fmt.Sprintf("Run read-only readiness check: cellglen doctor --dir %s", opts.dir),
				"Restart worker node-agent to load refreshed config/TLS: sudo cellglen service restart --name node-agent",
			}
		case "controller":
			nextSteps = []string{
				fmt.Sprintf("Run read-only readiness check: cellglen doctor --dir %s", opts.dir),
				"Restart replica controller to load refreshed config, TLS, and vault key: sudo cellglen service restart --name controller",
			}
		default:
			nextSteps = []string{
				fmt.Sprintf("Run read-only readiness check: cellglen doctor --dir %s", opts.dir),
				"Restart data-gateway to load refreshed config/TLS: sudo cellglen service restart --name data-gateway",
			}
		}
	}

	res = clusterJoinResult{
		Role:                manifest.Role,
		ClusterID:           manifest.ClusterID,
		NodeID:              manifest.NodeID,
		ControllerIdentity:  manifest.ControllerIdentity,
		GatewayIdentity:     manifest.GatewayIdentity,
		Dir:                 opts.dir,
		DefaultDir:          manifest.DefaultDir,
		PathsRewritten:      rewritten,
		Update:              opts.update,
		DryRun:              opts.dryRun,
		ConfigFile:          cfgFile,
		SystemdUnit:         unitFile,
		Files:               fileNames,
		PendingIncarnations: manifest.PendingIncarnations,
		NextSteps:           nextSteps,
	}

	if manifest.Role == "controller" {
		res.SecretsKeyAction = "installed"
	}
	if files[bundledStreamSigningKey] != nil {
		res.StreamSigningKeyAction = "installed"
	}
	streamLKG := nodeCfg.LKGDir != "" || gwCfg.LKGDir != ""
	subdirs := privateJoinSubdirs(manifest.Role, streamLKG)
	selfCheck := func() error { return verifyJoinedDeployment(manifest.Role, opts.dir, cfgFile) }
	if opts.update {
		var rotation *caRotationReceipt
		if opts.allowCARotation {
			rotation = &caRotationReceipt{}
		}
		if code, exit := verifyExistingJoinDir(opts.dir, manifest, subdirs, &nodeCfg, &gwCfg, fileNames, files, rotation); code != "" {
			return res, code, exit
		}
		if manifest.Role == "controller" {
			action, code := planJoinControllerSigning(opts.dir, cfgFile, ctrlCfg, files[bundledStreamSigningKey])
			res.StreamSigningKeyAction = action
			if code != "" {
				return res, code, 2
			}
			action, code = planJoinSecretsKey(opts, files[bundledSecretsKey])
			res.SecretsKeyAction = action
			if code != "" {
				return res, code, 2
			}
		}
		res.AllowCARotation = opts.allowCARotation
		if opts.dryRun {
			return res, "", 0
		}
		code, exit := applyJoinUpdate(opts.dir, subdirs, res.SecretsKeyAction, res.StreamSigningKeyAction, fileNames, files, modes, rotation, selfCheck)
		if rotation != nil {
			res.CARotationAudit = rotation.path
		}
		return res, code, exit
	}
	prepare := prepareEmptyTargetDir
	if opts.dryRun {
		prepare = checkTargetDirDryRun
	}
	if err := prepare(opts.dir); err != nil {
		if errors.Is(err, errTargetNotEmpty) {
			return res, "target_dir_not_empty", 2
		}
		if errors.Is(err, errUnsafeParent) {
			return res, "untrusted_target_parent", 2
		}
		return res, "join_dir_failed", 1
	}
	if opts.dryRun {
		return res, "", 0
	}

	if manifest.Role == "node-agent" {
		if !streamLKG {
			subdirs = append(subdirs, "state")
		}
		subdirs = append(subdirs, "resources", "home")
	}
	for _, sub := range subdirs {
		if err := createExactDir(filepath.Join(opts.dir, sub), 0700); err != nil {
			return res, "join_dir_failed", 1
		}
	}
	if manifest.Role == "node-agent" {
		if err := createExactDir(filepath.Join(opts.dir, "templates"), 0755); err != nil {
			return res, "join_dir_failed", 1
		}
	}

	for _, name := range fileNames {
		dest := filepath.Join(opts.dir, filepath.FromSlash(name))
		var err error
		if name == bundledSecretsKey {
			_, err = store.PublishSecretsKeyFile(filepath.Dir(dest), files[name])
		} else {
			err = writeNewFile(dest, files[name], modes[name])
		}
		if err != nil {
			return res, "write_failed", 1
		}
	}

	if err := selfCheck(); err != nil {
		return res, "self_check_failed", 1
	}
	return res, "", 0
}

// verifyJoinedDeployment uses the real daemon loaders and TLS constructors.
func verifyJoinedDeployment(role, dir, cfgFile string) error {
	switch role {
	case "node-agent":
		loaded, err := nodeagent.Load(cfgFile)
		if err != nil {
			return err
		}
		if _, err := nodeagent.NormalizeConfigFields(loaded, false); err != nil {
			return err
		}
		if _, err := nodeagent.ServerTLS(loaded.TLS); err != nil {
			return err
		}
		if _, err := nodeagent.ClientTLS(loaded.TLS, loaded.ID); err != nil {
			return err
		}
		if len(loaded.StreamVerifyKeys) != 0 {
			var cached controlstreams.IdentityTopologySnapshot
			err := controlstreams.LoadLKG(loaded.LKGDir, streamIdentityLKGFile, &cached)
			if err == nil {
				err = cached.Verify(loaded.StreamVerifyKeys, loaded.ClusterID)
			}
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		rawHelper, err := os.ReadFile(filepath.Join(dir, "config", "vmm-helper.json"))
		if err != nil {
			return err
		}
		if _, err := firecracker.DecodeJailConfig(rawHelper); err != nil {
			return err
		}
	case "data-gateway":
		loaded, err := datagateway.Load(cfgFile)
		if err != nil {
			return err
		}
		gw, err := datagateway.New(loaded)
		if err != nil {
			return err
		}
		_ = gw.Close()
	case "controller":
		k, err := server.ReadPrivateSecretsKeyFileInDir(filepath.Join(dir, "data"))
		clear(k)
		if err != nil {
			return err
		}
		loaded, err := server.Load(cfgFile)
		if err != nil {
			return err
		}
		if _, err := server.NormalizeConfigFields(loaded); err != nil {
			return err
		}
		if loaded.TLS == nil {
			return errors.New("missing controller TLS")
		}
		seed, _, err := loadClusterStreamSigning(loaded)
		clear(seed)
		if err != nil {
			return err
		}
		if _, err := nodeagent.ServerTLS(*loaded.TLS); err != nil {
			return err
		}
		if _, err := nodeagent.ClientTLS(*loaded.TLS, loaded.ControllerIdentity); err != nil {
			return err
		}
	}

	return nil
}

func runCluster(ctx context.Context, args []string, mode string, out, diag io.Writer) int {
	return runClusterWithEnv(ctx, args, mode, out, diag, defaultClusterOpsEnv())
}

func runClusterWithEnv(ctx context.Context, args []string, mode string, out, diag io.Writer, env clusterOpsEnv) int {
	emit := func(cmd string, data any, code, hint string, exit int) int {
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
			if code != "" {
				e = writeDiagError(diag, code, hint)
			} else {
				switch v := data.(type) {
				case clusterInitResult:
					e = writeClusterInitTable(out, v)
				case clusterNodeBundleResult:
					e = writeClusterNodeBundleTable(out, v)
				case clusterControllerBundleResult:
					e = writeClusterControllerBundleTable(out, v)
				case clusterGatewayBundleResult:
					e = writeClusterGatewayBundleTable(out, v)
				case clusterJoinResult:
					e = writeClusterJoinTable(out, v)
				case clusterStatusResult:
					e = writeClusterStatusTable(out, v)
				case clusterPublishResult:
					e = writeClusterPublishTable(out, v)
				case clusterNodeRemoveResult:
					e = writeClusterNodeRemoveTable(out, v)
				case clusterRenewCertsResult:
					e = writeClusterRenewCertsTable(out, v)
				case clusterRotateAPIKeyResult:
					e = writeClusterRotateAPIKeyTable(out, v)
				}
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

	if len(args) == 0 {
		return writeHelp(out, clusterPrimaryHelp)
	}
	if len(args) == 1 && isHelpToken(args[0]) {
		if isAdvancedHelpToken(args[0]) {
			return writeHelp(out, clusterHelp)
		}
		return writeHelp(out, clusterPrimaryHelp)
	}

	switch args[0] {
	case "init":
		opts, hk, err := parseClusterInitArgs(args[1:])
		if hk == helpAdv {
			return writeHelp(out, clusterInitHelp)
		}
		if hk == helpPrimary {
			return writeHelp(out, clusterInitPrimaryHelp)
		}
		if mode != "table" && mode != "json" {
			return emit("cluster init", nil, "unsupported_output", "", 2)
		}
		if err != nil {
			return emit("cluster init", nil, "invalid_arguments", errorHint(err), 2)
		}
		res, code, hint, exit := executeClusterInit(opts)
		if code != "" {
			return emit("cluster init", nil, code, hint, exit)
		}
		return emit("cluster init", res, "", "", 0)

	case "node-bundle":
		opts, hk, err := parseClusterNodeBundleArgs(args[1:])
		if hk == helpAdv {
			return writeHelp(out, clusterNodeBundleHelp)
		}
		if hk == helpPrimary {
			return writeHelp(out, clusterNodeBundlePrimaryHelp)
		}
		if mode != "table" && mode != "json" {
			return emit("cluster node-bundle", nil, "unsupported_output", "", 2)
		}
		if err != nil {
			return emit("cluster node-bundle", nil, "invalid_arguments", errorHint(err), 2)
		}
		res, code, exit := executeClusterNodeBundle(opts)
		if code != "" {
			return emit("cluster node-bundle", nil, code, clusterJoinErrorHint(code), exit)
		}
		return emit("cluster node-bundle", res, "", "", 0)

	case "controller-bundle":
		opts, hk, err := parseClusterControllerBundleArgs(args[1:])
		if hk == helpAdv {
			return writeHelp(out, clusterControllerBundleHelp)
		}
		if hk == helpPrimary {
			return writeHelp(out, clusterControllerBundlePrimaryHelp)
		}
		if mode != "table" && mode != "json" {
			return emit("cluster controller-bundle", nil, "unsupported_output", "", 2)
		}
		if err != nil {
			return emit("cluster controller-bundle", nil, "invalid_arguments", errorHint(err), 2)
		}
		res, code, hint, exit := executeClusterControllerBundle(opts)
		if code != "" {
			return emit("cluster controller-bundle", nil, code, hint, exit)
		}
		return emit("cluster controller-bundle", res, "", "", 0)

	case "gateway-bundle":
		opts, hk, err := parseClusterGatewayBundleArgs(args[1:])
		if hk == helpAdv {
			return writeHelp(out, clusterGatewayBundleHelp)
		}
		if hk == helpPrimary {
			return writeHelp(out, clusterGatewayBundlePrimaryHelp)
		}
		if mode != "table" && mode != "json" {
			return emit("cluster gateway-bundle", nil, "unsupported_output", "", 2)
		}
		if err != nil {
			return emit("cluster gateway-bundle", nil, "invalid_arguments", errorHint(err), 2)
		}
		res, code, exit := executeClusterGatewayBundleWithEnv(ctx, opts, env)
		if code != "" {
			return emit("cluster gateway-bundle", nil, code, clusterJoinErrorHint(code), exit)
		}
		return emit("cluster gateway-bundle", res, "", "", 0)

	case "join":
		opts, hk, err := parseClusterJoinArgs(args[1:])
		if hk != helpNone {
			return writeHelp(out, clusterJoinHelp)
		}
		if mode != "table" && mode != "json" {
			return emit("cluster join", nil, "unsupported_output", "", 2)
		}
		if err != nil {
			return emit("cluster join", nil, "invalid_arguments", errorHint(err), 2)
		}
		res, code, exit := executeClusterJoin(opts)
		if code != "" {
			return emit("cluster join", nil, code, clusterJoinErrorHint(code), exit)
		}
		return emit("cluster join", res, "", "", 0)

	case "status":
		opts, hk, err := parseClusterStatusArgs(args[1:])
		if hk != helpNone {
			return writeHelp(out, clusterStatusHelp)
		}
		if mode != "table" && mode != "json" {
			return emit("cluster status", nil, "unsupported_output", "", 2)
		}
		if err != nil {
			return emit("cluster status", nil, "invalid_arguments", errorHint(err), 2)
		}
		res, code, hint, exit := executeClusterStatus(ctx, opts, env)
		if code != "" {
			return emit("cluster status", nil, code, hint, exit)
		}
		return emit("cluster status", res, "", "", 0)

	case "publish":
		opts, hk, err := parseClusterPublishArgs(args[1:])
		if hk == helpAdv {
			return writeHelp(out, clusterPublishAdvancedHelp)
		}
		if hk == helpPrimary {
			return writeHelp(out, clusterPublishHelp)
		}
		if mode != "table" && mode != "json" {
			return emit("cluster publish", nil, "unsupported_output", "", 2)
		}
		if err != nil {
			return emit("cluster publish", nil, "invalid_arguments", errorHint(err), 2)
		}
		res, code, hint, exit := executeClusterPublish(ctx, opts, env)
		if code != "" {
			if res.PublishedRevision != 0 {
				return emit("cluster publish", res, code, hint, exit)
			}
			return emit("cluster publish", nil, code, hint, exit)
		}
		return emit("cluster publish", res, "", "", 0)

	case "node-remove":
		opts, hk, err := parseClusterNodeRemoveArgs(args[1:])
		if hk == helpAdv {
			return writeHelp(out, clusterNodeRemoveAdvancedHelp)
		}
		if hk == helpPrimary {
			return writeHelp(out, clusterNodeRemoveHelp)
		}
		if mode != "table" && mode != "json" {
			return emit("cluster node-remove", nil, "unsupported_output", "", 2)
		}
		if err != nil {
			return emit("cluster node-remove", nil, "invalid_arguments", errorHint(err), 2)
		}
		res, code, hint, exit := executeClusterNodeRemove(ctx, opts, env)
		if code != "" {
			if res.PublishedRevision != 0 {
				return emit("cluster node-remove", res, code, hint, exit)
			}
			return emit("cluster node-remove", nil, code, hint, exit)
		}
		return emit("cluster node-remove", res, "", "", 0)

	case "renew-certs":
		opts, hk, err := parseClusterRenewCertsArgs(args[1:])
		if hk != helpNone {
			return writeHelp(out, clusterRenewCertsHelp)
		}
		if mode != "table" && mode != "json" {
			return emit("cluster renew-certs", nil, "unsupported_output", "", 2)
		}
		if err != nil {
			return emit("cluster renew-certs", nil, "invalid_arguments", errorHint(err), 2)
		}
		res, code, hint, exit := executeClusterRenewCerts(opts)
		if code != "" {
			return emit("cluster renew-certs", nil, code, hint, exit)
		}
		return emit("cluster renew-certs", res, "", "", 0)

	case "rotate-api-key":
		opts, hk, err := parseClusterRotateAPIKeyArgs(args[1:])
		if hk != helpNone {
			return writeHelp(out, clusterRotateAPIKeyHelp)
		}
		if mode != "table" && mode != "json" {
			return emit("cluster rotate-api-key", nil, "unsupported_output", "", 2)
		}
		if err != nil {
			return emit("cluster rotate-api-key", nil, "invalid_arguments", errorHint(err), 2)
		}
		res, code, hint, exit := executeClusterRotateAPIKey(opts)
		if code != "" {
			return emit("cluster rotate-api-key", nil, code, hint, exit)
		}
		return emit("cluster rotate-api-key", res, "", "", 0)

	default:
		return emit("cluster", nil, "unsupported_command", "", 7)
	}
}

func writeClusterInitTable(out io.Writer, res clusterInitResult) error {
	var b strings.Builder
	if res.DryRun {
		fmt.Fprintf(&b, "Dry-run cluster init plan for %s (no files written)\n", res.Dir)
	} else {
		fmt.Fprintf(&b, "Initialized multi-machine CellGlen controller in %s\n", res.Dir)
	}
	fmt.Fprintf(&b, "  cluster ID:          %s\n", res.ClusterID)
	fmt.Fprintf(&b, "  listen / advertise:  %s / %s\n", res.Listen, res.Advertise)
	if res.SandboxDomain != "" {
		fmt.Fprintf(&b, "  sandbox domain:      %s\n", res.SandboxDomain)
	}
	fmt.Fprintf(&b, "  controller identity: %s (gateway: %s)\n", res.ControllerIdentity, res.GatewayIdentity)
	fmt.Fprintf(&b, "  controller config:   %s\n", res.ControllerConfig)
	fmt.Fprintf(&b, "  systemd unit:        %s\n", res.SystemdUnit)
	fmt.Fprintf(&b, "  client profile:      %s\n", res.ClientProfile)
	if res.DefaultProfilePath != "" {
		fmt.Fprintf(&b, "  default profile:     %s (currentProfile=%s)\n", res.DefaultProfilePath, res.ClusterID)
	}
	if res.PostgresTLSPolicy != "" {
		fmt.Fprintf(&b, "  PG TLS policy:       %s\n", res.PostgresTLSPolicy)
	}
	fmt.Fprintf(&b, "  API key file:        %s (mode 0600; not printed)\n", res.APIKeyFile)
	fmt.Fprintf(&b, "  stream signing seed: %s (mode 0600; controllers only)\n", res.StreamSigningKeyFile)
	if res.APIKeySHA256 != "" {
		fmt.Fprintf(&b, "  API key SHA-256:     %s\n", res.APIKeySHA256)
	}
	fmt.Fprintf(&b, "  public CA cert:      %s (private key stays strictly on controller)\n", res.PublicCAFile)
	fmt.Fprintf(&b, "  cluster role CA:     %s (private key stays strictly on controller)\n", res.ClusterCAFile)
	fmt.Fprintln(&b, "\nNext steps:")
	for i, step := range res.NextSteps {
		fmt.Fprintf(&b, "  %d. %s\n", i+1, step)
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func writeClusterNodeBundleTable(out io.Writer, res clusterNodeBundleResult) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Generated node-agent bundle for %s (%s)\n", res.NodeID, res.Advertise)
	fmt.Fprintf(&b, "  bundle archive:    %s (mode 0600; contains NO CA private keys)\n", res.BundleFile)
	fmt.Fprintf(&b, "  default node dir:  %s\n", res.DefaultNodeDir)
	fmt.Fprintf(&b, "  RAM pool:          %d MiB\n", res.MemoryPoolMB)
	fmt.Fprintf(&b, "  controller config: %s updated (%d node(s) registered)\n", res.ControllerConfig, res.RegisteredNodes)
	fmt.Fprintln(&b, "\nNext steps:")
	for i, step := range res.NextSteps {
		fmt.Fprintf(&b, "  %d. %s\n", i+1, step)
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func writeClusterControllerBundleTable(out io.Writer, res clusterControllerBundleResult) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Generated replica controller bundle for %s (%s)\n", res.ControllerIdentity, res.Advertise)
	fmt.Fprintf(&b, "  bundle archive:         %s (mode 0600; contains NO CA private keys)\n", res.BundleFile)
	fmt.Fprintf(&b, "  default controller dir: %s\n", res.DefaultControllerDir)
	fmt.Fprintf(&b, "  listen / advertise:     %s / %s\n", res.Listen, res.Advertise)
	fmt.Fprintf(&b, "  PostgreSQL DSN file:    %s\n", res.PostgresDSNFile)
	fmt.Fprintf(&b, "  registered nodes:       %d\n", res.NodeCount)
	fmt.Fprintln(&b, "\nNext steps:")
	for i, step := range res.NextSteps {
		fmt.Fprintf(&b, "  %d. %s\n", i+1, step)
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func writeClusterGatewayBundleTable(out io.Writer, res clusterGatewayBundleResult) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Generated data-gateway bundle for %s (%s)\n", res.GatewayIdentity, res.Advertise)
	fmt.Fprintf(&b, "  bundle archive:      %s (mode 0600; contains NO CA private keys)\n", res.BundleFile)
	fmt.Fprintf(&b, "  default gateway dir: %s\n", res.DefaultGatewayDir)
	fmt.Fprintf(&b, "  node directory:     %s\n", res.DirectoryMode)
	if res.DirectoryMode == "static" {
		fmt.Fprintf(&b, "  pinned nodes:        %d\n", res.NodeCount)
	}
	if len(res.AutoFilledIncarnations) > 0 {
		fmt.Fprintf(&b, "  auto-filled nodes:   %s (from PostgreSQL)\n", strings.Join(res.AutoFilledIncarnations, ", "))
	}
	if len(res.PendingIncarnations) > 0 {
		fmt.Fprintf(&b, "  WARNING:             pending incarnations for [%s] — re-run with --node-incarnation <id>=<incarnation> after nodes register\n", strings.Join(res.PendingIncarnations, ", "))
	}
	fmt.Fprintln(&b, "\nNext steps:")
	for i, step := range res.NextSteps {
		fmt.Fprintf(&b, "  %d. %s\n", i+1, step)
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func writeClusterJoinTable(out io.Writer, res clusterJoinResult) error {
	var b strings.Builder
	if res.DryRun {
		if res.Update {
			fmt.Fprintf(&b, "Dry-run cluster join --update plan (%s) -> %s (no files modified)\n", res.Role, res.Dir)
		} else {
			fmt.Fprintf(&b, "Dry-run cluster join plan (%s) -> %s (no files extracted)\n", res.Role, res.Dir)
		}
	} else if res.Update {
		fmt.Fprintf(&b, "Updated CellGlen cluster %s %s config/TLS in %s (runtime state preserved)\n", res.ClusterID, res.Role, res.Dir)
	} else {
		fmt.Fprintf(&b, "Joined CellGlen cluster %s as %s in %s\n", res.ClusterID, res.Role, res.Dir)
	}
	if res.NodeID != "" {
		fmt.Fprintf(&b, "  node ID:         %s\n", res.NodeID)
	}
	if res.ControllerIdentity != "" {
		fmt.Fprintf(&b, "  controller role: %s\n", res.ControllerIdentity)
	}
	if res.GatewayIdentity != "" {
		fmt.Fprintf(&b, "  gateway role:    %s\n", res.GatewayIdentity)
	}
	fmt.Fprintf(&b, "  config file:     %s\n", res.ConfigFile)
	fmt.Fprintf(&b, "  systemd unit:    %s\n", res.SystemdUnit)
	if res.CARotationAudit != "" {
		fmt.Fprintf(&b, "  CA rotation audit: %s\n", res.CARotationAudit)
	} else if res.AllowCARotation && res.DryRun {
		fmt.Fprintln(&b, "  CA rotation: shared CA confirmed; applying this plan will write an audit receipt.")
	}
	if res.SecretsKeyAction != "" {
		fmt.Fprintf(&b, "  data/secrets.key: %s\n", res.SecretsKeyAction)
		if res.SecretsKeyAction == "replaced" {
			fmt.Fprintln(&b, "  Warning: existing vault records are not re-encrypted.")
			if res.DryRun {
				fmt.Fprintln(&b, "  Applying this replacement requires --replace-secrets-key.")
			}
		}
	}
	if res.StreamSigningKeyAction != "" {
		fmt.Fprintf(&b, "  %s: %s\n", bundledStreamSigningKey, res.StreamSigningKeyAction)
	}
	if res.PathsRewritten {
		fmt.Fprintf(&b, "  paths rewritten: %s -> %s\n", res.DefaultDir, res.Dir)
	}
	fmt.Fprintln(&b, "\nNext steps:")
	for i, step := range res.NextSteps {
		fmt.Fprintf(&b, "  %d. %s\n", i+1, step)
	}
	_, err := io.WriteString(out, b.String())
	return err
}

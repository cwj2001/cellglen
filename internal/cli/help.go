package cli

import (
	"io"
	"strings"

	"github.com/cwj2001/cellglen/internal/fctemplate"
)

const help = `Usage: cellglen <command> [flags]
Setup & Cluster:
  up                Guided single-host bootstrap (artifacts -> init -> host -> doctor -> template -> start)
  artifacts fetch   Download and verify pinned Firecracker and guest kernel
  init              Initialize a single-host local CellGlen deployment
  env               Print SDK environment variables (stdout contains the API key)
  ca                Print the configured CA certificate or its path
  cluster           Manage multi-machine clusters (init, bundles, join, status, publish, node-remove)
  host              Provision Linux host privileges and systemd units
  service           Manage CellGlen systemd services (status, start, stop, restart, logs)
  serve             Run a foreground CellGlen daemon role (controller, node-agent, gateway)
  doctor            Verify host, kernel, and deployment readiness
  upgrade preflight Check for upgrade blockers without changing the deployment
Sandboxes & Templates:
  template          Build, pull, list, inspect, and delete Firecracker VM templates
  sandbox           Create, inspect, suspend, step, rewind, and delete sandboxes
  exec              Run and manage commands inside a sandbox
  file              Read, write, list, and manage files inside a sandbox
  tcp               Forward TCP or mint a short-lived native TLS endpoint
  snapshot          Create, inspect, restore, and delete local snapshots
  checkpoint        Manage and restore shared checkpoints
  volumes           Create, list, inspect, and delete writable volumes
Operations & Diagnostics:
  node              Explain node readiness, cordon, evacuate, quiesce, or ready workers
  policy            Publish, roll back, and inspect policy revisions
  secret            Manage write-only encrypted secrets for E2B network.rules
  egress            Inspect kernel-enforced sandbox egress audit records
  diagnostics       Inspect node, sandbox, backlog, operation, and metrics diagnostics
  debug bundle      Write a redacted diagnostic archive
  config            Validate client profiles and deployment configurations
  version           Print compiled build identity
Global Flags:
  --config FILE, --profile NAME   Client settings (env: CELLGLEN_CONFIG, CELLGLEN_PROFILE)
  -o FORMAT         Output format: table | json | raw | jsonl
Run 'cellglen <command> --help' for command usage, or '--help-advanced' for low-level flags.
`

const helpAdvanced = `Usage: cellglen [--config FILE] [--profile NAME] [-o table|json|raw|jsonl] COMMAND

Advanced & Protocol Commands (hidden from primary help; fully supported):
  builder serve --config PATH  (remote KVM template builder)
  secret-sync --source ABS_DIR --destination ABS_DIR [--once]  (Kubernetes projected credentials)
  sandbox create-intent --request-file FILE [--receipt NEW_FILE]
  sandbox intent-get --request-file FILE | --descriptor DESCRIPTOR
  operation get --receipt FILE
  operation recover --receipt FILE

Advanced Flags Available Per Group (run 'cellglen <group> --help-advanced'):
  init                  --uid-base, --slots, --cgroup-root, --cpu-quota-us, --cpu-period-us,
                        --cpu-weight, --egress-audit-group, --egress-audit-rate, --vmm-state-dir,
                        --port-min, --port-max, --node-uid, --control-address, --control-cidr, --disk-*
  cluster               --uid-base, --slots, --cgroup-root, --cpu-quota-us, --egress-audit-group,
                        --control-address, --control-cidr, --expected-revision, --node-incarnation,
                        --controller-identity, --gateway-identity
  host                  --sudoers-file, --skip-sudoers
  node                  --action-id, --incarnation, --expected-revision, --max-instances,
                        --max-snapshots, --receipt
  sandbox / snapshot    --request-file, --receipt
  exec / file           --handle, --receipt

Global flags (--config, --profile, -o) may appear before or after COMMAND (always before '--').
Default output is 'raw' for 'exec run', 'exec attach', and 'diagnostics metrics' unless -o is set.
`

var upPrimaryHelp = `Usage: cellglen up [OPTIONS]

Bootstrap a single-host local CellGlen deployment end-to-end in 7 idempotent steps:
  1. artifacts fetch  (root)   Download and SHA-256 verify Firecracker + guest kernel
  2. init             (user)   Initialize deployment config, PKI, and default client profile
  3. KVM preflight    (root)   Verify service and jailed UIDs can open /dev/kvm
  4. host setup       (root)   Configure hardlinks, vmm state dir, cgroups, sudoers, helper policy, systemd
  5. doctor           (user)   Verify host and deployment readiness
  6. template build   (user)   Build pristine Firecracker VM template from preset
  7. service start    (root)   Enable and start cellglen-local.service

Never invokes sudo silently: --dry-run runs unprivileged; live execution requires
explicit root (sudo cellglen up --user "$USER" ...) and always refuses root as
the service user.

Options:
  --dir ABS_DIR          Deployment directory (default: ~<user>/cellglen-local)
  --user USERNAME        Non-root service user (default: $SUDO_USER or current user)
  --preset NAME          Template preset: ` + strings.Join(upPresetNames, " | ") + ` (default: base)
  --listen HOST:PORT     HTTPS listen address (default: 127.0.0.1:8443)
  --memory-pool-mb N     RAM pool MiB (auto: reserve 4 GiB, up to 4096 MiB)
  --sandbox-domain DNS   Sandbox preview suffix; issue a wildcard TLS SAN
  --http-port PORT       Declare an authenticated sandbox HTTP port (repeatable)
                         The code-interpreter preset also declares port 49999
  --enable-disk-quota    Enable physical disk byte & inode quota
  --with-s3fs            Include s3fs-fuse in the built guest template (default: off)
  --dry-run              Print the ordered plan without modifying host state

Examples:
  cellglen up --dry-run
  sudo cellglen up --user "$USER" --preset python
  sudo cellglen up --user "$USER" --dir /srv/cellglen --preset node --with-s3fs
`

const servePrimaryHelp = `Usage: cellglen serve ROLE -config FILE [OPTIONS]

Run a foreground CellGlen daemon role (used by systemd units and direct foreground
supervision). Handles SIGINT and SIGTERM cleanly. TLS and controller key
hashes reload on SIGHUP and every minute. SIGHUP also reloads local policy.

Roles:
  serve controller -config FILE [--version] [--publish-config --expected-revision N [--controller-url HTTPS_ORIGIN]] [--shutdown-drain-delay DURATION]
  serve node-agent -config FILE [--version]
  serve gateway    -config FILE [--version] [--shutdown-drain-delay DURATION]

The shutdown drain delay (0–30s) keeps the listener open after readiness fails.

Examples:
  cellglen serve controller -config /srv/cellglen/config/sandboxd.json
  cellglen serve node-agent -config /srv/cellglen-node/config/node-agent.json
  cellglen serve gateway    -config /srv/cellglen-gateway/config/data-gateway.json
  cellglen serve controller --version
`

const drainWaitHelp = `Usage: cellglen drain-wait [--duration DURATION]

Wait before container termination (default 5s, clamped to 0–60s).
SIGINT or SIGTERM ends the wait immediately.
`

const secretSyncHelp = `Usage: cellglen secret-sync --source ABS_DIR --destination ABS_DIR [OPTIONS]

Materialize configuration and credentials from a Kubernetes projected volume.
Reads one kubelet revision at a time and publishes private files into an
existing destination volume. By default, checks for a new revision every 10s.

Options:
  --source ABS_DIR        Projected volume mount
  --destination ABS_DIR   Existing private file destination volume
  --once                  Run once for an init container
  --node-id NAME          Override the projected node configuration's ID
  --data-dir ABS_DIR      Initialize a private data subdirectory (--once only)
  --socket-dir ABS_DIR    Secure the helper socket mount (helper --once only)
`

const initPrimaryHelp = `Usage: cellglen init [OPTIONS]

Initialize a private single-host local CellGlen deployment (no PostgreSQL or
MinIO required). Refuses to overwrite any non-empty target directory.

Options:
  --dir ABS_PATH            Target deployment directory (default: ~/cellglen-local)
  --listen HOST:PORT        HTTPS listen address (default: 127.0.0.1:8443)
  --cluster-id ID           Cluster identifier (default: local)
  --template-id ID          Default template ID (default: base)
  --template-alias ALIAS=ID User-facing template alias (repeatable)
  --http-port PORT          Declare an authenticated sandbox HTTP port (repeatable)
  --vcpus N                 Default template vCPUs (default: 1)
  --memory-mb N             Default template memory MiB (default: 512)
  --disk-mb N               Default template disk MiB (default: 1024)
  --max-instances N         Max concurrent sandboxes (default: 8)
  --memory-pool-mb N        RAM pool MiB (auto: reserve 4 GiB, up to 4096 MiB)
  --sandbox-domain DNS      Sandbox preview suffix; issue a wildcard TLS SAN
  --enable-disk-quota       Enable physical disk byte & inode quota
  --control-address IP     Protect a control-plane IP (repeatable, up to 256)
  --control-cidr CIDR       Protect a canonical control-plane CIDR (repeatable, up to 64)
  --tls-host HOST           Extra TLS SAN DNS name or IP (repeatable)
  --set-default-profile     Write/update ~/.config/cellglen/config.json as default profile

Examples:
  cellglen init --dir /srv/cellglen --set-default-profile
  cellglen init --dir /srv/cellglen --vcpus 2 --memory-mb 1024 --enable-disk-quota

Run 'cellglen init --help-advanced' for low-level UID, cgroup, port, disk, and audit flags.
`

const clusterPrimaryHelp = `Usage: cellglen cluster SUBCOMMAND [OPTIONS]

Bootstrap, inspect, publish, and manage multi-machine CellGlen clusters
(Controller + N node-agent hosts + optional data-gateway). CA private keys
stay strictly on the controller host and never enter node or gateway bundles.

Subcommands:
  cluster init               Initialize a controller directory, CAs, and client profile
  cluster controller-bundle  Sign a replica controller bundle for multi-controller HA
  cluster node-bundle        Sign a worker node bundle and register it in controller.json
  cluster gateway-bundle     Sign a standalone data-gateway bundle with a signed node directory
  cluster join               Verify and extract a controller, node, or gateway bundle on a target host
  cluster status             Inspect published PG revision, cluster nodes, and config drift
  cluster events             Read a page of recent cluster operations
  cluster publish            Publish controller.json topology to PostgreSQL
  cluster node-remove        Safely remove a worker node from controller.json (and publish)
  cluster renew-certs        Renew primary controller or local leaf TLS certs from existing CA
  cluster rotate-api-key     Zero-downtime API key rotation (previousApiKeySha256 + revoke)

Examples:
  cellglen cluster init --dir /srv/cellglen-controller --advertise 10.0.0.10:8443 --postgres-dsn-file /srv/secrets/pg.dsn --set-default-profile
  cellglen cluster status --dir /srv/cellglen-controller
  cellglen cluster events --node worker-1 --limit 50 --after 42
  cellglen cluster publish --dir /srv/cellglen-controller --dry-run

Run 'cellglen cluster <subcommand> --help' for options, or '--help-advanced' for low-level flags.
`

const clusterEventsHelp = `Usage: cellglen cluster events [--node ID] [--limit N] [--after SEQUENCE] [--json]

Read recent cluster events (limit 1..1000, default 100). Use nextSinceId as
--after to continue. A truncated page means older events have expired.
`

const debugHelp = `Usage: cellglen debug bundle [--out PATH] [--url ORIGIN]

Create a private redacted .tar.gz with build, hardware, kernel, and cgroup
details. Include readiness and recent cluster events when reachable through
--url or the selected profile. Only the configured origin receives its API key.
effective-config-summary.json reports redacted settings and custody blockers
when available. Node policy inspection uses the matching profile's operator mTLS.
The output path must not exist. Defaults to cellglen-debug-TIMESTAMP.tar.gz.
`

const clusterInitPrimaryHelp = `Usage: cellglen cluster init [OPTIONS]

Initialize a multi-machine CellGlen Controller directory with Public CA,
Internal Cluster Role CA, controller mTLS identity, client profile,
controller.json, and a hardened cellglen-controller.service unit.
The private tls/stream-signing.key signs the cluster's identity and node directory.

Options:
  --dir ABS_DIR                 Target controller directory (required; must be empty/new)
  --advertise HOST:PORT         Controller HTTPS host:port reachable by nodes (required)
  --postgres-dsn-file ABS_FILE  Private 0600 file containing PostgreSQL URI (required)
  --postgres-schema NAME        Optional PostgreSQL schema name (default: cellglen)
  --pg-tls-policy POLICY        External PostgreSQL TLS policy: strict | verify-ca | insecure (default: strict)
  --cluster-id ID               Cluster identifier (default: cellglen)
  --listen HOST:PORT            HTTPS listen address (default: 0.0.0.0:<advertise-port>)
  --tls-host HOST               Extra TLS SAN DNS name or IP (repeatable)
  --sandbox-domain DNS          Sandbox preview suffix; issue a wildcard TLS SAN
  --template-id ID              Default template ID (default: base)
  --vcpus N                     Default template vCPUs (default: 1)
  --memory-mb N                 Default template memory MiB (default: 512)
  --disk-mb N                   Default template disk MiB (default: 1024)
  --set-default-profile         Write/update ~/.config/cellglen/config.json as default profile
  --dry-run                     Validate inputs and print planned files without writing

Examples:
  cellglen cluster init --dir /srv/cellglen-controller --advertise 10.0.0.10:8443 --postgres-dsn-file /srv/secrets/pg.dsn --set-default-profile
  cellglen cluster init --dir /srv/cellglen-controller --advertise ctrl.example.internal:8443 --postgres-dsn-file /srv/secrets/pg.dsn --dry-run

Run 'cellglen cluster init --help-advanced' for UID, identity, cert lifetime, and systemd flags.
`

const clusterNodeBundlePrimaryHelp = `Usage: cellglen cluster node-bundle [OPTIONS]

Sign a worker node mTLS certificate from the controller's Cluster Role CA,
register the node in <cluster-dir>/config/controller.json, and pack a private
0600 .tar.gz bundle for 'cellglen cluster join'.

Options:
  --cluster-dir ABS_DIR     Controller directory from 'cluster init' (required)
  --node-id ID              Canonical worker node slug (required)
  --advertise HOST:PORT     Worker node HTTPS host:port reachable by controller (required)
  --out ABS_TAR_GZ          Output private 0600 .tar.gz bundle path (required)
  --listen HOST:PORT        Node agent listen address (default: 0.0.0.0:<advertise-port>)
  --node-dir ABS_DIR        Target deployment directory on worker (default: /srv/cellglen-node)
  --node-uid N              Non-root UID running node-agent (default: 1000)
  --max-instances N         Max concurrent sandboxes on this node (default: 16)
  --memory-pool-mb N        Worker RAM pool MiB (auto from this host, up to 4096)
  --control-address IP      Protect a control-plane IP (repeatable, up to 256)
  --control-cidr CIDR       Protect a canonical control-plane CIDR (repeatable, up to 64)
  --enable-disk-quota       Enable physical disk byte & inode quota
  --tls-host HOST           Extra TLS SAN DNS name or IP (repeatable)

Examples:
  cellglen cluster node-bundle --cluster-dir /srv/cellglen-controller --node-id worker-1 --advertise 10.0.0.11:9443 --out /tmp/worker-1.tar.gz
  cellglen cluster node-bundle --cluster-dir /srv/cellglen-controller --node-id worker-2 --advertise 10.0.0.12:9443 --enable-disk-quota --out /tmp/worker-2.tar.gz

Run 'cellglen cluster node-bundle --help-advanced' for UID, slot, cgroup, port, disk, and audit flags.
`

const clusterControllerBundlePrimaryHelp = `Usage: cellglen cluster controller-bundle [OPTIONS]

Sign a fresh per-replica Controller mTLS certificate using the primary
Controller's Cluster Role CA (never copying CA private keys). Copy the primary's
data/secrets.key and tls/stream-signing.key into the private 0600 replica bundle.

Options:
  --cluster-dir ABS_DIR         Controller directory from 'cluster init' (required)
  --advertise HOST:PORT         Replica controller HTTPS host:port (required)
  --out ABS_TAR_GZ              Output private 0600 .tar.gz bundle path (required)
  --listen HOST:PORT            Replica listen address (default: 0.0.0.0:<advertise-port>)
  --controller-dir ABS_DIR      Target directory on replica host (default: /srv/cellglen-controller)
  --postgres-dsn-file ABS_FILE  Override PostgreSQL DSN file path on replica host
  --tls-host HOST               Extra TLS SAN DNS name or IP, e.g. LB VIP/FQDN (repeatable)
  --sandbox-domain DNS          Preview suffix and wildcard SAN (default: inherit controller)

Examples:
  cellglen cluster controller-bundle --cluster-dir /srv/cellglen-controller --advertise 10.0.0.12:8443 --out /tmp/ctrl-2.tar.gz
  cellglen cluster controller-bundle --cluster-dir /srv/cellglen-controller --advertise 10.0.0.12:8443 --tls-host ctrl.example.internal --postgres-dsn-file /srv/secrets/pg.dsn --out /tmp/ctrl-2.tar.gz

Run 'cellglen cluster controller-bundle --help-advanced' for --controller-uid, --bin-dir, and --cert-days.
`

const clusterGatewayBundlePrimaryHelp = `Usage: cellglen cluster gateway-bundle [OPTIONS]

Sign a standalone Data Gateway bundle (Public TLS + internal Cluster mTLS)
without ever copying CA private keys. New clusters use the signed node directory
by default. Supply --node-incarnation NODE_ID=INC to use static node pins instead.

Options:
  --cluster-dir ABS_DIR     Controller directory from 'cluster init' (required)
  --advertise HOST:PORT     Gateway public HTTPS host:port (required)
  --out ABS_TAR_GZ          Output private 0600 .tar.gz bundle path (required)
  --listen HOST:PORT        Gateway listen address (default: 0.0.0.0:<advertise-port>)
  --gateway-dir ABS_DIR     Target directory on gateway host (default: /srv/cellglen-gateway)
  --sandbox-domain DNS      Preview suffix and wildcard SAN (default: inherit controller)
  --tls-host HOST           Extra TLS SAN DNS name or IP (repeatable)

Examples:
  cellglen cluster gateway-bundle --cluster-dir /srv/cellglen-controller --advertise 10.0.0.20:8444 --out /tmp/gateway.tar.gz
  cellglen cluster gateway-bundle --cluster-dir /srv/cellglen-controller --advertise gw.example.com:8444 --tls-host gw.example.com --out /tmp/gateway.tar.gz

Run 'cellglen cluster gateway-bundle --help-advanced' for --node-incarnation, --gateway-uid, and --cert-days.
`

const clusterStatusHelp = `Usage: cellglen cluster status --dir ABS_DIR

Inspect the controller's PostgreSQL policy store (read-only) and compare it
against <dir>/config/controller.json: prints published revision, cluster nodes,
incarnations, states, policy versions, and any unpublished drift.

Options:
  --dir ABS_DIR    Controller deployment directory containing config/controller.json (required)

Examples:
  cellglen cluster status --dir /srv/cellglen-controller
  cellglen cluster status --dir /srv/cellglen-controller -o json
`

const clusterPublishHelp = `Usage: cellglen cluster publish --dir ABS_DIR [OPTIONS]

Publish <dir>/config/controller.json to the cluster's PostgreSQL policy store.
Automatically reads the current published revision unless --expected-revision is set.

Options:
  --dir ABS_DIR               Controller deployment directory containing config/controller.json (required)
  --force-offline-node ID     Allow removing an unreachable drained node without live quiescence proof (repeatable)
  --dry-run                   Show current PG revision and node diff without mutating PostgreSQL

Examples:
  cellglen cluster publish --dir /srv/cellglen-controller --dry-run
  cellglen cluster publish --dir /srv/cellglen-controller
  cellglen cluster publish --dir /srv/cellglen-controller --force-offline-node worker-2

Run 'cellglen cluster publish --help-advanced' for --expected-revision CAS override.
`

const clusterPublishAdvancedHelp = clusterPublishHelp + `
Advanced options:
  --expected-revision N   Explicit CAS expected revision (defaults to current PG revision)
`

const clusterNodeRemoveHelp = `Usage: cellglen cluster node-remove --cluster-dir ABS_DIR --node-id ID [OPTIONS]

Remove a worker node from <cluster-dir>/config/controller.json (refuses removing
the last remaining node). With --publish, publishes to PostgreSQL BEFORE updating
controller.json so active/unquiescent nodes leave local config untouched.

Options:
  --cluster-dir ABS_DIR   Controller deployment directory (required)
  --node-id ID            Worker node ID to remove (required)
  --publish               Publish removal to PostgreSQL before updating controller.json
  --force-offline         Allow evicting a permanently unreachable node that is already drained (requires --publish)
  --dry-run               Validate removal and show planned changes without mutating files or PG

Examples:
  cellglen cluster node-remove --cluster-dir /srv/cellglen-controller --node-id worker-2 --dry-run
  cellglen cluster node-remove --cluster-dir /srv/cellglen-controller --node-id worker-2 --publish
  cellglen cluster node-remove --cluster-dir /srv/cellglen-controller --node-id worker-2 --publish --force-offline

Run 'cellglen cluster node-remove --help-advanced' for --expected-revision CAS override.
`

const clusterNodeRemoveAdvancedHelp = clusterNodeRemoveHelp + `
Advanced options:
  --expected-revision N   Explicit CAS expected revision (valid only with --publish)
`

const clusterRenewCertsHelp = `Usage: cellglen cluster renew-certs --dir ABS_DIR [OPTIONS]

Renew leaf TLS certificates (controller.crt + client/operator.crt on a primary
controller host, or server.crt + client/operator.crt on a local host) using the
existing local CA private key while preserving exact CN and SAN entries.

For replica controllers, worker nodes, or data-gateways (which hold no CA private
key), regenerate their bundle on the primary controller and apply with:
  cellglen cluster join --bundle <bundle.tar.gz> --dir <dir> --update

Use --allow-ca-rotation only with --update and overlapping CA trust bundles.
A different controller vault key is not installed without --replace-secrets-key.
Review 'cluster join --update --dry-run' before applying a key replacement.

Options:
  --dir ABS_DIR      Primary controller or local deployment directory (required)
  --cert-days N      New leaf certificate validity in days 1..3650 (default: 365)
  --dry-run          Inspect existing SANs and CA validity without writing files

Examples:
  cellglen cluster renew-certs --dir /srv/cellglen-controller --dry-run
  cellglen cluster renew-certs --dir /srv/cellglen-controller
  cellglen cluster renew-certs --dir ~/cellglen-local --cert-days 365
`

const clusterRotateAPIKeyHelp = `Usage: cellglen cluster rotate-api-key --dir ABS_DIR [OPTIONS]

Perform zero-downtime management API key rotation on a controller (controller.json)
or local deployment (sandboxd.json):
  1. Default mode generates a fresh API key, shifts the current apiKeySha256 into
     previousApiKeySha256 so existing clients keep working during rollout, and
     writes the new raw key atomically to <dir>/client/api-key (mode 0600).
  2. Once clients have migrated, re-run with --revoke-previous to remove
     previousApiKeySha256 and invalidate the old key.

Options:
  --dir ABS_DIR       Primary controller or local deployment directory (required)
  --revoke-previous   Remove previousApiKeySha256 after client migration completes
  --dry-run           Validate config and print planned rotation without writing

Examples:
  cellglen cluster rotate-api-key --dir /srv/cellglen-controller --dry-run
  cellglen cluster rotate-api-key --dir /srv/cellglen-controller
  cellglen cluster rotate-api-key --dir /srv/cellglen-controller --revoke-previous
`

const hostPrimaryHelp = `Usage: cellglen host SUBCOMMAND [OPTIONS]

Provision Linux host privileges, root helper policy, and systemd units for
local, node-agent, controller, or data-gateway deployment directories.

Subcommands:
  host setup --dir DEPLOY_DIR [--install-systemd] [--replace] [--dry-run]
  host policy-apply --file FILE [--initial] [--dry-run]
  host boot-verify -config CONFIG_PATH

Options:
  --dir DEPLOY_DIR    Deployment directory from 'init' or 'cluster join' (required for setup)
  --install-systemd   Install hardened systemd unit to /etc/systemd/system and reload daemon
  --replace           Replace differing vmm-helper.json or host-boot.json settings in /etc/cellglen
  --initial           Bootstrap policy only when helper slot custody is drained
  --dry-run           Show the setup plan or the policy tier (live, drain-required, rejected)
                      and reason without writes; policy inspection may require sudo

Examples:
  cellglen host setup --dir /srv/cellglen --install-systemd --dry-run
  sudo cellglen host setup --dir /srv/cellglen --install-systemd

Run 'cellglen host --help-advanced' for workload memory limits and sudoers options.
`

const upgradePreflightHelp = `Usage: cellglen upgrade preflight [--dir DEPLOY_DIR] [--url ORIGIN | --offline] [-o table|json]

Read-only checks for queued or starting sandboxes, node custody and fences,
and persisted schema compatibility. Supply a deployment directory, a controller
URL, or a configured client profile. Use operator mTLS for node diagnostics.

Use --offline with --dir to skip remote checks, including PostgreSQL inspection,
and client profile discovery. SQLite checks still run. It cannot be combined
with --url.

For local --dir checks, stop the SQLite writer cleanly first. To stay read-only,
preflight opens the database in immutable mode and refuses nonempty -wal or
-journal files rather than ignoring pending changes. Do not delete these files.

Exit status: 0 ready, 4 upgrade blocked, 2 invalid arguments or configuration.

Examples:
  cellglen upgrade preflight --dir /srv/cellglen -o json
  cellglen upgrade preflight --profile production
`

const doctorPrimaryHelp = `Usage: cellglen doctor [OPTIONS]

Run unprivileged read-only host and deployment readiness checks. Automatically
detects deployment role (local, node-agent, controller, data-gateway) from --dir.

Options:
  --dir ABS_DIR            Deployment directory to inspect (optional)
  --firecracker ABS_FILE   Firecracker binary path override
  --kernel ABS_FILE        Guest vmlinux kernel path override
  --envd ABS_FILE          Guest envd binary path override

Examples:
  cellglen doctor
  cellglen doctor --dir /srv/cellglen
  cellglen doctor --dir /srv/cellglen-controller -o json

Run 'cellglen doctor --help-advanced' for --helper and --helper-config overrides.
`

const artifactsPrimaryHelp = `Usage: cellglen artifacts fetch [OPTIONS]

Download and SHA-256 verify the pinned Firecracker binary and FUSE-capable guest
kernel (vmlinux), installing them atomically. Already-verified files are skipped.

Options:
  --out ABS_DIR           Target directory for firecracker and vmlinux (default: /opt/cellglen)
  --artifacts-file FILE   Optional override JSON manifest (defaults to embedded pinned manifest)
  --dry-run               Print planned downloads and SHA-256 digests without writing

Examples:
  cellglen artifacts fetch --dry-run
  sudo cellglen artifacts fetch
  sudo cellglen artifacts fetch --out /opt/cellglen
`

const servicePrimaryHelp = `Usage: cellglen service SUBCOMMAND [OPTIONS]

Manage CellGlen systemd services (auto-detects the single installed unit when
--name is omitted).

Subcommands:
  service status   [--name UNIT]
  service start    [--name UNIT] [--enable] [--dry-run]
  service stop     [--name UNIT] [--dry-run]
  service restart  [--name UNIT] [--dry-run]
  service reload   [--name UNIT] [--dry-run]
  service logs     [--name UNIT] [-n LINES] [-f] [--dry-run]

Reload sends SIGHUP to the running daemon via its systemd unit without restarting it.

Options:
  --name UNIT   Target unit: local | controller | node-agent | data-gateway | vmm-helper | <unit.service>
  --enable      Enable unit on boot when starting ('systemctl enable --now')
  -n LINES      Number of recent log lines (1..10000, default: 100)
  -f            Follow logs in real time (table output only)
  --dry-run     Print planned systemctl/journalctl command without executing

Examples:
  cellglen service status
  sudo cellglen service start --enable
  sudo cellglen service reload --name controller
  cellglen service logs -n 50 -f
`

var templatePresetHelp = func() string {
	var options []string
	for _, p := range fctemplate.Presets() {
		options = append(options, p.Name+" ("+p.BaseImage+")")
	}
	return strings.Join(options, " | ")
}()

var templatePrimaryHelp = `Usage: cellglen template SUBCOMMAND [OPTIONS]

Build, list, and inspect Firecracker VM templates. Remote builds require
templateBuild on the controller. Delete removes a managed template, not a local
directory.

Subcommands:
  template list
  template inspect ID [--show-dockerfile]
  template pull IMAGE [--as NAME] [--vcpus N] [--memory N] [--disk-size-mib N] [--no-wait]
  template delete ID
  template build --remote [--id ID] [--preset NAME | --image IMAGE] [--vcpus N] [--memory N] [--disk-size-mib N] [--with-s3fs] [--shm-mib N] [--chromium-flag FLAG]
  template build --out ABS_DIR [--manifest-version 2|3] [--preset NAME | --image IMAGE] [--id ID] [--with-s3fs] [--vcpus N] [--memory N] [--disk-size-mib N] [--volume-slots N] [--vsock] [--balloon] [--dry-run]

Options (build):
  --out ABS_DIR        New template output directory (required for local builds)
  --remote             Submit to the controller and wait for build status
  --manifest-version N Integrity format: 3 (default, sparse) or 2 (legacy)
  --preset NAME        Built-in recipe preset: ` + templatePresetHelp + `
  --id ID              Logical template identifier (default: preset name, or base)
  --image IMAGE        Custom base OCI/Docker container image (conflicts with --preset)
  --with-s3fs          Compile and install s3fs-fuse inside the guest for S3 /dataset bindings (default: off)
  --vcpus N            Template vCPUs 1..32 (default: 1)
  --memory N           Template memory MiB 128..1048576 (default: 512; code-interpreter: 1024)
  --disk-size-mib N    Raw rootfs size MiB (default: 1024; code-interpreter: 2048)
  --volume-slots N     Local volume slots (default: 4 for built-in presets, 0 otherwise; max: 8)
  --vsock              Capture without a guest NIC; envd uses virtio-vsock (local only)
                       Incompatible with --preset code-interpreter
  --balloon            Capture a balloon device with OOM deflation and statistics enabled
  --dry-run            Validate inputs and print build plan without executing

Examples:
  cellglen template list
  cellglen template build --preset base --out /srv/cellglen/templates/base
  cellglen template build --preset python --out /srv/cellglen/templates/python --vcpus 2 --memory 1024
  cellglen template build --preset node --out /srv/cellglen/templates/node --with-s3fs

Run 'cellglen template --help-advanced' for --helper, --envd, --source, --slot, and --group.
`

const templateInspectHelp = `Usage: ` + templateInspectSynopsis + ` [-o table|json]

Show template metadata and build provenance from the management API.
Use --show-dockerfile to include an escaped preview in the table.
JSON output includes the full Dockerfile when present. Build arguments are never shown.
`

const sandboxPrimaryHelp = `Usage: cellglen sandbox SUBCOMMAND [OPTIONS]

Create, inspect, and manage sandbox lifecycles. Access handles returned by
create/connect/resume are cached privately (0600) for 'exec', 'file', and 'tcp'.

Subcommands:
  sandbox create    [--template ID] [--storage-mode none|binding] [--storage-binding ID] [--credential NAME] [--auto-pause]
  sandbox list      [--state STATES] [--include-terminal] [--filter-template ID] [--limit N] [--order asc|desc] [--next-token TOKEN]
  sandbox get       ID
  sandbox inspect   ID [--limit N] [--since RFC3339_OR_UNIX_SECONDS]
  sandbox shell     ID [--user USER] [--detach]
  sandbox connect   ID [--seconds N]
  sandbox timeout   ID --seconds N
  sandbox pause     ID
  sandbox hibernate ID
  sandbox resume    ID
  sandbox suspend     ID --level resident|hibernate|remote
  sandbox network set ID [--allow-internet] [--allow-out DEST]... [--deny-out CIDR]... [--rule HOST:HEADER=VALUE]... [--clear]
  sandbox step        SID STEP [--overwrite]
  sandbox steps       SID
  sandbox rewind      SID STEP
` + sandboxVolumeHelp + `
` + rolloutHelp + `
  sandbox delete      ID

Examples:
  cellglen sandbox create --storage-mode none --auto-pause
  cellglen sandbox create --storage-mode none --credential openai
  cellglen sandbox list
  cellglen sandbox delete sbx_01j...

Run 'cellglen sandbox --help-advanced' for --request-file, --receipt, create-intent, and intent-get.
`

const sandboxAdvancedHelp = `Usage: cellglen sandbox SUBCOMMAND [OPTIONS]

All sandbox subcommands (including protocol-level create-intent and receipts):
  sandbox create [--template ID] [--storage-mode none|binding] [--storage-binding ID] [--credential NAME] [--auto-pause] [--request-file FILE] [--receipt NEW_FILE]
  sandbox create-intent --request-file FILE [--receipt NEW_FILE]
  sandbox intent-get --request-file FILE | --descriptor DESCRIPTOR
  sandbox list [--limit N] [--next-token TOKEN] [--order asc|desc] [--state STATES] [--include-terminal] [--filter-template ID]
  sandbox get ID
  sandbox inspect ID [--limit N] [--since RFC3339_OR_UNIX_SECONDS]
  sandbox shell ID [--handle FILE] [--user USER] [--detach]
  sandbox connect ID [--seconds N] [--receipt NEW_FILE]
  sandbox timeout ID --seconds N [--receipt NEW_FILE]
  sandbox pause ID [--receipt NEW_FILE]
  sandbox hibernate ID [--level hibernate|remote] [--receipt NEW_FILE]
  sandbox resume ID [--receipt NEW_FILE]
  sandbox suspend ID --level resident|hibernate|remote [--receipt NEW_FILE]
  sandbox network set ID [--allow-internet] [--allow-out DEST]... [--deny-out CIDR]... [--rule HOST:HEADER=VALUE]... [--clear]
  sandbox step SID STEP [--overwrite]
  sandbox steps SID
  sandbox rewind SID STEP
` + sandboxVolumeHelp + `
` + rolloutHelp + `
  sandbox delete ID [--receipt NEW_FILE]
`

const sandboxVolumeHelp = `  sandbox volume attach SID VOLUME_ID [--mount-path PATH] [--read-only]
  sandbox volume detach SID VOLUME_ID
  sandbox volume list SID`

const tcpHelp = `Usage: cellglen tcp forward SID PORT [--listen ADDR | --stdio] [--handle FILE]
       cellglen tcp endpoint SID --port PORT [--ttl-seconds 300] [-o json]

The endpoint command uses the management profile to mint a TLS hostname.
Treat it as a bearer credential; its lifetime must be 10 to 3600 seconds.

Forward local TCP connections to a sandbox port. Opt in to each port with
tcpPorts when creating the sandbox. By default, the command uses the cached
handle from 'sandbox create' or 'sandbox connect'. Use --handle FILE to override it.

  --listen ADDR  Listen locally (default 127.0.0.1:0) and report the bound address.
  --stdio        Forward stdin and stdout instead, without opening a listener.

Examples:
  cellglen tcp forward SID 8080 --listen 127.0.0.1:8080
  cellglen tcp endpoint SID --port 6379 --ttl-seconds 60
  ssh -o ProxyCommand="cellglen tcp forward SID 22 --stdio" user@SID
`

const execPrimaryHelp = `Usage: cellglen exec SUBCOMMAND [OPTIONS]

Run and interact with processes inside a sandbox. Automatically uses the
private cached handle from 'sandbox create'/'connect' when --handle is omitted.
Defaults to raw stdout/stderr output for 'run' and 'attach' unless -o is set.

Subcommands:
  exec run    SID [--user USER] [--input FILE | --stdin] -- PROGRAM [ARG ...]
  exec attach SID --pid PID [--user USER]
  exec stdin  SID --pid PID --input FILE [--user USER]
  exec kill   SID --pid PID [--user USER]

Examples:
  cellglen exec run sbx_01j... -- uname -a
  cellglen exec run sbx_01j... -o jsonl -- /bin/sh -c "echo hello"
  cellglen exec kill sbx_01j... --pid 123

Run 'cellglen exec --help-advanced' for explicit --handle and --receipt flags.
`

const execAdvancedHelp = `Usage: cellglen exec SUBCOMMAND [OPTIONS]

Subcommands (with explicit handle and receipt overrides):
  exec run    SID [--handle FILE] [--user USER] [--input FILE | --stdin] [--receipt NEW_FILE] -- PROGRAM [ARG ...]
  exec attach SID [--handle FILE] --pid PID [--user USER]
  exec stdin  SID [--handle FILE] --pid PID --input FILE [--user USER] [--receipt NEW_FILE]
  exec kill   SID [--handle FILE] --pid PID [--user USER] [--receipt NEW_FILE]

Notes:
  - When --handle is omitted, resolves $XDG_STATE_HOME/cellglen/handles/<SID>.json (mode 0600).
  - Global -o defaults to 'raw' for 'exec run' and 'exec attach'; pass -o jsonl for structured events.
`

const filePrimaryHelp = `Usage: cellglen file SUBCOMMAND [OPTIONS]

Transfer and inspect files inside a sandbox. Automatically uses the private
cached handle from 'sandbox create'/'connect' when --handle is omitted.

Subcommands:
  file get    SID REMOTE_PATH --out NEW_FILE [--user USER]
  file put    SID REMOTE_PATH --input FILE [--user USER]
  file push   SID LOCAL_DIR REMOTE_DIR [--user USER]
  file pull   SID REMOTE_DIR LOCAL_DIR [--user USER]
  file info   SID REMOTE_PATH [--user USER]
  file list   SID REMOTE_PATH [--user USER]
  file mkdir  SID REMOTE_PATH [--user USER]
  file remove SID REMOTE_PATH [--user USER]

Examples:
  cellglen file put sbx_01j... /workspace/app.py --input /tmp/app.py
  cellglen file get sbx_01j... /workspace/out.txt --out /tmp/out.txt
  cellglen file list sbx_01j... /workspace

Run 'cellglen file --help-advanced' for explicit --handle and --receipt flags.
`

const fileAdvancedHelp = `Usage: cellglen file SUBCOMMAND [OPTIONS]

Subcommands (with explicit handle and receipt overrides):
  file get    SID REMOTE_PATH [--handle FILE] --out NEW_FILE [--user USER]
  file put    SID REMOTE_PATH [--handle FILE] --input FILE [--user USER] [--receipt NEW_FILE]
  file push   SID LOCAL_DIR REMOTE_DIR [--handle FILE] [--user USER] [--receipt NEW_FILE]
  file pull   SID REMOTE_DIR LOCAL_DIR [--handle FILE] [--user USER]
  file info   SID REMOTE_PATH [--handle FILE] [--user USER]
  file list   SID REMOTE_PATH [--handle FILE] [--user USER]
  file mkdir  SID REMOTE_PATH [--handle FILE] [--user USER] [--receipt NEW_FILE]
  file remove SID REMOTE_PATH [--handle FILE] [--user USER] [--receipt NEW_FILE]
`

const snapshotPrimaryHelp = `Usage: cellglen snapshot SUBCOMMAND [OPTIONS]

Capture, inspect, restore, and delete local sandbox snapshots.

Subcommands:
  snapshot list    [--sandbox ID] [--limit N] [--next-token TOKEN]
  snapshot create  SID
  snapshot get     SNAPSHOT_ID
  snapshot restore SNAPSHOT_ID [--credential NAME]
  snapshot delete  SNAPSHOT_ID

Examples:
  cellglen snapshot list
  cellglen snapshot create sbx_01j...
  cellglen snapshot restore snap_01j...
  cellglen snapshot delete snap_01j...

Run 'cellglen snapshot --help-advanced' for --request-file and --receipt options.
`

const snapshotAdvancedHelp = `Usage: cellglen snapshot SUBCOMMAND [OPTIONS]

Subcommands (including request file and receipt options):
  snapshot list    [--sandbox ID] [--limit N] [--next-token TOKEN]
  snapshot create  SID [--receipt NEW_FILE]
  snapshot get     SNAPSHOT_ID
  snapshot restore SNAPSHOT_ID [--credential NAME] [--request-file FILE] [--receipt NEW_FILE]
  snapshot delete  SNAPSHOT_ID [--receipt NEW_FILE]
`

const checkpointPrimaryHelp = `Usage: cellglen checkpoint SUBCOMMAND [OPTIONS]

Publish and manage shared checkpoints, and restore sandboxes across worker nodes.

Subcommands:
  checkpoint publish SNAPSHOT_ID [--operation-id ID]
  checkpoint get     CHECKPOINT_ID --manifest-sha256 HEX [--node ID]
  checkpoint restore CHECKPOINT_ID --manifest-sha256 HEX [--template ID] [--node ID] [--timeout N] [--storage-mode none|binding] [--storage-binding ID] [--credential NAME]
  checkpoint list    [--limit N] [--cursor CHECKPOINT_ID]
  checkpoint delete  CHECKPOINT_ID
  checkpoint unpin   CHECKPOINT_ID --sandbox SANDBOX_ID [--node NODE_ID] [--force]
  checkpoint gc      [--dry-run] [--grace DURATION] [--config FILE]

Examples:
  cellglen checkpoint publish snap_01j...
  cellglen checkpoint get ckpt_01j... --manifest-sha256 <64-hex>
  cellglen checkpoint restore ckpt_01j... --manifest-sha256 <64-hex> --storage-mode none
  cellglen checkpoint list --limit 50
  cellglen checkpoint gc --config controller.json --dry-run

Run 'cellglen checkpoint --help-advanced' for --request-file, --operation-id, and --receipt.
`

const checkpointHelp = `Usage: cellglen checkpoint SUBCOMMAND

Publish local snapshots to the configured shared checkpoint backend, inspect
published checkpoint descriptors, and restore sandboxes from shared checkpoints.

Subcommands:
  checkpoint publish SNAPSHOT_ID [--operation-id ID] [--request-file FILE] [--receipt NEW_FILE]
  checkpoint get CHECKPOINT_ID --manifest-sha256 HEX [--node ID]
  checkpoint restore CHECKPOINT_ID [--manifest-sha256 HEX] [--template ID] [--node ID] [--timeout N] [--storage-mode none|binding] [--storage-binding ID] [--credential NAME] [--operation-id ID] [--request-file FILE] [--receipt NEW_FILE]
  checkpoint list [--limit N] [--cursor CHECKPOINT_ID | --next-token CHECKPOINT_ID]
  checkpoint delete CHECKPOINT_ID [--receipt NEW_FILE]
  checkpoint unpin CHECKPOINT_ID --sandbox SANDBOX_ID [--node NODE_ID] [--force] [--direct-s3]
  checkpoint gc [--config FILE] [--dry-run] [--grace DURATION] [-o table|json]

List returns up to 200 checkpoints per page (default 50). Use the next cursor
as --cursor to continue. Delete tombstones a checkpoint; pinned checkpoints
cannot be deleted. To reclaim expired data, run GC directly against the object
store without a controller profile. See 'cellglen checkpoint gc --help' for S3 flags.
`

const checkpointUnpinHelp = `Usage: cellglen checkpoint unpin CHECKPOINT_ID --sandbox SANDBOX_ID [--node NODE_ID] [--force] [--direct-s3]

Remove a specific pin through the controller. The owner must be fenced or absent
unless --force is given. Use --node to require a matching pin owner.
Offline recovery with a checkpoint-store --config or the S3 flags described in
'cellglen checkpoint gc --help' requires --force: it cannot check cluster state.
`

const checkpointGCHelp = `Usage: cellglen checkpoint gc [OPTIONS]

Reclaim expired checkpoints and unreferenced data in the shared object store.
Use --config with a controller/node config or a standalone checkpoint-store
JSON file, or specify the S3 settings explicitly. No controller profile is used.

Options:
  --dry-run                 Report what would be reclaimed without changing S3
  --grace DURATION          Minimum age for reclamation (default 24h; at least 2h without --dry-run)
  --output table|json       Alias for -o
  --endpoint URL            S3 endpoint (HTTPS by default)
  --bucket NAME             Private S3 bucket
  --region NAME             S3 region
  --prefix PREFIX           Object key prefix
  --credentials-file FILE   Private S3 credentials JSON file (absolute path)
  --ca-file FILE            Custom TLS CA file (absolute path)
  --allow-insecure-http     Permit HTTP for the S3 endpoint
  --max-archive-bytes N     Maximum archive size (default 1 GiB)

Examples:
  cellglen checkpoint gc --config controller.json --dry-run -o json
`

const nodePrimaryHelp = `Usage: cellglen node SUBCOMMAND [OPTIONS]

Inspect worker nodes, drain sandboxes, or change the desired node policy.

Subcommands:
  node list
  node sandboxes ID
  node policy get ID
  node explain ID [--json]
  node cordon ID [--reason TEXT]
  node quiesce ID [--reason TEXT] [--wait-timeout DURATION]
  node evacuate ID [--grace-period DURATION] [--max-unavailable N] [--max-unavailable-percent N] [--dry-run] [--json]
  node drain ID [--grace-period DURATION] [--max-unavailable N] [--max-unavailable-percent N] [--dry-run] [--json]
  node drain ID [--reason TEXT] [--wait] [--wait-timeout DURATION]
  node ready ID [--reason TEXT]
  node action ACTION_ID
` + nodeRegistryHelp + `

Cordon stops new placement. Quiesce also waits for the node to empty without
evicting. Both require operator mTLS. Evacuate explicitly requests eviction.

Active drain uses the management API to cordon and evict. The per-sandbox
grace period is in whole seconds (e.g. 30s). Without an explicit budget,
at most one node may be unavailable. Use --dry-run to preview the plan.
With operator mTLS configured, bare drain and the --reason/--wait form keep
the policy-only workflow. Use --max-unavailable 1 to request eviction.

Use each node's registry revision for label, taints, and remove.

Examples:
  cellglen node list
  cellglen node registry
  cellglen node label worker-1 --revision 7 --label zone=west
  cellglen node taints worker-1 --revision 8 --taint pool=gpu:NoSchedule
  cellglen node sandboxes worker-1
  cellglen node drain worker-1 --dry-run --json
  cellglen node drain worker-1 --grace-period 1m --max-unavailable 1
  cellglen node drain worker-1 --reason "kernel upgrade"
  cellglen node drain worker-1 --wait --wait-timeout 5m
  cellglen node ready worker-1 --reason "maintenance complete"

Run 'cellglen node --help-advanced' for --action-id, --incarnation, --expected-revision, --max-instances, --max-snapshots, and --receipt.
`

const egressPrimaryHelp = `Usage: cellglen egress audit SID [OPTIONS]

Read one bounded page of kernel-enforced egress audit records for a sandbox.

Options:
  --limit N     Maximum records to return 1..100 (default: 25)
  --cursor C    Pagination cursor from a previous page

Examples:
  cellglen egress audit sbx_01j...
  cellglen egress audit sbx_01j... --limit 50 -o json
`

const diagnosticsPrimaryHelp = `Usage: cellglen diagnostics SUBCOMMAND [OPTIONS]

Inspect node, sandbox, backlog, operation, and Prometheus metrics diagnostics.
'diagnostics metrics' defaults to raw Prometheus text format unless -o is set.

Subcommands:
  diagnostics node       NODE_ID
  diagnostics sandbox    SID [--limit N] [--cursor C]
  diagnostics operations --node NODE_ID [--limit N] [--cursor C]
  diagnostics operation  --node NODE_ID --key KEY
  diagnostics backlog    --node NODE_ID [--limit N] [--cursor C]
  diagnostics metrics    --node NODE_ID

Examples:
  cellglen diagnostics node worker-1
  cellglen diagnostics sandbox sbx_01j...
  cellglen diagnostics metrics --node worker-1
`

const configPrimaryHelp = `Usage: cellglen config check [OPTIONS]

Validate either your active client CLI profile (default) or an offline CellGlen
deployment configuration set (controller, nodes, gateway).

Options:
  --local                       Validate a single-host local sandboxd.json deployment
  --controller FILE             Controller or local sandboxd.json path
  --node FILE                   Worker node-agent.json path (repeatable)
  --gateway FILE                Standalone data-gateway.json path
  --allow-example-placeholders  Permit example placeholder fields during offline checks

Examples:
  cellglen config check
  cellglen config check --local --controller /srv/cellglen/config/sandboxd.json
  cellglen config check --controller /srv/ctrl/config/controller.json --node /srv/node/config/node-agent.json
`

const operationAdvancedHelp = `Usage: cellglen operation SUBCOMMAND --receipt FILE

Inspect or perform exact protocol recovery on a private operation receipt.

Subcommands:
  operation get     --receipt FILE   Inspect recorded local observations (never authority)
  operation recover --receipt FILE   Replay exact idempotent operation identity for supported verbs
`

const policyPrimaryHelp = `Usage: cellglen policy <subcommand> [flags]

Manage the cluster's versioned policy stream. Uses the profile's management API
key, or operator mTLS if the profile has no management key. Supports -o table
(default) and -o json.

Subcommands:
  publish --file PATH|-   Publish a declaration; optionally override its scope
  rollback --revision N   Restore all policy scopes as of revision N
  revisions               List revision history and node acknowledgments

Examples:
  cellglen policy publish --file policy.json
  cellglen policy revisions -o json
  cellglen policy rollback --revision 3
`

const policyPublishHelp = `Usage: ` + policyPublishUsage + `

Publish one policy bundle JSON object (up to 2 MiB). Use '-' to read stdin.
Set schemaVersion to 1, clusterId to the selected profile's cluster, and scope
to {"kind":"cluster"}, {"kind":"node","nodeId":"NODE_ID"} or
{"kind":"canary","selector":{"LABEL":"VALUE"}}. Omit the server-assigned
revision, parentRevision, rollbackToRevision and issuedAt fields.

To supply or replace the entire scope, choose one of:
  --scope cluster
  --scope node --node-id ID
  --scope canary --selector KEY=VALUE [--selector KEY=VALUE ...]

Examples:
  cellglen policy publish --file policy.json
  cellglen policy publish --file - --scope node --node-id worker-a < policy.json
`

const policyRollbackHelp = `Usage: cellglen policy rollback --revision N

Restore the cluster, canary and node declarations in effect at positive
revision N. This appends a new revision without erasing history. Use
'cellglen policy revisions' to find the target revision.

Examples:
  cellglen policy rollback --revision 3 -o json
`

const policyRevisionsHelp = `Usage: cellglen policy revisions

List policy revision metadata and each node's latest acknowledgment.

Examples:
  cellglen policy revisions -o json
`

const secretRewrapHelp = `Usage: cellglen secret rewrap

Re-encrypt stored secrets under the current vault key without changing their
values, versions, or metadata. Requires the profile's management API key.
Reports only the count of rewrapped records. Supports -o table and -o json.

Examples:
  cellglen secret rewrap -o json
`

func isHelpToken(s string) bool {
	return s == "--help" || s == "-h" || s == "--help-advanced"
}

func isAdvancedHelpToken(s string) bool {
	return s == "--help-advanced"
}

// resolveGroupHelp returns the help text for a command/subcommand if the args
// request help (strictly before any '--' terminator).
func resolveGroupHelp(a []string) (string, bool) {
	if len(a) == 0 {
		return "", false
	}
	// Find any help flag before "--".
	helpIdx := -1
	advanced := false
	for i, tok := range a {
		if tok == "--" {
			break
		}
		if isHelpToken(tok) {
			helpIdx = i
			advanced = isAdvancedHelpToken(tok)
			break
		}
	}
	if a[0] == "help" {
		if len(a) == 1 {
			return help, true
		}
		return helpTextForCommand(a[1:], false), true
	}
	if helpIdx < 0 {
		return "", false
	}
	if helpIdx == 0 {
		if advanced {
			return helpAdvanced, true
		}
		return help, true
	}
	return helpTextForCommand(a[:helpIdx], advanced), true
}

func helpTextForCommand(cmd []string, advanced bool) string {
	if len(cmd) == 0 {
		if advanced {
			return helpAdvanced
		}
		return help
	}
	group := cmd[0]
	sub := ""
	if len(cmd) >= 2 && !strings.HasPrefix(cmd[1], "-") {
		sub = cmd[1]
	}
	switch group {
	case "up":
		return upPrimaryHelp
	case "serve":
		return servePrimaryHelp
	case "builder":
		return builderHelp
	case "secret-sync":
		return secretSyncHelp
	case "init":
		if advanced {
			return initHelp
		}
		return initPrimaryHelp
	case "env":
		return envHelp
	case "ca":
		return caHelp
	case "cluster":
		switch sub {
		case "init":
			if advanced {
				return clusterInitHelp
			}
			return clusterInitPrimaryHelp
		case "node-bundle":
			if advanced {
				return clusterNodeBundleHelp
			}
			return clusterNodeBundlePrimaryHelp
		case "controller-bundle":
			if advanced {
				return clusterControllerBundleHelp
			}
			return clusterControllerBundlePrimaryHelp
		case "gateway-bundle":
			if advanced {
				return clusterGatewayBundleHelp
			}
			return clusterGatewayBundlePrimaryHelp
		case "join":
			return clusterJoinHelp
		case "status":
			return clusterStatusHelp
		case "events":
			return clusterEventsHelp
		case "publish":
			if advanced {
				return clusterPublishAdvancedHelp
			}
			return clusterPublishHelp
		case "node-remove":
			if advanced {
				return clusterNodeRemoveAdvancedHelp
			}
			return clusterNodeRemoveHelp
		case "renew-certs":
			return clusterRenewCertsHelp
		case "rotate-api-key":
			return clusterRotateAPIKeyHelp
		default:
			if advanced {
				return clusterHelp
			}
			return clusterPrimaryHelp
		}
	case "host":
		if advanced {
			return hostHelp
		}
		return hostPrimaryHelp
	case "service":
		return servicePrimaryHelp
	case "upgrade":
		return upgradePreflightHelp
	case "doctor":
		if advanced {
			return doctorHelp
		}
		return doctorPrimaryHelp
	case "artifacts":
		return artifactsPrimaryHelp
	case "template":
		if sub == "inspect" {
			return templateInspectHelp
		}
		if advanced {
			return templateHelp
		}
		return templatePrimaryHelp
	case "sandbox":
		if advanced {
			return sandboxAdvancedHelp
		}
		return sandboxPrimaryHelp
	case "tcp":
		return tcpHelp
	case "exec":
		if advanced {
			return execAdvancedHelp
		}
		return execPrimaryHelp
	case "file":
		if advanced {
			return fileAdvancedHelp
		}
		return filePrimaryHelp
	case "snapshot":
		if advanced {
			return snapshotAdvancedHelp
		}
		return snapshotPrimaryHelp
	case "checkpoint":
		if sub == "gc" {
			return checkpointGCHelp
		}
		if sub == "unpin" {
			return checkpointUnpinHelp
		}
		if advanced {
			return checkpointHelp
		}
		return checkpointPrimaryHelp
	case "node":
		if advanced {
			return nodeHelp
		}
		return nodePrimaryHelp
	case "volumes":
		return volumesHelp
	case "policy":
		switch sub {
		case "publish":
			return policyPublishHelp
		case "rollback":
			return policyRollbackHelp
		case "revisions":
			return policyRevisionsHelp
		default:
			return policyPrimaryHelp
		}
	case "secret":
		if sub == "rewrap" {
			return secretRewrapHelp
		}
		return secretPrimaryHelp
	case "egress":
		return egressPrimaryHelp
	case "debug":
		return debugHelp
	case "diagnostics":
		return diagnosticsPrimaryHelp
	case "config":
		return configPrimaryHelp
	case "operation":
		return operationAdvancedHelp
	default:
		if advanced {
			return helpAdvanced
		}
		return help
	}
}

func writeHelp(out io.Writer, text string) int {
	if _, e := io.WriteString(out, text); e != nil {
		return 1
	}
	return 0
}

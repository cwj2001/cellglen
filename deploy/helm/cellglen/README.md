# CellGlen Helm Chart

Official Helm v3 chart for deploying **CellGlen** on Kubernetes:

- **Controller** (`cellglen serve controller`): PostgreSQL HA `Deployment` (default `2` replicas) or a persistent `StatefulSet`, `PodDisruptionBudget`, `Service`, optional `Ingress`, strict `controller.json` `ConfigMap`, `/healthz` + `/readyz` HTTPS probes.
- **Standalone Data Gateway** (`cellglen serve gateway`, optional): `Deployment`, `PodDisruptionBudget`, `Service`, wildcard `*.sandboxDomain` `Ingress` with WebSocket/streaming annotations, separate public TLS and upstream role mTLS mounts.
- **Execution Node Agent** (`cellglen serve node-agent`): `DaemonSet` targeting KVM execution nodes (`cellglen.io/kvm: "true"`), mounting `/dev/kvm`, `/var/lib/cellglen-vmm`, the host `vmm-helper` socket directory (`/run/cellglen`), and persistent node state.
- **Optional Observability & Isolation**: Prometheus Operator `ServiceMonitor`, `prometheus.io/*` scrape annotations, and strict per-role `NetworkPolicy` manifests.

## Prerequisites

1. **Kubernetes 1.29+** and **Helm 3.12+**. Privileged helper sidecar mode needs the `SidecarContainers` feature (default on from 1.29, stable from 1.33).
2. **PostgreSQL 16+** reachable from controller pods (`sslmode=verify-full` required under the default `strict` TLS policy). Use role images with the `cellglen` entrypoint, `secret-sync`, and `drain-wait` (v0.8.0+). No shell or utility image is needed.
3. **KVM execution node pool**:
   - Label KVM worker nodes:
     ```sh
     kubectl label node <kvm-node> cellglen.io/kvm=true
     ```
   - Install pinned Firecracker, guest kernel, and `vmm-helper` binaries under `/opt/cellglen`, prepare the `/var/lib/cellglen-vmm` `nosuid,noexec` bind mount, configure root-owned `/etc/cellglen/vmm-helper.json` (with `nodeUID` matching `nodeAgent.podSecurityContext.runAsUser`, default `10001`), and install pristine templates under `/var/lib/cellglen/templates/`.
   - **Recommended (`vmmHelper.mode: "host-systemd"`)**: Run `cellglen-vmm-helper.service` (`vmm-helper daemon --socket /run/cellglen/vmm-helper.sock`) via host systemd (`sudo cellglen host setup ... --install-systemd`). The agent and its sync containers remain non-root (UID `10001` by default), unprivileged, with all capabilities dropped.
   - Allow `hostPID`, `hostNetwork` and the required `hostPath` mounts on dedicated KVM hosts. These Pods do **not** meet Kubernetes Baseline or Restricted Pod Security Standards, even without a privileged container. Restrict who can deploy to these hosts.
4. **Pre-created Kubernetes Secrets** (never embed raw keys or DSNs in `values.yaml`):
   ```sh
   kubectl create namespace cellglen

   # Only the SHA-256 hex digest of the current key is required.
   kubectl -n cellglen create secret generic cellglen-api-keys \
     --from-file=apiKeySha256=/private/current.sha256

   # PostgreSQL DSN (from your private 0600 pg.dsn file with sslmode=verify-full)
   kubectl -n cellglen create secret generic cellglen-postgres-dsn \
     --from-file=postgres.dsn=/private/pg.dsn

   # Shared AES-256-GCM vault key (required for HA controller replicas)
   kubectl -n cellglen create secret generic cellglen-vault-key \
     --from-file=secrets.key=/private/secrets.key

   # Controller role mTLS bundle (CN = controller.identity)
   kubectl -n cellglen create secret generic cellglen-controller-tls \
     --from-file=tls.crt=/private/controller-cert.pem \
     --from-file=tls.key=/private/controller-key.pem \
     --from-file=ca.crt=/private/role-ca.pem

   # Node-agent role mTLS bundle (or mount per-node certs via nodeAgent.tls.hostTlsDir)
   kubectl -n cellglen create secret generic cellglen-node-agent-tls \
     --from-file=tls.crt=/private/node-cert.pem \
     --from-file=tls.key=/private/node-key.pem \
     --from-file=ca.crt=/private/role-ca.pem
   ```
   When enabling `gateway.enabled: true`, also create `cellglen-gateway-public-tls` (`tls.crt`, `tls.key`) and `cellglen-gateway-role-tls` (`tls.crt`, `tls.key`, `ca.crt`). Skip manually creating any leaf Secrets managed by the optional cert-manager setup below.

## Installation & Upgrade

**Upgrading from v0.9.1:** Disable and drain workloads using SharedMemfd
before replacing `vmm-helper`. Upgrade `vmm-helper` and `vmm-jailer` before
the node agents and controllers. For this release, `--reuse-values` accepts
`sharedMemfd: ""` or `"off"` in `nodeAgent.worker` and
`controller.workerProfile`, an empty `controller.templateBuild.firecracker.baseRootfsDir`,
and `nodeAgent.config.balloonReclaim.enableFreePageReporting: false`. These
settings are omitted from generated configs. Remove them from your values files.
Active retired settings and `controller.templateBuild.backend: "fake"` fail
rendering. Use a full root filesystem and the `firecracker` or `remote` builder
instead.

### 1. Standard HA installation (recommended host-systemd `vmm-helper`)

```sh
helm upgrade --install cellglen deploy/helm/cellglen \
  --namespace cellglen \
  --set cluster.id=prod-cluster \
  --set controller.persistence.enabled=true \
  -f my-cluster-values.yaml
```

Set real static pins (including each gateway node's persisted incarnation), or
enable `controller.config.nodeRegistry.enabled` and set `controller.nodes: []`
for registry-only discovery. Register nodes before routing traffic. Choose the
gateway's directory with `gateway.nodeRegistry.mode`:

- `static`: use `gateway.nodes`; no PostgreSQL access.
- `postgres`: use the registry directly. Set `gateway.nodes: []` for registry-only
  discovery or supply real pinned origins alongside it.
  `gateway.postgres` inherits omitted fields from `controller.postgres`; prefer
  a dedicated read-only Secret. `gateway.config.nodeRegistry.pollIntervalSeconds`
  controls polling. Existing `gateway.config.nodeRegistry.enabled: true` still
  selects PostgreSQL when no explicit mode is given.
- `controller`: use the controller's signed directory over mTLS. The gateway
  gets neither static pins nor PostgreSQL credentials. Provide
  `gateway.config.streamVerifyKeys`, keyed by the controller's
  `controller.config.streamSigningKeyId` (`default` if omitted). Supply the
  signing seed through `controller.streamSigningKey.existingSecret`; the
  controller accepts a raw 32-byte or base64 Ed25519 seed. Its private key is
  mounted only in the controller. The gateway's `config.controlPlaneUrls` and
  `config.controllerIdentities` inherit the controller's settings or default to
  its in-cluster Service and role CN. Provide those values explicitly when the
  controller is outside the release. The signed topology must include the
  gateway role in `controller.config.dataGatewayIdentities`; the chart defaults
  this to the deployed gateway role when a controller signer is configured.

Register role identities as objects such as `{commonName: controller}` or
`{spiffeSan: spiffe://cluster/role/controller}`. For bootstrap rotation,
`nodeAgent.config.controllerIdentities`, `controlPlaneUrls`, and
`streamVerifyKeys` can carry the same public trust inputs as the gateway.
The node's legacy `controlPlaneUrl`, if supplied with the list, must match its
first URL. Set `controller.config.tcpPublicPort` when the externally advertised
TCP port differs from the controller listener, or when exposing a separate
gateway listener with `controller.config.tcpDomain`.

**Scoped orchestrators.** To enable spawn capabilities, set
`controller.spawnCapabilityKey.existingSecret` to a Secret containing a
32-byte raw signing key (`key: spawn-capability.key`). For rotation, set
`previousKey` to the verification-only entry in the same Secret. Roll out all
controllers after changing keys. Alternatively, set `controller.config.spawnCapabilityKeyFile`
and optionally `controller.config.previousSpawnCapabilityKeyFile` to existing
absolute paths. Use single-link `0600` files owned by the controller user.
`controller.config.egress` sets the controller's delegation ceiling using the
helper egress format, including `allowCredentialBroker`. Omission denies egress.

**Persistence and failover.** `controller.persistence.enabled` uses one PVC per
PostgreSQL replica, retaining each private `data/postgres-state.json` and lock
across replacement. Do not share or clone claims. Use `existingClaim` only for
one replica. The CSI driver must support `fsGroup` and preserve private modes on
remount (`OnRootMismatch`); the init container creates the `0700` `data/`
subdirectory, not a chmod of the volume root. The default ephemeral Deployment
is for sites without managed builds. Enable persistence **before** starting
`/v3/templates` builds; a new PVC cannot recover a lost owner. Drain builds and
back up state before changing workload kind, claims or replica count. Restore a
scaled-down ordinal with its original claim to recover its interrupted work.

`controller.config.nodeFailover: {}` requires a shared `checkpointStore`.
PostgreSQL provides relocation leases automatically and permits RollingUpdate.
Fence the exact source incarnation externally before adding it to
`fencedIncarnations`; a lost heartbeat is not fencing. For single-host SQLite
use `controller.postgres.enabled: false`, `controller.replicas: 1`,
`controller.nodes: []`, `nodeAgent.enabled: false`, `gateway.enabled: false`,
no registry and a host-systemd helper. This embeds the worker in the controller,
uses `nodeAgent.worker`, `nodeAgent.resources` and `nodeAgent.nodeResources`,
and enforces Recreate. Enable persistence and pin the controller to that host.

Configure `standbyPool`, `enableRangeUffdRestore`, `tieredDemotion` and
`balloonReclaim` under `nodeAgent.config` for either topology. Only the
execution role receives them: the embedded controller or the standalone agent.
A controller using static nodes or a registry rejects local execution settings.
Restart the execution role to change an active pool, enable or disable it, or
change range restore. SIGHUP reloads the demotion and balloon policies.

**Host namespaces and ports.** Both agent modes, embedded controllers and
Firecracker template builders use `hostPID: true`, `hostNetwork: true` and
`dnsPolicy: ClusterFirstWithHostNet`. Remote-only controllers and gateways
keep Pod namespaces. The worker reads the host Firecracker `/proc/<pid>/stat`,
checks cgroup leader membership, dials guest veth peers and binds `egressBroker`
and `egressdns` where guest traffic can reach them. Cluster DNS still resolves
Service names.

Reserve `nodeAgent.port` (TCP `9443` by default) on each execution host and
the controller HTTPS and optional TCP listener ports on each builder or
embedded host. Plan one builder replica per available host port. Kubernetes
defaults `hostPort` to the declared `containerPort` with host networking.
The agent's TCP probes use named port `https` on the Pod IP (now the node IP).
The headless Service publishes those addresses without port translation;
omit `nodeAgent.service.port` or match `nodeAgent.port`. Keep node origins
and certificate SANs consistent with the addresses clients use.

### 2. Standalone Data Gateway + wildcard `*.sandboxDomain` Ingress

```sh
helm upgrade --install cellglen deploy/helm/cellglen \
  --namespace cellglen \
  -f my-cluster-values.yaml \
  --set cluster.sandboxDomain=sandboxes.example.com \
  --set gateway.enabled=true \
  --set gateway.ingress.enabled=true \
  --set gateway.ingress.host=sandbox.example.com
```

For TLS SNI tunnels, configure `config.tcpListenAddr` (e.g. `0.0.0.0:8445`)
and `config.tcpDomain` (defaults to the sandbox suffix) on the minting controller
and the serving gateway. Use the same numeric port and domain. Forward raw TCP
to Service port `tcp-sni`, not through HTTP Ingress. Set `tcpTls.existingSecret`
for a separate leaf or cover the suffix in the HTTPS certificate. Each public
role accepts `config.allowedWebSocketOrigins` and `config.maxConcurrentTCPTunnels`.
All `publicAppPorts` must be declared in `nodeAgent.config.httpPorts`.

### 3. Optional privileged `vmm-helper` sidecar mode (use with caution)

If host systemd is unavailable on your KVM node OS (for example, immutable Kubernetes-only node images), you can opt into the privileged sidecar container:

```sh
helm upgrade --install cellglen deploy/helm/cellglen \
  --namespace cellglen \
  -f my-cluster-values.yaml \
  --set nodeAgent.vmmHelper.mode=sidecar \
  --set nodeAgent.vmmHelper.nftBackend=netlink
```

> **Security Warning**: Only `nodeAgent.vmmHelper.mode=sidecar` runs a privileged root `vmm-helper` container in the Pod. The agent itself remains unprivileged in both modes. Prefer `host-systemd` whenever available.

Only the helper sidecar mounts the host network namespace directory
(`nodeAgent.hostPaths.netnsDir`, default `/run/netns`) with bidirectional propagation.
Node agents, embedded SQLite controllers, and local Firecracker builders use a
disk-backed `/tmp` volume sized by `nodeAgent.tmpDir.sizeLimit` (default `2Gi`)
unless an existing writable volume is already mounted there. A template builder
also reuses an existing writable volume mounted at its configured work directory.

`host-systemd` mounts the installed root-owned policy file read-only. Make it
readable by the worker (e.g. root and its group, `0640`); restart the pod after
atomic file replacement. Sidecar mode instead derives `nodeUID`, paths and cgroup
root from chart values and pins one immutable `vmm-helper.json` for both processes.
A root init stages a `0600` daemon copy in a writable `0700` emptyDir so the
helper can create its lock; the unprivileged agent has only a read-only file.
The helper starts as a restartable init container after policy staging. Its
startup probe runs `vmm-helper socket-check`, so the node-agent starts only
once the socket is listening. During Pod termination the helper stays running
until the node-agent exits.

The liveness probe runs `vmm-helper socket-check --ping` to verify the daemon
responds. Defaults under `nodeAgent.vmmHelper.sidecar.livenessProbe` are
`enabled: true`, `periodSeconds: 10`, `timeoutSeconds: 2`, and
`failureThreshold: 3`. Missing settings use these defaults, even when upgrading
from v0.9.0 with `helm upgrade --reuse-values`.

Upgrade the host-mounted `/opt/cellglen/vmm-helper` on every KVM node to v0.9.1
or later **before** upgrading the chart with the liveness probe enabled.
Updating the sidecar image alone does not replace the host binary. Custom
helper binaries must support both `socket-check` and `socket-check --ping`.
If the chart must be upgraded first, temporarily set
`nodeAgent.vmmHelper.sidecar.livenessProbe.enabled=false`.

Replace `nodeAgent.vmmHelper.controlAddresses`/`controlCIDRs` with the full
numeric control-plane inventory. Loopback is for examples only. Egress defaults
to deny. Drain before changing policy or helper mode; never run two helpers on
the same host. Pre-provision the authority directories, devices and delegated
cgroup root even in sidecar mode.

Set sidecar policy under `nodeAgent.vmmHelper`, not inside `egress` or
`worker`. Omit `allowCredentialBroker` to retain the helper default; `false`
opts out of broker authority beyond the legacy named routes. A nonempty
`credentialBrokerPorts` bounds broker DNAT to those ports (never DNS port
`53` or a conflicting storage port). `netBackend` and `nftBackend` select
`netlink` or `cli` independently. An empty `warmPool` uses the daemon default;
`0` disables prewarming. Set `jailerPath` only to a trusted canonical absolute
file visible in the helper container. `jailerMemoryMerge: true` opts the jailer
into KSM on supported hosts. For `host-systemd`, configure these policy fields
in the **host** file instead.

The helper policy is trusted host configuration, not a tenant or controller
request setting. Restrict who can change the host file, deploy or edit this
release, and select the helper image and binaries. In sidecar mode policy
settings change the immutable ConfigMap and require a pod rollout; drain
before replacing the pod. In `host-systemd` mode, Helm values under
`nodeAgent.vmmHelper` do not rewrite the mounted host policy.

### 4. Monitoring & NetworkPolicy

```sh
helm upgrade --install cellglen deploy/helm/cellglen \
  --namespace cellglen \
  -f my-cluster-values.yaml \
  --set monitoring.serviceMonitor.enabled=true \
  --set networkPolicy.enabled=true
```

**Before upgrading with NetworkPolicy enabled**, add `networkPolicy.nodeCIDRs`
to `my-cluster-values.yaml`, including for `host-systemd`. Supply the KVM
management addresses visible to your CNI, including external agents and
Firecracker builder hosts. Use the narrowest possible ranges. The chart allows
controller and gateway traffic to agents (TCP `9443`), agent traffic back to
controller HTTPS (TCP `8443`) and controller-directory gateway traffic to
builders, not the optional TCP tunnel port. Many CNIs treat host-network Pods
as node traffic and do not enforce Pod policies on them. Protect the listeners
with host firewall rules as well as TLS and application authentication.

Example values (replace the addresses and labels with your inventory):

```yaml
networkPolicy:
  enabled: true
  nodeCIDRs: ["192.0.2.7/32", "2001:db8:1::/64"]
  metricsIngressFrom:
    - namespaceSelector:
        matchLabels: {kubernetes.io/metadata.name: monitoring}
      podSelector:
        matchLabels: {app.kubernetes.io/name: prometheus}
  extraEgressRules:
    - to: [{ipBlock: {cidr: "198.51.100.12/32"}}]
      ports: [{protocol: TCP, port: 9000}]
    - to: [{ipBlock: {cidr: "203.0.113.20/32"}}]
      ports: [{protocol: TCP, port: 4318}, {protocol: TCP, port: 4317}]
```

`metricsIngressFrom` grants controller and node-agent HTTPS access even without
a ServiceMonitor. It also admits ServiceMonitor scrapes on a restricted gateway.
If no metrics peers are supplied, enabling both the node-agent ServiceMonitor
and the node-agent Service admits Prometheus Operator pods by label on the
node-agent HTTPS port.
NetworkPolicy cannot distinguish metrics paths from other HTTPS routes.
If both `metricsIngressFrom` and `controllerIngressFrom` are empty, enabling
ServiceMonitor admits pods labeled `app.kubernetes.io/name: prometheus` **and**
`app.kubernetes.io/managed-by: prometheus-operator` from any namespace. The
ServiceMonitor namespace is not necessarily the scraper namespace. Pod labels
are not credentials: pin both namespace and pod selectors in production.
An explicit `controllerIngressFrom` replaces this automatic allowance; include
the scraper there or set `metricsIngressFrom` separately.

`extraEgressRules` adds Kubernetes `to` peers and numeric `ports` for
controllers and agents only. Include both in every rule. Use `ipBlock` for
external destinations or namespace/pod selectors for in-cluster services.
These rules are independent of `allowExternalHTTPS`, which allows TCP `443`
to any destination by default. Set it to `false` to allow only explicit
external destinations. Configure the actual S3, OTLP or webhook destination
ports seen by the CNI; the chart does not infer them from URLs.

## Architecture & Security Notes

### Live credentials without symlink exceptions

`cellglen secret-sync --once` initializes
the volume, then a regular sidecar watches the kubelet `..data` revision every
10 seconds. Only the sync containers mount the raw projection. They publish
owned, single-link `0600` regular files by atomic rename in private directories
on tmpfs; the server mounts it read-only at `/run/cellglen-runtime`. No Secret
`subPath`, Kubernetes API access or service-account token is required. Per-host
`nodeAgent.tls.hostTlsDir` is mounted directly and must already meet the strict
owner, mode and no-symlink requirements.

Update the existing Secret in place. Allow for kubelet propagation plus the
sync interval and the service's one-minute reload. For API rotation set the
old digest as `previousApiKeySha256` and the new digest as `apiKeySha256` in
the same Secret, then delete or empty the previous entry after clients migrate. The
rendered controller ConfigMap contains an unusable zero digest until staging.
Static `controller.apiKeySha256` instead opts out of Secret-backed hashes.
Certificates and keys should be updated as a pair. Invalid reloads retain the
last valid serving identity. CA roots, vault keys, DSNs, S3 credentials and
topology are not hot-reloaded: plan their migration and roll pods explicitly.

### KVM sizing, storage and scheduling

- Set `nodeAgent.priorityClassName` to an existing PriorityClass appropriate
  for your execution nodes. Use `system-node-critical` only where cluster
  policy permits it and you intend its scheduling and preemption priority.
  Priority is separate from QoS. For `Guaranteed` QoS, set equal CPU requests
  and limits and equal memory requests and limits for **every** container,
  including init, secret-sync, and the optional helper sidecar. Size them for
  actual peak usage and leave host headroom. An omitted memory limit (including
  `nodeAgent.resources.limits.memory: null`) does not yield `Guaranteed` QoS.
- The worker reserves **4 GiB** after clamping to host and cgroup limits.
  At `16Gi` the theoretical pool ceiling is `12Gi`; automatic sizing (`0`)
  uses actual free memory and persists the initial pool. Leave space for other
  usage. A positive pool cannot bypass the reserve. Set
  `nodeAgent.resources.limits.memory: null` on dedicated hosts to omit the limit;
  check namespace defaults, ancestor limits and actual headroom. Drain before
  resizing a persisted pool. `nodeAgent.worker.memBackend` selects `auto`, `file`,
  `uffd` or `hybrid`. On capable hosts, hybrid uses UFFD for raw snapshot
  restores and forks, remote range restores, and eligible diff overlays.
  Template creates and local compact full restores use `file`. Hybrid falls
  back to `file` when UFFD is unavailable or denied.
  `uffdHotset: false` disables startup hotsets (enabled by default); it also
  works in `controller.workerProfile`.
  The execution worker's `helperSocket` follows `nodeAgent.vmmHelper.socketPath`.
- Use `controller.config.placementProfile: capacity-v1` for `placementP2C`.
  `nodeAgent.nodeResources.diskIO` requires delegated `runtimeCPU.enabled` and
  at least one positive `readBPS`, `writeBPS`, `readIOPS` or `writeIOPS`.
  `runtimeCPU.scaleByVcpu` scales ceilings for new runs. With only
  `nodeAgent.config.psi.enabled`, the agent mounts host cgroups read-only.
- Object volumes require `controller.config.volumes: {enabled: true, backend: object}`,
  `nodeAgent.config.volumes: {backend: object}`, and matching checkpoint stores.
  The node-agent uses `catalogMode: controller` by default for object volumes
  and brokers leases through the controller's mTLS API. A remote node cannot
  combine object volumes with `catalogMode: local-sqlite`; that catalog remains
  available for node-local volumes (`backend: local`). Set `maxTotalBytes`
  only for node-local volumes. The chart does not mount a PostgreSQL DSN or
  grant PostgreSQL egress to node-agent Pods. Remove obsolete
  `nodeAgent.postgres` settings. A fresh node with no local recovery state can
  start before the controller is listening. Register its identity before using
  volumes. On restarts, bring controllers up before restarting nodes that need
  to recover volume leases.
  Set `nodeAgent.worker.sharedFS.enabled` and explicitly grant prepared export
  directories with `exports[].hostPath`; mounts default to read-only.
- To schedule checkpoint GC, enable `controller.checkpointStore` and set
  `controller.config.checkpointGC: {enabled: true}`. Optional `interval`,
  `gracePeriod`, and `leaseDuration` accept Go durations (e.g. `24h`) or
  nanoseconds. Defaults are `1h`, `24h`, and `5m`; the interval must be at least
  `5m`, the grace period greater than `1h`, and the lease at least `15s` and at
  most one fifth of the grace period. `concurrency` defaults to 16 (range 1–64). HA controllers
  coordinate using a PostgreSQL lease; the bucket lease also coordinates with
  manual CLI runs.
- The controller's template store is **`controller.templateBuild.store`**;
  configure `nodeAgent.templateStore` for the same local directory or S3 prefix.
  Set `existingCredentialsSecret` on each S3 store. Use shared storage across
  hosts. Firecracker builds require `nodeAgent.vmmHelper.mode: host-systemd`
  on prepared KVM builder nodes, the controller UID matching `nodeUID`,
  dedicated builder slots and an image with the configured build tooling.
  Do not overlap live slots.
- To delegate builds to external builders, set `controller.templateBuild.backend`
  to `remote` and configure `remote.endpoints` with HTTPS origins and `remote.tls`
  with the CA, client certificate and key file paths and distinct controller and
  builder certificate common names. The controller can use its projected role TLS
  files (see `values.yaml`) when the builders trust that identity and the CA
  also signs their server certificates. Use a store shared by the builders,
  controller and nodes. With PostgreSQL, a remote-build controller can run
  without a PVC; set `controller.templateBuild.workDir: ""` to omit its
  workspace volume. If using NetworkPolicy, allow controller egress to the
  builders (the chart's `networkPolicy.allowExternalHTTPS` allows TCP port 443).
- Configure registry trust, credentials, network allowances and extraction
  limits at **`controller.templateBuild.oci`**. For a local Firecracker
  builder, **`controller.templateBuild.firecracker.oci`** is an alternative;
  do not set both. With a remote backend the chart settings apply only to
  the controller's resolver. Configure each remote builder separately.
  `caFile` and `credentialsFile` accept a canonical absolute path available
  in the controller pod or a reference such as
  `{existingSecret: registry-material, key: credentials.json}`. The Secret
  must exist in the release namespace. The chart stages each referenced key
  privately in the controller only; credentials must be a CellGlen registry
  credentials JSON file, not a Kubernetes image-pull Secret. OCI clients
  reload a changed `credentialsFile` on the next authentication lookup and
  keep the last valid credentials if a refresh fails. Restart the controller
  or affected remote builder after changing the registry CA or file paths.
  Set `firecracker.containerRuntime: oci` for daemonless image builds. Only
  this runtime permits clearing `firecracker.source` (set `source: ""` to
  override the legacy default).

### Probes & Metrics

| Component | Port | Liveness Probe | Readiness Probe | Notes |
| --- | --- | --- | --- | --- |
| Controller | `8443` (HTTPS) | `HTTPS GET /healthz` (`204`) | `HTTPS GET /readyz` (`200`/`503`) | `/readyz` can stay `200` (`admitting: false`) when all nodes are draining, but returns `503` during controller shutdown. Keep `/internal/*` private. |
| Data Gateway | `8444` (HTTPS) | `HTTPS GET /healthz` (`204`) | `HTTPS GET /readyz` (`200`/`503`) | Requires a nonempty routing directory. |
| Node Agent | `9443` (mTLS) | `TCP :9443` | `TCP :9443` | Listener enforces TLS 1.3 `RequireAndVerifyClientCert`; health and admission status flow over mTLS heartbeats to controller `/readyz`. |

During controller and gateway Pod termination, the `preStop` hook runs
`cellglen drain-wait` to allow endpoint changes to propagate before SIGTERM.
After SIGTERM, `/readyz` returns `503` immediately and `/healthz` stays live
while the process keeps serving for `shutdownDrainDelaySeconds`. Then graceful
HTTP shutdown starts. Both delays accept `0` (off) through `30` seconds. Their
sum must be less than `terminationGracePeriodSeconds`; leave enough time
afterwards for requests to finish.

The controller serves `/v1/diagnostics/red/metrics`, `/v1/diagnostics/failover/metrics`
(only with failover), and `/v1/diagnostics/nodes/{nodeID}/metrics`. With the
registry enabled, the `ServiceMonitor` defaults to `/v1/diagnostics/nodes/metrics`.
The aggregate labels series by the stable `node_id`, excludes fenced nodes,
and emits `sandbox_node_diagnostic_scrape_success` for collection failures
without inventing capacity samples. Set `monitoring.serviceMonitor.nodeIds`
to use explicit per-node endpoints instead. The Operator
`ServiceMonitor` uses `authorization.credentials` (Bearer), not custom headers.
Set `monitoring.serviceMonitor.controllerTokenSecret` to a Secret selector
(`{name, key}`) holding a **raw**, high-entropy read-only scrape token. The chart
makes the same token available to the controller; when the ServiceMonitor is
in a different namespace, provide the Secret in both namespaces.
Without this setting, the ServiceMonitor still uses `apiKeySecret` and its raw
management key. For independently managed scrapers, the controller also accepts
either `controller.config.metricsApiKeySha256` (a 64-hex digest) or
`controller.config.metricsTokenFile` (an absolute path to a private `0600` file).
The read-only token works only on these metrics GETs; the management API key
continues to work there. Scrape annotations alone do not supply auth.

When monitoring and the gateway are enabled, `/metrics` on gateway HTTPS
exports routing-node count, dispatched requests, HTTP counts and latency,
active WebSockets and tunnels, TLS-SNI handshakes and forwarding errors.
Use **a different, high-entropy bearer token** in `gatewayTokenSecret`;
never give the gateway the controller key. The gateway reloads its token
every minute or on SIGHUP. A failed token
reload denies scrapes until a valid replacement is loaded. Put scrape Secrets
in the ServiceMonitor namespace and the gateway Secret also in the workload
namespace. Set `tlsConfig` and `gatewayTlsConfig`
with the appropriate CA and certificate `serverName` (targets are Pod IPs).
Use `networkPolicy.metricsIngressFrom` to restrict scrape sources as described
above. Do not route scrapes through public guest Ingress.

Set `monitoring.serviceMonitor.nodeAgent.enabled: true` to scrape node-agents
directly over HTTPS mTLS at `/metrics`. This requires the node-agent workload
and its headless Service and is independent of the controller/gateway monitors.
With cert-manager and a monitor in the release namespace, the chart defaults to
the metrics-only client certificate and CA, never a management key. Set only
the fields you need to override, such as `serverName`. Otherwise, supply complete
`cert` and `keySecret` selectors in `monitoring.serviceMonitor.nodeAgent.tlsConfig`
for objects in the monitor namespace, plus any CA and server name overrides
needed to verify the node certificate. Set `nodeAgent.config.metricsIdentity`
to the client certificate's Common Name.
Nodes using host-managed certificates must trust the metrics client CA; their
server certificates must match the scrape `serverName` and CA.

### OTLP, sandbox metrics, and extra config

`controller.config` and `nodeAgent.config` expose `otlp` and `sandboxMetrics`.
For OTLP authentication, put the JSON object of headers in a Secret and select
it with `controller.otlpHeaders` or `nodeAgent.otlpHeaders`; do not inline
credentials in values or ConfigMaps. `nodeAgent.config.metricsIdentity` is the
client certificate CN for direct node scrapes, distinct from the controller's
ServiceMonitor API key. `controller.config.metricsIdentity` is a role object
that can publish the same metrics identity through the signed topology.

For HTTP `eventSink` exports, `headersFile` and `caFile` on either role refer
to mounted files, not inline credentials. Both options require `httpEndpoint`
and cannot be used with `jsonlPath`. A custom CA requires HTTPS, as do headers
for non-loopback endpoints.

`controller.extraConfig`, `gateway.extraConfig`, and `nodeAgent.extraConfig`
deep-merge non-secret runtime JSON over the chart defaults. Use the exact
runtime JSON spellings; the daemon still rejects unknown fields. This only
changes config JSON and does not create mounts, listeners, or credentials.
`extraConfig` cannot enable PostgreSQL volume access on a node or override
an explicit `gateway.nodeRegistry.mode: controller` with a different mode.

### Optional cert-manager TLS

Install cert-manager before enabling `certManager.enabled`. The release can
bootstrap its own CA or use a CA Secret supplied as `certManager.existingCASecret`.
No workload gets the CA private key. The controller, gateway role, gateway
HTTPS server, node-agent, and metrics client get distinct keys with role-specific
usages. The generated gateway HTTPS certificate is for clients that trust the
private CA; set `certManager.manageGatewayPublicTLS: false` to keep using
`gateway.publicTls.existingSecret` for externally trusted HTTPS. Use the
`certManager.*SANs` values for additional DNS names and IP addresses.

A chart-issued node cert pins its DaemonSet to `certManager.nodeName` (defaults
to `nodeAgent.nodeId`). For multiple KVM hosts, give each host a distinct key
and matching CN through `nodeAgent.tls.hostTlsDir` and
`useKubeNodeNameAsId`, using a CA trusted by the controller and gateway.
Configure existing CA trust and certificate rotation deliberately before enabling
this option on running clusters. For generated serving certificates the
`ServiceMonitor` defaults `serverName` to the service DNS name. Distribute
the public CA separately in the monitor namespace and point `tlsConfig.ca`
and `gatewayTlsConfig.ca` at the CA-only ConfigMap; do not give the monitoring
stack access to any serving or CA private-key Secret.
The metrics client certificate is for direct mTLS node scrapes, not the
Bearer-authenticated controller or gateway ServiceMonitor.

### Per-VM host protection

Only set options supported by the binaries you deploy. Set these helper
fields in the root-owned host `vmm-helper.json` for `host-systemd`, or under
`nodeAgent.vmmHelper` for the privileged sidecar:

- `vmmOOMScoreAdj` adjusts the jailed Firecracker process's Linux OOM victim
  preference, not the Pod's QoS or a guest memory ceiling. The default is
  `500`; `0` is an explicit neutral setting. The allowed range is `0..1000`.
- `networkRateLimit.rx` (host to guest) and `.tx` (guest to host) pace
  Firecracker's network device. `bytesPerSec` counts bytes; `opsPerSec` counts
  packets. Each configured direction needs at least one positive rate.
- `networkConnLimit.newConnsPerSecond` (`1..10000`) limits **unmarked
  original-direction packets in conntrack state NEW** (not unique connections,
  TCP handshakes, or subsequent packets of already-authorized generation-marked
  unreplied UDP flows; use `networkRateLimit.{rx,tx}.opsPerSec` for
  device-level packet rate limiting). It protects against short-lived
  connection storms and UDP floods.
  `newConnsBurst` (`1..20000` if nonzero) requires that rate; when omitted or
  zero it defaults to `min(20000, max(32, 2 * newConnsPerSecond))`.
  `maxConcurrentConns` (`16..65535`) separately limits active connections,
  excluding `TIME_WAIT` and `CLOSE`. Either ceiling can be omitted or zero
  to disable it, but the stanza needs at least one active ceiling.
  Guest DNS, storage proxy and credential broker flows share the NEW-packet
  budget. Denied packets count as generic sandbox network denials; they are
  dropped before conntrack confirmation and forwarding into the host network
  namespace, not before transient allocation. Full network filter updates
  reset the limiters' kernel state; publication-only updates preserve it.
- `driveRateLimit` applies the same bucket settings independently to each
  virtio-block device: root, all provisioned volume slots (including empty
  slots), and read-only drives. `bytesPerSec` charges transferred bytes and
  `opsPerSec` counts block operations separately. These are guest device
  limits, not aggregate physical-disk limits; use `nodeAgent.nodeResources.diskIO`
  for host cgroup I/O limits. Rate limiting does not change Firecracker's
  default `cache_type: Unsafe` or guarantee write durability.

For network and drive buckets, `bytesPerSec` is `1 MiB/s..100 GiB/s` and
`opsPerSec` is `10..10000000` when enabled. Set a rate to `0` or omit it to
disable that bucket. Optional `burstBytes` (`0..1 GiB`) and `opsBurst`
(`0..1000000`) add a one-time allowance and require the corresponding rate
when positive. Express all limits as integers. At `10 MiB/s` or `100 ops/s`
and above, Firecracker refills every `100 ms` with bucket size `floor(rate / 10)`,
so rates that are not multiples of ten round down. Lower rates use a `1 s`
refill. Buckets start full (base size plus any one-time burst); measure
sustained throughput over at least `10 s`, not from the initial burst.
Omit unused policy stanzas rather than setting them to `null` or `{}`.

`nodeAgent.config.unexpectedExitSweepSeconds` sets the unexpected-VM-exit
reconciliation interval (`5` seconds by default; `1..300` seconds, or `-1`
to disable). `nodeAgent.nodeResources.runtimeCPU.startupWeight` sets a
startup-only CPU scheduling weight without raising the CPU quota, and requires
`runtimeCPU.enabled` to take effect. Set it to `0` (no boost, the default) or
a value from `runtimeCPU.weight` through `10000`. The steady-state weight
applies after startup.

### Clean Node Drain & Upgrades

- Preserve `nodeAgent.config.stateDir`, `nodeAgent.nodeResources.stateDir`, and `nodeAgent.worker.home` on persistent host storage (`nodeAgent.hostPaths.nodeDataDir`) across pod restarts so the node's persisted incarnation and resource ledger remain intact.
- Before restarting or upgrading a KVM execution node, drain it through the controller (`cellglen node drain <node-id>`) and wait until active sandboxes complete or migrate. `nodeAgent.terminationGracePeriodSeconds` defaults to `120` seconds to allow active streams and graceful shutdown to finish before `SIGKILL`; for strict manual drain gating, set `nodeAgent.updateStrategy.type: OnDelete`.
- Upgrade in two phases: deploy compatible `cellglen`, `vmm-helper`, and
  `vmm-jailer` binaries first, leaving new values unset. Verify that existing
  slots and the resource ledger reopen, then enable the settings supported by
  those binaries. The chart does not write the new fields by default.
- Helper policy reloads are prospective: new boots and restores use the new
  policy, full network updates can apply a new connection limit, and live
  volume switches can apply the drive limit to the switched device. Do not
  count on a reload to retune all running VMs; drain and replace them if every
  VM must use the new limits. Restoring with an explicit network or drive
  limiter replaces the corresponding snapshot settings (even omitted buckets
  or directions within that limiter are cleared). Removing the entire limiter
  stanza does **not** clear the captured limiter on restore. Cold boot to
  start without those limits and replace affected snapshots if necessary.
- Before downgrading to `v0.9.0`, drain slots installed with connection limits
  and runs with nonzero startup-weight receipts. Remove the new values from
  the release and revert any changed host helper policy, `host-boot.json`, and
  systemd unit files to versions supported by the old binaries. Configuration
  rollback alone does not make incompatible receipts or slots readable, and
  restoring a snapshot captured with limits can still retain them until cold
  boot.

## Key Values Reference

| Parameter | Description | Default |
| --- | --- | --- |
| `cluster.id` | Stable cluster identifier shared by all roles | `"cellglen"` |
| `cluster.sandboxDomain` | Optional DNS suffix for `<port>-<sandboxID>.<sandboxDomain>` | `""` |
| `cluster.publicAppPorts` | Opt-in guest HTTP ports accessible without `X-Access-Token` | `[]` |
| `cluster.defaultTemplateId` | Default template ID across controller and nodes | `"base"` |
| `image.repository` / `image.tag` | CellGlen image repository and tag override (defaults to `Chart.appVersion`) | `ghcr.io/cwj2001/cellglen` / `""` |
| `controller.replicas` | Controller Deployment replica count | `2` |
| `controller.postgres.existingSecret` | Pre-created Secret holding PostgreSQL DSN | `"cellglen-postgres-dsn"` |
| `controller.postgres.tlsPolicy` | PostgreSQL TLS policy (`strict`, `verify-ca`, `insecure`) | `"strict"` |
| `controller.postgres.maxOpenConns` | Controller pool size (`4`–`256`); requires PostgreSQL. Does not change the gateway pool. | `16` |
| `controller.postgres.maxIdleConns` | Idle connections per controller (`1`–`maxOpenConns`). Leave pool limits unset until all controllers support them. | `4` |
| `controller.tls.existingSecret` | Pre-created Secret holding controller role TLS cert, key, and CA | `"cellglen-controller-tls"` |
| `controller.secretsKey.existingSecret` | Pre-created Secret holding shared AES-256-GCM vault key | `"cellglen-vault-key"` |
| `controller.spawnCapabilityKey.existingSecret` | Optional controller-only Secret for spawn signing and verification | `""` |
| `controller.config.egress` | Additional egress ceiling for spawned sandboxes | `null` (deny) |
| `controller.apiKey.existingSecret` | Current and previous management key digests | `cellglen-api-keys` |
| `controller.persistence.enabled` | Private PVC per controller; required for template builds except `remote` with PostgreSQL | `false` |
| `controller.nodes` | Pinned remote KVM execution node directory | 1 example node |
| `controller.templateBuild.enabled` | Enable online OCI/Dockerfile template builder (`POST /v3/templates`) | `false` |
| `controller.config.checkpointGC` | Optional scheduled checkpoint GC | `null` |
| `controller.preStopSleepSeconds` / `gateway.preStopSleepSeconds` | Delay before SIGTERM | `5` |
| `controller.shutdownDrainDelaySeconds` / `gateway.shutdownDrainDelaySeconds` | Keep serving after readiness fails on SIGTERM | `3` |
| `controller.terminationGracePeriodSeconds` / `gateway.terminationGracePeriodSeconds` | Total Pod termination budget, including both delays | `45` / `60` |
| `gateway.enabled` | Deploy standalone `data-gateway` | `false` |
| `gateway.ingress.enabled` | Create gateway + wildcard `*.sandboxDomain` Ingress with WebSocket annotations | `false` |
| `gateway.publicTls.existingSecret` | Public TLS Secret presented to SDK clients | `"cellglen-gateway-public-tls"` |
| `gateway.roleTls.existingSecret` | Upstream mTLS role Secret for dialing node-agents | `"cellglen-gateway-role-tls"` |
| `nodeAgent.enabled` | Deploy KVM execution `node-agent` DaemonSet | `true` |
| `nodeAgent.nodeSelector` | Node selector targeting KVM hosts | `{"cellglen.io/kvm": "true"}` |
| `nodeAgent.priorityClassName` | Existing Kubernetes PriorityClass for the DaemonSet Pods | `""` |
| `nodeAgent.vmmHelper.mode` | `host-systemd` (recommended unprivileged) or `sidecar` (privileged) | `"host-systemd"` |
| `nodeAgent.vmmHelper.socketPath` | `vmm-helper daemon` Unix socket path | `"/run/cellglen/vmm-helper.sock"` |
| `nodeAgent.vmmHelper.hostSocketType` | `hostPath` type in `host-systemd` mode; `Directory` follows socket replacement on helper restart | `"Directory"` |
| `nodeAgent.vmmHelper.nftBackend` | Helper sidecar nftables backend (`netlink` or `cli`); set on the host helper in `host-systemd` mode | `"netlink"` |
| `nodeAgent.vmmHelper.vmmOOMScoreAdj` | Jailed Firecracker OOM score adjustment (sidecar policy) | unset (`500` on supported binaries) |
| `nodeAgent.vmmHelper.networkRateLimit` | Per-direction Firecracker bandwidth and packet pacing (sidecar policy) | unset |
| `nodeAgent.vmmHelper.networkConnLimit` | Per-VM NEW-packet and active-connection limits (sidecar policy) | unset |
| `nodeAgent.vmmHelper.driveRateLimit` | Per-device Firecracker bandwidth and operation limits (sidecar policy) | unset |
| `nodeAgent.config.unexpectedExitSweepSeconds` | Unexpected exit sweep interval; `-1` disables | unset (`5` seconds on supported binaries) |
| `nodeAgent.nodeResources.runtimeCPU.startupWeight` | Temporary CPU scheduling weight while a VM starts | unset (no boost) |
| `nodeAgent.worker.memBackend` | Snapshot restore backend (`file`, `uffd`, `hybrid`, or `auto`) | `"auto"` |
| `nodeAgent.terminationGracePeriodSeconds` | Graceful drain window before SIGKILL | `120` |
| `nodeAgent.templateStore.enabled` | Enable shared template bundle store and local cache dir | `false` |
| `nodeAgent.config.templateCacheMaxBytes` | Template cache byte limit; zero uses the disk quota cache budget if enabled | unset |
| `nodeAgent.checkpointStore.enabled` | Enable host-side S3 checkpoint store | `false` |
| `monitoring.serviceMonitor.enabled` | Create controller and gateway Prometheus Operator `ServiceMonitor` resources | `false` |
| `monitoring.serviceMonitor.nodeAgent.enabled` | Scrape the node-agent headless Service using mTLS | `false` |
| `monitoring.scrapeAnnotations.enabled` | Add `prometheus.io/*` annotations to controller Service | `false` |
| `networkPolicy.enabled` | Create per-role `NetworkPolicy` manifests | `false` |
| `networkPolicy.nodeCIDRs` | KVM management networks, required when policies are enabled | `[]` |
| `networkPolicy.metricsIngressFrom` | Scraper peers for HTTPS, not the tunnel listener | `[]` |
| `networkPolicy.extraEgressRules` | Additional destination and port rules for controllers and agents | `[]` |

## Local Validation

Run from the repository root with Helm 3, Go, PyYAML and jsonschema installed:

```sh
helm lint deploy/helm/cellglen
helm template cellglen deploy/helm/cellglen --set monitoring.serviceMonitor.enabled=true \
  --set certManager.enabled=true --set gateway.nodeRegistry.mode=controller >/dev/null
go test ./internal/deploymentcheck -run Helm
python3 validation/test_helm_chart.py
```

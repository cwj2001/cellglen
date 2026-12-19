# CellGlen Helm Chart

Official Helm v3 chart for deploying **CellGlen** on Kubernetes:

- **Controller** (`cellglen serve controller`): HA `Deployment` (default `2` replicas), `PodDisruptionBudget`, `Service`, optional `Ingress`, strict `controller.json` `ConfigMap`, `/healthz` + `/readyz` HTTPS probes.
- **Standalone Data Gateway** (`cellglen serve gateway`, optional): `Deployment`, `PodDisruptionBudget`, `Service`, wildcard `*.sandboxDomain` `Ingress` with WebSocket/streaming annotations, separate public TLS and upstream role mTLS mounts.
- **Execution Node Agent** (`cellglen serve node-agent`): `DaemonSet` targeting KVM execution nodes (`cellglen.io/kvm: "true"`), mounting `/dev/kvm`, `/var/lib/cellglen-vmm`, host `vmm-helper` socket (`/run/cellglen/vmm-helper.sock`), and persistent node state.
- **Optional Observability & Isolation**: Prometheus Operator `ServiceMonitor`, `prometheus.io/*` scrape annotations, and strict per-role `NetworkPolicy` manifests.

## Prerequisites

1. **Kubernetes 1.26+** and **Helm 3.12+**.
2. **PostgreSQL 16+** reachable from controller pods (`sslmode=verify-full` required under the default `strict` TLS policy).
3. **KVM execution node pool**:
   - Label KVM worker nodes:
     ```sh
     kubectl label node <kvm-node> cellglen.io/kvm=true
     ```
   - Install pinned Firecracker, guest kernel, and `vmm-helper` binaries under `/opt/cellglen`, prepare the `/var/lib/cellglen-vmm` `nosuid,noexec` bind mount, configure root-owned `/etc/cellglen/vmm-helper.json` (with `nodeUID` matching `nodeAgent.podSecurityContext.runAsUser`, default `10001`), and install pristine templates under `/var/lib/cellglen/templates/`.
   - **Recommended (`vmmHelper.mode: "host-systemd"`)**: Run `cellglen-vmm-helper.service` (`vmm-helper daemon --socket /run/cellglen/vmm-helper.sock`) via host systemd (`sudo cellglen host setup ... --install-systemd`). This keeps every Kubernetes pod unprivileged (`runAsNonRoot: true`, `capabilities.drop: ["ALL"]`).
4. **Pre-created Kubernetes Secrets** (never embed raw keys or DSNs in `values.yaml`):
   ```sh
   kubectl create namespace cellglen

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
   When enabling `gateway.enabled: true`, also create `cellglen-gateway-public-tls` (`tls.crt`, `tls.key`) and `cellglen-gateway-role-tls` (`tls.crt`, `tls.key`, `ca.crt`).

## Installation & Upgrade

### 1. Standard HA installation (recommended host-systemd `vmm-helper`)

```sh
API_KEY_SHA256="$(printf '%s' "$CELLGLEN_API_KEY" | sha256sum | awk '{print $1}')"

helm upgrade --install cellglen deploy/helm/cellglen \
  --namespace cellglen \
  --set cluster.id=prod-cluster \
  --set controller.apiKeySha256="$API_KEY_SHA256" \
  -f my-cluster-values.yaml
```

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

### 3. Optional privileged `vmm-helper` sidecar mode (use with caution)

If host systemd is unavailable on your KVM node OS (for example, immutable Kubernetes-only node images), you can opt into the privileged sidecar container:

```sh
helm upgrade --install cellglen deploy/helm/cellglen \
  --namespace cellglen \
  -f my-cluster-values.yaml \
  --set nodeAgent.vmmHelper.mode=sidecar \
  --set nodeAgent.vmmHelper.nftBackend=netlink
```

> **Security Warning**: `nodeAgent.vmmHelper.mode=sidecar` runs a privileged `root` container with `hostPID: true` and `hostNetwork: true` inside the node-agent DaemonSet. Prefer `host-systemd` whenever the host OS supports systemd.

### 4. Monitoring & NetworkPolicy

```sh
helm upgrade --install cellglen deploy/helm/cellglen \
  --namespace cellglen \
  -f my-cluster-values.yaml \
  --set monitoring.serviceMonitor.enabled=true \
  --set networkPolicy.enabled=true
```

## Architecture & Security Notes

### Strict `0600` non-symlink file staging

CellGlen enforces `O_NOFOLLOW`, single-link (`Nlink == 1`), `0600`, caller-UID ownership on configuration JSON files, PostgreSQL DSNs, private TLS keys, vault keys, and S3 credentials. Because Kubernetes `ConfigMap` and `Secret` mounts use root-owned symlinks (`..data/`), every pod runs an unprivileged `stage-runtime-files` `initContainer` (matching the workload's `runAsUser`) that copies inputs into a memory-backed `emptyDir` (`medium: Memory`, `0700` dir, `0600` regular files) before starting `cellglen`.

### Probes & Metrics

| Component | Port | Liveness Probe | Readiness Probe | Notes |
| --- | --- | --- | --- | --- |
| Controller | `8443` (HTTPS) | `HTTPS GET /healthz` (`204`) | `HTTPS GET /readyz` (`200`/`503`) | `/readyz` stays `200` (`admitting: false`) when all nodes are draining so live sandboxes stay manageable. Keep `/internal/*` private. |
| Data Gateway | `8444` (HTTPS) | `HTTPS GET /healthz` (`204`) | `HTTPS GET /healthz` (`204`) | Separate `publicTls` (client-facing) and `tls` (upstream mTLS to node-agents). |
| Node Agent | `9443` (mTLS) | `TCP :9443` | `TCP :9443` | Listener enforces TLS 1.3 `RequireAndVerifyClientCert`; health and admission status flow over mTLS heartbeats to controller `/readyz`. |

Prometheus metrics are served by the controller per execution node at `GET /v1/diagnostics/nodes/{nodeID}/metrics` over HTTPS with `X-API-KEY` authentication.

### Clean Node Drain & Upgrades

- Preserve `nodeAgent.config.stateDir`, `nodeAgent.nodeResources.stateDir`, and `nodeAgent.worker.home` on persistent host storage (`nodeAgent.hostPaths.nodeDataDir`) across pod restarts so the node's persisted incarnation and resource ledger remain intact.
- Before restarting or upgrading a KVM execution node, drain it through the controller (`cellglen node drain <node-id>`) and wait until active sandboxes complete or migrate. `nodeAgent.terminationGracePeriodSeconds` defaults to `120` seconds to allow active streams and graceful shutdown to finish before `SIGKILL`; for strict manual drain gating, set `nodeAgent.updateStrategy.type: OnDelete`.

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
| `controller.tls.existingSecret` | Pre-created Secret holding controller role TLS cert, key, and CA | `"cellglen-controller-tls"` |
| `controller.secretsKey.existingSecret` | Pre-created Secret holding shared AES-256-GCM vault key | `"cellglen-vault-key"` |
| `controller.apiKeySha256` | 64-hex SHA-256 digest of management `X-API-KEY` | placeholder |
| `controller.nodes` | Pinned remote KVM execution node directory | 1 example node |
| `controller.templateBuild.enabled` | Enable online OCI/Dockerfile template builder (`POST /v3/templates`) | `false` |
| `gateway.enabled` | Deploy standalone `data-gateway` | `false` |
| `gateway.ingress.enabled` | Create gateway + wildcard `*.sandboxDomain` Ingress with WebSocket annotations | `false` |
| `gateway.publicTls.existingSecret` | Public TLS Secret presented to SDK clients | `"cellglen-gateway-public-tls"` |
| `gateway.roleTls.existingSecret` | Upstream mTLS role Secret for dialing node-agents | `"cellglen-gateway-role-tls"` |
| `nodeAgent.enabled` | Deploy KVM execution `node-agent` DaemonSet | `true` |
| `nodeAgent.nodeSelector` | Node selector targeting KVM hosts | `{"cellglen.io/kvm": "true"}` |
| `nodeAgent.vmmHelper.mode` | `host-systemd` (recommended unprivileged) or `sidecar` (privileged) | `"host-systemd"` |
| `nodeAgent.vmmHelper.socketPath` | `vmm-helper daemon` Unix socket path | `"/run/cellglen/vmm-helper.sock"` |
| `nodeAgent.vmmHelper.hostSocketType` | `hostPath` type in `host-systemd` mode (`Socket` or `Directory`) | `"Socket"` |
| `nodeAgent.vmmHelper.nftBackend` | `CELLGLEN_VMM_HELPER_NFT_BACKEND` (`netlink` or `cli`) | `"netlink"` |
| `nodeAgent.fcMemBackend` | `CELLGLEN_FC_MEM_BACKEND` (`file`, `uffd`, or `auto`) | `"file"` |
| `nodeAgent.terminationGracePeriodSeconds` | Graceful drain window before SIGKILL | `120` |
| `nodeAgent.templateStore.enabled` | Enable shared template bundle store and local cache dir | `false` |
| `nodeAgent.checkpointStore.enabled` | Enable host-side S3 checkpoint store | `false` |
| `monitoring.serviceMonitor.enabled` | Create Prometheus Operator `ServiceMonitor` | `false` |
| `monitoring.scrapeAnnotations.enabled` | Add `prometheus.io/*` annotations to controller Service | `false` |
| `networkPolicy.enabled` | Create per-role `NetworkPolicy` manifests | `false` |

## Local Validation

Run the chart validation test suite from the repository root:

```sh
python3 -m unittest discover -s validation -p 'test_helm_chart.py' -v
```

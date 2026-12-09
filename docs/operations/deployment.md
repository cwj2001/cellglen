# Deployment

Bring up a CellGlen deployment—either a single-host appliance or a multi-machine production cluster—and verify **liveness**, **admission**, and **data-path execution** independently before opening traffic. Complete [Single-host install](../getting-started/installation.md) or [Multi-machine cluster](../getting-started/cluster.md) first.

## Topology choices

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/deployment-checks-light.svg#gh-light-mode-only" alt="Prepare identities and persistent stores, start nodes then controller then optional gateway, and check HTTPS liveness, current node admission, and the owned guest data path before opening admission." />
  <img src="../diagrams/deployment-checks-dark.svg#gh-dark-mode-only" alt="Prepare identities and persistent stores, start nodes then controller then optional gateway, and check HTTPS liveness, current node admission, and the owned guest data path before opening admission." />
</p>

*Startup is a sequence of independent checks, not a single `/healthz` ping. Keep external traffic closed until all three checks pass.*

| Topology | Bootstrap CLI | Services & Stores |
| --- | --- | --- |
| **Single-host local mode** | `sudo cellglen up --user "$USER" --preset python` (or `cellglen init`) | One `cellglen serve controller` process embedding the execution node and `dataDir/policy.sqlite` (zero PostgreSQL, zero MinIO). |
| **Multi-node cluster** | `cellglen cluster init` + `node-bundle` / `controller-bundle` + `join` + `publish` | Controller (`cellglen serve controller`, plus optional standby controller replicas with per-host certs) + PostgreSQL policy store + N `cellglen serve node-agent` KVM hosts communicating over TLS 1.3 role mTLS. |
| **Optional `data-gateway`** | `cellglen cluster gateway-bundle` + `join` | Stateless data relay (`cellglen serve gateway`) with separate public TLS and data-only mTLS role (auto-pins live node incarnations from PostgreSQL). |

## Network ports and firewall rules

| Path | Direction & Purpose |
| --- | --- |
| Clients → Controller (`:8443`) | Public HTTPS (`X-API-KEY` for management; controller-role mTLS for `/internal/*`). |
| Controller ↔ Nodes (`:9443`) | Private TLS 1.3 role mTLS (controller RPCs/`Info` sweeps and node heartbeats). Never expose `:9443` publicly. |
| Clients → Gateway (`:8444`, optional) | Public HTTPS (`publicTls`) for sandbox data plane (`X-Access-Token`). |
| Gateway → Nodes (`:9443`, optional) | Private TLS 1.3 data-only mTLS (`dataGatewayIdentities`). |
| Controller → PostgreSQL | Private DB endpoint (`sslmode=verify-full` for remote PostgreSQL; not required in single-host mode). |
| Worker host ports (`portMin..portMax`) | Private loopback mappings reserved on each KVM node (`envd` + declared `httpPorts`). Keep outside `net.ipv4.ip_local_port_range` (or reserve via `ip_local_reserved_ports`). |

## Pre-flight validation (offline)

Before starting any service, validate host prerequisites, permissions, and configuration offline using `cellglen doctor` and `cellglen config check`:

```sh
# Validate the deployment directory on each host (auto-detects local / controller / node-agent / data-gateway)
cellglen doctor --dir "$DEPLOY_DIR"

# Cross-check multi-node cluster consistency offline (on controller or workstation)
cellglen config check \
  --controller /srv/cellglen-controller/config/controller.json \
  --node /srv/cellglen-node/config/node-agent.json
```

Pay attention to any `host_forward_policy` warning from `cellglen doctor` on KVM hosts running Docker—see [host forwarding prerequisite](../guides/egress.md#host-forwarding-prerequisite).

## Start the services

Keep external admission closed during startup.

### Single-host local mode

If you ran `sudo cellglen up`, `host setup`, `doctor`, template build, and `service start --enable` are already complete. When bootstrapping step-by-step:

```sh
sudo cellglen host setup --dir "$HOME/cellglen-local" --install-systemd
cellglen doctor --dir "$HOME/cellglen-local"
sudo cellglen service start --enable
cellglen service status
```

### Multi-node cluster (staged order)

1. **Start each worker `node-agent` host** (creates/opens its execution journal and persists its `incarnation`):
   ```sh
   sudo cellglen host setup --dir /srv/cellglen-node --install-systemd
   cellglen doctor --dir /srv/cellglen-node
   sudo cellglen service start --enable
   cellglen service status
   ```
2. **Publish cluster config and start the controller** (`cellglen cluster publish` auto-reads the current PostgreSQL revision; `cellglen serve controller` joins the published config on all subsequent restarts):
   ```sh
   sudo cellglen host setup --dir /srv/cellglen-controller --install-systemd
   cellglen doctor --dir /srv/cellglen-controller

   cellglen cluster publish --dir /srv/cellglen-controller --dry-run
   cellglen cluster publish --dir /srv/cellglen-controller

   sudo cellglen service start --enable
   cellglen service status
   ```
3. **Inspect cluster status and registered nodes**:
   ```sh
   cellglen cluster status --dir /srv/cellglen-controller
   cellglen node list
   ```
   Verify each node's `id`, `incarnation`, `state`, `leaseUntil`, and `accepting: true`.
4. **Optional: bundle and start `data-gateway`**:
   Run `cellglen cluster gateway-bundle` on the controller (auto-fills live incarnations from PostgreSQL when readable locally), join on the gateway host, install the unit, validate, and start:
   ```sh
   cellglen cluster join --bundle /tmp/gateway-bundle.tar.gz --dir /srv/cellglen-gateway
   sudo cellglen host setup --dir /srv/cellglen-gateway --install-systemd
   cellglen doctor --dir /srv/cellglen-gateway
   sudo cellglen service start --enable
   cellglen service status
   ```

> [!IMPORTANT]
> **Preserve persistent authorities**: never delete a node's journal (`stateDir`) or physical resource ledger (`nodeResources.stateDir`) to force startup. A same-authority restart preserves the node's `incarnation` automatically.

## Verify before opening admission

Confirm all three layers independently before routing user traffic:

1. **Process & service liveness**:
   ```sh
   cellglen service status
   curl --fail --cacert "$CA_CERT" -o /dev/null -w '%{http_code}\n' https://127.0.0.1:8443/healthz
   # Expect: 204
   ```
2. **Node admission & template catalog**:
   ```sh
   cellglen node list          # multi-node: fresh lease, accepting: true
   cellglen template list      # all expected templates present
   ```
3. **Owned end-to-end data-path canary**:
   Create one finite sandbox, run a command (auto-resolving the cached handle), verify egress audit, and delete the exact ID (see [Your first sandbox](../getting-started/quickstart.md) or run the [7-stage security demo](https://github.com/cwj2001/cellglen/blob/main/examples/zero-trust-demo/README.md)):
   ```sh
   cellglen sandbox create --template base --storage-mode none -o json
   cellglen exec run "$SID" -- id -u
   cellglen egress audit "$SID"
   cellglen sandbox delete "$SID"
   ```
   For read-only S3 dataset deployments, also confirm `/dataset/.cellglen-readiness` succeeds on a binding-backed sandbox.

## Safe refusal and rollback boundaries

If `cellglen doctor`, `node list`, or your canary reports a trust, ownership, storage, or capacity error, **leave external admission closed** and investigate with `cellglen service logs` and `cellglen diagnostics`. Never disable TLS verification, edit SQLite rows, or delete state directories to bypass an error.

Continue with [Day-two operations](day-two.md) and [Troubleshooting](troubleshooting.md).

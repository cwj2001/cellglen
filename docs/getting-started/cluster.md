# Multi-machine cluster

Deploy a PostgreSQL-backed controller and one or more KVM workers, with optional standalone `data-gateway` and active-active controller replicas. Services communicate over role-specific mutual TLS.

## Prerequisites & example topology

| Role | Example address | Host requirements |
| --- | --- | --- |
| **Primary controller** | `10.0.1.10:8443` | CellGlen release installed (do **not** run `cellglen up`), reachable PostgreSQL 16+, private `0600` DSN file in a `0700` dir outside `/srv/cellglen-controller`. |
| **KVM workers** | `node-a` `10.0.1.21:9443`, `node-b` `10.0.1.22:9443` | KVM (`/dev/kvm` R/W for service user + jailed UIDs), `ip`, `nftables` (`destroy`), `sudo cellglen artifacts fetch`, **8 GiB** RAM recommended (leave 4 GiB outside the pool), **34 GiB** XFS/ext4 for disk quotas (omit `--enable-disk-quota` on btrfs). |
| **Data gateway (optional)** | `10.0.1.11:8444` | CellGlen release installed; no KVM or PostgreSQL access required. |
| **Replica controller (optional)** | `10.0.1.12:8443` | Same PostgreSQL DB + original vault key; private `0600` DSN file. |

Before starting, keep three operational rules straight:
- **Two accounts per host**: Use your normal **admin account (with `sudo`)** for one-time host steps (`install -d`, `artifacts fetch`, `host setup`, `service start`). Create a **dedicated non-root service account** per role (do **not** add it to `sudo`, `wheel`, or `docker`) with an empty `/srv/...` dir owned by it (non-symlink parents) to run `cluster` commands, `doctor`, template capture, and the daemon itself (`host setup` installs `cellglen-vmm-helper.service` plus exact-path `vmm-helper` sudo fallback on workers).
- **Target numeric UIDs**: Generated systemd units use numeric `User=`. Pass the target host's `id -u` (`--node-uid`, `--gateway-uid`, `--controller-uid`), **not** the primary's UID.
- **Complete `controlAddresses` inventory**: List every numeric IPv4/IPv6 address of all controllers, worker management endpoints, gateways, and load balancers *before* generating worker bundles ([helper policy](../reference/configuration.md#firecracker-vmm-jail-etccellglenvmm-helperjson)). Use a private network for node management.

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/cluster-bootstrap-flow-light.svg#gh-light-mode-only" alt="Multi-node cluster provisioning flow: 1. Primary Init with PostgreSQL, 2. Worker Bundles with controlAddresses, 3. KVM Workers join/setup/templates/start, 4. Publish and Start controller, plus optional Data Gateway and Controller Replicas" />
  <img src="../public/diagrams/cluster-bootstrap-flow-dark.svg#gh-dark-mode-only" alt="Multi-node cluster provisioning flow: 1. Primary Init with PostgreSQL, 2. Worker Bundles with controlAddresses, 3. KVM Workers join/setup/templates/start, 4. Publish and Start controller, plus optional Data Gateway and Controller Replicas" />
</p>

## 1. Initialize the primary controller (`cluster init`)

On the primary, create directories as the **administrator**:

```sh
: "${SERVICE_USER:?Set the controller service account}"
sudo install -d -m 0700 -o "$SERVICE_USER" -g "$(id -gn "$SERVICE_USER")" \
  /srv/cellglen-controller /srv/cellglen-secrets
```

Switch to the **controller service user**, provision the `0600` PostgreSQL URI at `/srv/cellglen-secrets/pg.dsn`, and initialize:

```sh
install -d -m 0700 "$HOME/cellglen-bundles"
cellglen cluster init \
  --dir /srv/cellglen-controller \
  --advertise 10.0.1.10:8443 \
  --postgres-dsn-file /srv/cellglen-secrets/pg.dsn \
  --pg-tls-policy strict \
  --cluster-id cellglen \
  --controller-uid "$(id -u)" \
  --template-id base \
  --set-default-profile
```

- **PG TLS policy**: `strict` (default) requires `sslmode=verify-full` remotely (`sslmode=disable` allowed only for numeric loopback or a service-account-owned Unix socket). `verify-ca` also accepts `sslmode=verify-ca`; `insecure` is temporary-test only.
- **Load-balancer SANs**: If placing controllers behind an L4 TLS-passthrough load balancer, pass repeatable `--tls-host <lb-host-or-ip>` here **and** on every `controller-bundle` call so both primary and replica certificates cover the LB hostname.
- **State & template**: Generates CAs, controller cert, `config/controller.json`, `data/secrets.key`, `tls/stream-signing.key`, an operator profile under `client/`, and `cluster-state.json`. Keep the keys and profile private. This example registers template `base` (unlike single-host `python`).
- **Control streams**: the advertised HTTPS origin is the initial `controlPlaneUrls` entry. For failover, add the reachable replica origins to the ordered list on every controller and include their addresses in worker network protections. Generate worker and gateway bundles from this configuration. They contain public verification keys, never the signing seed. `join` creates a `0700` last-known-good directory at `state/lkg`.

<a id="generate-worker-bundles"></a>

## 2. Generate worker bundles (`cluster node-bundle`)

On the primary (service user), generate one bundle per worker with the **same complete** `--control-address` list (numeric IPs only; supplying the flag replaces defaults):

```sh
cellglen cluster node-bundle \
  --cluster-dir /srv/cellglen-controller \
  --node-id node-a \
  --node-uid "${NODE_A_UID:?Set the service UID on node-a}" \
  --advertise 10.0.1.21:9443 \
  --control-address 10.0.1.10 \
  --control-address 10.0.1.21 \
  --control-address 10.0.1.22 \
  --control-address 10.0.1.11 \
  --control-address 10.0.1.12 \
  --enable-disk-quota \
  --out "$HOME/cellglen-bundles/node-a-bundle.tar.gz"
```

Repeat for `node-b` with its UID, `--advertise`, and output path. Bundles are `0600` archives containing a leaf private key and are **not signed** — transfer over an encrypted authenticated channel (e.g., `scp`) and delete temporary copies after joining. `node-bundle` updates local `controller.json`; `cluster publish` runs in Step 4.

<details>
<summary>Adding unplanned public control addresses later</summary>

Adding a new public control address changes each worker's egress ceiling digest (retained local snapshots can trigger `egress_ceiling_changed_requires_drain`):

1. Drain affected workers and confirm all sandboxes, retained local snapshots (after publishing needed checkpoints), and in-flight work are cleared.
2. Copy the currently **installed** `/etc/cellglen/vmm-helper.json` to a private `0600` file (not the initial deployment copy, which may predate egress/storage edits), merge the updated `controlAddresses`, and review the full policy.
3. Apply while slots are empty with `sudo cellglen host policy-apply --file "$POLICY_FILE"`, restart `node-agent` if the restriction persists, verify, and run `node ready` ([Configure the node ceiling](../guides/egress.md#configure-the-node-ceiling)).

</details>

<a id="join-and-start-workers"></a>

## 3. Join, prepare templates, and start each worker

On `node-a`, create `/srv/cellglen-node` as the **administrator**:

```sh
: "${SERVICE_USER:?Set the worker service account}"
sudo install -d -m 0700 -o "$SERVICE_USER" -g "$(id -gn "$SERVICE_USER")" /srv/cellglen-node
```

As the **worker service user**, transfer `node-a-bundle.tar.gz` into `$HOME/cellglen-bundles/` and join:

```sh
install -d -m 0700 "$HOME/cellglen-bundles"
# Transfer node-a-bundle.tar.gz into $HOME/cellglen-bundles/ first
cellglen cluster join \
  --bundle "$HOME/cellglen-bundles/node-a-bundle.tar.gz" \
  --dir /srv/cellglen-node
```

As the **administrator**, review [Host jail invariants](installation.md#host-jail-invariants) (pass `--skip-sudoers` if using IP-based sudoers rules) and install the host jail and systemd units (`cellglen-vmm-helper.service` + `cellglen-node-agent.service`):

```sh
sudo cellglen host setup --dir /srv/cellglen-node --install-systemd --dry-run &&
sudo cellglen host setup --dir /srv/cellglen-node --install-systemd
```

Install a prebuilt `base` template at `/srv/cellglen-node/templates/base` (see [Build a template](../guides/templates.md#build-a-template); add `--with-s3fs` only for S3 `/dataset` bindings), or capture an administrator-prepared ext4 image as the **worker service user**, and verify with `doctor` before starting:

```sh
cellglen doctor --dir /srv/cellglen-node
```

Only when capturing an administrator-prepared root filesystem (as the **worker service user**):

```sh
cellglen template build \
  --preset base --rootfs "${ROOTFS:?Set the absolute path to the prepared image}" \
  --out /srv/cellglen-node/templates/base \
  --vcpus 1 --memory 512 --disk-size-mib 1024
```

Only after `doctor` passes and templates are in place, start the unit as the **administrator** (`cellglen-node-agent.service` pulls in `cellglen-vmm-helper.service` via `Wants=`), then check both units as the **worker service user**:

```sh
sudo cellglen service start --name node-agent --enable
```

```sh
cellglen service status --name node-agent && cellglen service status --name vmm-helper
```

Repeat on each worker. Set any [extra catalog entries](../guides/templates.md#multiple-templates-on-one-node) before first start, keeping `templateId` (`base`) and geometry aligned with the controller. `node-bundle` enables `runtimeCPU` by default ([restore limits](../operations/backup-and-recovery.md#restore-node-metadata)).

## 4. Publish config and start the primary controller

On the primary, install the controller unit as the **administrator** (`host setup` skips KVM on controllers/gateways):

```sh
sudo cellglen host setup --dir /srv/cellglen-controller --install-systemd
```

Once workers are listening, validate and publish to PostgreSQL as the **controller service user**:

```sh
cellglen doctor --dir /srv/cellglen-controller &&
cellglen cluster publish --dir /srv/cellglen-controller --dry-run &&
cellglen cluster publish --dir /srv/cellglen-controller
```

After publication succeeds, start the service as the **administrator**:

```sh
sudo cellglen service start --name controller --enable
```

Verify status, cluster state, nodes, and templates as the **controller service user**:

```sh
cellglen service status --name controller &&
cellglen cluster status --dir /srv/cellglen-controller &&
cellglen node list &&
cellglen template list
```

`cluster publish` reads the current PostgreSQL revision unless you pass `--expected-revision`.

<details>
<summary>Adding another worker to a running cluster</summary>

1. If the new worker's address was not in existing workers' `controlAddresses`, update existing workers first (drain, retire retained snapshots, apply helper policy, restart/verify).
2. Generate the new worker bundle, join, prepare templates, and start `node-agent`.
3. Stop the primary controller, publish the new roster, restart the primary, and refresh any replica controllers and statically pinned gateways. Controller-backed gateways follow the signed directory.

</details>

## 5. Optional: standalone `data-gateway`

Routes commands and files directly at a separate `sandboxUrl` so existing handles survive controller outages while their lease stays valid. Confirm the gateway address is in every worker's `controlAddresses`, then bundle on the primary (after Step 4 publish):

```sh
# Primary (controller service user)
cellglen cluster gateway-bundle \
  --cluster-dir /srv/cellglen-controller \
  --gateway-uid "${GATEWAY_UID:?Set the service UID on the gateway}" \
  --advertise 10.0.1.11:8444 \
  --out "$HOME/cellglen-bundles/gateway-bundle.tar.gz"
```

On the gateway host, follow Step 3's host-join pattern (`install -d -m 0700` for `/srv/cellglen-gateway` as administrator → transfer bundle & `cluster join` as gateway service user → `sudo host setup --install-systemd` → `doctor` → `sudo service start --name data-gateway --enable` → `service status`):

```sh
# Gateway service user (after admin creates /srv/cellglen-gateway and transfers the bundle)
cellglen cluster join --bundle "$HOME/cellglen-bundles/gateway-bundle.tar.gz" --dir /srv/cellglen-gateway
# Administrator: sudo cellglen host setup --dir /srv/cellglen-gateway --install-systemd
cellglen doctor --dir /srv/cellglen-gateway
# Administrator: sudo cellglen service start --name data-gateway --enable
cellglen service status --name data-gateway
```

- New clusters use `directoryMode: "controller"`. The gateway fetches signed node addresses, incarnations and fences over mTLS, with no PostgreSQL credentials. It needs a valid directory with an active node to become ready.
- Clusters without a configured stream signer stay on static pins. Passing `--node-incarnation ID=INC` also selects static mode. In static mode the bundler looks up unspecified incarnations in PostgreSQL; regenerate after registration if any remain pending.
- Point SDK clients' `apiUrl` to the controller, `sandboxUrl` to the gateway, and trust the gateway's public CA ([configuration walkthrough](configuration.md)). For the CLI, update the profile's `dataOrigin` to the gateway origin and reacquire handles (`sandbox create` or `sandbox connect`) while a controller is reachable — handles cached under the old controller origin will not route through the gateway.

## 6. Optional: controller replicas (`controller-bundle`)

<a id="6-optional-active-active-ha-controller-replica-controller-bundle"></a>

> [!IMPORTANT]
> **Shared vault key**: Every controller sharing a vault needs the **same original encryption key**. `controller-bundle` packages the primary's `data/secrets.key` and does **not** read `CELLGLEN_SECRETS_KEY_FILE`. If using the env override, distribute the same original key privately (`0600`, service-account-owned) and set `CELLGLEN_SECRETS_KEY_FILE` on each unit ([Secret vault key](../reference/configuration.md#secret-vault-key)).

Replicas share the PostgreSQL database, vault key and [stream signer](../operations/day-two.md#rotate-the-stream-signing-key), but use their own leaf certificates. Protect replica bundles like private keys: they include the active signing seed. Confirm the replica address is in every worker's `controlAddresses`, include any L4 load-balancer `--tls-host` SANs matching Step 1, and bundle on the primary as the **controller service user**:

```sh
cellglen cluster controller-bundle \
  --cluster-dir /srv/cellglen-controller \
  --controller-uid "${REPLICA_UID:?Set the controller service UID on the replica}" \
  --advertise 10.0.1.12:8443 \
  --postgres-dsn-file /srv/cellglen-secrets/pg.dsn \
  --out "$HOME/cellglen-bundles/controller-replica.tar.gz"
```

On the replica host, create `/srv/cellglen-controller` and `/srv/cellglen-secrets` (`0700`, owned by the controller service account), write the `0600` PostgreSQL DSN to `/srv/cellglen-secrets/pg.dsn` (bundles carry the path only), then join, run `host setup`, check `doctor`, and start `controller`:

```sh
# Replica service user (after admin creates dirs and bundle + pg.dsn are in place)
cellglen cluster join --bundle "$HOME/cellglen-bundles/controller-replica.tar.gz" --dir /srv/cellglen-controller
# Administrator: sudo cellglen host setup --dir /srv/cellglen-controller --install-systemd
cellglen doctor --dir /srv/cellglen-controller
# Administrator: sudo cellglen service start --name controller --enable
cellglen service status --name controller
```

- **Load-balancer probe**: Probe `GET /readyz` (`200` when ready, including `admitting: false` when all workers are draining so existing sandboxes stay manageable; `503` otherwise). `GET /healthz` is liveness only, and controllers do not automate PostgreSQL or worker failover.

## Next steps

- [Your first sandbox](quickstart.md) — create and test a sandbox (use `--template base` for this walkthrough).
- [Deployment](../operations/deployment.md) — pre-flight verification before opening external admission.
- [Configuration walkthrough](configuration.md) — trace public origins, mTLS roles, and persistent directories.
- [Day-two operations](../operations/day-two.md#add-or-remove-execution-nodes) — draining, adding/removing workers, and key/certificate rotation.

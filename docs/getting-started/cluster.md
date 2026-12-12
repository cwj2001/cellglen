# Multi-machine cluster (10 minutes)

Deploy a multi-machine CellGlen cluster — **1+ Controller (`cellglen serve controller`) + N KVM workers (`cellglen serve node-agent`) + optional standalone Data Gateway (`cellglen serve gateway`)** — using the exact same 3 binaries and purely through `cellglen cluster`, with automatic TLS 1.3 role mTLS and zero hand-crafted `openssl` commands.

Cluster CA private keys stay strictly `0600` on the primary controller host and **never** enter transfer bundles.

## Prerequisites

- Install the CellGlen binaries (`scripts/install.sh`) on every controller, worker, and gateway host per [Single-host install](installation.md).
- Run `sudo cellglen artifacts fetch` on every KVM worker host (`x86_64` `/dev/kvm`, `nftables`, `ext4` or XFS `reflink=1` / `btrfs`).
- Provision a reachable **PostgreSQL 15+** database and write its connection URI into a private `0600` DSN file inside a separate `0700` directory outside `--dir`.

## 1. Initialize the controller host (`cluster init`)

Choose the PostgreSQL TLS policy that matches your network via `--pg-tls-policy`:
- **`strict`** (default): remote PostgreSQL requires `sslmode=verify-full` (`sslmode=disable` is accepted on loopback or Unix sockets).
- **`verify-ca`**: accepts `sslmode=verify-ca` or `verify-full` — useful for private LAN IPs with an internal CA.
- **`insecure`**: explicit opt-in for temporary LAN tests or benchmarks (emits startup and `cellglen doctor` warnings).

```sh
install -d -m 0700 /srv/cellglen-secrets
# Write your PostgreSQL URI into /srv/cellglen-secrets/pg.dsn with mode 0600

cellglen cluster init \
  --dir /srv/cellglen-controller \
  --advertise 10.0.1.10:8443 \
  --postgres-dsn-file /srv/cellglen-secrets/pg.dsn \
  --pg-tls-policy strict \
  --cluster-id cellglen \
  --template-id base \
  --set-default-profile
```

`cluster init` creates the Public CA (`tls/public-ca.{crt,key}`), Cluster Role CA (`tls/cluster-ca.{crt,key}`), controller leaf certificate (`tls/controller.{crt,key}`), `config/controller.json` (with `"defaultStorageMode": "none"`), `config/cellglen-controller.service`, the private vault key (`data/secrets.key`, mode `0600`), and `client/{config.json,api-key,ca.crt,operator.crt,operator.key}`.

## 2. Generate worker bundles (`cluster node-bundle`)

On the controller host, generate a signed bundle for each KVM execution host (for example `node-a` at `10.0.1.21:9443`):

```sh
cellglen cluster node-bundle \
  --cluster-dir /srv/cellglen-controller \
  --node-id node-a \
  --advertise 10.0.1.21:9443 \
  --enable-disk-quota \
  --out /tmp/node-a-bundle.tar.gz
```

`node-bundle` signs the worker's Cluster CA leaf certificate, atomically adds `node-a` to `/srv/cellglen-controller/config/controller.json`, and writes a `0600` archive containing only that node's cert/key, public `cluster-ca.crt`, `node-agent.json`, `vmm-helper.json`, and `cellglen-node-agent.service` (zero CA private keys). Copy the tarball securely (`scp`) to `node-a` and remove the temporary copy once joined.

## 3. Join, build templates, and start each worker

On `node-a`:

```sh
# Validate pre-extraction (rejects symlinks, traversal, CA keys) and extract
cellglen cluster join --bundle /tmp/node-a-bundle.tar.gz --dir /srv/cellglen-node

# Provision host jail, cgroup v2, sudoers, helper policy & systemd unit
cellglen host setup --dir /srv/cellglen-node --install-systemd --dry-run
sudo cellglen host setup --dir /srv/cellglen-node --install-systemd
cellglen doctor --dir /srv/cellglen-node

# Build an offline preset template matching the configured geometry (~20s; add --with-s3fs for S3 /dataset bindings)
sudo -v
cellglen template build \
  --preset base \
  --out /srv/cellglen-node/templates/base \
  --vcpus 1 --memory 512 --disk-size-mib 1024

# Start node-agent
sudo cellglen service start --enable
cellglen service status
```

## 4. Publish cluster config and start the controller

Back on the controller host, install the systemd unit (`host setup` auto-detects the `controller` role and skips KVM/cgroup/sudoers steps), validate, publish the configuration to PostgreSQL, and start the controller (`cellglen serve controller`):

```sh
sudo cellglen host setup --dir /srv/cellglen-controller --install-systemd
cellglen doctor --dir /srv/cellglen-controller

# Preview and publish cluster configuration to PostgreSQL (auto-reads current revision)
cellglen cluster publish --dir /srv/cellglen-controller --dry-run
cellglen cluster publish --dir /srv/cellglen-controller

sudo cellglen service start --enable
cellglen service status
cellglen cluster status --dir /srv/cellglen-controller
cellglen node list
cellglen template list
```

## 5. Optional: standalone `data-gateway`

A standalone `data-gateway` separates public data-plane traffic (`sandboxUrl`) from the controller and keeps active sandbox handles serving during a controller outage. Generate the bundle on the controller (`gateway-bundle` automatically reads registered live node incarnations from PostgreSQL; pass `--node-incarnation node-a=<inc>` only to override):

```sh
cellglen cluster gateway-bundle \
  --cluster-dir /srv/cellglen-controller \
  --advertise 10.0.1.11:8444 \
  --out /tmp/gateway-bundle.tar.gz
```

Transfer to the gateway host and join:

```sh
cellglen cluster join --bundle /tmp/gateway-bundle.tar.gz --dir /srv/cellglen-gateway
sudo cellglen host setup --dir /srv/cellglen-gateway --install-systemd
cellglen doctor --dir /srv/cellglen-gateway
sudo cellglen service start --enable
cellglen service status
```

## 6. Optional: active-active HA controller replica (`controller-bundle`)

To run additional active-active `cellglen serve controller` replicas backed by the same PostgreSQL cluster (each with its own per-host leaf certificate and zero CA private keys), generate a replica bundle on the primary controller:

```sh
cellglen cluster controller-bundle \
  --cluster-dir /srv/cellglen-controller \
  --advertise 10.0.1.12:8443 \
  --postgres-dsn-file /srv/cellglen-secrets/pg.dsn \
  --out /tmp/controller-replica.tar.gz
```

The bundle contains the primary's private `data/secrets.key` so all controllers can decrypt the same vault. Transfer it securely, then remove the temporary copy after joining. Regenerate older controller bundles that lack this file. If an initialized primary is missing its key, restore the original from backup before bundling. If you set `CELLGLEN_SECRETS_KEY_FILE` on the primary, configure the same key in every controller's systemd environment; this override takes precedence over the bundled key.

On the replica controller host, put its `0600` PostgreSQL DSN file in place and join:

```sh
cellglen cluster join --bundle /tmp/controller-replica.tar.gz --dir /srv/cellglen-controller
sudo cellglen host setup --dir /srv/cellglen-controller --install-systemd
cellglen doctor --dir /srv/cellglen-controller
sudo cellglen service start --enable
cellglen service status
```

> [!NOTE]
> `controller-bundle` sets up simultaneous active-active controllers in v0.1.0 behind your existing load balancer. Automated readiness probes, multi-host PostgreSQL failover, and automatic execution-node failover are planned for v0.2.0.

## 7. Decommission a worker node (`cluster node-remove`)

Drain the worker and wait for active sandboxes to finish. Preview the change with `--dry-run`, then stop the local controller before publishing the removal atomically (`node-remove --publish` refuses to mutate `controller.json` while the controller is running, verifies node quiescence in PostgreSQL before writing, and refuses removing the last remaining node):

```sh
cellglen node drain node-b --reason "decommission"
cellglen cluster node-remove --cluster-dir /srv/cellglen-controller --node-id node-b --publish --dry-run
sudo cellglen service stop --name controller
cellglen cluster node-remove --cluster-dir /srv/cellglen-controller --node-id node-b --publish
sudo cellglen service start --name controller
```

Stop `node-agent` on the removed host and regenerate `gateway-bundle` if you run a standalone `data-gateway`.

## Next steps

- [Configuration walkthrough](configuration.md) — trace public origins, mTLS roles, and persistent directories.
- [Deployment](../operations/deployment.md) — staged verification checks before opening external admission.
- [Day-two operations](../operations/day-two.md) — diagnostics, node drain/ready, certificate renewal, and recovery.

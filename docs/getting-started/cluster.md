# Multi-machine cluster

Deploy a PostgreSQL-backed controller and one or more KVM workers. You can also deploy a separate data gateway and additional controller replicas. The generated configurations use role-specific mutual TLS between services.

## Prerequisites

- Install the same CellGlen release on every host using [Single-host install](installation.md), or build it from source for an older distribution. Do not run `cellglen up` on cluster hosts. Each worker needs KVM, the `ip` utility (`iproute2` on Ubuntu, `iproute` on RHEL-family hosts), and `nftables` supporting `destroy` operations, even with a source build. The administrator runs `sudo cellglen artifacts fetch` on each worker.
- Create a dedicated non-root service account for each role on its target host. Give each worker service account read and write access to `/dev/kvm`. Administrators create the deployment directories, run `host setup`, prepare template root filesystems, and control systemd. Service accounts run `cluster init`, bundle generation, `cluster join`, `doctor`, and any template capture from an already prepared image. Commands shown with `sudo` are for the administrator. A worker's runtime account receives only the exact-path `vmm-helper` sudo rule, not sudo for package managers, template build tools, or systemd.
- Prepare each `/srv` deployment directory as shown below. It must be empty and owned by its target service account, with trusted, non-symlink parent directories. Generated units use a numeric `User=`. For bundles, set `--node-uid`, `--gateway-uid`, or `--controller-uid` to the account's UID **on the target**, not the UID on the host building the bundle. Find it with `id -u` while signed in as that account.
- Provision a PostgreSQL database reachable from each controller. Each controller needs its own service-account-owned `0600` DSN file inside a `0700` directory outside the deployment directory.
- Before generating any worker bundle, inventory the numeric IPv4 or IPv6 addresses of every controller, worker management endpoint, and data gateway, including any load balancer or other address that serves those endpoints. See [Helper policy configuration](../reference/configuration.md#firecracker-vmm-jail-etccellglenvmm-helperjson).

The worked example uses controller `10.0.1.10:8443`, worker `node-a` at `10.0.1.21:9443`, and optionally worker `node-b` at `10.0.1.22:9443`, gateway `10.0.1.11:8444`, and replica controller `10.0.1.12:8443`. Substitute your addresses and include every address in your planned topology. Use a private network for node management.

Workers with the default settings need a **4 GiB** memory pool plus a **4 GiB** system reserve. The example also enables disk quotas, which require **34 GiB** of total capacity on the filesystem backing `/srv/cellglen-node/home` and sufficient free space and inodes. Use XFS or ext4 for persistent quota-enabled storage. Quota backing supports only XFS, ext4, and tmpfs with finite byte and inode counts. If using btrfs for reflinks, omit `--enable-disk-quota`.

## 1. Initialize the controller host (`cluster init`)

The example uses `--pg-tls-policy strict`, the default. Use `sslmode=verify-full` for a remote PostgreSQL connection. The strict policy permits `sslmode=disable` only for numeric loopback addresses or a private Unix socket directory owned by the service account. The `verify-ca` policy also accepts `sslmode=verify-ca` remotely. The `insecure` policy is an explicit opt-in for temporary testing and produces a warning.

On the primary, the administrator sets `SERVICE_USER` to the local controller service account and creates its directories:

```sh
sudo install -d -m 0700 -o "$SERVICE_USER" -g "$(id -gn "$SERVICE_USER")" \
  /srv/cellglen-controller /srv/cellglen-secrets
```

As the controller service user, run `install -d -m 0700 "$HOME/cellglen-bundles"`.

Provision the PostgreSQL URI in `/srv/cellglen-secrets/pg.dsn` as a regular `0600` file owned by the controller service user. Then initialize:

```sh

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

`cluster init` creates the public and cluster role CAs, a controller leaf certificate, `config/controller.json`, the systemd unit, the vault key in `data/secrets.key`, and the operator CLI profile under `client/`. Include `cluster-state.json` on the primary (required for bundle generation) and `bundle-manifest.json` on joined deployments (required for updates) in your protected cluster state inventory. Keep the operator profile material and the primary's `0600` CA private keys private; transfer bundles contain public CA certificates but not the CA private keys.

This cluster example registers `base`, unlike the single-host guide, which registers `python`. When following sandbox examples against this cluster, select `base` as the template ID.

<a id="generate-worker-bundles"></a>

## 2. Generate worker bundles (`cluster node-bundle`)

On the primary, generate a bundle for each worker. Set `NODE_A_UID` to the numeric UID you looked up on `node-a`. Repeat `--control-address` for every address in the inventory, including globally routed addresses. Supplying any `--control-address` flags replaces the inferred list. The CLI does not resolve hostnames into numeric addresses for this list.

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

If deploying `node-b` too, repeat the command with `node-b`, its UID, its advertised endpoint, and a different output filename. Use the same complete `controlAddresses` list for both workers. Before adding a controller, worker, gateway, or load balancer whose addresses were not in the plan, drain affected workers and confirm that their sandboxes, retained local snapshots (after publishing any needed checkpoints), and unfinished work are gone. Adding a previously unprotected public control address changes the node's effective egress ceiling digest; retained snapshots can trigger `egress_ceiling_changed_requires_drain`. Update `controlAddresses` in the worker's deployment copy of `config/vmm-helper.json`, preserving the other settings. Apply it on each worker with `sudo cellglen host policy-apply --file /srv/cellglen-node/config/vmm-helper.json` while its VMM slots are empty. Restart `node-agent` if the restriction persists, verify the policy, and run `node ready` before reopening the workers or putting the new endpoints into service (see [Configure the node ceiling](../guides/egress.md#configure-the-node-ceiling)). Do not edit the installed `/etc/cellglen/vmm-helper.json` in place.

The worker bundle is a `0600` archive containing a CA-signed worker leaf certificate, its private key, the public cluster CA certificate, configuration files, and a systemd unit. The archive itself is **not signed**. `node-bundle` updates the primary's local `config/controller.json`; `cluster publish` is a separate step. Transfer each bundle over an authenticated, encrypted channel such as `scp`, keep it private, and remove temporary copies after joining. The same transfer precautions apply to gateway and replica bundles.

<a id="join-and-start-workers"></a>

## 3. Join, build templates, and start each worker

On `node-a`, the administrator sets `SERVICE_USER` to the worker account and creates its deployment directory:

```sh
sudo install -d -m 0700 -o "$SERVICE_USER" -g "$(id -gn "$SERVICE_USER")" /srv/cellglen-node
```

As the worker service user, run `install -d -m 0700 "$HOME/cellglen-bundles"` and receive `node-a-bundle.tar.gz` there. Join checks the archive contents and the leaf certificate against the included CA before writing deployment files. Run each step in order and stop if a check fails.

```sh
cellglen cluster join \
  --bundle "$HOME/cellglen-bundles/node-a-bundle.tar.gz" \
  --dir /srv/cellglen-node
```

As the administrator, install the host policy and unit:

```sh
sudo cellglen host setup --dir /srv/cellglen-node --install-systemd --dry-run &&
sudo cellglen host setup --dir /srv/cellglen-node --install-systemd
```

Have an administrator prepare the `base` template on a trusted build host and install it at `/srv/cellglen-node/templates/base`, or provide a private ext4 image with the guest init and matching `cellglen-envd` already installed. Build the filesystem with `s3fs-fuse` only if you need read-only S3 `/dataset` bindings. As the worker service user, run `cellglen doctor --dir /srv/cellglen-node`. If using a prepared root filesystem instead of a prebuilt template, capture the template as the worker service user:

```sh
cellglen template build \
  --preset base --rootfs "${ROOTFS:?Set the absolute path to the prepared image}" \
  --out /srv/cellglen-node/templates/base \
  --vcpus 1 --memory 512 --disk-size-mib 1024
```

Set any [additional catalog entries](../guides/templates.md#multiple-templates-on-one-node) before the first start. Once the checks pass and the templates are present, the administrator runs `sudo cellglen service start --name node-agent --enable`. Check with `cellglen service status --name node-agent`. Repeat on each worker with its own bundle. Match the default template geometry to the controller configuration if you customize it.

## 4. Publish cluster config and start the controller

On the primary, the administrator runs `sudo cellglen host setup --dir /srv/cellglen-controller --install-systemd`. `host setup` skips KVM setup for controllers and gateways. After the workers are listening, check and publish the configuration as the controller service user. `cluster publish` reads the current PostgreSQL revision unless you pass `--expected-revision`.

```sh
cellglen doctor --dir /srv/cellglen-controller &&
cellglen cluster publish --dir /srv/cellglen-controller --dry-run &&
cellglen cluster publish --dir /srv/cellglen-controller
```

After publication succeeds, the administrator runs `sudo cellglen service start --name controller --enable`. As the controller service user, check status and template availability:

```sh
cellglen service status --name controller &&
cellglen cluster status --dir /srv/cellglen-controller &&
cellglen node list &&
cellglen template list
```

When adding a worker later, update existing workers' `controlAddresses` inventory first if any new address was not already listed—including draining, retiring retained snapshots, applying the helper policy, and restarting/verifying admission as above—then generate, join, and start the new worker. Stop the primary controller before publishing the new roster. After publishing, start the primary and refresh any replica controllers and standalone gateways from the new roster.

## 5. Optional: standalone `data-gateway`

A standalone gateway serves commands and files at a separate `sandboxUrl`. Existing handles can still reach their worker during a controller outage, as long as the sandbox and its lease remain valid.

After publishing the workers, generate the gateway bundle on the primary. Confirm the gateway's addresses are already in every worker's helper policy, and set `GATEWAY_UID` to the service UID on the gateway host. Bundle generation looks up registered node incarnations in PostgreSQL. If any entry is pending, resolve it before routing traffic: regenerate after registration, or pass `--node-incarnation ID=INC` using the value verified with `cellglen node list`.

```sh
cellglen cluster gateway-bundle \
  --cluster-dir /srv/cellglen-controller \
  --gateway-uid "${GATEWAY_UID:?Set the service UID on the gateway}" \
  --advertise 10.0.1.11:8444 \
  --out "$HOME/cellglen-bundles/gateway-bundle.tar.gz"
```

On the gateway, the administrator sets `SERVICE_USER` to the gateway account and creates its deployment directory:

```sh
sudo install -d -m 0700 -o "$SERVICE_USER" -g "$(id -gn "$SERVICE_USER")" /srv/cellglen-gateway
```

As the gateway service user, create the bundle directory with `install -d -m 0700 "$HOME/cellglen-bundles"` and receive `gateway-bundle.tar.gz` there:

```sh
cellglen cluster join \
  --bundle "$HOME/cellglen-bundles/gateway-bundle.tar.gz" \
  --dir /srv/cellglen-gateway
```

After join succeeds, the administrator runs `sudo cellglen host setup --dir /srv/cellglen-gateway --install-systemd`. Run `cellglen doctor --dir /srv/cellglen-gateway` as the gateway service user. Once the checks pass, the administrator runs `sudo cellglen service start --name data-gateway --enable`. Check with `cellglen service status --name data-gateway`.

Keep clients' management origin pointed at the controller and set the data origin to the gateway's HTTPS endpoint. For SDKs this means `apiUrl` points to the controller and `sandboxUrl` points to the gateway. Trust the gateway's public CA on clients. See the [configuration walkthrough](configuration.md) for client and TLS settings.

## 6. Optional: controller replicas (`controller-bundle`)

<a id="6-optional-active-active-ha-controller-replica-controller-bundle"></a>

A replica runs alongside the primary against the same PostgreSQL database and schema, with its own controller leaf certificate. Confirm the replica's addresses are in all worker helper policies. Generate its bundle on the primary, setting `REPLICA_UID` to the replica host's controller service UID. If HTTPS is passed through from a load balancer, include the client-facing name in the controller certificates; `controller-bundle` accepts repeatable `--tls-host` flags.

```sh
cellglen cluster controller-bundle \
  --cluster-dir /srv/cellglen-controller \
  --controller-uid "${REPLICA_UID:?Set the controller service UID on the replica}" \
  --advertise 10.0.1.12:8443 \
  --postgres-dsn-file /srv/cellglen-secrets/pg.dsn \
  --out "$HOME/cellglen-bundles/controller-replica.tar.gz"
```

Every controller sharing a vault needs the same original encryption key. `controller-bundle` reads the primary's `data/secrets.key` and includes it in the private archive. It does **not** read `CELLGLEN_SECRETS_KEY_FILE`. If you use the override, distribute the same original key privately to each controller, in a service-account-owned `0600` regular file, and set the override to its absolute path in each controller's systemd environment. The override takes precedence at runtime. If the initialized primary is missing `data/secrets.key`, restore the original from backup, or install a private copy of the original externally managed key at that path, before bundling. Do not generate a replacement key for an existing vault. See [Secret vault key](../reference/configuration.md#secret-vault-key).

On the replica, the administrator sets `SERVICE_USER` to the controller service account and creates its directories:

```sh
sudo install -d -m 0700 -o "$SERVICE_USER" -g "$(id -gn "$SERVICE_USER")" \
  /srv/cellglen-controller /srv/cellglen-secrets
```

Provision the replica's private `/srv/cellglen-secrets/pg.dsn`. The bundle carries the DSN file path, not its contents. As the controller service user, create the bundle directory with `install -d -m 0700 "$HOME/cellglen-bundles"` and receive `controller-replica.tar.gz` there:

```sh
cellglen cluster join \
  --bundle "$HOME/cellglen-bundles/controller-replica.tar.gz" \
  --dir /srv/cellglen-controller
```

After join succeeds, the administrator runs `sudo cellglen host setup --dir /srv/cellglen-controller --install-systemd`. Run `cellglen doctor --dir /srv/cellglen-controller` as the controller service user. After the checks pass, the administrator runs `sudo cellglen service start --name controller --enable`. Check with `cellglen service status --name controller`.

Use `GET /readyz` for controller load-balancer readiness. It returns `200` when ready and `503` otherwise. A controller can return `200` with `admitting: false` during a drain so existing sandboxes can still be served. `GET /healthz` is only a process liveness check. Readiness does not configure failover for PostgreSQL or workers.

## 7. Decommission a worker node (`cluster node-remove`)

This example removes `node-b` and leaves `node-a` in service. The command refuses to remove the last worker. Keep `node-b` running and reachable until removal is published. Drain it, then verify there are no live sandboxes or unsettled operations and that PostgreSQL shows the node as draining:

```sh
cellglen node drain node-b --reason "decommission" --wait &&
cellglen node sandboxes node-b &&
cellglen diagnostics backlog --node node-b &&
cellglen cluster status --dir /srv/cellglen-controller
```

A successful drain wait and empty sandbox and backlog listings do not prove the node is empty. `cellglen snapshot list` returns only IDs and names, and `cellglen snapshot get` does not expose the owning node; an imported checkpoint can also retain a `sourceId` from another node. On `node-b`, inspect the worker's local snapshot inventory (for example under its configured `worker.home/snapshots/` directory) alongside your operator receipts to verify the exact snapshot IDs owned by `node-b`, and stop if ownership is uncertain. Publish any needed elsewhere and confirm the committed checkpoint receipts before deleting only the verified `node-b` snapshot IDs with `cellglen snapshot delete`. Use saved checkpoint requests and continuation receipts to resolve unfinished imports and publications on `node-b`; the backlog does not list every independent publication. Do not retire the node while any outcome is unresolved.

Once the checks pass, preview the removal as the controller service user:

```sh
cellglen cluster node-remove --cluster-dir /srv/cellglen-controller --node-id node-b --publish --dry-run
```

If the preview succeeds, the administrator runs `sudo cellglen service stop --name controller` to release the data-directory lock. Only after it stops, apply the removal as the controller service user:

```sh
cellglen cluster node-remove --cluster-dir /srv/cellglen-controller --node-id node-b --publish
```

The live command verifies quiescence with the registered worker before publishing the removal to PostgreSQL. Only after publication does it update local `controller.json`. The two writes are not atomic together. If the result is uncertain or the local write fails, leave the primary stopped and use `cellglen cluster status --dir /srv/cellglen-controller` to check the published revision and roster against the intended change. If PostgreSQL already has the intended roster and only the local file still lists `node-b`, repair the local file with the same `cluster node-remove` command **without** `--publish`. Do not publish from a stale configuration. If other changes were published, reconcile those before restarting.

Once the local and published rosters match, start the primary with `sudo cellglen service start --name controller` and stop `node-agent` on the removed host. Regenerate `controller-bundle` for every replica and `gateway-bundle` for every standalone gateway from the updated primary. On each target, review and apply the replacement using `cluster join --update` (preview with `--update --dry-run`), preserve any host-specific settings, and restart the service before returning it to traffic. See [Day-two operations](../operations/day-two.md#restart-certificate-renewal-and-directory-refresh).

## Next steps

- [Configuration walkthrough](configuration.md) — trace public origins, mTLS roles, and persistent directories.
- [Deployment](../operations/deployment.md) — staged verification checks before opening external admission.
- [Day-two operations](../operations/day-two.md) — diagnostics, node drain/ready, certificate renewal, and recovery.

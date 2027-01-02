# Security and trust boundaries

CellGlen isolates workloads in Firecracker microVMs, enforces a node-level egress ceiling, and separates management, transport, and sandbox credentials. Your application owns end-user authentication and authorization.

> [!NOTE]
> Processes sharing the CellGlen runtime Linux UID are not isolated from each other. Give the runtime service its own dedicated non-root UID and restrict `sudo cellglen host policy-apply` strictly to host administrators (never in the node account's sudoers).

## Hop-by-hop credential verification

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/credential-map-light.svg#gh-light-mode-only" alt="The application's raw management key is checked against the controller's stored hash, while a sandbox token authorizes its owning node. Separate host-only controller or gateway role certificates authorize node transport, not the sandbox grant itself." />
  <img src="../public/diagrams/credential-map-dark.svg#gh-dark-mode-only" alt="The application's raw management key is checked against the controller's stored hash, while a sandbox token authorizes its owning node. Separate host-only controller or gateway role certificates authorize node transport, not the sandbox grant itself." />
</p>

*Each hop verifies its own credential independently — credentials are never interchangeable.*

| Hop | Verification |
| --- | --- |
| **Application → controller (`apiUrl`)** | Client verifies HTTPS; controller checks `X-API-KEY` against `apiKeySha256` (or `previousApiKeySha256`). Deployment-wide key — enforce per-user IAM in your app. |
| **Controller → worker (remote)** | TLS 1.3 mTLS: controller checks node cert chain, SAN, and node-ID CN; node checks client chain and `controllerIdentity` CN. |
| **Worker → controller heartbeat** | Node checks controller chain, SAN, and role CN; controller checks node chain, CN, and cluster/node/incarnation headers. |
| **Application → data (`sandboxUrl`)** | The owning node verifies the supplied credentials, sandbox ID, port, state and lease. Expiry, delete, suspend, capture or storage refresh closes streams. |
| **Data gateway → worker (optional)** | Gateway uses `publicTls` for clients and a data-only mTLS cert (`dataGatewayIdentities`) toward nodes; holds no management API key or PG credentials. |
| **Controller → PostgreSQL** | `0600` DSN in `0700` dir; default `postgresTlsPolicy: "strict"` requires `sslmode=verify-full` remotely (`verify-ca` skips hostname check; `insecure` for temporary tests only). Keep `/dataset` and checkpoint S3 keys separate. |

## What each credential permits

| Credential / Identity | Permits | Must NOT be used for |
| --- | --- | --- |
| **Management API key (`X-API-KEY`)** | Public management routes (create, list, connect, suspend/resume, snapshots/checkpoints, audit, diagnostics, delete) | Internal node policy (`/internal/*`), per-tenant IAM, or host privileges |
| **Controller-role mTLS cert** | Node RPCs, `node list/policy/drain/ready/action`, cluster administration | Data gateways or SDK clients |
| **Node-role mTLS cert** | Authenticated heartbeats and node peer identity | Controller admin routes or impersonating another node |
| **Gateway data-role mTLS cert** | Relaying authorized data traffic to explicitly pinned nodes | Management routes, PostgreSQL, or controller admin |
| **Sandbox master (`envdAccessToken` in `X-Access-Token`)** | `envd` (`49983`), declared application `httpPorts`, and authenticated tunnels on granted `tcpPorts` | Other sandboxes, management API or end-user identity |
| **Application traffic (`trafficAccessToken` in `E2b-Traffic-Access-Token`)** | Only this sandbox's declared non-`envd` HTTP ports, including WebSockets and SSE | `49983` (always `401`), TCP tunnels or management |
| **Scoped preview (`v2_` token in `X-Access-Token`)** | One sandbox and HTTP port until token or lease expiry | Other ports, `envd`, TCP or management |
| **Dataset S3 credentials** | Read-only `/dataset` FUSE mount (`ro,nosuid,nodev,noexec`) | Checkpoint bucket writes or deletes |
| **Checkpoint-store credentials** | Host-only sparse zstd S3 checkpoint publish/restore | Inside guest microVMs |
| **Broker `secretFile` values** | Host-side injection into approved HTTPS requests (`egressBroker`) | Guest env vars or operational logs |
| **Resident `vmm-helper` daemon socket** | Root-owned `/run/cellglen/vmm-helper.sock` (`0660 root:<nodeGID>`, mutual `SO_PEERCRED` auth) for sandbox lifecycle verbs and `SCM_RIGHTS` NFLOG FD passing | Administrative verbs (`policy-apply`), nested `daemon`, non-`nodeUID` peers, or general root access |
| **Root `vmm-helper` sudo rule (fallback)** | Exact-path `NOPASSWD` `sudo` for `vmm-helper` only when the resident daemon socket is absent or disabled (`CELLGLEN_VMM_HELPER_SOCKET=off`) | `cellglen`, `docker`, `mkfs.ext4`, `vmm-helper daemon` (refuses `SUDO_UID`), or general root access |

Send the least powerful credential that fits the request. On an application port, **both headers must match** if both are supplied: a valid master cannot rescue a bad traffic token, or vice versa. The traffic header always returns `401` on `49983`, even with a valid master or signed URL. A failed token check never falls back to a cookie or anonymous access.

## Layered isolation model

### Guest execution & host privilege separation

- **Per-sandbox jail**: PID, mount, and network namespaces under dedicated UID `uidBase + slot` (no supplementary groups, `no-new-privileges`, `RLIMIT_NOFILE=256`, core dumps disabled).
- **Files API vs. command UID**: `envd`'s Files API is root-capable even when commands default to UID `1000` — never share one sandbox token across untrusted users.
- **Command timeouts**: `Start` RPC execution deadline terminates the guest process; `Connect` deadlines or client disconnects only stop waiting (sandbox lease is separate).
- **Host helper jail & resident daemon**: `vmm-helper` enforces root-owned `0711` `stateDir` on a `nosuid,noexec` mount (behind root-only `0700` parent) plus `fs.protected_hardlinks=1`, owns initial Firecracker boot under policy locks, and hands `api.sock` to the unprivileged node only after verifying policy and nftables state. `cellglen-vmm-helper.service` runs as root (refusing invocation via `sudo`), authenticates peers via mutual `SO_PEERCRED`, live-reloads `/etc/cellglen/vmm-helper.json` and Firecracker/kernel artifact pins (and on `SIGHUP`), and maintains a fresh, never-reused warm blank `netns` pool (`CELLGLEN_VMM_HELPER_WARM_POOL`) drained on policy reload and shutdown.
- **Physical quotas**: `nodeResources.disk` (`--enable-disk-quota`) enforces ext4 byte, inode, and cache budgets alongside CPU/RAM and delegated cgroup v2 `runtimeCPU` (controller write limits and disk I/O bandwidth caps are outside v0.3.0).

### Kernel egress enforcement, DNS proxy, and NFLOG audit

- **Ceiling & DNS proxy**: root-owned `/etc/cellglen/vmm-helper.json` sets the node ceiling (`deny`/`allow`/`allowlist`; `controlAddresses` always blocked). Domain allowlists force guest DNS through `172.30.0.1:53`, rejecting protected IPs (anti-DNS-rebinding) and installing netlink-verified timed nftables sets.
- **Audit & updates**: `vmm-helper daemon` opens each slot's NFLOG netlink socket inside the sandbox namespace and passes the FD over `SCM_RIGHTS` to unprivileged `cellglen` for in-process netpoller multiplexing (legacy `vmm-helper net-audit` fallback drops to node UID/GID with zero capabilities); audit stores metadata only (no payloads/secrets). [Check whether a drain is required](upgrades.md#updating-etc-cellglen-vmm-helper-json-safely) before updating `/etc/cellglen/vmm-helper.json` via `sudo cellglen host policy-apply --file <FILE>` (never edit in place); `vmm-helper daemon` detects the updated policy automatically or on `SIGHUP`.
- **Integrity & IPv6**: unverified egress enforcement records a persistent restriction blocking data access — delete the sandbox via the API to clear the restriction. IPv4 enforcement/brokering/audit are KVM-verified; routed IPv6 is opt-in and requires separate operator verification.

### Brokered API credentials

- Static routes read caller-owned, single-link `0600` `secretFile` files (up to 16 KiB); dynamic rules resolve encrypted vault values into worker memory. The broker checks route + TLS SNI before injection and returns upstream `3xx` responses without following redirects. Audit retention is bounded and failures can leave gaps ([credential brokering](../guides/credentials.md)).
- **Physical limit**: host injection keeps raw secrets out of guest configs and snapshot metadata, but an upstream API can still echo injected values in HTTP responses (captured in RAM/files/snapshots). Treat all captures as sensitive material.
- **Session loss**: resolved dynamic credentials live in worker memory only; after restart or hibernation loss, matching routes fail closed until the complete network policy is reapplied.

<a id="declared-application-http-authority"></a>

### Declared application HTTP & private-file hygiene

- **[Declared HTTP](../guides/application-http.md)**: only `envd` (`49983`) is exposed by default. `allowPublicTraffic: false` asserts authenticated-only access; it never opens a port. Keep `publicAppPorts` empty for that guarantee: operator opt-ins are separate and still subject to the live lease. Never make code execution port `49999` public.
- **Forwarding**: the proxy strips both sandbox token headers, routing headers, `X-API-KEY` and private metadata before forwarding to applications. It preserves application `Authorization` and validated WebSocket upgrades. Signed `envd` file URLs verify the operation, path, username and expiration without placing the master token in the URL.
- **Sensitive captures & permissions**: local full snapshots (`snapshot.mem`), local diff hibernations (`hibernation.json` + `.zst` payloads under `worker.home/snapshots/<id>/`), and S3 `manifest v1`/`v2` checkpoints contain guest RAM and private disk (standard file deletion does not wipe underlying disk blocks). Keep private dirs `0700`, secret files `0600` (no symlinks/hardlinks), and sanitize diagnostics/receipts before sharing.

## Credential renewal and compromise response

### Planned certificate or key rotation

Follow [certificate renewal and live reload](day-two.md#restart-certificate-renewal-and-directory-refresh): leaf TLS certificates and management API key hashes hot-reload automatically within 60 s (or immediately on `SIGHUP`) once the `0600` files are updated while preserving CNs/SANs/`clusterId`. For **cluster CA trust bundle rotation**, follow the coordinated restart flow: close external LB traffic → drain nodes → distribute the combined old + new CA trust bundle → `sudo cellglen service restart` across all peers → switch leaf certificates → remove old CA trust → verify `service status`, `/readyz`, `node list`, `node ready`, and a node-targeted [canary](deployment.md#verify-before-opening-admission) before reopening traffic.

### Suspected secret exposure

1. **Block external ingress**, identify the exposed credential without echoing it, and drain nodes as needed.
2. **Revoke immediately** (do not delay revocation to collect logs):
   - **Management API key**: skip overlapping rotation — run `cellglen cluster rotate-api-key --dir "$DEPLOY_DIR"` then immediately `--revoke-previous`, refresh/restart every controller, and verify `GET /v1/templates` returns `401` for the old key and `200` for the new key before reopening.
   - **Broker credential**: revoke at the upstream provider first, store the replacement in `/secrets` or `secretFile`, then replace the full running network policy on affected sandboxes (dynamic) or reload host config (static) and verify.
   - **Sandbox token**: delete the exact sandbox (`cellglen sandbox delete "$SID"`).
   - **Role certificate or storage key**: rotate at the issuer, remove trust in the exposed credential, and restart affected services.
3. **Preserve evidence**: retain receipts, diagnostics, and `cellglen -o json egress audit "$SID"` records.

## Vulnerability reporting and supply chain

- Report vulnerabilities privately via GitHub Private Vulnerability Reporting ([`SECURITY.md`](https://github.com/cwj2001/cellglen/blob/main/SECURITY.md)) — never open public issues.
- Verify release archives with `scripts/install.sh` and Firecracker/kernel pins with `cellglen artifacts fetch` ([`LICENSE`](https://github.com/cwj2001/cellglen/blob/main/LICENSE), [`NOTICE`](https://github.com/cwj2001/cellglen/blob/main/NOTICE)).

# Security and trust boundaries

CellGlen runs sandboxes in Firecracker microVMs, enforces a node-level egress policy, and separates management, transport, and sandbox credentials. Your application handles user authorization.

> [!NOTE]
> Processes running under the same Linux UID as the deployment owner are not adversarially isolated from each other. Give the CellGlen service account its own dedicated non-root Linux UID and keep `sudo cellglen host policy-apply` strictly restricted to host administrators (never in the node account's sudoers).

## Follow one request across the credentials

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/credential-map-light.svg#gh-light-mode-only" alt="The application's raw management key is checked against the controller's stored hash, while a sandbox token authorizes its owning node. Separate host-only controller or gateway role certificates authorize node transport, not the sandbox grant itself." />
  <img src="../diagrams/credential-map-dark.svg#gh-dark-mode-only" alt="The application's raw management key is checked against the controller's stored hash, while a sandbox token authorizes its owning node. Separate host-only controller or gateway role certificates authorize node transport, not the sandbox grant itself." />
</p>

*Each hop verifies its own credential independently—credentials are never interchangeable.*

1. **Application → controller (`apiUrl`)**: the application verifies the HTTPS server. The controller checks `X-API-KEY` against `apiKeySha256` or, during rotation, `previousApiKeySha256`. The key is deployment-wide; enforce per-user authorization before forwarding calls.
2. **Controller → execution node (remote mode)**: with TLS 1.3 mTLS, the controller verifies the node's server certificate chain, the SAN for the dialed hostname or IP, and the expected role CN (node ID). The node verifies the client certificate chain and requires the configured `controllerIdentity` CN for management calls.
3. **Execution node → controller heartbeat (remote mode)**: the node verifies the controller's server chain, SAN, and role CN. The controller verifies the node client chain and node ID in the certificate CN, and checks the cluster, node, and incarnation headers.
4. **Application → data endpoint (`sandboxUrl`)**: send `E2b-Sandbox-Id`, `E2b-Sandbox-Port`, and `X-Access-Token`. The execution node checks the token, sandbox ID and state, and lease. Lifecycle changes such as expiry, deletion, capture, suspension, or storage refresh can close active HTTP and Connect streams.
5. **Optional data gateway → execution node**: the gateway uses `publicTls` for client HTTPS and a separate data-role certificate for node mTLS. The node allows gateway client CNs listed in `dataGatewayIdentities` for data calls only. Gateway config does not require the management API key or PostgreSQL credentials.
6. **Controller → PostgreSQL**: keep the DSN in a `0600` file in a `0700` directory. The default `postgresTlsPolicy: "strict"` requires `sslmode=verify-full` for remote PostgreSQL. `verify-ca` verifies the CA chain without verifying the hostname; reserve `insecure` for temporary tests. Use separate credentials for the read-only `/dataset` bucket and the checkpoint store.

## What each credential permits

| Credential / Identity | Permits | Must NOT be used for |
| --- | --- | --- |
| **Management API key (`X-API-KEY`)** | Public management routes (create, list, connect, suspend/resume, snapshots/checkpoints, egress audit, diagnostics, delete) | Internal node policy (`/internal/*`), per-tenant business IAM, or host/root privileges |
| **Controller-role mTLS cert** | Node RPCs, `cellglen node list/policy/drain/ready/action`, cluster administration | Data gateways or SDK clients |
| **Node-role mTLS cert** | Authenticated heartbeats and node peer identity | Controller admin routes or impersonating another node |
| **Gateway data-role mTLS cert** | Relaying authorized data traffic to explicitly pinned nodes | Management routes, PostgreSQL, or controller admin |
| **Sandbox token (`X-Access-Token`)** | `envd` (port `49983`) and declared guest `httpPorts` while unexpired | Other sandboxes, management API, or application business-user identity |
| **Dataset S3 credentials** | Read-only `/dataset` FUSE mount (`ro,nosuid,nodev,noexec`) | Checkpoint bucket writes or deletes |
| **Checkpoint-store credentials** | Host-only sparse zstd S3 checkpoint publish/restore | Inside guest microVMs |
| **Credential broker `secretFile` values** | Host-side injection into approved HTTPS requests (`egressBroker`) | Direct use as guest credentials or inclusion in operational logs |
| **Root `vmm-helper` sudo rule** | Exact-path `NOPASSWD` sudo for `vmm-helper` only | `cellglen`, `docker`, `mkfs.ext4`, or general root access on runtime nodes |

## Layered isolation model

### Guest execution and Files API permissions

- Every Firecracker microVM runs in its own PID, mount, and network namespaces as a dedicated slot UID (`uidBase + slot`), with no supplementary groups, `no-new-privileges`, `RLIMIT_NOFILE=256`, and core dumps disabled.
- **Files API vs. command user**: `envd`'s Files API is root-capable even when commands default to UID `1000` (`user`). Never share a single sandbox token across mutually untrusted users.
- **Command timeouts**: an execution deadline supplied to the guest `Start` RPC terminates the process when it expires. A process `Connect` deadline or a client disconnect only stops waiting; it does not cancel the original process or its Start deadline. Use explicit termination when needed. The sandbox lease is separate.

### Host privilege separation and physical quotas

- `vmm-helper` enforces a root-owned `0711` `stateDir` on a **`nosuid,noexec`** mount (backing path hidden behind a root-only `0700` parent) and **`fs.protected_hardlinks=1`**, preventing compromised VMM files in `root/run` or `out/` from becoming executable or setuid host aliases.
- `vmm-helper` owns first Firecracker boot (`boot --mode cold|load`) under slot and policy locks and hands `api.sock` to the unprivileged node **only after** verifying the root policy and nftables projection.
- **Physical resource quotas**: enroll `nodeResources.disk` (via `cellglen init --enable-disk-quota`) for hard per-sandbox ext4 private disk bytes, guest/host inode (`ENOSPC`), and host cache budgets alongside CPU/RAM admission and optional delegated cgroup v2 `runtimeCPU`. Controller-host write capacity protection and disk I/O bandwidth limits remain outside v0.1.0.

### Kernel egress enforcement, DNS proxy, and NFLOG audit

- Root-owned `/etc/cellglen/vmm-helper.json` defines the node's egress ceiling (`deny`, `allow`, or `allowlist`). Sandbox create and network-update requests cannot exceed that ceiling. Only the operator can configure exceptions for protected destinations; controller, node, and gateway addresses in `controlAddresses` remain blocked.
- Domain allowlists route guest DNS exclusively to the node's per-slot DNS proxy (`172.30.0.1:53`), which blocks direct upstream DNS bypass, validates resolved IPs against protected prefixes (blocking DNS rebinding), and installs netlink-verified millisecond `nftables` timeout sets.
- `vmm-helper net-audit` binds the namespace NFLOG subscription, closes root descriptors, drops to node UID/GID with no capabilities and `no-new-privileges`, and streams sanitized headers only (no packet payloads or credentials).
- **Policy updates**: update `/etc/cellglen/vmm-helper.json` **only** while drained using `sudo cellglen host policy-apply --file <FILE>` (which validates and publishes atomically in-process as root). Never edit `/etc/cellglen/vmm-helper.json` in place or add `cellglen` to node sudoers.
- **Integrity failures**: if the node cannot verify a sandbox's egress enforcement, it can record a persistent restriction that blocks data access and further changes. Delete the exact sandbox ID through the normal lifecycle API; do not clear the restriction by editing the journal.
- IPv4 egress enforcement, domain DNS proxy, rebind/metadata block, transparent credential brokering, and NFLOG audit are live-verified on Firecracker KVM; routed IPv6 remains opt-in and requires separate operator verification.

### Brokered API credentials

Static routes read values from operator-managed, caller-owned, single-link regular `0600` `secretFile` files (up to 16 KiB). Dynamic rules can reference vault values. The broker checks the route and TLS server name before injecting headers on an approved upstream request. It returns upstream 3xx responses to the guest without following redirects. Audit retention is bounded, and collection or persistence failures can leave gaps; missing records do not prove that no request occurred. See [credential brokering](../guides/credentials.md).

The broker injects upstream credentials on the execution host and does not insert vault values into guest configuration or snapshot metadata. An upstream response can still return an injected value to the guest, where it may be captured in RAM, files, or snapshots. Protect all captures as sensitive material.

Resolved dynamic credentials live only in the execution node's memory. If a daemon restart or hibernation loses the session, matching broker destinations fail closed. Reapply the complete network policy with its dynamic rules to affected running sandboxes and verify authenticated upstream traffic.

<a id="declared-application-http-authority"></a>

### Declared application HTTP

- The data endpoint exposes only `envd` (`49983`) by default. For operator-declared `httpPorts`, the node checks the token and lease and strips `E2b-Sandbox-Id`, `E2b-Sandbox-Port`, `X-Access-Token`, `X-API-KEY`, and internal node identity headers before forwarding to the guest application.
- Application `Authorization` passes through as application-owned credentials. `CONNECT` and HTTP `Upgrade` (WebSocket) are refused (`403`). See [Declared application HTTP](../guides/application-http.md).

### Sensitive captures and private-file hygiene

- Local captures (`worker.home/snapshots/<id>/snapshot.mem`) and S3 sparse zstd checkpoint archives contain live guest RAM and private disk—treat them as secrets. File deletion is not cryptographic erasure.
- Keep private state directories at `0700` and regular files containing secrets at `0600`. Keep the correct owner and do not use symlinks or hardlinks for private files. The root helper state mount has separate permissions described above.
- Do not share API keys, sandbox tokens, private keys, DSNs, or guest captures. Share only sanitized excerpts of diagnostics and receipts; remove private paths, topology, and operation IDs before posting publicly.

## Credential renewal and compromise response

### Planned certificate or key rotation

Follow [restart-based certificate renewal](day-two.md#restart-certificate-renewal-and-directory-refresh):

1. Close external traffic at the load balancer, then drain affected nodes (`cellglen node drain`). Verify remaining workloads as described in the renewal procedure.
2. Stage renewed `0600` certificates/keys preserving role CNs, SANs, and `clusterId`. For CA rotation, overlap old + new CA trust across peers before switching leaf certs.
3. Restart services cleanly (`sudo cellglen service restart`)—running processes do not hot-reload certificates.
4. Check `cellglen service status`, controller `GET /readyz`, and current node leases (`cellglen node list`). With the load balancer still closed to external traffic, run `cellglen node ready NODE_ID` for each drained node before creating a [canary](deployment.md#verify-before-opening-admission). Check that it ran on the intended node; reopen external traffic only after the canary passes.

### Suspected secret exposure

1. Block external access at the ingress or firewall. Identify the exposed credential without echoing it, and drain affected nodes as needed.
2. Revoke access for the exposed credential:
   - **Management API key:** Unlike [planned overlapping rotation](day-two.md#rotate-the-management-api-key), do not leave the exposed key valid during client migration. On the primary or local deployment, run `cellglen cluster rotate-api-key --dir "$DEPLOY_DIR"` and then `cellglen cluster rotate-api-key --dir "$DEPLOY_DIR" --revoke-previous` before rolling out the config. Refresh every controller replica from that config and restart every controller (or the local service). Before reopening traffic, use a private, authenticated HTTPS path to check `GET /v1/templates` on each controller: the compromised key must return `401` and the new key must return `200`. Distribute the replacement key securely.
   - **Broker credential:** Revoke the exposed value at the upstream provider; changing the vault or a `secretFile` alone does not revoke it. Store the replacement in the vault or the operator's `secretFile`, as applicable. For dynamic rules, replace the complete running network policy on every affected sandbox so it resolves the new value. For static routes, reload the updated host configuration as needed. Verify authenticated upstream traffic uses the replacement before reopening.
   - **Sandbox token:** Delete the exact sandbox (`cellglen sandbox delete "$SID"`) to revoke data access and stop the VM.
   - **Role certificate or storage key:** Rotate it at the issuer, remove trust in the exposed credential as appropriate, and restart affected services as needed.
3. Preserve operation receipts, node diagnostics, and any available audit records for review (`cellglen -o json egress audit "$SID"`). Do not delay revocation to collect records.

## Vulnerability reporting and supply chain

- Report security vulnerabilities privately via GitHub Private Vulnerability Reporting per [`SECURITY.md`](https://github.com/cwj2001/cellglen/blob/main/SECURITY.md)—never open public GitHub issues for security bugs.
- Verify release archive SHA-256 digests with `scripts/install.sh` and Firecracker/kernel pins with `cellglen artifacts fetch`. See [`LICENSE`](https://github.com/cwj2001/cellglen/blob/main/LICENSE) and [`NOTICE`](https://github.com/cwj2001/cellglen/blob/main/NOTICE) for Apache-2.0 licensing and attribution.

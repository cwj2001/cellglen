# Security and trust boundaries

CellGlen combines hardware-enforced Firecracker KVM isolation, root/unprivileged privilege separation, per-slot default-deny kernel networking, scoped credentials, and strict private-file hygiene. Business-user IAM, billing, and application-layer approval workflows belong in the application layer above CellGlen.

> [!NOTE]
> Processes running under the same Linux UID as the deployment owner are not adversarially isolated from each other. Give the CellGlen service account its own dedicated non-root Linux UID and keep `sudo cellglen host policy-apply` strictly restricted to host administrators (never in the node account's sudoers).

## Follow one request across the credentials

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/credential-map-light.svg#gh-light-mode-only" alt="The application's raw management key is checked against the controller's stored hash, while a sandbox token authorizes its owning node. Separate host-only controller or gateway role certificates authorize node transport, not the sandbox grant itself." />
  <img src="../diagrams/credential-map-dark.svg#gh-dark-mode-only" alt="The application's raw management key is checked against the controller's stored hash, while a sandbox token authorizes its owning node. Separate host-only controller or gateway role certificates authorize node transport, not the sandbox grant itself." />
</p>

*Each hop verifies its own credential independently—credentials are never interchangeable.*

1. **Application → Controller (`apiUrl`)**: server-verified HTTPS with `X-API-KEY` (compared against the controller's `apiKeySha256` hash). This key is deployment-wide; enforce per-user authorization in your application before forwarding calls.
2. **Controller → Execution node (remote mode)**: TLS 1.3 role mTLS. The node verifies both the HTTPS SAN and the client certificate's role CN (`controllerIdentity`). Applications never hold role certificates.
3. **Node → Controller heartbeat (remote mode)**: TLS 1.3 node-role mTLS with `clusterId`, node ID, and persisted `incarnation` headers.
4. **Application → Data plane (`sandboxUrl`)**: `E2b-Sandbox-Id`, `E2b-Sandbox-Port`, and `X-Access-Token`. The owning node re-verifies token, ownership, ready state, and unexpired `endAt` on every call—and terminates active HTTP/Connect streams in **3–15 ms** on expiry, delete, capture, suspension, storage refresh, or integrity fence.
5. **Optional `data-gateway` → Node**: separate public HTTPS cert (`publicTls`) facing clients, and separate data-only mTLS cert (`gatewayIdentity`) facing nodes (`dataGatewayIdentities`). The gateway never holds the management API key or PostgreSQL credentials.
6. **Policy & storage stores**: single-host mode uses embedded `dataDir/policy.sqlite`; multi-node mode gives only the controller the private `0600` PostgreSQL DSN (in a `0700` dir). By default (`postgresTlsPolicy: "strict"`), remote PostgreSQL requires `sslmode=verify-full`; `verify-ca` is available for private LAN IPs with an internal CA, and `insecure` is an explicit opt-in for temporary LAN tests that logs a startup warning and triggers a non-fatal `cellglen doctor` warning. Read-only `/dataset` S3 keys are separate from host-only S3 `checkpointStore` keys (guests never receive checkpoint credentials; `checkpointStore` defaults to HTTPS TLS 1.2+ with `0644` public `CAFile` support, and only allows `http://` when explicit `allowInsecureHttp: true` is set with a startup warning).

## Authority matrix

| Credential / Identity | Permits | Must NOT be used for |
| --- | --- | --- |
| **Management API key (`X-API-KEY`)** | Public management routes (create, list, connect, suspend/resume, snapshots/checkpoints, egress audit, diagnostics, delete) | Internal node policy (`/internal/*`), per-tenant business IAM, or host/root privileges |
| **Controller-role mTLS cert** | Node RPCs, `cellglen node list/policy/drain/ready/action`, cluster administration | Data gateways or SDK clients |
| **Node-role mTLS cert** | Authenticated heartbeats and node peer identity | Controller admin routes or impersonating another node |
| **Gateway data-role mTLS cert** | Relaying authorized data traffic to explicitly pinned nodes | Management routes, PostgreSQL, or controller admin |
| **Sandbox token (`X-Access-Token`)** | `envd` (port `49983`) and declared guest `httpPorts` while unexpired | Other sandboxes, management API, or application business-user identity |
| **Dataset S3 credentials** | Read-only `/dataset` FUSE mount (`ro,nosuid,nodev,noexec`) | Checkpoint bucket writes or deletes |
| **Checkpoint-store credentials** | Host-only sparse zstd S3 checkpoint publish/restore | Inside guest microVMs |
| **Credential broker `secretFile` keys** | Host-only selective-SNI outbound header injection (`egressBroker`) | Inside guest microVMs, snapshots, public API responses, or audit logs |
| **Root `vmm-helper` sudo rule** | Exact-path `NOPASSWD` sudo for `vmm-helper` only | `cellglen`, `docker`, `mkfs.ext4`, or general root access on runtime nodes |

## Layered isolation model

### Guest execution and Files API authority

- Every Firecracker microVM runs in its own PID, mount, and network namespaces as a dedicated slot UID (`uidBase + slot`), with no supplementary groups, `no-new-privileges`, `RLIMIT_NOFILE=256`, and core dumps disabled.
- **Files API vs. command user**: `envd`'s Files API is root-capable even when commands default to UID `1000` (`user`). Never share a single sandbox token across mutually untrusted users.
- **Process termination**: `vmm-helper` tracks the full VMM thread group via `pidfd`; inside the guest, `disconnect()` or client timeouts do not kill guest processes.

### Host privilege separation and physical quotas

- `vmm-helper` enforces a root-owned `0711` `stateDir` on a **`nosuid,noexec`** mount (backing path hidden behind a root-only `0700` parent) and **`fs.protected_hardlinks=1`**, preventing compromised VMM files in `root/run` or `out/` from becoming executable or setuid host aliases.
- `vmm-helper` owns first Firecracker boot (`boot --mode cold|load`) under slot and policy locks and hands `api.sock` to the unprivileged node **only after** verifying the root policy and nftables projection.
- **Physical resource quotas**: enroll `nodeResources.disk` (via `cellglen init --enable-disk-quota`) for hard per-sandbox ext4 private disk bytes, guest/host inode (`ENOSPC`), and host cache budgets alongside CPU/RAM admission and optional delegated cgroup v2 `runtimeCPU`. Controller-host write capacity protection and disk I/O bandwidth limits remain outside v0.1.0.

### Kernel egress enforcement, DNS proxy, and NFLOG audit

- Root-owned `/etc/cellglen/vmm-helper.json` defines the node's immutable egress ceiling (`deny`, `allow`, or `allowlist`). Public create requests can only **narrow** that ceiling, never bypass RFC1918/loopback/link-local/metadata (`169.254.169.254`, `fd00:ec2::254`) or `controlAddresses` protection unless explicitly granted in `protectedAllow`.
- Domain allowlists route guest DNS exclusively to the node's per-slot DNS proxy (`172.30.0.1:53`), which blocks direct upstream DNS bypass, validates resolved IPs against protected prefixes (blocking DNS rebinding), and installs netlink-verified millisecond `nftables` timeout sets.
- `vmm-helper net-audit` binds the namespace NFLOG subscription, closes root descriptors, drops to node UID/GID with no capabilities and `no-new-privileges`, and streams sanitized headers only (no packet payloads or credentials).
- **Policy updates**: update `/etc/cellglen/vmm-helper.json` **only** while drained using `sudo cellglen host policy-apply --file <FILE>` (which validates and publishes atomically in-process as root). Never edit `/etc/cellglen/vmm-helper.json` in place or add `cellglen` to node sudoers.
- **Integrity fences**: receipt or native-enforcement integrity uncertainty writes a durable SID-keyed `integrity_fences` record in the node execution journal that blocks data access and new effects until exact-ID deletion settles custody.
- IPv4 egress enforcement, domain DNS proxy, rebind/metadata block, transparent credential brokering, and NFLOG audit are live-verified on Firecracker KVM; routed IPv6 remains opt-in and requires separate operator verification.

### Transparent secretless credential brokering

- Real upstream API keys stay in owned single-link regular `0600` host `secretFile`s (`<=16 KiB`), read only at outbound injection time and immediately wiped from memory. Guests receive only a per-sandbox `cg_ph_<24-hex>` placeholder and the public cert of an in-RAM ephemeral CA.
- Enforces selective-SNI handshake gating (ungranted SNIs abort TLS), `SNI == Host` matching (`403`), cross-route placeholder exfiltration detection across headers/paths/queries (`403`), constant-time target placeholder verification (`403`), zero 3xx redirect following, mandatory TLS 1.2+ with SSRF protection, millisecond active-stream revocation, and snapshot zero-secret capture with CA rotation/purge on restore. See [Secretless credential brokering](../guides/credentials.md).

### Declared application HTTP authority

- Default data plane exposes only `envd` (`49983`). Operator-declared `httpPorts` reuse the authenticated data relay, re-verify owner/token/expiry on the node, and **strip** `E2b-Sandbox-Id`, `E2b-Sandbox-Port`, `X-Access-Token`, `X-API-KEY`, and node authority headers before reaching the guest application.
- Application `Authorization` passes through as application-owned credentials. `CONNECT` and HTTP `Upgrade` (WebSocket) are refused (`403`). See [Declared application HTTP](../guides/application-http.md).

### Sensitive captures and private-file hygiene

- Local captures (`worker.home/snapshots/<id>/snapshot.mem`) and S3 sparse zstd checkpoint archives contain live guest RAM and private disk—treat them as secrets. File deletion is not cryptographic erasure.
- Keep state directories owned `0700` and all secret/service files (server configs, private keys, `api-key`, `pg.dsn`, credentials, handles, and receipts) owned single-link regular `0600` (no symlinks). Secret-free CLI `config.json` accepts `0755`/`0644` (still rejecting symlinks, hardlinks, and group/world-writable paths), while `cellglen init --set-default-profile` writes `0700`/`0600` by default.
- **Never share in issues or logs**: API keys, `envdAccessToken`, private keys, PostgreSQL DSNs, guest memory/disks, or unredacted host paths. Diagnostics intentionally omit tokens, env vars, metadata, and raw guest output, yet still contain topology and operation IDs—keep them private.

## Credential renewal and compromise response

### Planned certificate or key rotation

Follow [restart-based certificate renewal](day-two.md#restart-certificate-renewal-and-directory-refresh):

1. Drain nodes (`cellglen node drain`) and close external admission.
2. Stage renewed `0600` certificates/keys preserving role CNs, SANs, and `clusterId`. For CA rotation, overlap old + new CA trust across peers before switching leaf certs.
3. Restart services cleanly (`sudo cellglen service restart`)—running processes do not hot-reload certificates.
4. Verify liveness (`cellglen service status`), admission (`cellglen node list`), and a data check before running `cellglen node ready`.

### Suspected secret exposure

1. Identify the exposed principal (`X-API-KEY`, sandbox token, role cert, or storage key) without echoing the secret.
2. Drain affected nodes (`cellglen node drain`) and block external access at your ingress/firewall.
3. Rotate credentials at the issuer/provider and restart affected services. For a compromised sandbox token, delete the exact sandbox (`cellglen sandbox delete "$SID"`), which revokes active HTTP/Connect streams in **3–15 ms** and terminates the microVM.
4. Preserve operation receipts and node diagnostics for forensic review (`cellglen -o json egress audit "$SID"`).

## Vulnerability reporting and supply chain

- Report security vulnerabilities privately via GitHub Private Vulnerability Reporting per [`SECURITY.md`](https://github.com/cwj2001/cellglen/blob/main/SECURITY.md)—never open public GitHub issues for security bugs.
- Verify release archive SHA-256 digests with `scripts/install.sh` and Firecracker/kernel pins with `cellglen artifacts fetch`. See [`LICENSE`](https://github.com/cwj2001/cellglen/blob/main/LICENSE) and [`NOTICE`](https://github.com/cwj2001/cellglen/blob/main/NOTICE) for Apache-2.0 licensing and attribution.

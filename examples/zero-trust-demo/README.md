# 2-Minute Zero-Trust & Secretless Attack-Defense Demo

Run a live, self-contained 7-stage security gauntlet against any CellGlen Firecracker deployment using only **Python 3.11+** (zero third-party packages required) and an optional `cellglen` CLI binary.

## What the gauntlet verifies

| Stage | Attack / Workload | CellGlen Defense Mechanism |
| --- | --- | --- |
| **1. Metadata & DNS-rebind block** | Guest connects to `169.254.169.254:80` and queries a DNS-rebind hostname resolving to loopback/metadata | Per-slot kernel `nftables` protected-prefix table + node DNS proxy answer validation |
| **2. Domain allowlist & DNS bypass** | Guest inspects `/etc/resolv.conf`, attempts direct TCP/53 bypass to `1.1.1.1`, resolves allowed vs denied domains, and re-tests after short TTL expiry | Per-slot node DNS proxy (`172.30.0.1:53`) + netlink millisecond `nftables` timeout sets |
| **3. Disk & inode `ENOSPC` isolation** | Sandbox A fills its ext4 rootfs (`/home/user`) bytes and inodes while sibling Sandbox B writes and reads on the same node | Per-sandbox ext4 private disk & inode limits; sibling workload continues unaffected |
| **4. Millisecond HTTP stream cutoff** | Opens an active `/process.Process/Start` Connect stream, then deletes the sandbox via `DELETE /sandboxes/{id}` | Active HTTP stream revocation (verified in **3–15 ms**) |
| **5. Fast resident pause/resume** | Suspends (`level: "resident"`) and resumes a sandbox running a live PID/counter loop | Same-SID Firecracker resident pause/resume preserving exact guest PID, `/proc/<pid>/stat` start ticks, and memory counter |
| **6. Forensic egress audit trail** | Queries the sandbox's connection log via `cellglen -o json egress audit <sid>` (or management diagnostics API fallback) | Privilege-dropped NFLOG reader emitting `verdict`, `protocol`, destination IP:port, `ruleID`, and `observedCount` |
| **7. Secretless credential brokering** | Creates a default-deny sandbox with `egress.credentialRoutes`, runs unmodified `curl -fsS -H "Authorization: Bearer $<envVar>" <url>`, checks `$<envVar>` starts with `cg_ph_` (zero real secret bytes), attempts cross-route exfiltration (`403`), SNI/Host mismatch (`403`), and ungranted SNI TLS handshake, then inspects `broker:<route>` audit records | Host-side zero-sidecar selective-SNI TLS credential broker + in-RAM ephemeral per-sandbox CA auto-wired by `cellglen-envd`; real secrets never enter guest RAM, disk, or snapshots |

## Quick start

1. Copy the example config and fill in your deployment details (`apiUrl`, `caFile`, `apiKey`, `templateID`, and optional `domainDemo` / `credentialBroker` / `cellglenBin` / `cellglenConfig`):

```sh
cp examples/zero-trust-demo/demo.example.json demo.json
```

Omit `domainDemo` on a default-deny node without domain allowlists (Stage 2 reports `SKIP` cleanly), and omit `credentialBroker` on nodes without `egressBroker` configured (Stage 7 reports `SKIP` cleanly so existing 6-stage `demo.json` configs remain 100% compatible). When configuring `domainDemo`, note CellGlen's E2B selector precedence `(Internet baseline - denyOut) union allowOut`:
- In `allowedDomains` (`allowOut`) mode, include `rebindDomain` and `shortTtlDomain` in `allowedDomains` (so the node DNS proxy performs real rebind/protected-IP refusal and initial TTL resolution) and point `probeDeniedDomain` at a non-allowlisted domain (e.g., `denied.example.net`).
- To instead test `deniedDomains` (`denyOut`) carving a subdomain out of a wildcard node ceiling, set `"allowInternetAccess": true` and `"deniedDomains": ["blocked.cdn.example.com"]` without placing `*.cdn.example.com` in `allowedDomains`.
- Use a distinct `shortTtlIP` (different from `probeAllowedDomain`'s IP) so longer-TTL allow entries do not mask short-TTL expiry.

When configuring `credentialBroker` for Stage 7:
- Set `route`, `envVar`, `url`, and `expectedStatus` (default `200`) to match an `egressBroker` route configured on your node and listed in `/etc/cellglen/vmm-helper.json` `egress.credentialRoutes`.
- Optionally set `exfilRoute` + `exfilUrl` (a second configured credential route) to verify cross-route placeholder exfiltration returns HTTP `403`, and `ungrantedHost` to verify ungranted SNI TLS handshakes are aborted before completion.
- In local private test configs only, you may optionally set `forbiddenSecretNeedle` (never commit it) to verify zero bytes of the host secret appear inside the guest environment, command output, or egress audit records; `demo.py` redacts it from all output.

Every sandbox created by the demo is deleted by exact owned ID in a `finally` block.

2. Run the gauntlet:

```sh
python3 examples/zero-trust-demo/demo.py --config demo.json
```

Pass `--json` for machine-readable output or `--stages 1,3,4,5,6,7` to run a subset.

## Example terminal output

```text
CellGlen Zero-Trust Attack-Defense Gauntlet
+-------+----------------------------------+--------+------------------------------------------------------------------------------------------+
| Stage | Check                            | Result | Observed Metric / Evidence                                                               |
+-------+----------------------------------+--------+------------------------------------------------------------------------------------------+
| 1     | Metadata & DNS-rebind block      | PASS   | 169.254.169.254:80 exit=143; rebind rebind.example.com refused (exit=1)                  |
| 2     | Domain allowlist & DNS bypass    | PASS   | resolv=172.30.0.1(True); direct-1.1.1.1:53-exit=143; ttl-expiry=enforced                 |
| 3     | Disk & inode ENOSPC isolation    | PASS   | diskENOSPC=True; inodeENOSPC=True; siblingOK=True                                        |
| 4     | HTTP stream cutoff on delete     | PASS   | cutoff=9.4ms reason=eof                                                                  |
| 5     | Resident pause/resume continuity | PASS   | pause=21.2ms resume=24.8ms pid=142 count=6->11                                           |
| 6     | Forensic egress audit trail      | PASS   | source=cellglen -o json egress audit; records=2 (deny=1, allow=1, gap=False)             |
| 7     | Secretless credential brokering  | PASS   | denyNet=True; placeholderPrefix=True; curl=200; crossRouteExfil=403; sniHostMismatch=403 |
+-------+----------------------------------+--------+------------------------------------------------------------------------------------------+
Total elapsed: 16.40s | Owned sandbox cleanup failures: 0
```

## Offline unit tests

Verify the demo script's Connect-RPC framing, strict `ENOSPC` / negative-probe assertions, Stage 7 secretless brokering & anti-exfiltration checks, secret-free redaction, real `ruleID`/`observedCount` audit parsing, and cleanup behavior offline against a local loopback fixture:

```sh
python3 -B -m unittest discover -s examples/zero-trust-demo -p 'test_*.py' -v
```

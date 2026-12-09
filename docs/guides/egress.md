# Egress policy and DNS proxy

CellGlen sandboxes are **deny-by-default** for outbound network traffic. Every microVM slot gets its own isolated kernel `nftables` ruleset, mandatory protection against cloud metadata (`169.254.169.254`, `fd00:ec2::254`) and private/lateral networks, an optional per-slot node DNS proxy for domain allowlists with netlink-verified millisecond TTL expiry, optional zero-sidecar [secretless credential brokering](credentials.md), and privilege-dropped NFLOG + broker connection auditing via `cellglen egress audit`.

## Quick start: configure a node ceiling and allow a domain

### 1. Set the node's root egress ceiling (`/etc/cellglen/vmm-helper.json`)

The root-owned helper configuration defines the **maximum** egress ceiling allowed on that node (`cellglen init` and `cellglen cluster node-bundle` default to `"mode": "deny"` with NFLOG audit group `42`).

To allow sandboxes to request specific external domains or CIDRs, prepare a candidate helper config and apply it while drained via `cellglen host policy-apply`:

```json
{
  "egress": {
    "version": 1,
    "mode": "allowlist",
    "rules": [
      {"cidr": "203.0.113.0/24", "protocol": "tcp", "ports": [[443, 443]]}
    ],
    "domains": [
      {"domain": "api.example.com", "protocol": "tcp", "ports": [[443, 443]]},
      {"domain": "*.cdn.example.com", "protocol": "tcp", "ports": [[443, 443]]}
    ],
    "credentialRoutes": ["openai"],
    "protectedAllow": [
      {"cidr": "10.42.7.8/32", "protocol": "tcp", "ports": [[8443, 8443]]}
    ],
    "dnsServers": ["192.0.2.53"],
    "ipv6": {"enabled": false}
  }
}
```

Validate offline and apply atomically as root:

```sh
cellglen host policy-apply --file /root/new-vmm-helper.json --dry-run
sudo cellglen host policy-apply --file /root/new-vmm-helper.json
```

### 2. Request or dynamically update egress policy

Create requests and runtime updates (`PUT /sandboxes/{id}/network`) can only **narrow** the node's root `/etc/cellglen/vmm-helper.json` ceiling (they can never exceed it or bypass protected prefixes). Runtime updates atomically reload the slot's kernel `nftables` ruleset (`Generation++`, keeping open `envd` SDK streams alive), refresh guest `/etc/resolv.conf`, and synchronize or purge the per-sandbox broker CA:

- **JavaScript (E2B SDK v2.55+)**:
  ```js
  const sandbox = await client.Sandbox.create('base', {
    network: { allowOut: ['api.example.com', '*.cdn.example.com'] },
    retries: 0,
  })
  // Atomically replace egress rules while running (omitted fields are cleared)
  await sandbox.updateNetwork({ allowOut: ['api.openai.com'] })
  await sandbox.updateNetwork({}) // revert to default-deny
  ```
- **Python (E2B SDK v2)** — always pass `'allow_public_traffic': False`:
  ```python
  sandbox = client.Sandbox.create(
      template='base',
      network={'allow_public_traffic': False, 'allow_out': ['api.example.com']},
      retries=0,
  )
  ```
- **`cellglen` CLI**:
  ```sh
  # Create with native transport/port precision or a credential route
  cellglen -o json sandbox create --request-file /private/create-egress.json
  cellglen -o json sandbox create --storage-mode none --credential openai

  # Dynamically update a running sandbox's egress policy or revert to deny-all
  cellglen sandbox network set "$SID" --allow-out api.openai.com \
    --rule 'api.openai.com:Authorization=Bearer ${e2b.secrets.openai}'
  cellglen sandbox network set "$SID" --clear
  ```

### 3. Inspect the forensic egress & broker audit trail

```sh
cellglen -o json egress audit "$SID" --limit 25
```

Returns bounded audit records (`verdict: "allow"|"deny"`, `protocol`, destination IP & port, `ruleID`, `observedCount`, policy digest, and non-secret `broker` metadata for `broker:<route>` decisions) alongside exact drop, sequence-gap, suppression, and `persistenceAvailable` indicators—with zero packet payloads, URLs, placeholders, or credentials stored.

## Selector precedence and validation rules

Choose **either** the E2B selectors (`allow_internet_access` + `network`) **or** the mutually exclusive native `egress` object (combining them returns `400`).

For E2B selectors, the requested permission set is **`(baseline - network.denyOut) union network.allowOut`**:

| Selection | Requested workload permissions |
| --- | --- |
| Omitted or `allow_internet_access: false`, no `allowOut` | None (deny all) |
| `allow_internet_access: true`, no `allowOut`/`denyOut` | All TCP/UDP destinations permitted by node ceiling |
| Nonempty `allowOut` with `allow_internet_access` absent or `false` | Only those numeric IP/CIDR and canonical domain entries |
| Only `denyOut` with `allow_internet_access` absent | None |
| Overlapping `allowOut` and `denyOut` | Explicit `allowOut` wins within the request, never over the node ceiling |

Pattern and limit rules:
- **Domains**: canonical exact FQDNs (`api.example.com`, `>=2` labels) and subdomain wildcards (`*.cdn.example.com`, matching subdomains only—never apex, and requiring `>=2` suffix labels so `*` and `*.com` are refused). URLs, ports in E2B entries, and zone IDs return `400`.
- **Node ceiling intersection**: the owning node intersects the request with its root ceiling; a nonempty request whose intersection is empty returns `400 egress_not_permitted`. Partial intersections are reported explicitly in the response's `egress.effective` / `egress.domains` fields.
- **Bounds**: up to 256 rules per array, 32 port ranges per rule, 256 prefixes per protection array, 16 DNS resolvers, 8,192 canonical expansion terms, and 256 KiB JSON ceiling. Oversize input is refused, never truncated.
- **Trusted storage (`egress.infrastructure`)**: read-only S3 `/dataset` endpoints are authorized strictly through root-owned `egress.infrastructure` IP:port entries (for host-local aliases, grant both `172.30.0.1/32` and `127.0.0.1/32` on the target TCP port), independently of workload deny-all rules.

## How the per-slot DNS proxy and protection table work

### Mandatory protection table (version 1)

Even when a node runs in `mode: "allow"` or a sandbox requests `allow_internet_access: true`, CellGlen blocks:
- Cloud metadata endpoints: **`169.254.169.254`** and **`fd00:ec2::254`**
- RFC1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback, link-local, CGNAT (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), and non-unicast/transition ranges
- Every numeric IP listed in root-owned **`controlAddresses`** (controller, node-agent, and gateway endpoints—even if globally routed) and all host/slot topology addresses

To permit a specific private endpoint intentionally, add an exact `protectedAllow` entry in `/etc/cellglen/vmm-helper.json` (catch-all protected exceptions are refused).

### Domain DNS proxy & anti-rebind enforcement

When a sandbox has domain rules:
1. Guest `/etc/resolv.conf` is atomically pinned exclusively to the fixed slot gateway **`172.30.0.1`** (`timeout:1 attempts:1 ndots:1`), and direct guest TCP/UDP port 53 traffic to upstream resolvers (such as `1.1.1.1:53`) is dropped by `nftables`.
2. `net-up` DNATs `172.30.0.1:53` to the node's per-slot DNS proxy listener bound strictly to that slot's host veth (`cgv<slot>`, pinned peer IP, max 32 in-flight queries).
3. For each allowed domain query, the node checks journal state, lease deadline, and integrity fence, then invokes `vmm-helper net-dns`, which forwards to pinned `dnsServers`, **refuses any answer resolving to protected/private/metadata/caller-denied IPs** (blocking DNS rebinding), installs bounded millisecond timeout elements atomically, verifies exact expiration via netlink readback, and returns a TTL-aged reply capped to remaining lease time.

For numeric-only captures, `/etc/resolv.conf` receives deduplicated configured `dnsServers` (or `127.0.0.1` for deny-all—never a public fallback).

### Namespace `nftables` & IPv6 notes

- Each slot installs an owned `cellglen_egress` inet + ARP table with pre-DNAT classification, default-drop input/forward, generation-marked conntrack authorization (no unconditional `established,related` or conntrack-helper bypass), and port-0 / IPv4-options / IPv6-routing-header drops.
- IPv6 is **disabled by default** unless `egress.ipv6.enabled` is true with operator-provisioned routed `networkIPv6` prefixes (`guestPrefix` + `uplinkPrefix` and upstream return routing; no NAT66).

## Host forwarding prerequisite

> [!WARNING]
> **Docker hosts & `FORWARD DROP`**: a per-slot namespace `nftables` `allow` (and an `allow` entry in `cellglen egress audit`) proves only the sandbox's own firewall verdict—**not** end-to-end packet delivery through the host. When Docker (or another host firewall manager) sets the host's `FORWARD` chain policy to `DROP`, permitted outbound slot packets from `cgv+` are silently dropped on the host unless an administrator-owned accept rule permits them.

Run `cellglen doctor --dir "$DEPLOY_DIR"` on every KVM execution host: its non-fatal **`host_forward_policy`** check inspects host `FORWARD` policy and `docker0` and warns if `FORWARD DROP` may interfere with permitted sandbox egress.

On an administrator-managed Docker host using iptables `DOCKER-USER`:

1. Inspect existing rules and the exact outgoing interface for your permitted destination (`iptables -S FORWARD`, `iptables -S DOCKER-USER`, `nft list ruleset`, `ip route get "$DESTINATION_IP"`).
2. Set `SLOT_VETH` (or scoped `cgv+` per your host policy), `DEST_UPLINK` (the verified uplink interface), and a unique `RULE_OWNER` comment, then add narrow administrator-owned rules (never flush host firewalls or set global `FORWARD ACCEPT`):

```sh
# Administrator-owned host rules — CellGlen never auto-edits Docker chains
: "${SLOT_VETH:?}" "${DEST_UPLINK:?}" "${RULE_OWNER:?}"
iptables -C DOCKER-USER -i "$SLOT_VETH" -o "$DEST_UPLINK" \
  -m comment --comment "$RULE_OWNER:out" -j ACCEPT ||
iptables -I DOCKER-USER 1 -i "$SLOT_VETH" -o "$DEST_UPLINK" \
  -m comment --comment "$RULE_OWNER:out" -j ACCEPT
iptables -C DOCKER-USER -i "$DEST_UPLINK" -o "$SLOT_VETH" \
  -m conntrack --ctstate ESTABLISHED,RELATED \
  -m comment --comment "$RULE_OWNER:reply" -j ACCEPT ||
iptables -I DOCKER-USER 1 -i "$DEST_UPLINK" -o "$SLOT_VETH" \
  -m conntrack --ctstate ESTABLISHED,RELATED \
  -m comment --comment "$RULE_OWNER:reply" -j ACCEPT
```

For nftables-only Docker backends or routed IPv6, configure the equivalent administrator-owned forwarding rules. Remove per-slot rules by exact match (`iptables -D ...`) once the slot is retired.

## Audit storage, retention, and degradation

- **Privilege drop**: `vmm-helper net-audit` attaches the namespace NFLOG subscription, closes root descriptors, drops to node UID/GID with zero capabilities and `no-new-privileges`, and streams sanitized headers over its pipe. Reader errors never tear down firewall tables or VMs.
- **Bounded SQLite store (`egress-audit.sqlite`)**: observation-only (never permission authority), capped at 24 hours, 100,000 rows, and 48 MiB SQLite page ceiling. Queue bounds: 4,096 records (256 per namespace), 16,384 dedup keys (30 s denied-tuple dedup window).
- **Failure handling**:
  - If audit persistence writes fail, existing sandboxes keep their installed firewall untouched while new create/restore admission closes cleanly and diagnostics report `persistenceAvailable: false` (and Prometheus gauge `sandbox_node_egress_audit_persistence_available 0`).
  - If receipt or native nftables **integrity** fails verification, the node writes a durable SID-keyed `integrity_fences` record in the execution journal that blocks data access and new effects until exact-ID deletion settles custody.
- **No false negatives**: audit absence never proves zero traffic, and audit `allow` never proves upstream delivery.

## Source contract

- Egress compiler, protection table, domain DNS proxy, and transparent credential broker: [`internal/egress`](https://github.com/cwj2001/cellglen/tree/main/internal/egress), [`internal/egressdns`](https://github.com/cwj2001/cellglen/tree/main/internal/egressdns), and [`internal/egressbroker`](https://github.com/cwj2001/cellglen/tree/main/internal/egressbroker)
- Helper enforcement & privilege-dropped NFLOG reader: [`cmd/vmm-helper`](https://github.com/cwj2001/cellglen/tree/main/cmd/vmm-helper)
- Live 7-stage security demo (Stages 1, 2, 6, 7): [`examples/zero-trust-demo/`](https://github.com/cwj2001/cellglen/blob/main/examples/zero-trust-demo/README.md)

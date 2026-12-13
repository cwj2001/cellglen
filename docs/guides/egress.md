# Egress policy and DNS proxy

CellGlen denies workload egress by default. The node's root-owned helper policy sets the maximum permissions. A sandbox can request a subset at creation or replace its request while running. The execution node enforces the resulting policy with per-sandbox `nftables` rules, a DNS proxy for domain grants, and optional [credential brokering](credentials.md).

## Quick start: configure a node ceiling and allow a domain

<a id="1-set-the-nodes-root-egress-ceiling-etccellglenvmm-helperjson"></a>

### Configure the node ceiling

`cellglen init` and `cellglen cluster node-bundle` generate a deny ceiling. To enable selected destinations, prepare a **complete** candidate helper configuration. Keep the file in a private location that the caller can read during `--dry-run`:

```sh
umask 077
POLICY_DIR=$(mktemp -d /tmp/cellglen-policy.XXXXXXXX)
POLICY_FILE="$POLICY_DIR/vmm-helper.json"
cp /etc/cellglen/vmm-helper.json "$POLICY_FILE"
```

Edit the `egress` object in that copy. The example below permits TCP port `443` at the domains used in the next step. Replace the example resolver IP with a resolver reachable from the execution node. Replace documentation-only domain names with your real destinations when testing traffic. Preserve the deployment's other settings, including its complete `controlAddresses` inventory and any storage grants.

```json
{
  "egress": {
    "version": 1,
    "mode": "allowlist",
    "domains": [
      {"domain": "api.example.com", "protocol": "tcp", "ports": [[443, 443]]},
      {"domain": "*.cdn.example.com", "protocol": "tcp", "ports": [[443, 443]]},
      {"domain": "api.openai.com", "protocol": "tcp", "ports": [[443, 443]]}
    ],
    "dnsServers": ["192.0.2.53"]
  }
}
```

Preview the candidate as its owner. A dry run validates the file, not whether the node is clear for replacement. Before applying it, drain the worker with `cellglen node drain ID --wait` in a cluster; on a single host, block new admission at your application's entry point. Retire running and suspended sandboxes and local snapshots, publishing and verifying any checkpoints you need to keep first. Check `cellglen diagnostics backlog --node ID` and your saved operation and checkpoint receipts for unfinished work. Settle outstanding operations before applying the policy as root; the helper must have no remaining slot records.

```sh
cellglen host policy-apply --file "$POLICY_FILE" --dry-run &&
sudo cellglen host policy-apply --file "$POLICY_FILE"
```

Verify the new policy and check `cellglen diagnostics node ID` for admission restrictions. If `egress_ceiling_changed_requires_drain` persists after cleanup is complete, have the administrator restart the execution service (`node-agent` in a cluster, `local` for `cellglen up`) within the same host boot, then recheck. Once the new ceiling is active and the node is healthy, run `cellglen node ready ID` for a drained cluster worker before creating a test sandbox. On a single host, verify with a test sandbox before reopening external admission.

<a id="2-request-or-dynamically-update-egress-policy"></a>

### Request or update egress policy

Use the `python` template from the [single-host install](../getting-started/installation.md), or substitute a template configured on the deployment. For the SDK snippets, configure your bound CellGlen `client` as in the [E2B SDK examples](https://github.com/cwj2001/cellglen#use-with-official-e2b-sdks); use E2B `2.55.0`. The examples assume the controller has a default storage selection.

**JavaScript:**

```js
const sandbox = await client.Sandbox.create('python', {
  network: { allowOut: ['api.example.com', '*.cdn.example.com'] },
  retries: 0,
})
try {
  await sandbox.updateNetwork({ allowOut: ['api.openai.com'] })
  await sandbox.updateNetwork({}) // Reset workload egress to deny.
} finally {
  await client.Sandbox.kill(sandbox.sandboxId)
}
```

**Python** (include `allow_public_traffic: False` when providing create-time `network`):

```python
sandbox = client.Sandbox.create(
    template="python",
    network={"allow_public_traffic": False, "allow_out": ["api.example.com"]},
    retries=0,
)
try:
    print(sandbox.sandbox_id)
finally:
    client.Sandbox.kill(sandbox.sandbox_id)
```

**CLI** (requires `jq`):

```sh
if SID=$(cellglen sandbox create --template python --storage-mode none -o json |
  jq -er '.data.sandboxID'); then
  cellglen sandbox network set "$SID" --allow-out api.example.com
  cellglen sandbox network set "$SID" --allow-out api.openai.com
  cellglen sandbox network set "$SID" --clear
  cellglen -o json egress audit "$SID" --limit 25
  cellglen sandbox delete "$SID"
fi
```

`PUT /sandboxes/{id}/network` replaces the running sandbox's policy rather than merging it. Omitted fields are cleared. Success returns `204`; the node ceiling still applies. This does not change policies in already-recorded snapshots. See the [HTTP update contract](../reference/api.md#update-a-running-sandbox) and the [credential rules example](credentials.md).

<a id="3-inspect-the-forensic-egress--broker-audit-trail"></a>

### Inspect egress audit

Set `SID` to the exact ID of your sandbox before querying:

```sh
: "${SID:?Set SID to your sandbox ID}"
cellglen -o json egress audit "$SID" --limit 25
```

The response includes `verdict`, `ruleID`, `observedCount`, and, for broker events, non-secret `broker` metadata. Check `persistenceAvailable` and the reported drop, gap, and suppression counters when interpreting the result.

## Selector precedence and validation rules

Choose **either** the E2B selectors (`allow_internet_access` and `network` on create) **or** native `egress`. Native rules allow transport and port selection. Combining both selector types is rejected with `400`.

For E2B selectors, the requested permissions are `(baseline - denyOut) union allowOut`:

| Selection | Requested workload permissions |
| --- | --- |
| `allow_internet_access` omitted or `false`, no `allowOut` | None |
| `allow_internet_access: true`, no `allowOut` or `denyOut` | All TCP and UDP permitted by the node ceiling |
| Nonempty `allowOut`, no internet baseline | Only the listed destinations |
| Overlapping `allowOut` and `denyOut` | `allowOut` wins within the request, never over the node ceiling |

Selectors accept numeric IP/CIDR entries, exact domain names, and subdomain wildcards such as `*.cdn.example.com` (subdomains only, not `cdn.example.com`). E2B selectors do not accept URLs, explicit ports, or zone IDs. A nonempty request with no permitted intersection is rejected. See [node-bounded egress](../reference/api.md#node-bounded-egress) for request fields, limits, and effective policy metadata.

Read-only S3 dataset access is separate from workload egress. The operator must permit the endpoint in the helper's `egress.infrastructure` policy; see [storage bindings](storage.md) for setup.

## How the DNS proxy enforces domain grants

With domain grants, the sandbox uses the node DNS proxy at `172.30.0.1`; direct guest access to external resolvers is blocked. For allowed domains, the node checks answers from its configured resolvers before installing time-limited firewall entries. The proxy refuses answers that would bypass the sandbox policy or reach blocked addresses. When those entries expire, the answer does not grant new connections.

The helper protects cloud metadata, private and other special-use networks, and host and control-plane addresses independently of the workload selectors. Operators must list all controller, node-management, and data-gateway addresses, including public ones, in `controlAddresses` on each execution node. See the [helper configuration reference](../reference/configuration.md#firecracker-vmm-jail-etccellglenvmm-helperjson) for exceptions and IPv6 (disabled by default).

## Host forwarding prerequisite

A sandbox's own firewall `allow` does not guarantee delivery through the host firewall. On hosts where Docker or another firewall manager sets the host's `FORWARD` policy to `DROP`, traffic permitted inside the sandbox namespace may still be blocked.

Set `DEPLOY_DIR` to the execution host's deployment directory and run `cellglen doctor --dir "$DEPLOY_DIR"`. Before testing egress, review `host_ip_forward` (IPv4 forwarding) as well as `host_forward_policy` (host firewall forwarding). If the host also requires a forwarding rule, have the administrator limit it to the sandbox interface, verified destinations and uplink, and established reply traffic. Do not flush the host firewall or enable blanket forwarding.

## Audit storage, retention, and degradation

The node's audit reader drops privileges after attaching to NFLOG and forwards sanitized packet metadata, not payloads. Broker records contain request metadata, not headers, query parameters, or credentials. The node's SQLite audit store (`egress-audit.sqlite`) has limits of 24 hours, 100,000 rows, and 48 MiB of database pages. It can evict records sooner to stay within these limits.

If audit persistence is unavailable, the node refuses new sandbox creation or restore that requires it; existing firewall rules remain in place. If the node cannot verify a sandbox's network policy, it can block access to that sandbox until deletion by exact ID completes. See [owned-resource release](../operations/troubleshooting.md#owned-resource-release-after-an-uncertain-operation).

**Audit limitations:** Audit records have bounded retention and may be dropped if collection or persistence fails. Missing records do not prove no traffic occurred, and an `allow` record does not prove upstream delivery.

## Source references

- Egress compiler, DNS proxy, and credential broker: [`internal/egress`](https://github.com/cwj2001/cellglen/tree/main/internal/egress), [`internal/egressdns`](https://github.com/cwj2001/cellglen/tree/main/internal/egressdns), and [`internal/egressbroker`](https://github.com/cwj2001/cellglen/tree/main/internal/egressbroker)
- Helper enforcement and NFLOG reader: [`cmd/vmm-helper`](https://github.com/cwj2001/cellglen/tree/main/cmd/vmm-helper)
- [Sandbox isolation and credential-brokering demo](https://github.com/cwj2001/cellglen/blob/main/examples/zero-trust-demo/README.md)

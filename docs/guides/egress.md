# Egress policy and DNS proxy

CellGlen denies workload egress by default. The node's root-owned helper policy sets the maximum ceiling; each sandbox requests a subset at create time or updates it live. The worker enforces the intersection via per-sandbox `nftables`, a per-slot DNS proxy, and optional [credential brokering](credentials.md).

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/egress-dns-enforcement-light.svg#gh-light-mode-only" alt="Egress policy intersection between Sandbox Policy and Root Ceiling into default-drop Slot nftables, followed by Host DNS Proxy at 172.30.0.1:53 returning REFUSED on disallowed IPs or installing a timed nftables grant with a clamped DNS reply" />
  <img src="../public/diagrams/egress-dns-enforcement-dark.svg#gh-dark-mode-only" alt="Egress policy intersection between Sandbox Policy and Root Ceiling into default-drop Slot nftables, followed by Host DNS Proxy at 172.30.0.1:53 returning REFUSED on disallowed IPs or installing a timed nftables grant with a clamped DNS reply" />
</p>

## Quick start: allow a domain

<a id="1-set-the-nodes-root-egress-ceiling-etccellglenvmm-helperjson"></a>

### Configure the node ceiling

`cellglen init` and `cluster node-bundle` default to a deny ceiling. Copy the installed `/etc/cellglen/vmm-helper.json` to a private file (`0700` dir, `0600` file), edit its `egress` block (preserving `controlAddresses` and storage grants; replace the example resolver IP and domains), then apply while drained:

```sh
umask 077
POLICY_DIR=$(mktemp -d /tmp/cellglen-policy.XXXXXXXX)
POLICY_FILE="$POLICY_DIR/vmm-helper.json"
cp /etc/cellglen/vmm-helper.json "$POLICY_FILE"
```

```json
{
  "egress": {
    "version": 1,
    "mode": "allowlist",
    "domains": [
      {"domain": "api.example.com", "protocol": "tcp", "ports": [[443, 443]]},
      {"domain": "*.cdn.example.com", "protocol": "tcp", "ports": [[443, 443]]},
      {"domain": "reports.example.com", "protocol": "tcp", "ports": [[443, 443]]}
    ],
    "dnsServers": ["192.0.2.53"]
  }
}
```

Preview the change as administrator. For `drain-required` changes, drain the node (`cellglen node drain ID --wait`, or block admission on a single host), retire running/suspended sandboxes and local snapshots (publishing any needed checkpoints first), and confirm `cellglen diagnostics backlog --node ID` is empty before applying:

```sh
sudo cellglen host policy-apply --file "$POLICY_FILE" --dry-run &&
sudo cellglen host policy-apply --file "$POLICY_FILE"
```

- `--dry-run` checks the installed authority and candidate without publishing. `live` does not require draining; `drain-required` needs empty slots; `rejected` requires correcting the reported blocker. The actual apply checks again.
- Verify the new policy and check `cellglen diagnostics node ID` for admission restrictions (if `egress_ceiling_changed_requires_drain` persists after cleanup is complete, restart `node-agent` or `local` within the same boot and recheck). Once the node is healthy, run `cellglen node ready ID` for any drained cluster worker before creating a test sandbox (on a single host, test before reopening external admission).

<a id="2-request-or-dynamically-update-egress-policy"></a>

### Request or update egress policy

Examples assume the `python` template from [Single-host install](../getting-started/installation.md), E2B `2.55.0` bound `client` ([quickstart](../getting-started/quickstart.md)), and a default storage selection:

**JavaScript:**

```js
const sandbox = await client.Sandbox.create('python', {
  network: { allowOut: ['api.example.com', '*.cdn.example.com'] },
  retries: 0,
})
try {
  await sandbox.updateNetwork({ allowOut: ['reports.example.com'] })
  await sandbox.updateNetwork({}) // Reset workload egress to deny.
} finally {
  await client.Sandbox.kill(sandbox.sandboxId)
}
```

**Python** (always pass `allow_public_traffic: False` with create-time `network`):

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
  cellglen sandbox network set "$SID" --allow-out reports.example.com
  cellglen sandbox network set "$SID" --clear
  cellglen -o json egress audit "$SID" --limit 25
  cellglen sandbox delete "$SID"
fi
```

`PUT /sandboxes/{id}/network` **replaces** the running policy (omitted fields are cleared; returns `204`; does not alter existing snapshots — see [HTTP update contract](../reference/api.md#update-a-running-sandbox) and [credential rules](credentials.md)).

<a id="3-inspect-the-forensic-egress--broker-audit-trail"></a>

### Inspect egress audit

```sh
: "${SID:?Set SID to your sandbox ID}"
cellglen -o json egress audit "$SID" --limit 25
```

Check `verdict`, `ruleID`, `observedCount`, non-secret `broker` metadata, `persistenceAvailable`, and drop/gap/suppression counters.

## Selector precedence and validation

Choose **either** E2B selectors (`allow_internet_access` / `network`) **or** native `egress` (which supports protocol/port selection); combining both returns `400`. E2B selectors evaluate `(baseline - denyOut) ∪ allowOut` intersected with the node ceiling:

| Selection | Requested workload permissions |
| --- | --- |
| `allow_internet_access` omitted/`false`, no `allowOut` | None |
| `allow_internet_access: true`, no `allowOut`/`denyOut` | All TCP and UDP allowed by the node ceiling |
| Nonempty `allowOut`, no internet baseline | Listed destinations only |
| Overlapping `allowOut` and `denyOut` | `allowOut` wins within the request, never over the node ceiling |

- Accepts numeric IP/CIDR, exact domains, and subdomain wildcards (`*.cdn.example.com` matches subdomains only, not `cdn.example.com`). E2B selectors reject URLs, explicit ports, and zone IDs; a nonempty request with an empty intersection is rejected ([node-bounded egress](../reference/api.md#node-bounded-egress)).
- Read-only S3 `/dataset` endpoints are configured separately under `egress.infrastructure` ([storage bindings](storage.md)).

## DNS proxy & anti-rebinding

- Domain grants block direct external port `53` and force guest DNS through the worker's per-slot proxy at `172.30.0.1:53`.
- Before replying to an allowed direct domain, the worker checks upstream answers against protected prefixes (cloud metadata, private/special-use networks, host and `controlAddresses` — list all controller/worker/gateway IPs) and installs millisecond-timed kernel nftables grants. Expired grants stop admitting new connections.
- **Private DNS resolvers**: if `dnsServers` points to an RFC1918 or other protected IP range, explicitly allow that resolver on both TCP and UDP port `53` in `egress.protectedAllow` and validate the candidate policy with `--dry-run` before applying ([helper config reference](../reference/configuration.md#firecracker-vmm-jail-etccellglenvmm-helperjson) for `protectedAllow` and opt-in IPv6).
- **Sandbox isolation**: `protectedAllow` can permit a private service such as `10.20.30.40:8080`, but never opens same-host sandbox slot networks or the tap gateway to workload traffic. This applies to both numeric destinations and domain answers, even with a broad `10.0.0.0/8` exception.

## Host forwarding prerequisite

Even when a sandbox firewall allows a packet, hosts running Docker or another firewall manager with `FORWARD` set to `DROP` can drop it. Run `cellglen doctor --dir "$DEPLOY_DIR"` and check `host_ip_forward` and `host_forward_policy`; if adding a host rule, scope it to sandbox interfaces, verified destinations/uplink, and established replies (never flush the firewall or enable blanket forwarding).

## Audit storage, retention, and degradation

DNS refusals appear as `dns_refused_window` records with the name, query type, refusal reason and count. One-second windows retain up to 64 distinct keys per sandbox birth; excess names collapse into `_overflow_` and increase the suppressed counter. A full domain timeout set refuses new grants without fencing the sandbox. Watch `sandbox_node_egress_domain_set_full_refusals_total`.

New sets hold 256 addresses by default. Set `maxDomainSetElements` in `vmm-helper.json` (Helm sidecar: `nodeAgent.vmmHelper.maxDomainSetElements`) to choose a capacity from 1 to 1024. Installed sets, including legacy 32-entry sets, keep their capacity until the policy is replaced.

- **Sanitized & bounded**: `vmm-helper daemon` opens each slot's NFLOG netlink socket inside the sandbox namespace and passes the FD over `SCM_RIGHTS` to unprivileged `cellglen` for in-process netpoller multiplexing (legacy `vmm-helper net-audit` fallback drops privileges after binding NFLOG). Audit stores metadata only (no payloads, headers, query strings, or secrets) in `egress-audit.sqlite`, bounded to **24 h, 100,000 rows, and 48 MiB** of SQLite pages (evicting older entries earlier as needed).
- **Failure modes**: if audit persistence is unavailable, new creates/restores requiring it are refused while existing firewalls remain active. Unverified sandbox policy enforcement blocks sandbox access until deleted by exact ID ([owned-resource release](../operations/troubleshooting.md#owned-resource-release-after-an-uncertain-operation)).
- **Scope**: audit logs are best-effort and bounded — eviction drops older entries, and an `allow` verdict records firewall admission rather than upstream delivery.

## Related

- [Sandbox isolation and credential-brokering demo](https://github.com/cwj2001/cellglen/blob/main/examples/zero-trust-demo/README.md)

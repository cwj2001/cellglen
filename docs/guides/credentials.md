# Secretless credential brokering

CellGlen's **Transparent Selective-SNI Egress Credential Broker** lets AI agents and unmodified tools (`curl`, Python `requests`/`openai`, Node.js `fetch`, `git`) call authenticated HTTPS APIs without real API keys ever entering guest RAM, ext4 disks, environment variables, or VM snapshots.

There are **no sidecar containers, no eBPF programs, and no guest proxy environment variables**. Brokering runs directly on each slot's existing host-side network boundary inside the execution node.

## Two ways to register credentials (same zero-sidecar broker)

| Mode | Best for | Storage & lifecycle |
| --- | --- | --- |
| **1. E2B Online Write-Only Secret Vault + `network.rules`** (`/secrets`, `Secret.*`, `cellglen secret`) | Online dynamic credential registration, secret rotation, wildcard domains (`*.example.com`), and live mid-run updates via `PUT /sandboxes/{id}/network`. | AES-256-GCM encrypted at rest in SQLite (`dataDir/secrets.sqlite`) or PostgreSQL (`cluster_secrets`). Single-host startup auto-generates `dataDir/secrets.key` only for an empty vault when no key or override is configured. If a populated vault loses its key, restore the original or point `CELLGLEN_SECRETS_KEY_FILE` to it before restarting. `cluster init` creates the private `0600` `data/secrets.key`, and `cluster controller-bundle` shares it with HA replicas. If using `CELLGLEN_SECRETS_KEY_FILE`, configure the same key in every controller's service environment. Secrets are sent over mTLS to **RAM-only** per-sandbox broker sessions—never written to worker disk, journals, snapshots, or audit logs, and zeroed in memory on delete/expiry/clear. |
| **2. Operator Static `egressBroker` `secretFile` Routes** (`--credential`) | Strict operator-pinned origins with custom ports, private CA bundles, method/path allowlists, and `cg_ph_...` guest placeholder verification. | `0600` files owned by the execution node service user, gated by `/etc/cellglen/vmm-helper.json` `egress.credentialRoutes`. |

### Quickstart: E2B Write-Only Secret Vault + Dynamic `network.rules`

No static `egressBroker` config is required—only a node egress ceiling permitting the target destination domain (or `mode: "allow"`):

```js
import { Sandbox, Secret } from 'e2b'

// 1. Register a write-only secret (never returned by GET /secrets)
await Secret.create('openai', process.env.OPENAI_API_KEY)

// 2. Inject Authorization on the host boundary at create time (rules never grant network access alone)
const sandbox = await Sandbox.create('base', {
  network: {
    allowPublicTraffic: false,
    allowOut: ['api.openai.com'],
    rules: {
      'api.openai.com': [
        { transform: { headers: { Authorization: `Bearer ${Secret.fill('openai')}` } } },
      ],
    },
  },
})

// 3. Or rotate / add / revoke credentials live while the sandbox is running
await Secret.update('openai', process.env.OPENAI_API_KEY_V2)
await sandbox.updateNetwork({
  allowOut: ['api.openai.com'],
  rules: {
    'api.openai.com': [
      { transform: { headers: { Authorization: `Bearer ${Secret.fill('openai')}` } } },
    ],
  },
})
```

Equivalent `cellglen` CLI commands (reading secret values strictly from `--value-stdin` or a `0600` `--value-file`, never command-line arguments):

```sh
printf '%s' "$OPENAI_API_KEY" | cellglen secret create openai --value-stdin
cellglen secret list
cellglen sandbox network set "$SID" \
  --allow-out api.openai.com \
  --rule 'api.openai.com:Authorization=Bearer ${e2b.secrets.openai}'
cellglen secret delete openai
```

---

## How selective-SNI brokering works

1. **Per-slot synthetic DNS & firewall**: for every credential route granted to a sandbox, CellGlen's per-slot node DNS proxy (`172.30.0.1:53`) resolves that route's exact origin hostname to the slot gateway (`172.30.0.1`), and the slot's `nftables` ruleset permits guest TCP strictly to `172.30.0.1` on the granted origin port(s) (typically `443`).
2. **In-RAM ephemeral CA auto-wired by `cellglen-envd`**: before the guest executes, the node generates a fresh per-sandbox ephemeral CA in host RAM (its private key never touches disk or the guest) and passes only the public CA PEM and per-sandbox `cg_ph_<24-hex>` placeholder values to `cellglen-envd`.
3. **Selective-SNI TLS termination**: the node binds an unprivileged per-slot TLS listener pinned to that slot's host interface and guest IP. During each TLS `ClientHello`, the broker verifies live sandbox authorization, lease deadline, and integrity status, checks that the requested SNI matches a route granted to this sandbox, and mints a leaf certificate on the fly from that sandbox's ephemeral CA. Ungranted or missing SNIs abort the TLS handshake immediately before completion.
4. **Host-side secret injection**: after validating every anti-exfiltration invariant below, the broker strips the guest's placeholder header, reads the real secret from its private `0600` host `secretFile`, injects it strictly on the outbound TLS 1.2+ host-to-upstream request, wipes the secret bytes in memory, and streams the upstream response (including LLM Server-Sent Events) back to the guest.

Non-credentialed domains allowed via normal [egress policy](egress.md) rules bypass the broker entirely and flow directly through the slot's kernel `nftables` ruleset.

## Operator configuration

Credential brokering requires two host-side declarations: the root egress ceiling in `/etc/cellglen/vmm-helper.json` and the host secret routes in `egressBroker` (inside single-host `sandboxd.json`, or inside each worker's `node-agent.json` — remote controllers reject top-level `egressBroker`).

### 1. Permit route names in `/etc/cellglen/vmm-helper.json`

Add the allowed canonical route slugs to `egress.credentialRoutes` and apply atomically while drained using `sudo cellglen host policy-apply`:

```json
{
  "egress": {
    "version": 1,
    "mode": "deny",
    "credentialRoutes": ["openai", "github"]
  }
}
```

### 2. Define `egressBroker` routes on the execution node

Store each upstream API key in a dedicated regular, single-link, mode `0600` file owned by the service user (at most `16 KiB`, trailing newline trimmed automatically):

```sh
install -d -m 0700 /srv/cellglen-secrets
printf '%s\n' "$OPENAI_KEY" > /srv/cellglen-secrets/openai.secret
chmod 0600 /srv/cellglen-secrets/openai.secret
```

Then configure `egressBroker` in `sandboxd.json` (single-host local mode) or `node-agent.json` (multi-node worker):

```json
{
  "egressBroker": {
    "maxInFlightPerSlot": 16,
    "maxRequestBodyBytes": 10485760,
    "upstreamTimeoutSeconds": 30,
    "routes": [
      {
        "name": "openai",
        "origin": "https://api.openai.com",
        "headerName": "Authorization",
        "headerPrefix": "Bearer ",
        "secretFile": "/srv/cellglen-secrets/openai.secret",
        "envVar": "OPENAI_API_KEY",
        "allowedMethods": ["GET", "POST"],
        "allowedPathPrefixes": ["/v1/"]
      },
      {
        "name": "internal-llm",
        "origin": "https://llm.internal.example:8443",
        "headerName": "X-Api-Key",
        "secretFile": "/srv/cellglen-secrets/internal-llm.secret",
        "envVar": "INTERNAL_LLM_KEY",
        "caFile": "/srv/cellglen-secrets/internal-ca.pem",
        "allowPrivateUpstream": true,
        "allowedPrivateCIDRs": ["10.42.7.8/32"]
      }
    ]
  }
}
```

Validate offline with `cellglen config check` and `cellglen doctor --dir <deploy-dir>` before starting or restarting the service.

### Route and broker fields

| Field | Requirement / default | Purpose |
| --- | --- | --- |
| `routes` | Required (`1..64`) | Unique canonical route names (`[a-z0-9][a-z0-9_-]{0,63}`) and unique `(host, port)` origins. |
| `routes[].origin` | Required | Exact `https://host[:port]` origin with a canonical DNS hostname (no raw IP literals, path, query, fragment, userinfo, or port `53`). |
| `routes[].headerName` | Required | HTTP header injected on outbound requests (forbids hop-by-hop headers, `Host`, and `Content-Length`). |
| `routes[].headerPrefix` | Optional (`""`) | Literal prefix prepended before the placeholder/secret (for example `"Bearer "`). |
| `routes[].secretFile` | Required | Canonical absolute path to an owned single-link regular `0600` host file (`<=16 KiB`). |
| `routes[].envVar` | Optional | Guest environment variable injected with a fresh per-sandbox `cg_ph_<24-hex>` placeholder (forbids reserved vars such as `PATH`, `HOME`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`). |
| `routes[].requirePlaceholder` | Optional | Static placeholder override (unique across routes) instead of auto-generated `cg_ph_...`. |
| `routes[].allowedMethods` | Optional (all supported) | Uppercase allowlist from `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` (`CONNECT`/`TRACE` always refused). |
| `routes[].allowedPathPrefixes` | Optional (any path) | Canonical segment-boundary prefixes starting with `/` (e.g. `"/v1/"` matches `"/v1/models"` but not `"/v1"` or `"/v10/..."`). |
| `routes[].caFile` | Optional | Canonical absolute path to a PEM CA bundle (`<=1 MiB`) for verifying private upstream TLS servers. |
| `routes[].allowPrivateUpstream` & `allowedPrivateCIDRs` | Paired opt-in (default `false`) | Explicitly permit dialing private/loopback upstream CIDRs (up to 16 prefixes). Catch-all `/0`, cloud metadata (`169.254.169.254`, `fd00:ec2::254`), slot subnets, and non-unicast ranges are always refused. |
| `maxInFlightPerSlot` | Default `16` (`1..64`) | Concurrent brokered requests per sandbox slot. |
| `maxRequestBodyBytes` | Default `10 MiB` (`1 B..64 MiB`) | Maximum guest request body buffered/forwarded to upstream. |
| `upstreamTimeoutSeconds` | Default `30` (`1..300`) | Upstream response-header timeout (streaming body reads continue until complete or revoked). |
| `protectedPrefixes` | Optional (max `256`) | Extra host/deployment CIDRs denied to broker upstreams. |

## Ephemeral CA auto-wiring inside `cellglen-envd`

When a sandbox has one or more granted credential routes, `cellglen-envd` automatically configures guest trust and placeholders before any user command runs:

- Writes the sandbox's public ephemeral CA PEM to `/run/cellglen-broker/ca.pem` (`0444`) and a combined system + ephemeral bundle to `/run/cellglen-broker/ca-bundle.pem` (`0444`), preserving the pristine original system bundle in `/run/cellglen-broker/system-ca.pem`.
- Atomically updates `/etc/ssl/certs/ca-certificates.crt` when writable so Go, Rust, and other binaries that ignore CA environment variables also trust the ephemeral CA.
- Populates default guest process environment variables automatically:
  - `SSL_CERT_FILE=/run/cellglen-broker/ca-bundle.pem`
  - `REQUESTS_CA_BUNDLE=/run/cellglen-broker/ca-bundle.pem`
  - `CURL_CA_BUNDLE=/run/cellglen-broker/ca-bundle.pem`
  - `NODE_EXTRA_CA_CERTS=/run/cellglen-broker/ca.pem`
  - `GIT_SSL_CAINFO=/run/cellglen-broker/ca-bundle.pem`
  - Every granted route's configured `envVar` set to its per-sandbox `cg_ph_<24-hex>` placeholder.

## Create sandboxes with credential routes

### CLI (`cellglen sandbox create --credential`)

Pass repeatable `--credential <name>` flags. By default this creates a deny-all workload sandbox whose **only** outbound capability is the requested credential route(s):

```sh
SID=$(cellglen -o json sandbox create --storage-mode none --credential openai | jq -r '.data.sandboxID')

# Inside the VM, only a synthetic placeholder exists — zero real secret bytes
cellglen exec run "$SID" -- printenv OPENAI_API_KEY
# cg_ph_9f4b2c...

# Unmodified curl and SDKs call the real API transparently over HTTPS
cellglen exec run "$SID" -- sh -c \
  'curl -fsS -H "Authorization: Bearer $OPENAI_API_KEY" https://api.openai.com/v1/models | head -c 200'

# Delete cleanly when finished
cellglen sandbox delete "$SID"
```

### HTTP API (`POST /v2/sandboxes`)

Use the native `egress` object (`credentialRoutes` cannot be mixed with E2B `allow_internet_access` or `network`; omitting `egress.mode` defaults to `"deny"` when `credentialRoutes` is set):

```json
{
  "templateID": "python",
  "storageMode": "none",
  "egress": {
    "mode": "deny",
    "credentialRoutes": ["openai"]
  }
}
```

To combine credential brokering with regular domain/CIDR egress in the same sandbox, use `"mode": "allowlist"` alongside `domains` or `rules`:

```json
{
  "templateID": "python",
  "storageMode": "none",
  "egress": {
    "mode": "allowlist",
    "domains": [{"domain": "pypi.org", "protocol": "tcp", "ports": [[443, 443]]}],
    "credentialRoutes": ["openai"]
  }
}
```

Public API responses (`POST /v2/sandboxes`, `GET /sandboxes/{id}`) expose **only** canonical route names under `egress.credentialRoutes`—never secrets, `secretFile` paths, origins, headers, or placeholders.

## Anti-exfiltration and lifecycle invariants

| Threat / Boundary | CellGlen Enforcement |
| --- | --- |
| **Domain fronting / SNI-Host confusion** | Every request must match `parseRequestHostPort(Host) == (TLS SNI, route port)`; mismatches return HTTP `403` (`host_sni_mismatch`). |
| **Ungranted SNI probing** | `GetConfigForClient` aborts the TLS handshake immediately (`sni_not_granted`) without minting a leaf certificate. |
| **Cross-route placeholder exfiltration** | Sending route A's `cg_ph_...` placeholder to route B in any header name/value, decoded path, or raw/decoded query returns HTTP `403` (`cross_route_placeholder_exfiltration`) before upstream contact. |
| **Missing or forged target placeholder** | Constant-time comparison against expected `headerPrefix + placeholder`; mismatch returns HTTP `403` (`placeholder_mismatch`). |
| **Path traversal & smuggling** | Rejects proxy-form URLs, `..`/`.` segments, `//`, backslashes, and percent-encoded delimiters (`%2e`, `%2f`, `%5c`, `%00`) with HTTP `400`. |
| **3xx credential redirect leakage** | The outbound HTTP client never follows redirects (`301`/`302`/`307`/`308` are returned verbatim to the guest). |
| **SSRF / metadata / host bypass** | Upstream dialer ignores `HTTP_PROXY`/`HTTPS_PROXY`, enforces TLS 1.2+, and blocks metadata, host/control topology, and private ranges unless explicitly paired `allowPrivateUpstream` + `allowedPrivateCIDRs`. |
| **Active stream cutoff (expiry / delete / suspend)** | Active broker requests and SSE streams bind to the owning node's live lease timer and stream registry, aborting in milliseconds upon expiry (`410`), deletion, suspension, capture, or integrity fence. |
| **Snapshots & checkpoints** | Real secrets never enter guest RAM or disk. Captures strip `credentialRoutes` so default restore inherits **zero** credential routes and purges the old ephemeral CA and placeholder env vars (restoring pristine `/etc/ssl/certs/ca-certificates.crt`). Passing explicit `--credential <name>` (or `{"credentialRoutes": [...]}`) on `snapshot restore` or `checkpoint restore` mints a fresh ephemeral CA and fresh placeholders for the restored sandbox. |

## Forensic audit (`cellglen egress audit`)

Every broker allow and deny decision is persisted into the node's bounded egress audit store alongside kernel NFLOG records and can be inspected via CLI or REST:

```sh
cellglen -o json egress audit "$SID" --limit 50
```

Broker records carry `kind: "broker_request"`, `class: "broker"`, `ruleID: "broker:<route>"` (or `"broker:denied"`), `verdict: "allow" | "deny"`, and a strictly non-secret `broker` object (`host`, `port`, `method`, `status`, `reason`)—never secret values, `secretFile` paths, `cg_ph_...` placeholders, headers, query parameters, or payloads.

To verify credential brokering, anti-exfiltration, and clean audit records end-to-end against your deployment, run Stage 7 of the [7-stage zero-trust & secretless security demo](https://github.com/cwj2001/cellglen/blob/main/examples/zero-trust-demo/README.md).

## Source contract

- Transparent selective-SNI broker, config, CA, and SSRF dialer: [`internal/egressbroker`](https://github.com/cwj2001/cellglen/tree/main/internal/egressbroker)
- Node per-slot broker attachment, session rotation, and audit bridge: [`internal/nodeagent/egress_broker.go`](https://github.com/cwj2001/cellglen/blob/main/internal/nodeagent/egress_broker.go)
- Guest ephemeral CA & placeholder wiring: [`internal/envd/broker_ca.go`](https://github.com/cwj2001/cellglen/blob/main/internal/envd/broker_ca.go)
- Route-name policy & capture stripping: [`internal/egress/credential.go`](https://github.com/cwj2001/cellglen/blob/main/internal/egress/credential.go)

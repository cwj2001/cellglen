# Brokered API credentials

CellGlen injects credentials into approved outbound HTTPS requests on the execution host so raw API keys stay out of guest config:

| Mode | Where the value lives | How the sandbox uses it |
| --- | --- | --- |
| **Dynamic vault rules** | Controller's encrypted, write-only `/secrets` vault | `network.rules` on create, or `rules` in live `updateNetwork` |
| **Static routes** | Operator-managed `0600` `secretFile` on the execution node | Named `egress.credentialRoutes` grant (`--credential` in CLI) |

The two modes share the host broker engine but have separate stores — creating a vault secret does not define a static route.

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/credential-broker-flow-light.svg#gh-light-mode-only" alt="Selective-SNI credential brokering across Untrusted Guest microVM, Execution Host node-agent, and External HTTPS: ordinary allowed domains pass directly via timed nftables grants with zero TLS inspection while brokered domains route to the Host TLS Broker, which reads credentials from the Host Secret Store and injects headers over an independent SSRF-safe upstream TLS connection" />
  <img src="../public/diagrams/credential-broker-flow-dark.svg#gh-dark-mode-only" alt="Selective-SNI credential brokering across Untrusted Guest microVM, Execution Host node-agent, and External HTTPS: ordinary allowed domains pass directly via timed nftables grants with zero TLS inspection while brokered domains route to the Host TLS Broker, which reads credentials from the Host Secret Store and injects headers over an independent SSRF-safe upstream TLS connection" />
</p>

## 1. Use dynamic vault rules

**Prerequisites**:
- Operator allows `api.openai.com` on TCP `443` with DNS resolvers in the node's [egress ceiling](egress.md) (no `egressBroker` config is needed for standard public HTTPS upstreams; see [`dynamicCAFile` / `dynamicAllowedPrivateCIDRs`](../reference/configuration.md#egress-credential-broker) for private upstreams).
- Node.js 22+ and `e2b@2.55.0`. Export `CELLGLEN_API_URL`, `CELLGLEN_API_KEY` (and `CELLGLEN_SANDBOX_URL` if separate), `OPENAI_API_KEY`, `OPENAI_API_KEY_V2`, and `NODE_EXTRA_CA_CERTS` (for a private CA, **before** starting Node.js).

Use bound `client.Secret` methods (`python` template, default storage configured):

```js
import { E2B } from 'e2b'

const apiUrl = process.env.CELLGLEN_API_URL
const sandboxUrl = process.env.CELLGLEN_SANDBOX_URL || apiUrl
const client = new E2B({ apiUrl, sandboxUrl, apiKey: process.env.CELLGLEN_API_KEY, retries: 0 })

await client.Secret.create('openai', process.env.OPENAI_API_KEY)

const policy = {
  allowOut: ['api.openai.com'],
  rules: {
    'api.openai.com': [
      { transform: { headers: { Authorization: `Bearer ${client.Secret.fill('openai')}` } } },
    ],
  },
}

const sandbox = await client.Sandbox.create('python', {
  timeoutMs: 300_000,
  network: { ...policy, allowPublicTraffic: false },
  retries: 0,
})
try {
  // The guest sends no Authorization header.
  await sandbox.commands.run('curl -fsS --max-time 10 https://api.openai.com/v1/models >/dev/null')

  await client.Secret.update('openai', process.env.OPENAI_API_KEY_V2)
  await sandbox.updateNetwork(policy) // Resolve the new value for this running sandbox.
  await sandbox.updateNetwork({})     // Remove rules and reset egress to deny.
} finally {
  await client.Sandbox.kill(sandbox.sandboxId)
}
```

- **Lost replies**: [inspect uncertain outcomes](../reference/limits.md#handling-timeouts-and-uncertain-outcomes) rather than replaying create.
- **Rotation & session loss**: Updating or deleting `/secrets` does **not** alter running sandboxes — replace the **complete** network policy to pick up a new value (and revoke exposed keys at the provider). Dynamic values live in worker RAM only; after a restart or hibernation loss, matching routes fail closed until the full policy is reapplied.
- **Vault storage**: AES-256-GCM in `secrets.sqlite` (local) or `cluster_secrets` (PostgreSQL); API returns metadata only. Back up the vault and its original key (`dataDir/secrets.key` or `CELLGLEN_SECRETS_KEY_FILE`) separately ([vault key config](../reference/configuration.md#secret-vault-key)).

### Select credentials with placeholders

Upgrade node agents **before** the controller. Creation with substitutions requires a node advertising `dynamicPlaceholderSubstitutions`; updates on older nodes return `501`. Use `network.rules` on create, or send this full replacement to `PUT /sandboxes/{id}/network`:

```json
{
  "allowOut": ["api.example.com"],
  "rules": {
    "api.example.com": [
      {"transform": {"headers": {"X-Tenant": "team-a"}}},
      {
        "match": {"methods": ["POST"], "pathPrefixes": ["/v1/"]},
        "transform": {"substitutions": [
          {"placeholder": "cg_acct_a_token", "value": "${e2b.secrets.account_a}", "envVar": "ACCT_A_KEY", "surfaces": ["header", "body"], "headerNames": ["Authorization"]},
          {"value": "${e2b.secrets.account_b}", "envVar": "ACCT_B_KEY", "surfaces": ["header", "query", "path"], "queryParams": ["api_key"]}
        ]}
      }
    ]
  }
}
```

The guest can send `Authorization: Bearer $ACCT_A_KEY` or `Authorization: Bearer $ACCT_B_KEY` to the same endpoint, or use both placeholders in one request. The broker replaces occurrences once, only on the selected host, method, path and surfaces. Keep unconditional fixed headers in a separate rule when using `match`. Named `credentialRoutes` still use one exact header, not these substitution rules.

- **Placeholders**: specify 12–128 URL-unreserved characters (`A-Z a-z 0-9 . _ ~ -`); `cg_ph_` tokens must be at least 30 characters. Omit `placeholder` to generate a fresh token for a required `envVar`. Tokens cannot overlap, even by case-insensitive substring. Each environment key must be unique and unprotected; the sandbox has 64 broker environment slots including named routes.
- **Values**: 4–16,384 UTF-8 bytes after expansion, without ASCII controls. Path credentials cannot contain `/` or `\`. Prefer vault references. Avoid URL surfaces if the upstream logs URLs.
- **Surfaces**: default `header`. Restrict eligible headers with `headerNames` (case insensitive) and query **values** with `queryParams` (case sensitive), up to 32 selectors each. Fixed, framing, proxy, connection and media headers cannot be substitution targets. Changed path segments and query/form values are URL-encoded. JSON string values are escaped; JSON, query and form keys are never targets.
- **Body handling**: only a matching `body` rule enables inspection. Uncompressed JSON (`application/json` or `application/*+json`, UTF-8) and `application/x-www-form-urlencoded` input and output are limited to 1 MiB or `maxRequestBodyBytes`, whichever is smaller. Compressed, multipart and other opaque bodies stream **unchecked and unchanged**. A placeholder on an inspected but unauthorized surface returns `403`.
- **Limits**: 48 rules, 16 fixed headers and 32 substitutions per host; 64 substitutions per sandbox. Canonical rules including base64-encoded values must fit 65,507 bytes. A rewritten header value or path is limited to 16 KiB, the query to 64 KiB.
- **Rotation**: reuse an explicit token in the replacement policy to rotate a key without restarting a running process. Existing broker connections are dropped; reconnect to use the new key. Only newly started processes receive new environment defaults. Omitted rules are cleared. A rejected admission leaves the old policy intact; an uncertain outcome after application starts requires reconciliation.
- **Hibernation**: configure `dynamicRulesKeyFile` to carry rules through hibernation. Substitutions require a v2 envelope; nodes without support or the matching key cannot resume it. Without a key at freeze time, reapply dynamic rules after hibernation.

### Rotate or clear a rule with the CLI

Pass secrets via `--value-stdin` or `--value-file` (never as CLI arguments; use `secret create` for initial registration; set `CELLGLEN_CONFIG` / `CELLGLEN_PROFILE` if targeting a non-default profile):

```sh
printf '%s' "$OPENAI_API_KEY_V2" | cellglen secret update openai --value-stdin &&
cellglen sandbox network set "$SID" \
  --allow-out api.openai.com \
  --rule 'api.openai.com:Authorization=Bearer ${e2b.secrets.openai}'
```

Clear rules with `cellglen sandbox network set "$SID" --clear` and delete finished sandboxes with `cellglen sandbox delete "$SID"` (neither deletes the vault entry).

## 2. Configure static routes (operator-managed)

Named routes use matching names (e.g., `openai`) in worker policy and the sandbox grant:

1. **Check the static helper ceiling.** With the default `allowCredentialBroker`, adding an HTTPS route does not require changing the helper. Explicit `false` retains the legacy `egress.credentialRoutes` restriction. See [drain requirements](egress.md#configure-the-node-ceiling).
2. **Store the secret & define `egressBroker` on the execution node** (`config/sandboxd.json` local or `config/node-agent.json` cluster; remote controllers reject top-level `egressBroker`):
   - Place the key in a service-user-owned `0700` dir as a nonsymlink, single-link regular `0600` file (max 16 KiB; one trailing LF/CRLF stripped). Back up separately.
   ```json
   {
     "egressBroker": {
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
         }
       ]
     }
   }
   ```
3. **Validate before starting/restarting**:
   ```sh
   # Single-host:
   cellglen config check --local --controller "$HOME/cellglen-local/config/sandboxd.json"
   cellglen doctor --dir "$HOME/cellglen-local"

   # Cluster (stage private copies of controller + all workers on one host; run doctor on each worker):
   cellglen config check --controller "$CHECK_DIR/controller.json" \
     --node "$CHECK_DIR/node-a.json" --node "$CHECK_DIR/node-b.json"
   ```
   See the [`egressBroker` reference](../reference/configuration.md#egress-credential-broker) for `caFile` (upstream TLS trust only) and private CIDR options. Omit `egressBroker` if you do not configure static routes or dynamic settings.

4. **Create sandboxes with static grants**:
   ```sh
   if SID=$(cellglen sandbox create --template python --storage-mode none --credential openai -o json |
     jq -er '.data.sandboxID'); then
     cellglen exec run "$SID" -- sh -c \
       'curl -fsS --max-time 10 -H "Authorization: Bearer $OPENAI_API_KEY" https://api.openai.com/v1/models >/dev/null'
     cellglen sandbox delete "$SID"
   fi
   ```
   Guest `OPENAI_API_KEY` holds a broker placeholder, not `openai.secret`. Over HTTP (`POST /v2/sandboxes`), pass native `egress` (do not mix with E2B `network`/`allow_internet_access`; use `"mode": "allowlist"` to combine static routes with ordinary destinations):
   ```json
   { "templateID": "python", "storageMode": "none", "egress": { "mode": "deny", "credentialRoutes": ["openai"] } }
   ```

## Security model, snapshots, and audit

- **Selective-SNI termination**: **Host-side-only secret injection** is the primary security boundary. The broker adds raw credentials to the upstream request on the host, never to guest RAM, configuration or environment variables. Static-route placeholder checks and cross-route checks are a tripwire for misrouting or prompt injection, not a way to keep placeholders confidential. Placeholders live in the guest and are useless outside the granted sandbox and route. Node DNS steers brokered hostnames to the broker; ordinary allowed HTTPS bypasses it. `cellglen-envd` installs the sandbox's public CA (`SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`); its private key stays in host RAM. The broker enforces `SNI == Host`, the granted port and static-route method/path restrictions. It never follows `3xx` redirects automatically.
- **Shared origins**: multiple routes may use the same HTTPS host and port only if every route has `envVar` or `requirePlaceholder`. Static placeholders must be unique. Send exactly one granted placeholder. Missing, conflicting or cross-route values return `403`; selecting a route never bypasses its method or path filters.
- **Named grants**: each sandbox authorizes a route name, HTTPS origin including port, credential mode and secret reference. Changing those settings does not transfer an existing grant. Explicitly [update the sandbox network](../reference/api.md#update-a-running-sandbox) to authorize the replacement. Rotating the value behind the same secret reference does not require a new grant.
- **Upstream echoes**: the broker drops response headers whose names contain a credential (case-insensitive), including during a WebSocket `101` handshake. It replaces credentials in surviving values and streaming bodies with `[REDACTED]`. It protects file/provider and substitution values of at least 4 bytes, vault-expanded or sensitive fixed header values of at least 8 bytes, and the URL or JSON escape forms actually used for substitutions. More than 128 distinct required patterns causes rejection before dispatch. Shorter values, other transformations (such as base64 or hashing) and subsequent WebSocket frames are outside this guarantee.
- **Compression**: by default an encoded body requiring redaction returns `502`. To decode supported encodings under size and ratio limits, set [`allowCompressedUpstream`](../reference/configuration.md#egress-credential-broker). A corrupt or excessive response ends abruptly; treat truncated streams as failures.
- **Treat all captures as sensitive.** Restored sandboxes never inherit prior grants. Grant static routes explicitly with `--credential NAME` / `credentialRoutes` or reapply dynamic rules ([checkpoints](checkpoints.md)).
- **Audit**: Query `cellglen -o json egress audit "$SID" --limit 50` for `kind: "broker_request"` metadata (`broker:<name>` / `broker:dynamic`; no secret values, headers, queries, or bodies). Retention is bounded to 24 h / 48 MiB, so older records may be evicted ([audit storage](egress.md#audit-storage-retention-and-degradation), [zero-trust demo](https://github.com/cwj2001/cellglen/blob/main/examples/zero-trust-demo/README.md)).

# Brokered API credentials

CellGlen injects authentication headers into approved outbound HTTPS requests on the execution host so raw API keys stay out of guest config:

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
- Node.js 22+ and `e2b@2.55.0`. Export `CELLGLEN_API_URL`, `CELLGLEN_API_KEY` (and `CELLGLEN_SANDBOX_URL` if separate), `OPENAI_API_KEY`, `OPENAI_API_KEY_V2`, and `NODE_EXTRA_CA_CERTS` (for a private CA, **before** starting Node.js; never disable TLS verification).

Use bound `client.Secret` methods (`python` template, default storage configured):

```js
import { E2B } from 'e2b'

function httpsOrigin(value) {
  if (!/^https:\/\/[^\s/?#@\\]+\/?$/.test(value)) {
    throw new Error('Use trusted CellGlen HTTPS origins')
  }
  return new URL(value).origin
}

const apiKey = process.env.CELLGLEN_API_KEY
const initialKey = process.env.OPENAI_API_KEY
const rotatedKey = process.env.OPENAI_API_KEY_V2
if (!process.env.CELLGLEN_API_URL?.trim() || !apiKey?.trim() || !initialKey?.trim() || !rotatedKey?.trim()) {
  throw new Error('Set the CellGlen connection and both upstream key variables')
}
const apiUrl = httpsOrigin(process.env.CELLGLEN_API_URL)
const sandboxUrl = httpsOrigin(process.env.CELLGLEN_SANDBOX_URL?.trim() || apiUrl)

const client = new E2B({ apiUrl, sandboxUrl, apiKey, debug: false, retries: 0 })
await client.Secret.create('openai', initialKey)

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

  await client.Secret.update('openai', rotatedKey)
  await sandbox.updateNetwork(policy) // Resolve the new value for this running sandbox.
  await sandbox.updateNetwork({})     // Remove rules and reset egress to deny.
} finally {
  await client.Sandbox.kill(sandbox.sandboxId)
}
```

- **Lost replies**: [inspect uncertain outcomes](../reference/limits.md#handling-timeouts-and-uncertain-outcomes) rather than replaying create.
- **Rotation & session loss**: Updating or deleting `/secrets` does **not** alter running sandboxes — replace the **complete** network policy to pick up a new value (and revoke exposed keys at the provider). Dynamic values live in worker RAM only; after a restart or hibernation loss, matching routes fail closed until the full policy is reapplied.
- **Vault storage**: AES-256-GCM in `secrets.sqlite` (local) or `cluster_secrets` (PostgreSQL); API returns metadata only. Back up the vault and its original key (`dataDir/secrets.key` or `CELLGLEN_SECRETS_KEY_FILE`) separately ([vault key config](../reference/configuration.md#secret-vault-key)).

### Rotate or clear a rule with the CLI

Export `CELLGLEN_CONFIG` and `CELLGLEN_PROFILE` explicitly so the CLI uses the profile matching your SDK `CELLGLEN_API_URL`, and pass secrets via `--value-stdin` or `--value-file` (never as CLI arguments; use `secret create` for initial registration):

```sh
export CELLGLEN_CONFIG="${CELLGLEN_CONFIG:?Select the intended private CLI configuration}"
export CELLGLEN_PROFILE="${CELLGLEN_PROFILE:?Select the intended deployment profile}"
: "${SID:?Set SID to your running sandbox ID}"
cellglen config check &&
cellglen sandbox get "$SID" &&
printf '%s' "${OPENAI_API_KEY_V2:?Set the replacement key}" |
  cellglen secret update openai --value-stdin &&
cellglen sandbox network set "$SID" \
  --allow-out api.openai.com \
  --rule 'api.openai.com:Authorization=Bearer ${e2b.secrets.openai}'
```

Clear rules with `cellglen sandbox network set "$SID" --clear` and delete finished sandboxes with `cellglen sandbox delete "$SID"` (neither deletes the vault entry).

## 2. Configure static routes (operator-managed)

Static routes use matching names (e.g., `openai`) across the helper policy, worker config, and sandbox grant:

1. **Permit route name in `/etc/cellglen/vmm-helper.json`** via the [drained policy update procedure](egress.md#configure-the-node-ceiling) (preserve all other settings):
   ```json
   { "egress": { "version": 1, "mode": "deny", "credentialRoutes": ["openai"] } }
   ```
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

   # Cluster (pass --node for each worker; run doctor on each worker):
   cellglen config check --controller /srv/cellglen-controller/config/controller.json \
     --node /srv/cellglen-node/config/node-agent.json
   ```
   See the [`egressBroker` reference](../reference/configuration.md#egress-credential-broker) for `caFile` (upstream TLS trust only) and private CIDR options. Omit `egressBroker` if configuring neither static routes nor dynamic settings.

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

- **Selective-SNI termination**: Node DNS steers brokered hostnames to the host broker; ordinary allowed HTTPS bypasses it directly. `cellglen-envd` installs a per-sandbox public CA (`SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`; CA private key never leaves host RAM). The broker enforces `SNI == Host` + granted port, method/path/placeholder checks on static routes, and **never follows `3xx` redirects** automatically.
- **Upstream echoes & snapshots**: Host injection keeps raw keys out of guest config and snapshot metadata, but an upstream API can still echo them in HTTP responses (captured in RAM/files/snapshots). Treat all captures as sensitive material. Restored sandboxes never inherit prior grants — pass `--credential NAME` / `credentialRoutes` or reapply dynamic rules ([checkpoints](checkpoints.md)).
- **Audit**: Query `cellglen -o json egress audit "$SID" --limit 50` for `kind: "broker_request"` metadata (`broker:<name>` / `broker:dynamic`; no secret values, headers, queries, or bodies). Retention is bounded — missing records never prove absence of traffic ([audit storage](egress.md#audit-storage-retention-and-degradation), [zero-trust demo](https://github.com/cwj2001/cellglen/blob/main/examples/zero-trust-demo/README.md)).

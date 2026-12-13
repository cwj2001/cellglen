# Brokered API credentials

CellGlen can add authentication headers to approved outbound HTTPS requests on the execution host. Choose how to supply the credential:

| Mode | Where the value lives | How the sandbox uses it |
| --- | --- | --- |
| Dynamic vault rules | The controller's encrypted, write-only `/secrets` vault | `network.rules` on ordinary create, or `rules` in a running sandbox's network update |
| Static routes | An operator-managed `secretFile` on the execution node | A named `egress.credentialRoutes` grant (`--credential` in the CLI) |

These modes use the same broker but do not share a credential store. Creating a vault secret does not configure a static route.

## Use dynamic vault rules

Before running this example, ask your operator to allow `api.openai.com` on TCP port `443` in the node's [egress ceiling](egress.md) and configure DNS resolvers there. Your sandbox must also request the domain; a header rule alone does not grant egress. Public HTTPS upstreams with system trust do not require an `egressBroker` object or static route. For other deployments, see [`dynamicCAFile` and `dynamicAllowedPrivateCIDRs`](../reference/configuration.md#egress-credential-broker).

Use Node.js 22+ and `npm install e2b@2.55.0`. Set `CELLGLEN_API_URL` to your trusted CellGlen management HTTPS origin, `CELLGLEN_API_KEY` to its issued management key, and `CELLGLEN_SANDBOX_URL` if the data origin differs. For a private deployment CA, set `NODE_EXTRA_CA_CERTS` to its PEM file **before starting Node.js** (for example, `export NODE_EXTRA_CA_CERTS="$HOME/cellglen-local/tls/ca.crt"`). Do not disable TLS verification. Set `OPENAI_API_KEY` and `OPENAI_API_KEY_V2` privately for this example, and choose a vault name not already in use.

Use the bound `client.Secret` methods so values go to your deployment, not the SDK's default service. The example uses the `python` template from the [single-host install](../getting-started/installation.md) and assumes the controller's default storage selection is configured.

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
  // The guest does not supply an Authorization header.
  await sandbox.commands.run('curl -fsS --max-time 10 https://api.openai.com/v1/models >/dev/null')

  await client.Secret.update('openai', rotatedKey)
  await sandbox.updateNetwork(policy) // Resolve the new value for this running sandbox.
  await sandbox.updateNetwork({}) // Remove the rules and reset workload egress to deny.
} finally {
  await client.Sandbox.kill(sandbox.sandboxId)
}
```

If a create reply is lost, [inspect the original request](../reference/limits.md#handling-timeouts-and-uncertain-outcomes) rather than replaying it.

The controller resolves vault references when it installs a policy. Updating or deleting a vault entry does not alter values already resolved for running sandboxes. After rotation, replace the **complete** intended policy for each affected sandbox. To revoke a rule, apply a policy without it (or clear all workload egress); revoke the underlying key with its provider if it should no longer work anywhere. Delete the vault entry separately only when no future rules should reference it.

Resolved dynamic credentials live only in execution-node memory. After a node restart or hibernation recovery that loses the in-memory broker session, matching broker destinations remain denied. Reapply the complete intended network policy, including dynamic rules, to each affected running sandbox, then verify authenticated traffic.

### Rotate or clear a rule with the CLI

Export `CELLGLEN_CONFIG` and `CELLGLEN_PROFILE` explicitly. Check that the profile's management origin matches the SDK's `CELLGLEN_API_URL`; the CLI does not select a profile from the SDK environment variables. Set `SID` to the exact ID of an owned running sandbox. Use `--value-stdin` or a private `--value-file`, never put the key in an argument. This example assumes the `openai` vault entry already exists; use `secret create` instead of `secret update` for first registration.

```sh
: "${CELLGLEN_CONFIG:?Select the intended private CLI configuration}"
: "${CELLGLEN_PROFILE:?Select the intended deployment profile}"
: "${SID:?Set SID to your running sandbox ID}"
cellglen config check &&
cellglen sandbox get "$SID" &&
printf '%s' "${OPENAI_API_KEY_V2:?Set the replacement key}" |
  cellglen secret update openai --value-stdin &&
cellglen sandbox network set "$SID" \
  --allow-out api.openai.com \
  --rule 'api.openai.com:Authorization=Bearer ${e2b.secrets.openai}'
```

Keep the same configuration and profile selected for clearing rules, sandbox cleanup, and any later vault deletion. Run `cellglen sandbox network set "$SID" --clear` to remove the running rule and workload egress. Use `cellglen sandbox delete "$SID"` when the sandbox is no longer needed. Neither command deletes the vault entry.

The controller stores values encrypted with AES-256-GCM in SQLite (`dataDir/secrets.sqlite`) or PostgreSQL (`cluster_secrets`). The API returns metadata, not values. Back up the vault and its original key (`dataDir/secrets.key`, or the file configured by `CELLGLEN_SECRETS_KEY_FILE`), and protect both separately from ordinary client data. Controllers sharing a vault need the same key. See [vault key configuration](../reference/configuration.md#secret-vault-key).

## Operator configuration

These steps apply to **static routes only**. This example uses the same name, `openai`, in the helper policy, execution-node configuration, and sandbox grant.

### 1. Permit route names in `/etc/cellglen/vmm-helper.json`

Add the name to `egress.credentialRoutes` in a complete candidate helper configuration. Use the [drained policy update procedure](egress.md#configure-the-node-ceiling); do not overwrite unrelated settings with this excerpt:

```json
{
  "egress": {
    "version": 1,
    "mode": "deny",
    "credentialRoutes": ["openai"]
  }
}
```

### 2. Define `egressBroker` routes on the execution node

Have the operator provision a private directory such as `/srv/cellglen-secrets` owned by the service user (`0700`). As that user, store the key in `openai.secret`, a nonsymlink, single-link regular `0600` file. The broker reads at most 16 KiB per file and strips one trailing LF or CRLF. Back up this file and any upstream CA bundle separately from the JSON configuration.

Merge this object into `config/sandboxd.json` in single-host mode or `config/node-agent.json` on an execution node in a cluster. A remote controller does not accept top-level `egressBroker`.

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

Validate the deployment JSON and run `doctor` on the execution host before starting or restarting the service. In single-host mode:

```sh
cellglen config check --local --controller "$HOME/cellglen-local/config/sandboxd.json"
cellglen doctor --dir "$HOME/cellglen-local"
```

In a cluster, run the offline checker where both configurations are available, adding `--node` for each configured node. On the execution host, run `cellglen doctor --dir /srv/cellglen-node` as the service user.

```sh
cellglen config check \
  --controller /srv/cellglen-controller/config/controller.json \
  --node /srv/cellglen-node/config/node-agent.json
```

### Route and broker fields

The [`egressBroker` reference](../reference/configuration.md#egress-credential-broker) lists fields and defaults, including private upstream TLS and explicit private CIDR allowances. Routes use exact HTTPS origins; `caFile` configures the broker's upstream trust for a static route, not guest or management trust. If you configure an `egressBroker` object without static routes, supply a dynamic setting; otherwise omit the object.

## Create sandboxes with credential routes

### CLI (`cellglen sandbox create --credential`)

Pass repeatable `--credential NAME` options. With no other workload egress, only the granted routes are available. The example requires `jq` and a node configured as above.

```sh
if SID=$(cellglen sandbox create --template python --storage-mode none --credential openai -o json |
  jq -er '.data.sandboxID'); then
  cellglen exec run "$SID" -- sh -c \
    'curl -fsS --max-time 10 -H "Authorization: Bearer $OPENAI_API_KEY" https://api.openai.com/v1/models >/dev/null'
  cellglen sandbox delete "$SID"
fi
```

Here the guest's `OPENAI_API_KEY` contains a broker placeholder, not the contents of `openai.secret`.

### HTTP API (`POST /v2/sandboxes`)

Use the native `egress` object. Do not combine it with E2B `allow_internet_access` or `network` selectors. To combine static routes with ordinary destinations, use `"mode": "allowlist"` plus `domains` or `rules` permitted by the node.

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

## How selective-SNI brokering works

The node DNS proxy directs granted hostnames to the broker. The broker checks the sandbox grant and requires the request host and port to match the TLS server name and route. Static routes can restrict methods and path prefixes and require the configured placeholder. The broker injects headers in its separate, verified TLS connection to the upstream. Ordinary destinations that are allowed but not brokered use the node's firewall rules directly.

For brokered requests, `cellglen-envd` installs the sandbox-specific public CA and sets trust variables for new guest processes (including `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, and `NODE_EXTRA_CA_CERTS`). The CA's private key stays on the execution host. For static routes with `envVar`, the guest gets a placeholder such as a `cg_ph_` token; dynamic rules do not require a guest placeholder.

The broker does not follow upstream 3xx redirects automatically (responses are returned to the guest without forwarding credentials). The upstream can still echo an injected value in a response body or header. Only grant destinations you trust with the credential.

## Snapshots and restore

The broker injects upstream credentials on the execution host and does not insert vault values into guest configuration or snapshot metadata. An upstream response can still return an injected value to the guest, where it may be captured in RAM, files, or snapshots. Protect all captures as sensitive material.

New sandboxes restored from full snapshots or shared checkpoints do not inherit broker grants. Pass `--credential NAME` to `cellglen snapshot restore` or `cellglen checkpoint restore` (or the API's `credentialRoutes`) to grant a static route to the new sandbox. Reapply dynamic rules to the new sandbox if needed. See [checkpoints and restore](checkpoints.md).

## Audit limitations

Set `SID` to the exact sandbox ID:

```sh
: "${SID:?Set SID to your sandbox ID}"
cellglen -o json egress audit "$SID" --limit 50
```

Broker events have `kind: "broker_request"`, `verdict`, `ruleID` (such as `broker:openai` or `broker:dynamic`), and a `broker` object with non-secret request metadata. They do not include secret values, headers, query parameters, or bodies.

Audit records have bounded retention and may be dropped if collection or persistence fails. Missing records do not prove no traffic occurred, and an `allow` record does not prove upstream delivery. See [egress audit storage](egress.md#audit-storage-retention-and-degradation) and the [credential-brokering demo](https://github.com/cwj2001/cellglen/blob/main/examples/zero-trust-demo/README.md).

## Source references

- Broker configuration and upstream TLS: [`internal/egressbroker`](https://github.com/cwj2001/cellglen/tree/main/internal/egressbroker)
- Node broker sessions and audit: [`internal/nodeagent/egress_broker.go`](https://github.com/cwj2001/cellglen/blob/main/internal/nodeagent/egress_broker.go)
- Guest trust configuration: [`internal/envd/broker_ca.go`](https://github.com/cwj2001/cellglen/blob/main/internal/envd/broker_ca.go)
- Route grants and capture policy: [`internal/egress/credential.go`](https://github.com/cwj2001/cellglen/blob/main/internal/egress/credential.go)

# Your first sandbox

Create a Firecracker sandbox, execute a command, call secretless APIs, exchange verified files, inspect egress audit logs, and delete the sandbox cleanly—using **`cellglen` CLI**, the official **E2B JavaScript SDK (v2)**, or the official **E2B Python SDK (v2)** (sync and async).

If you have not installed CellGlen yet, complete the [60-second single-host install](installation.md) (`sudo cellglen up`) first (zero PostgreSQL and zero MinIO required).

## 1. Quick test with `cellglen` CLI

If you bootstrapped with `sudo cellglen up` or passed `--set-default-profile` during `cellglen init` / `cellglen cluster init`, `cellglen` uses `~/.config/cellglen/config.json` automatically; otherwise set `export CELLGLEN_CONFIG="$HOME/cellglen-local/client/config.json"`:

```sh
# Verify profile permissions, list templates, and create a sandbox (inherits default template & defaultStorageMode: "none")
cellglen config check
cellglen template list
cellglen sandbox create -o json
# Or attach an operator-configured secretless credential route (real API keys never enter the VM):
# cellglen sandbox create --storage-mode none --credential openai -o json
```

`cellglen` automatically caches the returned sandbox handle privately (`0600`), so `exec` and `file` commands work directly with just the returned `sandboxID` (and `exec run` defaults to raw streaming output):

```sh
# Run a command inside the guest microVM
cellglen exec run "$SID" -- sh -c 'printf "CellGlen command OK\n"; id -u'

# Inspect kernel-enforced NFLOG egress audit records
cellglen egress audit "$SID"

# Delete the owned sandbox (also removes the cached handle)
cellglen sandbox delete "$SID"
```

## 2. How management and data paths work

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/sandbox-request-path-light.svg#gh-light-mode-only" alt="Your application creates a sandbox through the controller. Command and file requests then go through the data proxy to the node running that sandbox, which checks its access token and expiry." />
  <img src="../diagrams/sandbox-request-path-dark.svg#gh-dark-mode-only" alt="Your application creates a sandbox through the controller. Command and file requests then go through the data proxy to the node running that sandbox, which checks its access token and expiry." />
</p>

| Input | Meaning | Single-host `cellglen init` value |
| --- | --- | --- |
| `apiUrl` | Trusted HTTPS management origin (`X-API-KEY`) | `https://127.0.0.1:8443` |
| `sandboxUrl` | Trusted HTTPS data-proxy or gateway origin (`X-Access-Token`) | `https://127.0.0.1:8443` |
| `apiKey` | Raw issued management key (never `apiKeySha256`) | Contents of `$HOME/cellglen-local/client/api-key` |
| `templateID` | Prepared logical template ID | `base` (or your `--id` from `cellglen template build`) |
| CA trust | Local or operator CA bundle (never disable TLS verification) | `$HOME/cellglen-local/tls/ca.crt` |

Application machines never need Firecracker, node mTLS keys, PostgreSQL credentials, or dataset keys.

## 3. Run with official E2B JavaScript SDK (v2)

Use the guarded runnable client [`docs/examples/first-sandbox.mjs`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox.mjs) (**Node.js 20+**). It records local run intent before create, disables retries (`retries: 0`), verifies ownership, byte-compares the exported host result (`private/result.txt`), and deletes the exact owned ID.

From a separate client directory outside the CellGlen repo:

```sh
mkdir cellglen-client && cd cellglen-client
npm init -y
npm install e2b
umask 077 && mkdir private
```

Copy [`docs/examples/first-sandbox.mjs`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox.mjs) as `first-sandbox.mjs` and [`docs/examples/client.example.json`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/client.example.json) as `private/client.json` (`chmod 600`), then set your deployment values:

```json
{
  "apiUrl": "https://127.0.0.1:8443",
  "sandboxUrl": "https://127.0.0.1:8443",
  "apiKey": "REPLACE_WITH_OPERATOR_ISSUED_RAW_MANAGEMENT_KEY",
  "templateID": "base",
  "storageMode": "none"
}
```

> [!NOTE]
> `"storageMode": "none"` tells `first-sandbox.mjs` to use CellGlen's explicit private-disk-only create extension before attaching the official SDK (so zero S3/MinIO is required). Use `"storageMode": "default"` only when your operator has configured `defaultStorageBindingID`.

Trust your local CA and run once:

```sh
export NODE_EXTRA_CA_CERTS="$HOME/cellglen-local/tls/ca.crt"
node first-sandbox.mjs
```

Expected output (your sandbox ID will differ):

```text
Sandbox created: <actual ID>
CellGlen command OK
1000
Result saved: private/result.txt
Deletion acknowledged: <actual ID>
```

The core SDK calls inside the client's ownership/recovery guards are standard `e2b`:

```js
const command = await sandbox.commands.run('printf "CellGlen command OK\\n"; id -u');
const expected = Buffer.from('Hello from CellGlen\n', 'utf8');
await sandbox.files.write(guestPath, expected);
const returned = Buffer.from(await sandbox.files.read(guestPath), 'utf8');
```

## 4. Run with official E2B Python SDK (v2, sync & async)

Runnable examples live in [`docs/examples/first-sandbox.py`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox.py) (sync `Sandbox`) and [`docs/examples/first-sandbox-async.py`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox-async.py) (async `AsyncSandbox`) for **Python 3.11+**.

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install e2b

export CELLGLEN_API_URL="https://127.0.0.1:8443"
export CELLGLEN_SANDBOX_URL="https://127.0.0.1:8443"
export CELLGLEN_API_KEY="$(tr -d '\n' < "$HOME/cellglen-local/client/api-key")"
export CELLGLEN_TEMPLATE_ID="base"
export SSL_CERT_FILE="$HOME/cellglen-local/tls/ca.crt"
export SSL_CERT_DIR=""

# Sync (works out of the box on cellglen init / cluster init deployments with defaultStorageMode: "none")
python3 docs/examples/first-sandbox.py

# Async
python3 docs/examples/first-sandbox-async.py
```

> [!IMPORTANT]
> Two Python E2B SDK (v2) details to always keep in mind:
> 1. Set `os.environ.setdefault('E2B_CONNECTION_RETRIES', '0')` **before importing `e2b`** and pass `retries=0` so non-idempotent create calls are never silently replayed.
> 2. When passing `network={...}` egress allowlists in the Python E2B SDK, always include `'allow_public_traffic': False` (the Python SDK otherwise sends unsupported `allowPublicTraffic: true`, which CellGlen rejects with `400`).

## 5. Run the 7-Stage Zero-Trust & Secretless Security Demo

Want to see all seven CellGlen blast-radius guardrails live on your deployment (metadata/DNS-rebind block, domain allowlist & direct-DNS bypass block, ext4 disk/inode `ENOSPC` containment, millisecond HTTP stream cutoff, millisecond resident pause/resume, NFLOG audit, and secretless transparent credential brokering with anti-exfiltration)?

Run [`examples/zero-trust-demo/`](https://github.com/cwj2001/cellglen/blob/main/examples/zero-trust-demo/README.md) (Python 3.11+ standard library only, zero external packages):

```sh
cp examples/zero-trust-demo/demo.example.json demo.json
# Fill apiUrl, caFile, apiKey, templateID in demo.json
python3 examples/zero-trust-demo/demo.py --config demo.json
```

## If a run stops or times out

Keep `private/run.json`—never delete it or replay create after a lost reply.

| Observation | Safe next action |
| --- | --- |
| TLS, CA, or `401` key failure | Fix CA trust (`NODE_EXTRA_CA_CERTS` / `SSL_CERT_FILE`) or raw API key; never disable TLS verification |
| `409 runtime_version_unavailable` | Execution may already exist without a readable `envd` version descriptor; retain `private/run.json` and inspect via `cellglen diagnostics` |
| Create reply lost (no ID saved) | Retain correlation metadata and inspect via `cellglen diagnostics`; do not replay ordinary create |
| Command or export failed after ID saved | Recover any needed guest files within the sandbox's original lifetime, then run `node first-sandbox.mjs --cleanup` |
| Delete reply lost or `502`/`503` | Retain the exact ID and verify via `node first-sandbox.mjs --cleanup` or `cellglen diagnostics` |

```sh
# Cleanup-only mode for first-sandbox.mjs (verifies saved run marker; never creates)
node first-sandbox.mjs --cleanup
```

For durable create recovery after lost replies, see [create intents](../guides/create-intents.md).

## Continue

- [Commands and files](../guides/commands-and-files.md): streaming output, background processes, `getInfo`, and host export.
- [Secretless credential brokering](../guides/credentials.md): transparent selective-SNI API access where real keys never enter the VM.
- [Egress policy and DNS proxy](../guides/egress.md): domain/CIDR allowlists and `cellglen egress audit`.
- [Storage bindings](../guides/storage.md): explicit `none` vs. strict-TLS read-only S3 `/dataset`.
- [Checkpoints and restore](../guides/checkpoints.md): Full RAM + private-disk capture and restore.
- [Compatibility](../reference/compatibility.md): complete live-verified JS & Python SDK support matrix.

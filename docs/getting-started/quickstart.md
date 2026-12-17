# Your first sandbox

Create a Firecracker sandbox, run a command, and delete it using the `cellglen` CLI or official E2B SDKs (`2.55.0`). The JavaScript and Python examples also verify a guest file round trip.

These examples use the `python` template from [Single-host install](installation.md). Against other deployments (such as the [cluster guide](cluster.md), which builds `base`), substitute a template ID from `cellglen template list`.

## 1. Quick test with `cellglen` CLI

Run from any directory as `$SERVICE_USER` (requires `jq` to parse the sandbox ID). Single-host bootstrap installs the default client profile at `~/.config/cellglen/config.json`.

```sh
cellglen config check &&
  cellglen template list &&
  CREATE_JSON=$(cellglen sandbox create --template python --storage-mode none -o json) &&
  SID=$(printf '%s\n' "$CREATE_JSON" | jq -er '.data.sandboxID | strings | select(length > 0)')
```

Continue **only if creation succeeded** (otherwise inspect before reusing any prior `$SID`). The CLI caches the handle in a private `0600` file and streams `exec run` output by default:

```sh
: "${SID:?Create a sandbox first}"
cellglen exec run "$SID" -- sh -c 'printf "CellGlen command OK\n"; id -u'
```

The `python` preset prints `CellGlen command OK` and `1000`. Optionally inspect [egress audit records](../guides/egress.md) with `cellglen egress audit "$SID"`. Delete the newly created sandbox even if the command or audit check failed (successful delete clears the cached handle):

```sh
: "${SID:?Set SID to the sandbox you created}"
cellglen sandbox delete "$SID"
```

<details>
<summary>Running the CLI from a different OS account</summary>

Provision a separate caller-owned `0600` CLI config pointing to a readable CA bundle (`caFile`) and a caller-owned `0600` copy of the management key (`managementKeyFile`) inside a `0700` directory, then point `CELLGLEN_CONFIG` at that file. Copying `$SERVICE_USER`'s `client/config.json` unchanged retains private paths and fails CLI ownership checks.

</details>

## 2. How management and data paths work

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/sandbox-request-path-light.svg#gh-light-mode-only" alt="Your application creates a sandbox through the controller. Command and file requests then go through the data proxy to the node running that sandbox, which checks its access token and expiry." />
  <img src="../public/diagrams/sandbox-request-path-dark.svg#gh-dark-mode-only" alt="Your application creates a sandbox through the controller. Command and file requests then go through the data proxy to the node running that sandbox, which checks its access token and expiry." />
</p>

| Input | Meaning | Default single-host value |
| --- | --- | --- |
| `apiUrl` | Management HTTPS origin (`X-API-KEY`) | `https://127.0.0.1:8443` |
| `sandboxUrl` | Data-proxy or gateway HTTPS origin (`X-Access-Token`) | `https://127.0.0.1:8443` |
| `apiKey` | Raw management key (not `apiKeySha256`) | Contents of `$HOME/cellglen-local/client/api-key` |
| `templateID` | Prepared template ID | `python` after `up --preset python` |
| CA trust | Deployment CA bundle | `$HOME/cellglen-local/tls/ca.crt` |

Keep TLS verification enabled for all deployments.

<a id="3-run-with-official-e2b-javascript-sdk-v2"></a>

## 3. Run with the E2B JavaScript SDK

Requires **Node.js 22+** and **E2B `2.55.0`**. From the CellGlen checkout root, prepare a private client directory outside the checkout:

```sh
CELLGLEN_CHECKOUT="$PWD"
mkdir -m 700 "$HOME/cellglen-client" &&
  cd "$HOME/cellglen-client" &&
  npm init -y &&
  npm install --save-exact e2b@2.55.0 &&
  mkdir -m 700 private &&
  cp "$CELLGLEN_CHECKOUT/docs/examples/first-sandbox.mjs" . &&
  install -m 600 "$CELLGLEN_CHECKOUT/docs/examples/client.example.json" private/client.json
```

Fill in `private/client.json` using the table above (`"templateID": "python"`, `"storageMode": "none"`), then run:

```sh
export NODE_EXTRA_CA_CERTS="$HOME/cellglen-local/tls/ca.crt"
node first-sandbox.mjs
```

Expected output:

```text
Sandbox created: <id>
CellGlen command OK
1000
Result saved: private/result.txt
Deletion acknowledged: <id>
```

- **Storage mode**: `"storageMode": "none"` sends an explicit CellGlen create for a private disk without a dataset and attaches the SDK to the returned ID; `"storageMode": "default"` uses SDK create with deployment defaults.
- **Safety & verification**: [first-sandbox.mjs](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox.mjs) disables SDK retries, writes a run marker before create, verifies the guest file round trip (`sandbox.files.write` / `read` with `30_000 ms` timeouts), and compares both guest readback and `private/result.txt` against the original bytes (see [client.example.json](https://github.com/cwj2001/cellglen/blob/main/docs/examples/client.example.json)).

<a id="4-run-with-official-e2b-python-sdk-v2-sync--async"></a>

## 4. Run with the E2B Python SDK

Requires **Python 3.11+** and **E2B `2.55.0`**. From the CellGlen checkout root (`cd "$CELLGLEN_CHECKOUT"`), run the [sync client](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox.py) or [async client](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox-async.py):

```sh
python3 -m venv .venv && . .venv/bin/activate && python -m pip install e2b==2.55.0

export CELLGLEN_API_URL="https://127.0.0.1:8443"
export CELLGLEN_SANDBOX_URL="https://127.0.0.1:8443"
export CELLGLEN_API_KEY="$(tr -d '\n' < "$HOME/cellglen-local/client/api-key")"
export CELLGLEN_TEMPLATE_ID="python"
export SSL_CERT_FILE="$HOME/cellglen-local/tls/ca.crt"
export SSL_CERT_DIR=""
export E2B_CONNECTION_RETRIES=0

python docs/examples/first-sandbox.py
# Or async: python docs/examples/first-sandbox-async.py
```

- Prints the created ID, `CellGlen command OK` / `1000`, `File round-trip OK (20 bytes)`, and `Sandbox deleted: <id>` (inherits deployment storage defaults; writes no local files).
- **Important SDK flags**: Set `E2B_CONNECTION_RETRIES=0` *before* importing `e2b` (both examples also pass `retries=0`). If passing an egress `network` allowlist in Python, include `allow_public_traffic: False` (otherwise the SDK defaults to `true`, which CellGlen rejects).

## 5. Zero-trust egress & credential-brokering demo

Follow the [zero-trust demo README](https://github.com/cwj2001/cellglen/blob/main/examples/zero-trust-demo/README.md) to test default-deny egress, DNS allowlists, and host-side API credential injection end to end (adapt or remove the optional `domainDemo` and `credentialBroker` sections in the copied config for your test deployment).

## If a run stops or times out

| Workflow | Recovery |
| --- | --- |
| **CLI** | Keep `CREATE_JSON` and `$SID`; inspect with `cellglen diagnostics sandbox "$SID"` before retrying exact-ID delete. |
| **JavaScript** | Keep `private/run.json` and `private/result.txt`. If an ID was saved, run `node first-sandbox.mjs --cleanup` (verifies ID, template, and run marker; never creates). Without a saved ID, inspect via diagnostics. |
| **Python** | Deletes in `finally` when create returned an ID (no `--cleanup` mode). Keep any printed ID and inspect before retrying delete. |

A lost create reply or `409 runtime_version_unavailable` does not prove nothing ran — use [uncertain-outcome recovery](../reference/limits.md#handling-timeouts-and-uncertain-outcomes) instead of replaying ordinary create, or use [create intents](../guides/create-intents.md). Never disable TLS verification to work around endpoint or CA mismatches.

## Continue

- [Commands and files](../guides/commands-and-files.md) · [Credential brokering](../guides/credentials.md) · [Egress policy](../guides/egress.md)
- [Storage bindings](../guides/storage.md) · [Checkpoints and restore](../guides/checkpoints.md) · [SDK compatibility](../reference/compatibility.md)

# Your first sandbox

Create a Firecracker sandbox, run a command, and delete it with the `cellglen` CLI. The JavaScript and Python examples also verify a guest file round trip. Choose any of the three workflows.

These examples use the `python` template from the [single-host installation](installation.md) (`sudo cellglen up --user "$SERVICE_USER" --preset python`). For other deployments, including the [cluster example](cluster.md) that uses `base`, substitute a template ID from `cellglen template list`.

## 1. Quick test with `cellglen` CLI

You can run the CLI from any directory as `$SERVICE_USER`. Install `jq` to extract the sandbox ID. Single-host bootstrap installs a default client profile in the service account's `~/.config/cellglen/config.json`. To run from a different OS account, provision a separate caller-owned `0600` CLI config pointing to a readable CA bundle (`caFile`) and a caller-owned `0600` copy of the management API key (`managementKeyFile`) in a `0700` directory, then set `CELLGLEN_CONFIG` to that config file (copying `client/config.json` unchanged retains paths inside `$SERVICE_USER`'s private directories and fails CLI ownership checks).

```sh
cellglen config check &&
  cellglen template list &&
  CREATE_JSON=$(cellglen sandbox create --template python --storage-mode none -o json) &&
  SID=$(printf '%s\n' "$CREATE_JSON" | jq -er '.data.sandboxID | strings | select(length > 0)')
```

Continue only if this succeeds. The CLI caches the returned handle in a private `0600` file, so `exec` and `file` commands need only the sandbox ID. `exec run` streams raw output by default.

```sh
cellglen exec run "$SID" -- sh -c 'printf "CellGlen command OK\n"; id -u'
```

The `python` preset prints `CellGlen command OK` and `1000`. Optionally inspect [egress audit records](../guides/egress.md) with `cellglen egress audit "$SID"`. Delete the sandbox even if the command or audit check failed; a successful delete also removes the cached handle.

```sh
cellglen sandbox delete "$SID"
```

## 2. How management and data paths work

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/sandbox-request-path-light.svg#gh-light-mode-only" alt="Your application creates a sandbox through the controller. Command and file requests then go through the data proxy to the node running that sandbox, which checks its access token and expiry." />
  <img src="../diagrams/sandbox-request-path-dark.svg#gh-dark-mode-only" alt="Your application creates a sandbox through the controller. Command and file requests then go through the data proxy to the node running that sandbox, which checks its access token and expiry." />
</p>

| Input | Meaning | Default single-host setup |
| --- | --- | --- |
| `apiUrl` | Trusted HTTPS management origin (`X-API-KEY`) | `https://127.0.0.1:8443` |
| `sandboxUrl` | Trusted HTTPS data-proxy or gateway origin (`X-Access-Token`) | `https://127.0.0.1:8443` |
| `apiKey` | Issued management key, not `apiKeySha256` | Contents of `$HOME/cellglen-local/client/api-key` |
| `templateID` | Prepared template ID | `python` after `up --preset python` |
| CA trust | Deployment CA bundle | `$HOME/cellglen-local/tls/ca.crt` |

For another deployment, use its origins, key, template ID, and CA. Keep TLS verification enabled.

<a id="3-run-with-official-e2b-javascript-sdk-v2"></a>

## 3. Run with the E2B JavaScript SDK

Use **Node.js 22+** and **E2B 2.55.0**. Start at the CellGlen checkout root and create a new client directory outside the checkout. The [runnable client](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox.mjs) reads its config and writes its run record and result relative to that directory.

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

Edit [the copied configuration](https://github.com/cwj2001/cellglen/blob/main/docs/examples/client.example.json) at `private/client.json`. Use the values from the table above, including `"templateID": "python"`, and keep `"storageMode": "none"` for a private disk without a dataset. With `none`, the client makes one explicit CellGlen create request and attaches the official SDK to the returned ID. The alternative `"storageMode": "default"` uses SDK create and leaves the deployment storage defaults in effect.

From the client directory, trust the local CA and run the example:

```sh
export NODE_EXTRA_CA_CERTS="$HOME/cellglen-local/tls/ca.crt"
node first-sandbox.mjs
```

On a successful run with deletion acknowledged (`<id>` is the returned sandbox ID):

```text
Sandbox created: <id>
CellGlen command OK
1000
Result saved: private/result.txt
Deletion acknowledged: <id>
```

The client disables SDK retries, saves a run marker before create, and checks the returned sandbox against it. It writes bytes with `sandbox.files.write(guestPath, payload, { requestTimeoutMs: 30_000 })` and reads them with `sandbox.files.read(guestPath, { format: 'bytes', requestTimeoutMs: 30_000 })`. It checks both the guest readback and the host export against the original bytes.

<a id="4-run-with-official-e2b-python-sdk-v2-sync--async"></a>

## 4. Run with the E2B Python SDK

Use **Python 3.11+** and **E2B 2.55.0**. Start at the CellGlen checkout root, not the JavaScript client directory (`cd "$CELLGLEN_CHECKOUT"` if you set it above). Choose the [sync client](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox.py) or [async client](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox-async.py). Both use SDK create and inherit the deployment's storage policy (`none` for the single-host bootstrap).

```sh
python3 -m venv .venv && . .venv/bin/activate && python -m pip install e2b==2.55.0
```

```sh
export CELLGLEN_API_URL="https://127.0.0.1:8443"
export CELLGLEN_SANDBOX_URL="https://127.0.0.1:8443"
export CELLGLEN_API_KEY="$(tr -d '\n' < "$HOME/cellglen-local/client/api-key")"
export CELLGLEN_TEMPLATE_ID="python"
export SSL_CERT_FILE="$HOME/cellglen-local/tls/ca.crt"
export SSL_CERT_DIR=""
export E2B_CONNECTION_RETRIES=0

# Run one of these:
python docs/examples/first-sandbox.py
# python docs/examples/first-sandbox-async.py
```

Each prints the created ID, the command output (`CellGlen command OK` followed by `1000` with the preset), `File round-trip OK (20 bytes)`, and `Sandbox deleted: <id>` when the deletion call returns without raising. Neither saves a host copy or a run record.

Set `E2B_CONNECTION_RETRIES=0` before importing `e2b`: export it as above or assign `os.environ['E2B_CONNECTION_RETRIES'] = '0'` directly in your own client. Both runnable clients also pass `retries=0` to the SDK client and create call. If you add an egress allowlist via the Python create `network` object, include `allow_public_traffic: False`; the SDK otherwise defaults to `true`, which CellGlen rejects.

## 5. Run the isolation and credential-brokering demo

See the [demo README](https://github.com/cwj2001/cellglen/blob/main/examples/zero-trust-demo/README.md) for prerequisites, private configuration outside the checkout, and how to run it from the checkout root. The copied config has the optional `domainDemo` and `credentialBroker` sections enabled and contains sample CLI paths. Adapt them for your authorized test deployment or remove them as described in the demo README.

## If a run stops or times out

| Workflow | Recovery |
| --- | --- |
| CLI | Keep the create output (`CREATE_JSON`) and any returned ID. For a known sandbox, inspect it with `cellglen diagnostics sandbox "$SID"` before retrying exact-ID cleanup if the delete reply was lost. |
| JavaScript | Keep `private/run.json` and any `private/result.txt`. If the ID was saved, run `node first-sandbox.mjs --cleanup` from the same client directory with the same config and CA. It checks the saved ID, template, and run marker before deletion, never creates, and reports API absence if the ID is already gone. Without a saved ID, retain the run marker and use diagnostics instead. |
| Python | The clients attempt deletion in `finally` once create has returned a sandbox. They have no `--cleanup` mode. Keep any printed ID; if cleanup did not complete, inspect that ID before retrying deletion. |

A lost create reply or `409 runtime_version_unavailable` does not prove that nothing ran. Keep any correlation information and use [diagnostics and uncertain-outcome recovery](../reference/limits.md#handling-timeouts-and-uncertain-outcomes) instead of replaying ordinary create. For recoverable creates, use [create intents](../guides/create-intents.md). If the client reports TLS or authentication errors, verify the endpoint, CA and issued key; do not disable TLS verification.

## Continue

- [Commands and files](../guides/commands-and-files.md): streaming output, background processes, `getInfo`, and host export.
- [Credential brokering](../guides/credentials.md): host-side credential injection for approved HTTPS destinations.
- [Egress policy and DNS proxy](../guides/egress.md): domain and CIDR allowlists and `cellglen egress audit`.
- [Storage bindings](../guides/storage.md): private disks and optional read-only S3 datasets at `/dataset`.
- [Checkpoints and restore](../guides/checkpoints.md): capture and restore guest RAM and private disk.
- [Compatibility](../reference/compatibility.md): supported JavaScript and Python SDK methods.

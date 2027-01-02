# Your first sandbox

Create a Firecracker sandbox, run a command, and delete it using the `cellglen` CLI or official E2B SDKs (`2.55.0`). The JavaScript and Python examples also verify a guest file round trip.

These examples use the `python` template from [Single-host install](installation.md). Against other deployments (such as the [cluster guide](cluster.md), which builds `base`), substitute a template ID from `cellglen template list`.

## 1. Quick test with `cellglen` CLI

Switch to `$SERVICE_USER` (`sudo -iu "$SERVICE_USER"`). Single-host bootstrap installs the default client profile at `~/.config/cellglen/config.json` (requires `jq` to parse the sandbox ID):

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
| `sandboxUrl` | Data-proxy or gateway HTTPS origin ([sandbox credentials](../operations/security.md#what-each-credential-permits)) | `https://127.0.0.1:8443` |
| `apiKey` | Raw management key (not `apiKeySha256`) | Contents of `$HOME/cellglen-local/client/api-key` |
| `templateID` | Prepared template ID | `python` after `up --preset python` |
| CA trust | Deployment CA bundle | `$HOME/cellglen-local/tls/ca.crt` |

Keep TLS verification enabled. The SDK commands below use **CellGlen v0.9.9+** for `cellglen env` and `cellglen ca`. If you installed v0.9.8, upgrade before using these commands. After installing the SDK, load the profile and run the client in the same `&&` chain so a failed export cannot run it against stale settings.

**`cellglen env` writes the management API key to stdout.** Disable shell tracing first. Do not log its output, share it, or commit it. Use `--profile NAME` to select another profile and `--shell fish|powershell|dotenv|json` for other formats. Read dotenv output with interpolation disabled. `cellglen ca path` prints the bundle path; `cellglen ca print` prints PEM certificates without the API key.

<a id="3-run-with-official-e2b-javascript-sdk-v2"></a>

## 3. Run with the E2B JavaScript SDK

Requires **Node.js 22+** and **E2B `2.55.0`**. From any private working directory (`sudo -iu "$SERVICE_USER"`):

```sh
mkdir -m 700 "$HOME/cellglen-js" && cd "$HOME/cellglen-js"
npm init -y && npm pkg set type=module && npm install --save-exact e2b@2.55.0
```

Save `first-sandbox.mjs`:

```js
import { E2B } from 'e2b'

const client = new E2B({
  apiUrl: process.env.CELLGLEN_API_URL,
  sandboxUrl: process.env.E2B_SANDBOX_URL,
  apiKey: process.env.CELLGLEN_API_KEY,
  retries: 0,
})

const sandbox = await client.Sandbox.create(process.env.CELLGLEN_TEMPLATE_ID || 'python', {
  timeoutMs: 300_000,
  retries: 0,
})
try {
  console.log('Sandbox created:', sandbox.sandboxId)
  const out = await sandbox.commands.run('printf "CellGlen command OK\\n"; id -u')
  process.stdout.write(out.stdout)
  await sandbox.files.write('/tmp/hello.txt', 'Hello from CellGlen\n')
  console.log('File readback:', (await sandbox.files.read('/tmp/hello.txt')).trim())
} finally {
  await client.Sandbox.kill(sandbox.sandboxId)
  console.log('Sandbox deleted:', sandbox.sandboxId)
}
```

Check the profile and run:

```sh
cellglen config check &&
  settings=$(cellglen env) &&
  eval "$settings" &&
  CELLGLEN_TEMPLATE_ID=python node first-sandbox.mjs
unset settings
```

For a production-guarded example with local run markers, explicit `storageMode: "none"`, byte-level readback checks, and `--cleanup` recovery, see [`docs/examples/first-sandbox.mjs`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox.mjs) and [`client.example.json`](https://github.com/cwj2001/cellglen/blob/main/docs/examples/client.example.json).

<a id="4-run-with-official-e2b-python-sdk-v2-sync--async"></a>

## 4. Run with the E2B Python SDK

Requires **Python 3.11+** and **E2B `2.55.0`**:

```sh
mkdir -m 700 "$HOME/cellglen-py" && cd "$HOME/cellglen-py"
python3 -m venv .venv && . .venv/bin/activate && python -m pip install e2b==2.55.0
```

Save `first_sandbox.py`:

```python
import os
from e2b import Sandbox

sandbox = Sandbox.create(
    template=os.environ.get("CELLGLEN_TEMPLATE_ID", "python"),
    api_url=os.environ["CELLGLEN_API_URL"],
    sandbox_url=os.environ["E2B_SANDBOX_URL"],
    api_key=os.environ["CELLGLEN_API_KEY"],
    timeout=300,
    retries=0,
)
try:
    print("Sandbox created:", sandbox.sandbox_id)
    out = sandbox.commands.run('printf "CellGlen command OK\\n"; id -u')
    print(out.stdout, end="")
    sandbox.files.write("/tmp/hello.txt", "Hello from CellGlen\n")
    print("File readback:", sandbox.files.read("/tmp/hello.txt").strip())
finally:
    sandbox.kill()
    print("Sandbox deleted:", sandbox.sandbox_id)
```

Set `E2B_CONNECTION_RETRIES=0` **before** importing `e2b`:

```sh
settings=$(cellglen env) &&
  eval "$settings" &&
  E2B_CONNECTION_RETRIES=0 CELLGLEN_TEMPLATE_ID=python python first_sandbox.py
unset settings
```

- See the repository's full [sync](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox.py) and [async](https://github.com/cwj2001/cellglen/blob/main/docs/examples/first-sandbox-async.py) clients.
- If passing an egress `network` allowlist in Python, include `allow_public_traffic: False` (otherwise the SDK defaults to `true`, which CellGlen rejects).

### Optional: stateful code cells

The port-49999 server requires a `code-interpreter` template built with **CellGlen v0.9.9+**. On a new deployment, substitute `--preset code-interpreter` for `--preset python` in the installation instructions. For manual deployments, declare `--http-port 49999` at `init` (or set `httpPorts` on each remote execution node). Never add this code execution port to `publicAppPorts`. Rebuild older images; updating the CLI alone does not install the guest service.

Install packages **before** loading the deployment CA into your shell. From the repository root in a fresh Python environment:

```sh
python -m pip install e2b==2.55.0 e2b-code-interpreter==2.10.3
settings=$(cellglen env) &&
  eval "$settings" &&
  python examples/e2b-code-interpreter/run.py --offline-model
unset settings
```

The two cells share state and print `21.0`. `--offline-model` avoids a model provider, **not** the sandbox: these examples create and delete a real sandbox. See the [smolagents CodeAgent](https://github.com/cwj2001/cellglen/tree/main/examples/smolagents-code-agent) and [LangGraph](https://github.com/cwj2001/cellglen/tree/main/examples/langgraph-sandbox-agent) examples for agent workflows.

## 5. Zero-trust egress & credential-brokering demo

Follow the [zero-trust demo README](https://github.com/cwj2001/cellglen/blob/main/examples/zero-trust-demo/README.md) to test default-deny egress, DNS allowlists, and host-side API credential injection end to end (adapt or remove the optional `domainDemo` and `credentialBroker` sections in the copied config for your test deployment).

## If a run stops or times out

| Workflow | Recovery |
| --- | --- |
| **CLI** | Keep `CREATE_JSON` and `$SID`; inspect with `cellglen diagnostics sandbox "$SID"` or `cellglen diagnostics backlog --node local` (or your worker ID) before retrying exact-ID delete. |
| **JavaScript / Python** | Keep any printed sandbox ID and inspect with `cellglen diagnostics operations --node local` before retrying delete. (With the guarded repo client, run `node first-sandbox.mjs --cleanup` when `private/run.json` saved an ID.) |

After a lost create reply or `409 runtime_version_unavailable`, the sandbox may already be running — follow [uncertain-outcome recovery](../reference/limits.md#handling-timeouts-and-uncertain-outcomes) rather than replaying create, or use [create intents](../guides/create-intents.md).

## Continue

- [Commands and files](../guides/commands-and-files.md) · [Credential brokering](../guides/credentials.md) · [Egress policy](../guides/egress.md)
- [Storage bindings](../guides/storage.md) · [Checkpoints and restore](../guides/checkpoints.md) · [SDK compatibility](../reference/compatibility.md)

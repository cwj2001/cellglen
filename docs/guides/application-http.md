<a id="publish-a-declared-http-application"></a>

# Access an HTTP application in a sandbox

Use the deployment's authenticated HTTPS data origin (`sandboxUrl`) to reach an HTTP service on an operator-declared guest port. By default, only the guest agent (`envd`, port `49983`) is accessible. Declared application ports do not provide public `getHost()` URLs, general TCP forwarding, HTTP CONNECT, or WebSocket upgrades.

## Prerequisites

- The sandbox's execution node allows the guest application port, for example `8080`.
- The sandbox is running, your application is listening on that port, and you have its `sandboxID` and current `envdAccessToken`.
- Your client trusts the CA for the data origin, whether you use the controller's data proxy or a standalone data gateway.

## Operator declaration (`httpPorts`)

In a single-host deployment, add `httpPorts` at the top level of `sandboxd.json`. With separate execution nodes, add it to each applicable `node-agent.json`; the controller rejects a nonempty top-level `httpPorts` list when `nodes` is nonempty.

```json
{ "httpPorts": [8080] }
```

- **Allowed ports**: unique integers `1..65535` (omit `49983`, added automatically). Firecracker helper supports up to 256 mappings/sandbox; `capacity-v1` placement supports at most 16 declared application ports per node.
- **Host-port ceiling**: each sandbox reserves `1 + len(httpPorts)` host loopback ports from `portMin..portMax` (`1024..65535`), giving ceiling `floor((portMax - portMin + 1) / (1 + len(httpPorts)))`. Single-host mode requires a positive `maxInstances` within that ceiling; remote `node-agent` derives it when `maxInstances` is `0`.
- **Journal immutability**: `httpPorts` is recorded in the node journal; changing it requires a drained replacement node (never edit the journal).

## Request routing and header isolation

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/application-http-path-light.svg#gh-light-mode-only" alt="A client selects a sandbox and guest port over HTTPS. The execution node checks the token, sandbox state, lease, and port before forwarding the request without CellGlen credential and routing headers." />
  <img src="../public/diagrams/application-http-path-dark.svg#gh-dark-mode-only" alt="A client selects a sandbox and guest port over HTTPS. The execution node checks the token, sandbox state, lease, and port before forwarding the request without CellGlen credential and routing headers." />
</p>

Send one value for each header:

| Header | Value |
| --- | --- |
| `E2b-Sandbox-Id` | Exact `sandboxID` |
| `E2b-Sandbox-Port` | Declared guest port as decimal digits without leading zeros, for example `8080` |
| `X-Access-Token` | Current `envdAccessToken` for that sandbox |

- Any of these three headers routes the request to the sandbox data path before management/health routes (even if empty/invalid). The owning node validates ownership, token, running state, `endAt`, and port mapping on every call (never wakes a suspended sandbox).
- The relay forwards method, path, and query, rewrites `Host` to loopback, strips the 3 routing/token headers + `X-API-KEY` + internal node headers, and passes end-to-end `Authorization` through to your app. Port `49983` instead uses [restricted `envd` routes](../reference/api.md#envd-target-port-49983).

## Example bounded request

Create a private directory and an empty `0600` curl configuration file. Continue only if these commands succeed:

```sh
umask 077
APP_HTTP_DIR=$(mktemp -d) &&
touch "$APP_HTTP_DIR/application-http.curl"
```

Save the following in `"$APP_HTTP_DIR/application-http.curl"`. Replace the origin, CA path, and header values with those for your deployment. `/health` is a path supplied by the guest application, not a CellGlen health probe. Keep the token out of the command line, shell history, and logs.

```text
url = "https://sandbox.example.test:8443/health"
request = "GET"
proto = "=https"
cacert = "/path/to/ca.crt"
header = "E2b-Sandbox-Id: <sandboxID>"
header = "E2b-Sandbox-Port: 8080"
header = "X-Access-Token: <envdAccessToken>"
```

Send one request with a three-second connection limit and a ten-second total time limit. `--disable` prevents loading the default curl configuration before the private file; this example does not follow redirects or retry.

```sh
: "${APP_HTTP_DIR:?Set up the private request directory first}"
curl --disable --config "$APP_HTTP_DIR/application-http.curl" \
  --silent --show-error --connect-timeout 3 --max-time 10 \
  --output "$APP_HTTP_DIR/response.body" \
  --dump-header "$APP_HTTP_DIR/response.headers" \
  --write-out '%{http_code}\n'
```

## Error codes, forwarding budget, and stream revocation

Guest application status codes pass through, so the status alone does not identify the source of a response.

| Status | Possible CellGlen refusal on the application route |
| --- | --- |
| `400` | Invalid application path |
| `401` | Missing, duplicate, or invalid sandbox ID or token; unknown, removed, or mismatched sandbox |
| `403` | Missing, invalid, or undeclared port; HTTP CONNECT or Upgrade; node rejects relay authorization |
| `409` | Sandbox suspended or otherwise not ready, including while a lifecycle operation is in progress |
| `410` | The sandbox lease has expired and its record is still available |
| `502` | Forwarding failed, for example because the node or guest listener is unreachable; the application may already have received the request |
| `503` | Node unavailable or forwarding capacity exhausted |

- **Forwarding cap**: `maxConcurrentGuestRequests` (default `64`/node, shared across sandboxes) rejects excess calls immediately with `503` (`sandbox guest request capacity exhausted`, no queueing). Slots remain held until the upstream response body closes. A `503` generated by the guest itself can follow application effects, so HTTP status alone does not prove non-execution.
- **Stream revocation**: active streams follow committed `endAt` (updated by confirmed lease extensions) and close on expiry, delete, snapshot, suspend, storage refresh, uncertain lease update, or network integrity failure. Once headers are sent, revocation resets the stream rather than sending a replacement status; stream closure never proves guest-process termination.

## Capture and restore of declared ports

Full snapshots and shared checkpoints record the guest port set, not the source host port numbers. Restore allocates a new set of private loopback mappings.

The receiving node must allow every captured application port. Extra ports on the receiver are not added to the restored sandbox; an envd-only snapshot still exposes only envd after restore. Probe the restored application with the new `sandboxID` and `envdAccessToken`. Using the source token with the new ID returns `401`.

## Related references

- [Sandbox data routes](../reference/api.md#fixed-sandbox-data-plane)
- [Execution-node configuration](../reference/configuration.md)
- [Application HTTP security](../operations/security.md#declared-application-http-authority)
- [Checkpoints and captured HTTP declarations](checkpoints.md#captured-http-declarations-and-receiver-policy)

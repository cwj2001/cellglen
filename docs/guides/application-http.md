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

- Guest ports must be unique integers in `1..65535`. Do not list `49983`; the node adds it automatically. The Firecracker networking helper accepts up to 256 mappings per sandbox, including `envd`. The `capacity-v1` placement profile supports at most 16 declared application ports per eligible node.
- An ordinary sandbox reserves one host loopback port for each guest port, including `envd`. `portMin` and `portMax` define an inclusive host range within `1024..65535`. The port-based ceiling for ordinary sandboxes is `floor((portMax - portMin + 1) / (1 + len(httpPorts)))`. Resources or a lower `maxInstances` can reduce capacity further.
- In single-host mode, configure a positive `maxInstances` no greater than that ceiling. A separate node agent uses the formula when `maxInstances` is `0`; an explicit positive limit does not override the need for enough free ports. Adding a port to an envd-only configuration with just one host port requires widening the range even to run one sandbox.
- The node records the port configuration in its execution journal and refuses to reopen the journal with a different declaration. Plan a drained node replacement to change it; do not edit the journal.

## Request routing and header isolation

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/application-http-path-light.svg#gh-light-mode-only" alt="A client selects a sandbox and guest port over HTTPS. The execution node checks the token, sandbox state, lease, and port before forwarding the request without CellGlen credential and routing headers." />
  <img src="../diagrams/application-http-path-dark.svg#gh-dark-mode-only" alt="A client selects a sandbox and guest port over HTTPS. The execution node checks the token, sandbox state, lease, and port before forwarding the request without CellGlen credential and routing headers." />
</p>

Send one value for each header:

| Header | Value |
| --- | --- |
| `E2b-Sandbox-Id` | Exact `sandboxID` |
| `E2b-Sandbox-Port` | Declared guest port as decimal digits without leading zeros, for example `8080` |
| `X-Access-Token` | Current `envdAccessToken` for that sandbox |

Any one of these headers sends the request to sandbox data routing before management or health routes, even if the header is empty or invalid. On remote deployments, the controller or gateway connects to the owning node over mutually authenticated TLS. The execution node checks ownership, token, running state, `endAt`, and the sandbox's port mapping on each request. Data requests never resume a suspended sandbox.

The relay forwards the HTTP method, app path, and query, and rewrites `Host` to the private loopback target. It removes the three routing/token headers, `X-API-KEY`, and internal node identity headers before the request reaches your app. An end-to-end `Authorization` header is forwarded to the app, which is responsible for interpreting it. Port `49983` instead uses the [restricted `envd` routes and optional Basic username selection](../reference/api.md#envd-target-port-49983).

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

`maxConcurrentGuestRequests` is a per-node limit shared across sandboxes; the default is `64`. A request over the limit gets `503` with the plain-text message `sandbox guest request capacity exhausted` before guest contact, without queueing. A forwarding slot stays occupied until the upstream response body closes. A `503` from the guest itself can follow application effects.

Active streams follow the sandbox's committed `endAt`. A confirmed lease extension updates active stream deadlines. Expiry, deletion, snapshot capture, suspension, storage refresh, an uncertain lease extension, or a network integrity failure can close active streams. There is no millisecond timing guarantee. Once response headers have been sent, a closed stream ends or resets rather than returning a replacement HTTP status.

## Capture and restore of declared ports

Full snapshots and shared checkpoints record the guest port set, not the source host port numbers. Restore allocates a new set of private loopback mappings.

The receiving node must allow every captured application port. Extra ports on the receiver are not added to the restored sandbox; an envd-only snapshot still exposes only envd after restore. Probe the restored application with the new `sandboxID` and `envdAccessToken`. Using the source token with the new ID returns `401`.

## Related references

- [Sandbox data routes](../reference/api.md#fixed-sandbox-data-plane)
- [Execution-node configuration](../reference/configuration.md)
- [Application HTTP security](../operations/security.md#declared-application-http-authority)
- [Checkpoints and captured HTTP declarations](checkpoints.md#captured-http-declarations-and-receiver-policy)

# Publish a declared HTTP application

Reach an HTTP service running inside a sandbox through CellGlen's authenticated HTTPS data origin (`sandboxUrl`) by selecting an **operator-declared guest port**.

The default data plane exposes **only `envd` on guest port `49983`**. Declared application HTTP is an explicit node-level allowlist alongside `envd`—not a general TCP proxy, CONNECT tunnel, WebSocket upgrade proxy, or public browser `getHost` URL.

## Prerequisites

- An execution node configured with `httpPorts` including your target guest port (for example `8080`).
- An owned, running sandbox (`sandboxID` + current `envdAccessToken`) with your application listening on that guest port.
- The deployment's trusted public HTTPS data origin (`sandboxUrl`, either the controller data proxy or standalone `data-gateway`) and CA trust.

## Operator declaration (`httpPorts`)

Declare guest ports in **`node-agent.json`** (remote mode) or top-level **`sandboxd.json`** (single-host local mode only; nonempty top-level `httpPorts` is rejected when `nodes[]` is nonempty):

```json
{ "httpPorts": [8080] }
```

Key rules:
- Ports must be unique integers in `1..65535` excluding `49983` (`envd` is always included automatically).
- Each sandbox reserves a **complete host loopback mapping set** (`envd` + every declared port). When `maxInstances` is `0`, automatic port capacity is `floor((portMax - portMin + 1) / (1 + len(httpPorts)))`.
- `httpPorts` is immutable node-journal policy—changing it requires a drained replacement/maintenance window rather than editing a live journal.

## Request routing and header isolation

<p class="docs-diagram" tabindex="0">
  <img src="../diagrams/application-http-path-light.svg#gh-light-mode-only" alt="A client sends sandbox selectors and token over public HTTPS. Selector-bearing requests enter data routing before management routes. A pinned role-authenticated node hop verifies the current owner, token, effective expiry and mapping, then strips platform headers before forwarding to the declared guest application; application Authorization remains application-owned." />
  <img src="../diagrams/application-http-path-dark.svg#gh-dark-mode-only" alt="A client sends sandbox selectors and token over public HTTPS. Selector-bearing requests enter data routing before management routes. A pinned role-authenticated node hop verifies the current owner, token, effective expiry and mapping, then strips platform headers before forwarding to the declared guest application; application Authorization remains application-owned." />
</p>

Send **exactly one** of each header:

| Header | Value |
| --- | --- |
| `E2b-Sandbox-Id` | Exact owned `sandboxID` |
| `E2b-Sandbox-Port` | Declared guest port in canonical decimal (e.g. `8080`, never a host port) |
| `X-Access-Token` | Current `envdAccessToken` for that sandbox |

Routing and security behavior:
- Any of these three headers routes to the data plane **before** management or `/healthz` routes (no management fallback, even if invalid).
- The owning node re-verifies owner, token, ready state, effective journal expiry (`endAt`), and declared port mapping on every request.
- Before forwarding to the guest application, the relay **strips** `E2b-Sandbox-Id`, `E2b-Sandbox-Port`, `X-Access-Token`, `X-API-KEY`, and internal node authority headers, and rewrites `Host` to the private target.
- Your application's method, path, query, and `Authorization` header pass through unchanged. `envd` (`49983`) keeps its separate restricted route allowlist and Basic-user header contract. See [declared application HTTP security](../operations/security.md#declared-application-http-authority).

## Example bounded request

Store headers in a private `0600` curl config file (keep `X-Access-Token` out of shell history and logs):

```text
url = "https://127.0.0.1:8443/health"
request = "GET"
proto = "=https"
cacert = "/path/to/ca.crt"
header = "E2b-Sandbox-Id: <sandboxID>"
header = "E2b-Sandbox-Port: 8080"
header = "X-Access-Token: <envdAccessToken>"
```

Send once without retries or redirects:

```sh
umask 077
curl --disable --config /private/application-http.curl \
  --silent --show-error --connect-timeout 3 --max-time 10 \
  --output /private/response.body \
  --dump-header /private/response.headers \
  --write-out '%{http_code}\n'
```

## Error codes, forwarding budget, and stream revocation

Guest application status codes pass through unchanged, so distinguish platform refusals from application responses:

| Status | Platform meaning (when rejected by CellGlen) |
| --- | --- |
| `400` | Invalid path escaping (or invalid Basic user on the `envd` path) |
| `401` | Missing/duplicate/invalid SID or token, wrong owner, or deleted sandbox |
| `403` | Invalid/undeclared port, CONNECT/Upgrade attempt, or remote gateway role/pin refusal |
| `409` | Sandbox suspended, not ready, or lifecycle operation in progress |
| `410` | Effective sandbox grant expired |
| `502` | Transport or node unavailable (request may already have reached the application) |
| `503` | Node shared `maxConcurrentGuestRequests` allowance exhausted (pre-guest) **or** application-generated `503` |

- **Forwarding budget**: the node enforces a shared `maxConcurrentGuestRequests` cap (default `64`) held until upstream response body closure, returning `503` without queueing.
- **Millisecond stream revocation**: active HTTP streams are bound to the sandbox's committed journal lease (`endAt`). Expiry, deletion, capture, suspension, storage refresh, ambiguous lease commit, or integrity fence terminate active streams within milliseconds (**3–15 ms** observed); confirmed extend-only lease extensions re-arm active stream timers. After response headers, termination appears as EOF/reset rather than a new status code.

## Capture and restore of declared ports

Full snapshots and shared checkpoints capture the sandbox's **declared guest port set**, not source host port numbers:

- Restore allocates a fresh complete set of private loopback host mappings for the new `sandboxID` and rotated token.
- The receiver's `httpPorts` must permit **every** captured guest port (a broader receiver policy never adds extra ports to the restored guest; envd-only captures restore as envd-only).
- Probe the restored application using the **new `sandboxID` and new token**; the old source token returns `401`. See [checkpoints](checkpoints.md#captured-http-declarations-and-receiver-policy).

## Related references

- [Fixed sandbox data plane](../reference/api.md#fixed-sandbox-data-plane)
- [Declared application HTTP security](../operations/security.md#declared-application-http-authority)
- [Checkpoints and captured HTTP declarations](checkpoints.md#captured-http-declarations-and-receiver-policy)

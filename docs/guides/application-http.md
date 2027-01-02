<a id="publish-a-declared-http-application"></a>

# Access an HTTP application in a sandbox

Use the deployment's HTTPS data origin (`sandboxUrl`) — via explicit routing headers or `<port>-<sandboxID>.<sandboxDomain>` (`getHost`) — to reach an HTTP or RFC 6455 WebSocket service on an allowed guest port. By default, only the guest agent (`envd`, port `49983`) is accessible. Application ports require authentication unless listed in `publicAppPorts`. For non-HTTP applications, opt in with `tcpPorts` and use [TCP forwarding or native TLS](../reference/cli.md#raw-tcp-forwarding). HTTP `CONNECT` remains unsupported (`403`).

## Prerequisites

- The sandbox's execution node allows the guest application port, for example `8080`.
- The sandbox is running, your application is listening on that port, and you have its `sandboxID` and a suitable [sandbox credential](../operations/security.md#what-each-credential-permits).
- Your client trusts the CA for the data origin, whether you use the controller's data proxy or a standalone data gateway.

## Operator declaration (`httpPorts`)

In a single-host deployment, add `httpPorts` at the top level of `sandboxd.json`. With separate execution nodes, add it to each applicable `node-agent.json`; the controller rejects a nonempty top-level `httpPorts` list when `nodes` is nonempty.

```json
{ "httpPorts": [8080] }
```

- **Allowed ports**: unique integers `1..65535` (omit `49983`, added automatically). Firecracker helper supports up to 256 mappings/sandbox; `capacity-v1` placement supports at most 16 declared application ports per node.
- **Capacity**: Firecracker nodes connect to each sandbox's private network peer on the declared guest port. No host port is reserved. Keep `portMin..portMax` configured for compatibility; specify `maxInstances` explicitly to avoid the legacy range-based default on `node-agent`.
- **Public opt-in (`publicAppPorts`) & `sandboxDomain`**: configure `sandboxDomain` on the controller (and standalone `data-gateway`) to return `domain` on sandbox descriptors and route `<port>-<sandboxID>.<sandboxDomain>` requests. Add a subset of `httpPorts` (excluding `49983`) to `publicAppPorts` to permit unauthenticated browser/client access without `X-Access-Token`.
- **Live changes**: On direct-peer nodes, an operator can replace the port ceiling with an allowlist or `any_app` through [the node policy API](../reference/api.md#internal-operator-and-transport-routes). A narrower policy revokes access to removed ports. This does not change `publicAppPorts` or turn HTTP grants into TCP grants. Legacy host-port nodes retain their static list.

## Request routing and header isolation

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/diagrams/application-http-path-light.svg#gh-light-mode-only" alt="A client selects a sandbox and guest port over HTTPS. The execution node checks the token, sandbox state, lease, and port before forwarding the request without CellGlen credential and routing headers." />
  <img src="../public/diagrams/application-http-path-dark.svg#gh-dark-mode-only" alt="A client selects a sandbox and guest port over HTTPS. The execution node checks the token, sandbox state, lease, and port before forwarding the request without CellGlen credential and routing headers." />
</p>

For explicit routing, send the first two headers and **one** of the two credentials:

| Header | Value |
| --- | --- |
| `E2b-Sandbox-Id` | Exact `sandboxID` |
| `E2b-Sandbox-Port` | Declared guest port as decimal digits without leading zeros, for example `8080` |
| `E2b-Traffic-Access-Token` | `trafficAccessToken` for the sandbox's declared application `httpPorts` only |
| `X-Access-Token` | Master `envdAccessToken` for both `envd` and declared `httpPorts`, or a scoped preview token for one app port |

- If both headers are present, the **master and traffic tokens must both match**. On `49983`, any traffic header returns `401`, even with a valid master. Traffic tokens cannot authorize TCP tunnels.
- `allowPublicTraffic: false` asserts authenticated-only access and does not make an application public. Leave `publicAppPorts` empty to avoid operator-granted anonymous access.
- Any of these headers (or a matching application `Host`) routes the request to the sandbox data path before management/health routes, even if empty or invalid. The node checks ownership, supplied credentials, state, lease and port mapping. Valid traffic wakes auto-paused sandboxes unless traffic wake is disabled.
- The relay preserves public `Host` and application `Authorization`, strips routing, token, API key and internal headers, and **replaces** `X-Forwarded-For`, `X-Forwarded-Host`, and `X-Forwarded-Proto` with the immediate peer IP, public authority and ingress scheme. It does not trust an incoming proxy chain. Port `49983` keeps its private host and [restricted `envd` routes](../reference/api.md#envd-target-port-49983).
- WebSocket upgrades require a valid RFC 6455 handshake. The Origin port may differ from the public listener only for the same `<port>-<sandboxID>.<sandboxDomain>` hostname and scheme. Other subdomains do not get this exception. Use `allowedWebSocketOrigins` to explicitly allow another origin.

## Browser previews

Enable `allowScopedPortCookie` on the controller or standalone gateway serving your HTTPS sandbox domain. This reserves `/_cellglen/auth` on application subdomains only. Mint a [scoped port token](../reference/api.md#declared-application-http-httpports) and send it to that subdomain:

- Prefer `POST /_cellglen/auth` with the token in `X-Access-Token` or a `token` form field. Success returns `204`. Never send the master sandbox token.
- For a browser link, `GET /_cellglen/auth?token=<encoded-token>&next=/preview` returns `303` to a local path (default `/`). Redact query strings in ingress and access logs; URLs can also persist in browser history. Bootstrap replies use `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.
- The node verifies the live lease, sandbox and port without contacting the guest. The host-only `__Host-cellglen_port_token` cookie uses `HttpOnly; Secure; Path=/; SameSite=Lax`. For cross-site iframes use `scopedPortCookieSameSite: none` with TLS. Browser third-party cookie restrictions may still apply.
- Subsequent requests use the cookie only when both token headers are absent. Its authority ends with the scoped token or sandbox lease. The gateway removes the platform cookie before forwarding and leaves application cookies intact.
- For cookie-authenticated methods other than `GET`, `HEAD`, and `OPTIONS`, `Origin` must match the public scheme, host and port. If `Origin` is absent, send `Sec-Fetch-Site: same-origin` or `none`. A sibling sandbox is not the same origin.

## Example request

Keep tokens out of shell arguments and logs by placing headers in a private `0600` curl config file (replace the origin, CA path, and sandbox values; `/health` is the guest app's own route):

```text
# app-http.curl (chmod 600)
url = "https://sandbox.example.test:8443/health"
request = "GET"
proto = "=https"
cacert = "/path/to/ca.crt"
header = "E2b-Sandbox-Id: <sandboxID>"
header = "E2b-Sandbox-Port: 8080"
header = "E2b-Traffic-Access-Token: <trafficAccessToken>"
```

```sh
curl --disable --config app-http.curl --connect-timeout 3 --max-time 10 -i
```

## Error codes, forwarding budget, and stream revocation

Guest application status codes pass through, so the status alone does not identify the source of a response.

| Status | Possible CellGlen refusal on the application route |
| --- | --- |
| `400` | Invalid application path |
| `401` | Missing, duplicate, or invalid sandbox ID or token; unknown, removed, or mismatched sandbox |
| `403` | Missing, invalid, or undeclared port; HTTP `CONNECT` or invalid/non-WebSocket `Upgrade`; node rejects relay authorization |
| `409` | Sandbox suspended or otherwise not ready, including while a lifecycle operation is in progress |
| `410` | The sandbox lease has expired and its record is still available |
| `502` | Forwarding failed, for example because the node or guest listener is unreachable; the application may already have received the request |
| `503` | Node unavailable or forwarding capacity exhausted |

- **Forwarding cap**: `maxConcurrentGuestRequests` defaults to `256` per node, with up to `64` per sandbox. A bounded reserve serves guest health and short control requests. Excess calls receive `503` with `Retry-After: 1` before guest contact, without queueing. Slots remain held until the upstream response body closes. An application can also return `503` after handling a request.
- **Stream revocation**: active streams follow committed `endAt` (updated by confirmed lease extensions) and close on expiry, delete, snapshot, suspend, storage refresh, uncertain lease update, or network integrity failure. Once headers are sent, revocation resets the stream rather than sending a replacement status; closing a stream does not terminate the guest process.

## Capture and restore of declared ports

Full snapshots and shared checkpoints record the guest port set, not the source host port numbers. Restore exposes those ports on the restored sandbox's private peer.

The receiving node must allow every captured application port. Extra ports on the receiver are not added to the restored sandbox; an envd-only snapshot still exposes only envd after restore. Probe the restored application with the new `sandboxID` and `envdAccessToken`. Using the source token with the new ID returns `401`.

## Related references

- [Sandbox data routes](../reference/api.md#fixed-sandbox-data-plane)
- [Execution-node configuration](../reference/configuration.md)
- [Application HTTP security](../operations/security.md#declared-application-http-authority)
- [Checkpoints and captured HTTP declarations](checkpoints.md#captured-http-declarations-and-receiver-policy)

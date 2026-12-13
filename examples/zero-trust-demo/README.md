# Sandbox isolation and credential-brokering demo

Run these checks only on a CellGlen deployment and test fixtures you administer or have permission to test. The demo creates and deletes disposable sandboxes and runs a disk and inode exhaustion workload inside one of them.

## What the demo checks

| Stage | Coverage |
| --- | --- |
| 1. Metadata isolation | Checks that guest access to cloud metadata is denied. With a `domainDemo.rebindDomain` fixture, it checks DNS response refusal; otherwise the second probe checks HTTPS metadata access instead. |
| 2. DNS policy | Checks that the guest uses the node resolver and cannot bypass it using direct DNS over TCP. Configured fixtures add allowed-domain, denied-domain, and short-TTL expiry checks. |
| 3. Disk and inode isolation | Checks that one sandbox reaches `ENOSPC` for both data and inodes, then checks that a second sandbox can run a command and write and read a file. The sandboxes are created independently; the script does not check whether they are on the same node. |
| 4. Stream revocation | Checks that an active command stream ends when the sandbox is deleted. The script measures from just before the delete request and requires the observed cutoff to be at most 2,000 ms. This is a test criterion, not a latency guarantee. |
| 5. Resident pause and resume | Checks that the same guest process is still running with the same PID and start ticks and that its counter advances after resume. Reports observed pause and resume times. |
| 6. Egress audit | Requires at least one audit record and reports allow and deny counts and the gap flag. Uses a sandbox from stage 1 or 2 if available; otherwise it creates its own. |
| 7. Credential brokering | Checks a guest credential placeholder, an approved HTTPS call with the expected status, refusal of a TLS server-name/HTTP host mismatch, and broker allow and deny audit records without the guest placeholder. Optional fixtures add checks for cross-route credential rejection and ungranted TLS destinations. |

## Prerequisites

- Use Python 3.11+ on the client; no third-party Python packages are required. The client needs the trusted management and sandbox data origins, the deployment CA (if private), and an issued management API key.
- Use a prepared CellGlen template with `cellglen-envd`, Bash and BusyBox, plus `nslookup` for DNS fixtures and `curl` for stage 7. The `python` preset from the [single-host installation](../../docs/getting-started/installation.md) is the first-run template; use the ID actually registered on your deployment. For stage 3, the guest needs an ext4 private root disk, and the workload bounds must be large enough to exhaust its free bytes and inodes. `diskDemo.maxFillMB` and `diskDemo.maxInodesProbe` default to 2,048 MiB and 70,000 attempted file creations.
- Stages 6 and 7 need egress audit records. The optional CLI mode requires both `cellglenBin` and `cellglenConfig` to point to a working CLI executable and a profile for the same deployment; set `cellglenProfile` if needed. Omit both paths to use the management diagnostics API directly. A configured CLI failure does not fall back to the API.
- For stage 2, configure `domainDemo` only with test DNS fixtures and a matching node egress policy. The allowed, denied and short-TTL checks run only when their fixture fields are present. The short-TTL check requires both `shortTtlDomain` and `shortTtlIP`; use a distinct fixture address and a wait longer than the recorded DNS TTL. For stage 1's DNS check, provide a controlled `rebindDomain` fixture covered by the test DNS policy. See [egress policy](../../docs/guides/egress.md).
- For stage 7, configure `credentialBroker` with an operator-configured test route (`route`), its guest environment variable (`envVar`), and an approved test HTTPS `url`. Match the route's header settings (the defaults are `Authorization` and `Bearer `) and expected status (default `200`). If using the sample's optional second route or ungranted-host fixture, replace them with authorized test values; otherwise remove `exfilRoute`, `exfilUrl` and `ungrantedHost`. The second route and its URL must be configured together. See [credential brokering](../../docs/guides/credentials.md).

## Quick start

From the checkout root, create a new private directory **outside the checkout** and copy the example as a `0600` file. The directory must have mode `0700`; choose a different location if the example path is inside your checkout.

```sh
DEMO_DIR="$HOME/cellglen-demo-private"
mkdir -m 700 "$DEMO_DIR" &&
  install -m 600 examples/zero-trust-demo/demo.example.json "$DEMO_DIR/demo.json"
```

Edit `"$DEMO_DIR/demo.json"` only after the copy succeeds. Set `apiUrl`, `sandboxUrl` if the data origin differs (otherwise remove it or set it to the same origin), `caFile` for a private CA, `apiKey` and `templateID`. Change the sample `base` to `python` after `up --preset python`. Keep `storageMode: "none"` to test with a private disk and no dataset. The config contains your management key; do not commit or share it.

The sample includes enabled `domainDemo` and `credentialBroker` sections and sample `cellglenBin` and `cellglenConfig` paths. Replace them as described above or remove them. In a default-deny test with no DNS fixtures or credential routes, remove both optional sections. Stages 2 and 7 will report `SKIP`, and stage 1 will use its metadata-only checks.

Still at the checkout root, run:

```sh
python3 examples/zero-trust-demo/demo.py --config "$DEMO_DIR/demo.json"
```

Pass `--stages 1,3,4,5,6` to select a subset, or `--json` for structured output.

<a id="example-terminal-output"></a>

## Results and cleanup

The default output is a table with a result and observed evidence per selected stage, followed by elapsed time, the number of cleanup failures, and any audit previews. A `SKIP` means an optional stage did not run, not that the protection was verified. Unselected stages are not reported. The run returns success when every selected stage passes or skips and final cleanup reports no failures.

During normal exit or a handled stage failure, the script attempts deletion by exact ID for every sandbox ID returned by create. Final cleanup accepts `204` or `404`; it reports other responses and request errors. With `--json`, the `cleanupFailures` list includes the affected IDs and error codes. A create without a usable response may still have started a sandbox: the script has no ID to clean up in that case. Use [uncertain-outcome recovery](../../docs/reference/limits.md#handling-timeouts-and-uncertain-outcomes) rather than rerunning the create to check what happened.

## Offline unit tests

From the checkout root, run the demo's offline parser and loopback fixture tests without a CellGlen deployment:

```sh
python3 -B -m unittest discover -s examples/zero-trust-demo -p 'test_*.py' -v
```

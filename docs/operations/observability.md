# Observability

Use CellGlen's built-in probes, metrics, and diagnostics to distinguish a service outage from an admission failure, a slow sandbox start, or an egress denial. The controller serves management diagnostics, execution nodes collect local observations, and the standalone `data-gateway` serves its own probes and optional metrics. No collector, extra agent, or per-sandbox sidecar is required. A Prometheus server or event receiver is optional.

## Prometheus metrics

Scrape the following Prometheus text `0.0.4` paths on the controller's management origin over private HTTPS with CA verification and redirects disabled. The active or previous management key works in `X-API-KEY`. Except for egress audit, metrics **GETs** also accept `Authorization: Bearer <key>` instead. Missing, duplicate, mixed or invalid credentials return `401`.

For Prometheus, configure a **read-only controller key** using either `metricsApiKeySha256` (64 hex digits) or `metricsTokenFile` (canonical absolute path to an owned, single-link `0600` regular file containing one bearer token, at most 4 KiB). Send the raw token in either header. It grants access only to the RED, node summary (fleet or per-node) and failover scrapes, not management operations or sandbox diagnostics. SIGHUP and periodic credential reloads refresh the digest. An unreadable or unsafe replacement revokes the token without disabling the management key.

| Controller path (`GET`) | Scope |
| --- | --- |
| `/v1/diagnostics/red/metrics` | This controller's instrumented management operations, rejections, and optional event-sink drops. Includes resource samples only when the controller has an embedded execution node. |
| `/v1/diagnostics/nodes/metrics` | Fleet summary with per-node scrape success and capacity observations. |
| `/v1/diagnostics/nodes/{nodeID}/metrics` | One execution node's validated diagnostic and capacity summary, capped at 64 KiB. Keep node identity in the scrape target; it is not a metric label. |
| `/v1/diagnostics/sandboxes/{sandboxID}/egress/metrics` | Audit counters for the sandbox's owning node, not per-sandbox totals. Do not sum scrapes for multiple sandboxes on the same node. |
| `/v1/diagnostics/failover/metrics` | Controller failover counters; the route exists only when `nodeFailover` is configured. |

### Controller RED and admission

| Family | Type | Labels |
| --- | --- | --- |
| `sandbox_operation_duration_seconds` | Histogram. Use `_count` for rate and `_bucket` for latency distributions. | `operation`; `le` on `_bucket` only. |
| `sandbox_operation_errors_total` | Counter. Non-2xx responses from instrumented handlers. | `operation` |
| `sandbox_admission_rejections_total` | Counter. Explicitly classified rejections, not all HTTP errors. | `reason` |
| `cellglen_event_sink_dropped_total` | Counter. Events the configured controller sink refused to enqueue. Absent without a sink. | None |
| `cellglen_event_outbox_depth` / `cellglen_event_outbox_evicted_total` | Pending events (gauge) and events discarded for capacity or corruption (counter). Absent without an outbox. | None |
| `sandbox_tls_cert_expiry_seconds` | Gauge. Time remaining on the current controller or node-agent TLS leaf. | None |
| `cellglen_otlp_spans_dropped_total` | Counter. Sampled spans lost before or during export. Absent without an OTLP exporter. | None |
| `cellglen_postgres_pool_open_connections`, `cellglen_postgres_pool_in_use_connections`, `cellglen_postgres_pool_idle_connections` | Gauges for the controller's shared PostgreSQL pool. Absent with SQLite. | None |
| `cellglen_postgres_pool_wait_count_total`, `cellglen_postgres_pool_wait_duration_seconds_total` | Counters for connection waits and cumulative wait time. Absent with SQLite. | None |

- **`operation`**: `create`, `restore`, `hibernate`, and `delete` are recorded by the controller's lifecycle handlers. `exec` and `gateway_proxy` are fixed output labels but are not currently counted in controller RED metrics. The controller does not break down HTTP requests by method, route, or status. A successful `202` measures admission latency, not time to a ready sandbox.
- **`reason`**: the exported vocabulary is `capacity`, `memory_watermark`, `write_guard`, `label_mismatch`, `taint_mismatch`, `conflict_409`, and `other`. The controller currently increments `capacity`, `write_guard`, and `label_mismatch` on their instrumented paths. A zero for another label does not prove no such rejection occurred.
- **`le`**: bucket boundaries in seconds are `0.001`, `0.0025`, `0.005`, `0.01`, `0.025`, `0.05`, `0.1`, `0.25`, `0.5`, `1`, `2.5`, `5`, `10`, `30`, `60`, and `+Inf`.
- **Failover**: the unlabeled counters are `cellglen_failover_nodes_detected_dead_total`, `cellglen_failover_relocations_attempted_total`, `cellglen_failover_relocations_succeeded_total`, `cellglen_failover_relocations_failed_total`, and `cellglen_failover_relocations_skipped_already_leased_total`. `cellglen_failover_partition_suppressions_total` counts suppressions by the 55% partition breaker. Check connectivity before forcing recovery.

### Standalone gateway and ServiceMonitor

Enable `GET /metrics` on gateway HTTPS with **one** credential source: `metricsApiKeySha256` (64 hex digits, static) or `metricsTokenFile` (canonical absolute path to an owned, single-link `0600` regular file containing one bearer token, at most 4 KiB). Use a dedicated high-entropy key, never the controller key. Send the raw key in `X-API-KEY` or `Authorization: Bearer <key>`, not both. Use a non-sandbox host without guest selection or tunnel upgrade headers; selected requests still go to the guest.

The gateway caches the digest and reloads the file every minute or on SIGHUP. A failed reload denies scrapes until a valid token is loaded; it does not stop guest traffic. Excess concurrent scrapes return `503`. Both credential sources expose the same metrics:

- `cellglen_gateway_http_requests_total` counts completed requests by method and status class. `cellglen_gateway_http_request_duration_seconds` includes upgrade lifetimes.
- `cellglen_gateway_active_websocket_connections` and `cellglen_gateway_active_tcp_tunnels` track open streams. `cellglen_gateway_tls_tcp_handshakes_total` records TLS-SNI outcomes and `cellglen_gateway_upstream_forward_errors_total` counts forwarding failures.
- `cellglen_gateway_routing_nodes` reports the current directory size. `cellglen_gateway_data_requests_total` counts requests dispatched by guest selectors, including refusals.

The Helm chart's Prometheus Operator `ServiceMonitor` uses Bearer `authorization.credentials`. Set `monitoring.serviceMonitor.controllerTokenSecret` to the Secret selector for the raw read-only controller token. If omitted, the chart uses `apiKeySecret` as before. Set `monitoring.serviceMonitor.gatewayTokenSecret` to a separate gateway token selector. Scrape annotations alone do not supply credentials.

For node mTLS scrapes, enable `monitoring.serviceMonitor.nodeAgent.enabled`, `nodeAgent.enabled`, and `nodeAgent.service.enabled`. This monitor is independent of the controller and gateway monitors. With `certManager.enabled` in the release namespace, it uses the dedicated metrics client certificate and CA by default. Otherwise, provide trust and client identity in `monitoring.serviceMonitor.nodeAgent.tlsConfig`.

With Helm NetworkPolicy enabled, supply the KVM management ranges in `networkPolicy.nodeCIDRs` even for `host-systemd`. Set `networkPolicy.metricsIngressFrom` to the Prometheus namespace and pod selectors. Otherwise, if `controllerIngressFrom` is also empty, ServiceMonitor enables HTTPS access for pods with the Prometheus Operator server labels in any namespace. This is a port rule, not a metrics-path restriction. Use `networkPolicy.extraEgressRules` to allow collector destinations and ports other than TCP `443`.

### Execution-node and sandbox metrics

All node summary families are gauges. Names in the table take the `sandbox_node_` prefix.

| What to read | Family suffixes | Labels |
| --- | --- | --- |
| Diagnostic and capacity availability | `diagnostic_availability`, `capacity_availability` | `state="available"`, `state="partial"`, or `state="unavailable"` (one-hot) |
| Freshness and ledger size | `diagnostic_observed_timestamp_seconds`, `capacity_observed_timestamp_seconds`, `capacity_stale`, `tracked_residents` | None |
| Supported protection domains | `bound_supported` | `bound="disk"`, `bound="io"`, `bound="processes"`, `bound="file_descriptors"`, or `bound="network"` |
| Memory promises, CPU startup claims, and startup waiters | `memory_pool_bytes`, `memory_committed_bytes`, `memory_pending_bytes`, `memory_available_bytes`, `cpu_claimed_millicores`, `cpu_available_millicores`, `cpu_capacity_millicores`, `startup_waiters` | None |
| Disk and inode reservations | `disk_pool_bytes`, `disk_committed_bytes`, `disk_pending_bytes`, `disk_available_bytes`, `disk_headroom_bytes`, `disk_recovery_reserve_bytes`, `disk_inode_pool`, `disk_committed_inodes`, `disk_pending_inodes`, `disk_available_inodes` | None |
| Host artifact cache budget | `disk_cache_budget_bytes`, `disk_cache_committed_bytes`, `disk_cache_available_bytes`, `disk_cache_budget_inodes`, `disk_cache_committed_inodes`, `disk_cache_available_inodes` | None |

Check availability and freshness before interpreting capacity. The scrape can omit values from stale, partial, or unsupported observations. An omitted value is unknown, not zero. These are admission and ledger measurements, not CPU utilization or RSS. For a manual scrape, run `cellglen diagnostics metrics --node "$NODE_ID"` with the deployment's CLI profile.

For host runtime metrics, scrape the standalone node's `GET /metrics` over mTLS with a dedicated `metricsIdentity` client certificate or the owner-pinned controller identity. In embedded mode these samples appear on the controller's `/v1/diagnostics/red/metrics` instead. The controller does not synthesize them for remote nodes. Helper stats come over the existing authenticated `vmm-helper` Unix socket; unavailable helper series are omitted.

`sandbox_node_sqlite_db_bytes` and `sandbox_node_sqlite_wal_bytes` report local file sizes for `db="agent"`, `db="resources"`, `db="egress_audit"` and, only on nodes that own the local volume catalog, `db="volumes"`. A missing file reports zero; inaccessible files, symlinks and non-regular files are omitted. Scrapes do not open SQLite. Monitor the **sum** of the agent database and WAL, not just the WAL: startup journal inspection has a 1 GiB combined copy limit including any rollback journal (`-journal`, not graphed). Allow that much temporary space plus 64 KiB of headroom outside the node state directory.

For `db="agent"` and `db="resources"`, divide the rate of `cellglen_sqlite_batch_ops_total` by the rate of `cellglen_sqlite_batch_commit_attempts_total` to estimate operations per commit attempt, not per successful commit. `cellglen_sqlite_batch_queue_wait_seconds_total` sums per-operation queue time; `cellglen_sqlite_batch_commit_duration_seconds_total` sums time spent attempting commits.

Node resource baselines include zeros: `sandbox_shared_chunk_cache_hit_ratio` (gauge, 0–1), `sandbox_balloon_reclaimed_bytes` (gauge), `sandbox_tiered_demotions_total` (counter), and `sandbox_psi_memory_some_avg10` (gauge, memory PSI `some` 10-second average in percent).

For a running sandbox, management `GET /sandboxes/{id}/metrics` and batch `GET /sandboxes/metrics?sandbox_ids=…` (up to 100 requested IDs) return **JSON**, not Prometheus text. The guest `envd` samples `timestamp`, `timestampUnix`, `cpuCount`, `cpuUsedPct`, `memTotal`, `memUsed`, `memCache`, `diskTotal`, and `diskUsed` in the management API representation. These are guest observations, not host cgroup measurements. A non-running sandbox returns an empty sample array on the single-sandbox route.

### Local standby pool metrics

An enabled standby pool exports these families on the node-agent `/metrics` endpoint. Labels use closed sets; none contains a template ID, sandbox ID, native run ID, or error string.

| Family | Type | Label and values |
| --- | --- | --- |
| `cellglen_standby_pool` | Gauge | `state`: `filling`, `ready`, `claiming`, `retiring`, `fenced` |
| `cellglen_standby_claims_total` | Counter | `stage`: `miss`, `claimed`, `transfer`, `rejected`, `failed`, `fenced` |
| `cellglen_standby_fallbacks_total` | Counter | `stage`: `rejected` only; counts cold launches after proven standby retirement |
| `cellglen_standby_evictions_total` | Counter | `reason`: eviction reasons below; counts attempts |
| `cellglen_standby_eviction_duration_seconds_total` | Counter | `reason`: eviction reasons below; cumulative seconds retiring standbys and awaiting resource observations |
| `cellglen_standby_unrecovered_victims_total` | Counter | `reason`: eviction reasons below; counts victims without confirmed retirement |
| `cellglen_standby_refill_suppressed_total` | Counter | `reason`: `quiet`, `foreground`, `template`, `capacity`, `pressure`, `prepare` |

Eviction reasons are `memory`, `disk`, `inodes`, `slots`, `balloon`, `demotion`, `ttl`, `stale`, `drain`, `retry`, and `fill`.

### Egress audit metrics

The egress scrape has no labels. Prefix each suffix below with `sandbox_node_egress_audit_`:

- **Drop and gap counters**: `queue_dropped_records_total`, `decode_dropped_records_total`, `store_dropped_records_total`, `kernel_sequence_gaps_total`, `suppressed_packet_events_total`, `unknown_intervals_total`.
- **Retention and deduplication counters**: `evicted_records_total`, `deduplicated_records_total`, `dedup_evictions_total`.
- **Persistence gauge**: `persistence_available` (`1` after a successful bounded write proof, `0` when unavailable).

The separate unlabeled `sandbox_node_egress_denied_packets_total` counter sums observed firewall deny-counter deltas after establishing baselines. It is not the number of stored audit records.

## Health and readiness probes

Call the service origin without sandbox-routing headers or a sandbox hostname. The controller and `data-gateway` probes do not require an API key; the `node-agent` probes are on its existing mTLS listener and require a trusted client certificate at the transport layer.

| Probe (`GET`) | What it means |
| --- | --- |
| `/livez` | All three roles return `200` and `ok` if the process can answer. `?verbose` returns JSON with `ready: true` and `checks.process: true`. It does not check dependencies. |
| Controller `/readyz` | JSON with `ready`, `admitting`, `totalNodes`, `eligibleNodes`, and `reason` when set. Uses cached node observations and, when PostgreSQL is configured, a ping bounded to two seconds. Returns `200` if ready, `503` otherwise. |
| Controller `/readyz?verbose` | Same status and fields, plus `checks.nodes` and `checks.pg` when the PostgreSQL check runs. A database failure can make an otherwise ready controller return `503` with `reason: "pg_unavailable"`. |
| Controller `/readyz?exclude=pg` | Skips only the PostgreSQL check; `?verbose&exclude=pg` omits `checks.pg`. Use it to isolate a database failure, not to conclude that writes work or that the deployment is healthy. |
| `node-agent` `/readyz?verbose` | JSON with `ready` and boolean checks `worker`, `admission`, `kvm`, and `vmm_helper`; returns `503` if any check fails. |
| `data-gateway` `/readyz?verbose` | JSON with `ready` and `checks.nodes`, which only checks that the installed directory is nonempty. It does not dial the nodes or exercise guest traffic. |

Without `verbose`, the node and gateway readiness endpoints return `ok` or `not ready` as plain text. Controller and gateway also retain the legacy `GET /healthz` liveness endpoint (`204`). A controller can be `ready: true` but `admitting: false`, for example when all fresh nodes are draining and can still serve existing sandboxes. Check admission and a real data-path canary separately; see [production operations](deployment.md#verify-before-opening-admission).

## Trace correlation and startup timings

**W3C `traceparent`.** The controller and standalone gateway return a server-generated `traceparent` on HTTP responses. A valid inbound parent keeps its trace ID and flags and gets a new span ID; an absent, malformed, or repeated header starts a new trace. Outbound node-agent requests using the node client carry the current trace context. Use the returned trace ID for correlation even when export is disabled.

**OTLP/HTTP.** Enable `otlp` on the controller and remote node agents to export sampled spans. Set `endpoint` to the collector base URL, without `/v1/traces`. Probes and scrapes do not start sampled traces. The standalone gateway propagates sampling decisions but does not sample new roots. Monitor `cellglen_otlp_spans_dropped_total` for queue or export loss.

**Phase trace.** Set `"phaseTrace": true` in the controller configuration and add `X-CellGlen-Phase-Trace: 1` to a create, connect, or explicit resume request. The response header `X-CellGlen-Phase-Trace` contains a JSON map of completed `category/phase` timings in **microseconds**. It is a per-request breakdown, not a distributed span tree. A replay may return the original breakdown rather than new timings.

- A synchronous create can report `create/template`, `create/placement`, and `create/node_create` (or `create/node_restore` for a snapshot-backed create). Connect and resume report owner lookup and the lifecycle work they actually perform.
- On the execution node, a traced create that reserves a standby records `create/standby_claim` for the claim attempt. A create that goes directly to cold provisioning does not record this span.
- For traced `capacity-v1` creates with `placementP2C` enabled, each controller logs at most one `P2C placement` comparison per second. `winningBranch` identifies the deciding rule. `slots` counts sustainable CPU startup slots; `gateSlotBps` reports occupied instance capacity in basis points and does not affect the pressure score. If a newer hint reports more free slots than the last observed instance limit, the controller omits `gateSlotBps` rather than reporting zero occupancy.
- When execution shares the controller's recorder (embedded mode), Firecracker startup can add `resources`, `network`, `disk`, `vmm_restore`, `envd_health`, and `app_ready` under `create/` or `restore/`, depending on the path. Nested or repeated work can make the sum exceed wall-clock time.
- A remote controller request reports controller-side timings, including time spent in the node call; it does not merge the remote worker's phases. Authenticated internal node commands can opt in separately with the same request header and get `X-CellGlen-Phase-Trace-Breakdown`. An async `202` does not contain the later cold-start stages.

## Cluster events and audit

### Poll cluster operations

`GET /v2/cluster/events` uses the controller management key. It pages operational events such as cordon/uncordon, drain start and completion, and per-sandbox drain outcomes. PostgreSQL deployments share the latest 100,000 events across controller replicas. A failed PostgreSQL read returns `503`; retry with the same cursor. Without PostgreSQL, each controller keeps the latest 4,096 events in memory. Neither mode is an archival audit trail.

```sh
cellglen cluster events --limit 50 --json
cellglen cluster events --node "$NODE_ID" --after "$EVENT_ID" --limit 50 --json
```

`limit` defaults to 100 (range 1–1,000); `node` is an optional exact node filter. Read oldest retained matches first. Use the returned `nextSinceId` as the next `after` cursor and page while `hasMore` is true. `truncated` means older history was overwritten. Only in memory mode must you keep the poller on the same controller; local IDs restart with that process.

### Export runtime events with `eventSink`

An independent, opt-in `AsyncEventSink` exports runtime observations. Depending on the role and path, events include `sandbox.accepted` (durable async admission), `sandbox.created` (ready), `sandbox.suspended`, `sandbox.resumed`, `sandbox.deleted`, `sandbox.relocated` (committed failover pin transfer), and `volume.attached`/`volume.detached`. Separate controller and node sinks can observe the same lifecycle, so do not assume fleet-wide exactly-once delivery. The configured vCPU, memory, and disk fields are allocation data, not usage samples.

| Destination | Configuration and behavior |
| --- | --- |
| Local JSONL | Set `eventSink.jsonlPath` in a private directory writable by the service user. The file is `0600`, one event per line. Positive `maxBytes` enables rotation between records; zero disables rotation. `maxBackups` keeps that many numbered files; zero truncates on rotation. An individual oversized record is not split. |
| HTTP batch webhook | Set `eventSink.httpEndpoint` to a trusted HTTPS receiver. The sink posts `{"events":[…]}` as JSON, accepts only 2xx, times out after 10 seconds and does not follow redirects. Failed batches are retried only with `outboxDir`. |

Choose one destination. The controller uses a non-blocking queue of 1,024 waiting events, batches of up to 128, and a one-second flush interval; a separately configured node sink can override these with `queueSize`, `batchSize`, and `flushIntervalMs`. A full or closing queue drops new submissions instead of delaying sandbox requests. `cellglen_event_sink_dropped_total` counts these refusals for the controller's configured sink, not failed backend writes or drops in a separate node's sink. Check controller logs for delivery warnings. Keep event files and receiver access private: events can identify nodes and sandboxes.

For webhook authentication, set `eventSink.headersFile` to an owned `0600` or `0400` file containing a JSON object of string headers. Headers require HTTPS except on loopback. Set `eventSink.caFile` to a trusted PEM CA bundle for private HTTPS receivers. Use canonical absolute paths without symlinks. Credential paths and their destination are pinned at startup.

For durable retries, set `eventSink.outboxDir` to a private, persistent directory dedicated to that destination. Once committed to SQLite, events survive restarts and are retried with backoff until acknowledged. Deduplicate by `eventId`: delivery is at least once, not exactly once. At 100,000 events or 64 MiB of payloads, new batches evict the oldest rows as needed. Corrupt rows are discarded without blocking later events. Monitor outbox depth and evictions as well as queue drops.

### Inspect NFLOG egress audit

On networked Firecracker sandboxes, the node collects bounded NFLOG firewall observations, including rate-limited denies, and records non-secret broker decisions when credential brokering is in use. `egressAudit` in the `vmm-helper` configuration sets `group` (1–65,535, default 42) and `deniedEventsPerSecond` (1–10,000, default 100). If specifying the object, set both fields. Audit enforcement and storage are independent of `eventSink`.

```sh
cellglen -o json egress audit "$SID" --limit 25
```

The matching management route is `GET /v1/diagnostics/sandboxes/{sandboxID}/egress`. Check `verdict`, `ruleID`, observation counts, persistence availability, and loss intervals. The node-local `egress-audit.sqlite` retains up to 24 hours and 100,000 rows, with a 48 MiB SQLite page cap; high volume can evict rows earlier. Records contain metadata such as destinations, not packet payloads, HTTP headers, query strings, or secrets. A missing record does not prove the packet was allowed or that no traffic occurred. See [audit storage and degradation](../guides/egress.md#audit-storage-retention-and-degradation).

Broker observations are written asynchronously. A request can finish before its audit record appears. The node counts queue overflow and records left after the two-second shutdown drain as queue loss; failed writes count as store loss.

## Collect a one-shot diagnostic bundle

Run `cellglen debug bundle` on the host whose build and hardware you want to inspect. Use the deployment's CLI profile for optional controller data, or `--url` with an HTTP(S) origin (no path, user info, query, or fragment). Use HTTPS for remote collection. The command only sends a management key to the profile's matching HTTPS management origin, never to a different origin supplied by `--url`.

```sh
bundle_dir=$(mktemp -d)
bundle="$bundle_dir/cellglen-debug.tar.gz"
cellglen --config "$CLIENT_CFG" debug bundle --out "$bundle"
tar -tzf "$bundle"
```

The command creates a new `0600` archive and refuses an existing destination or symlink path component. Without `--out`, it uses a timestamped filename. Remote reads are best-effort (two seconds and 256 KiB per response); missing remote files do not make local collection fail.

| Archive entry | What's included |
| --- | --- |
| `version.json`, `hardware.json`, `cgroup.json` | Build identity, filtered host hardware facts, and cgroup v2 availability and known controller names. No raw host configuration or per-sandbox cgroup dump. |
| `effective-config-summary.json` | Config and profile selection sources (flag, environment or default), and redacted node capacity, policy, conditions and custody blockers when operator mTLS is available for the configured origin. Unreported stream revisions and last-known-good state are not inferred from a policy revision. |
| `readyz.json` (optional) | Only `ready` and the boolean `nodes` and `pg` checks. |
| `events.json` (optional) | Up to 50 retained cluster events from the first page. Keeps sequence IDs, timestamps, allowlisted kinds (unknown kinds become `other`), and pagination fields. Drops node/sandbox IDs, reasons, and messages. |

The archive does not copy API keys, tokens, DSNs, daemon logs, or guest data. Inspect the contents before sharing: even a redacted archive contains deployment timing and host characteristics. Send it only through the approved support channel.

For one VM, use `cellglen sandbox inspect SID --limit 25`. This reads a short, redacted serial tail and the latest observed exit. The helper can report exit codes and signals only for children it reaped on filesystems supporting user attributes. `SIGKILL` alone is not evidence of an OOM kill. Use `cellglen node explain NODE_ID` to compare the desired policy with node observations.

The helper daemon checks up to 32 recorded slots every two seconds and compacts at most 32 guest `serial.log` files per pass. The 1 MiB threshold is a **soft limit**: with a stable set of `N` recorded slots, allow for another `2 × ceil(N / 32)` seconds of guest output under normal I/O and lock availability. Newly recorded slots join the next rotation. Template builds and VMs launched without recorded append mode (including surviving v0.9.1 VMs) are exempt. The daemon also finds eligible VMs after a restart.

On filesystems supporting range collapse, compaction keeps at least the last 32 KiB. Otherwise, including on tmpfs, it **discards the entire log** before new output accumulates. Both operations keep the same file and any exit metadata. Do not rely on the serial tail as a durable log.

## Dashboards, alerts and host telemetry

The [observability deployment guide](https://github.com/cwj2001/cellglen/blob/main/deploy/observability/README.md) includes authenticated Prometheus jobs, Grafana dashboard imports, alert rules, OTLP collector examples and retention settings.

Host cgroup v2 sampling is off by default. Enable `sandboxMetrics` only on execution hosts already using `nodeResources.runtimeCPU`. Prometheus aggregates by node and a bounded set of templates, not by sandbox ID. For individual samples, opt into capped, rotating JSONL in a private directory and monitor `cellglen_sandbox_metrics_dropped_total` for skipped observations, queue overflow or write failures.

# CellGlen observability

Start with Prometheus and Grafana. Traces and host cgroup sampling are independent opt-ins. No guest component, helper HTTP listener, or public diagnostic route is required. Apply the fragments below to the named services' private configuration and restart the services to enable the examples. Scrape token contents can rotate without a restart.

## Scrapes and alerts

Use HTTPS and a trusted CA. The examples use the usual controller (`8443`), standalone gateway (`8444`) and node agent (`9443`) HTTPS listeners; substitute your deployment's addresses. Use a recent Prometheus with `http_headers` file support and disable redirects for authenticated scrapes.

Configure a dedicated **read-only metrics token** on the controller and a different one on the standalone gateway. Merge these fragments into their respective private JSON configurations (omit the gateway fragment if not deployed):

Controller:
```json
{"metricsTokenFile": "/var/lib/cellglen/secrets/controller-metrics-token"}
```

Standalone gateway:
```json
{"metricsTokenFile": "/var/lib/cellglen/secrets/gateway-metrics-token"}
```

Each `metricsTokenFile` is a canonical absolute path to a single-link regular file owned by that service's UID with mode `0600`. Store one high-entropy raw token (up to 4 KiB), not its digest. Mount the corresponding copies read-only in Prometheus under the paths used below. The alternative `metricsApiKeySha256` takes a 64-digit hex digest; configure only one credential source per service. Never give the scraper a controller management key.

| Target | Path | Authorization |
| --- | --- | --- |
| Controller | `/v1/diagnostics/red/metrics` | Read-only controller token. Also valid for fleet or per-node summary metrics, but not management or sandbox diagnostics. |
| Controller, with failover enabled | `/v1/diagnostics/failover/metrics` | Same read-only controller token. Omit this job if failover is disabled. |
| Standalone data-gateway | `/metrics` | Separate gateway metrics token. Without a metrics credential source, there is no operator endpoint. Use a non-sandbox host without guest selection or upgrade headers. |
| Node agent | `/metrics` | Set `"metricsIdentity": "prometheus"` and issue a client certificate with that common name under the node's trusted role CA. The name must differ from node, gateway and controller identities. This role cannot issue commands. The existing authenticated, owner-pinned controller also has access. |

For Prometheus Operator, use Bearer `authorization.credentials` instead of `X-API-KEY` on the token-authenticated metrics GETs. Never send both. The controller refreshes its metrics credential during periodic credential reloads and on `SIGHUP`; the gateway reloads the **contents** of `metricsTokenFile` every minute or on `SIGHUP`. A missing or invalid replacement revokes the previous scrape token until a successful reload.

The controller exports its own RED metrics, not a duplicate aggregate of remote agents. In single-node mode it includes its embedded agent's host metrics. Only standalone nodes need a separate scrape. The helper's read-only `stats` RPC uses the existing authenticated Unix socket; unavailable, old or disabled daemons omit helper series rather than reporting false zeros. The node limits each RPC to 250 ms and never falls back to sudo.

Copy `prometheus-alerts.yml` to `/etc/prometheus/rules/` and merge the following into `prometheus.yml`. Keep the `cellglen-server` job name or update the controller-only queries. The examples assume one cluster per data source.

```yaml
global:
  scrape_interval: 15s
  evaluation_interval: 30s
rule_files:
  - /etc/prometheus/rules/prometheus-alerts.yml
scrape_configs:
  - job_name: cellglen-server
    scheme: https
    follow_redirects: false
    metrics_path: /v1/diagnostics/red/metrics
    http_headers:
      X-API-KEY:
        files: [/etc/prometheus/secrets/controller-metrics-token]
    tls_config:
      ca_file: /etc/prometheus/tls/controller-ca.pem
    static_configs:
      - targets: [controller.example.test:8443]
  - job_name: cellglen-failover
    scheme: https
    follow_redirects: false
    metrics_path: /v1/diagnostics/failover/metrics
    http_headers:
      X-API-KEY:
        files: [/etc/prometheus/secrets/controller-metrics-token]
    tls_config:
      ca_file: /etc/prometheus/tls/controller-ca.pem
    static_configs:
      - targets: [controller.example.test:8443]
  - job_name: cellglen-node
    scheme: https
    follow_redirects: false
    tls_config:
      ca_file: /etc/prometheus/tls/node-ca.pem
      cert_file: /etc/prometheus/tls/prometheus.crt
      key_file: /etc/prometheus/tls/prometheus.key
    static_configs:
      - targets: [node.example.test:9443]
  - job_name: cellglen-gateway
    scheme: https
    follow_redirects: false
    http_headers:
      X-API-KEY:
        files: [/etc/prometheus/secrets/gateway-metrics-token]
    tls_config:
      ca_file: /etc/prometheus/tls/gateway-ca.pem
    static_configs:
      - targets: [gateway.example.test:8444]
```

Run `promtool check rules /etc/prometheus/rules/prometheus-alerts.yml` and `promtool check config /etc/prometheus/prometheus.yml` before reloading Prometheus. Check **Status → Targets** for successful scrapes. Configure Alertmanager routing for `severity: warning` and `critical`. Tune the create and gateway volume floors, failure ratios and sustained throttling thresholds to your workload. Alert separately on unreachable targets: feature-specific rules cannot fire on absent series.

## Grafana

Add the Prometheus data source. In **Dashboards → New → Import**, upload each file under `grafana/` and select that data source:

- `cellglen-cluster-overview.json`: controller throughput, create latency, refusals, gateway responses, exporter loss and optional failover.
- `cellglen-node-runtime.json`: cgroup distributions, slot custody, warm lookups, cleanup failures and memory pressure.
- `cellglen-security-egress.json`: packet denials, audit persistence and gaps, TLS-SNI handshakes, active streams and upstream errors.

Missing optional series are not zeros. Gateway request durations include the full lifetime of upgrades. Helper slots are held until cleanup releases custody, even after the VMM exits. Audit counters come from the host store; do not scrape a separate URL per sandbox.

## OTLP/HTTP traces

Set `otlp` on both the controller and remote node agents. Each uses its own default `service.name` (`cellglen-server` or `cellglen-node-agent`). Supply a **base URL**, not a URL ending in `/v1/traces`:

```json
{
  "otlp": {
    "enabled": true,
    "endpoint": "http://127.0.0.1:4318",
    "queueSize": 4096,
    "batchSize": 128,
    "flushIntervalMs": 2000
  }
}
```

For a remote collector use HTTPS. `caFile` pins a PEM trust bundle instead of system roots. `headersFile` is an absolute path to a private, single-link file owned by the service user (0400 or 0600), containing a JSON object of string headers such as `{"Authorization":"Bearer …"}`. Do not put credentials in URLs. Alternatively `headers` accepts the map inline; do not specify both. Use only trusted, non-symlink paths. Logs redact headers, but configuration files and bundles preserve inline values in plaintext. Headers require HTTPS except on loopback. The exporter does not follow redirects or use proxy environment variables.

For Tempo or Jaeger, run an OpenTelemetry Collector alongside each process. This example converts the local OTLP/HTTP JSON input to authenticated-server TLS OTLP/gRPC; select **one** backend in the pipeline and replace the endpoint and CA. Bind the receiver only on the trusted loopback interface. For a local backend with a direct OTLP/HTTP JSON receiver, point CellGlen straight at its HTTP port instead.

```yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: 127.0.0.1:4318
exporters:
  otlp/tempo:
    endpoint: tempo.example.test:4317
    tls:
      ca_file: /etc/otel/tls/tempo-ca.pem
  otlp/jaeger:
    endpoint: jaeger.example.test:4317
    tls:
      ca_file: /etc/otel/tls/jaeger-ca.pem
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [otlp/tempo]
```

Search for the trace ID from the controller's W3C `traceparent` response in Grafana Explore (Tempo) or Jaeger. Sampled requests connect HTTP, lifecycle, node RPC and cold-start phase spans. Valid upstream sampling decisions are preserved. Probes, scrapes and periodic cluster checks do not start sampled traces. The legacy phase breakdown response header still requires its own opt-in. Raw request paths, commands, environment, tokens and bodies are not span attributes.

For requests through standalone `data-gateway`, the caller must supply a valid sampled W3C `traceparent` (ending in `-01`) to produce `exec` spans on an OTLP-enabled `node-agent`. The gateway propagates the sampling decision but does not sample new roots.

Batches POST to `<endpoint>/v1/traces` with a five-second request timeout. The queue drops the newest span rather than waiting. Delivery is best effort, including a bounded shutdown drain, without retries or disk spooling. Watch `cellglen_otlp_spans_dropped_total` for admission loss, export failures and collector rejections. If loss rises, check connectivity and receiver capacity before increasing the queue (maximum 16,384; batch maximum 512; flush interval maximum 60,000 ms).

## Sandbox telemetry and retention

This is disabled by default. Enable only on the execution host (node-agent, or controller with an embedded node) **already enrolled** in `nodeResources.runtimeCPU` with a delegated cgroup v2 hierarchy. Do not reconfigure a live resource authority to enable monitoring. Sampling uses the original verified run handles, never a path derived from a guest or a sandbox ID.

**Tier 1:** set `"sandboxMetrics": {"enabled": true, "intervalSeconds": 15}` for aggregate Prometheus samples only. The scanner includes populated ready and resident-paused runs. Aggregates use `node_id` and `template_id`, with at most 64 templates per node plus an empty overflow group. Never add a sandbox ID as a Prometheus label. CPU seconds accumulate observed usage; throttling measures the fraction of quota periods throttled between samples. `memory.current` includes charged cache and is not an RSS-only measurement. Missing optional kernel files are not reported as zero. Very short runs can fall between samples.

**Tier 2:** to retain individual samples, create a dedicated empty 0700 directory owned by the service user, outside guest exports, credentials, databases and caches. Give one writer exclusive use of that directory. Set:

```json
{
  "sandboxMetrics": {
    "enabled": true,
    "intervalSeconds": 15,
    "jsonlPath": "/var/lib/cellglen/telemetry/samples.jsonl",
    "queueSize": 4096,
    "maxBytes": 16777216,
    "maxBackups": 3
  }
}
```

The JSONL stream includes time, sandbox, node and template IDs and available host counters from `cpu.stat`, `memory.current`, `memory.peak`, `io.stat` and `pids.current`. Only the previous CPU and I/O counters of each live native run are used for deltas. First samples and resets omit unavailable interval values. Ship JSONL through a file reader that follows rotation; restrict access and retention at the destination too. Do not apply external log rotation or index sandbox IDs in Prometheus.

The defaults above cap the active file plus `.1` through `.3` at **64 MiB**. Set positive limits satisfying `maxBytes × (1 + maxBackups) ≤ 67108864` (1–63 backups); omit both to use defaults. Remove or archive incompatible old backups offline before lowering limits. Linked, oversized and non-private files are rejected. Oversized records are dropped, never split. A full queue drops new samples without waiting for disk. Size it for a short stall, approximately `live runs × stall seconds / intervalSeconds`, up to 65,536 entries. Slow sampling (1–3,600 seconds) to reduce I/O. Monitor `cellglen_sandbox_metrics_dropped_total` for skipped observations, full queues and failed writes.

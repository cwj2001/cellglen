# CellGlen Benchmark & Chaos Harnesses

> [!CAUTION]
> **Destructive tests — never run on production or shared infrastructure.** Use only dedicated, disposable CellGlen hosts, databases and credentials. Some suites enumerate and delete **all sandboxes visible to the API key**, not just those they created. Fault suites terminate and restart controllers, gateways or workers, crash PostgreSQL, and can fence and remove a worker. A stage selector is not a safety boundary. Before running, check that every configured HTTPS, SSH and database target belongs to your disposable lab.

These repository scripts exercise provisioning and data-plane performance, density, endurance, restart recovery and HA. Most JavaScript drivers use the pinned E2B SDK in [`validation/sdk`](../sdk/package.json); `baremetal-extreme.mjs` sends direct HTTPS requests, and `telemetry.sh` only samples host state.

These scripts are distinct from the single-host `agent-sandbox-bench` (`asb`) harness used for the published v0.9.8 cold start, wake, fork, density, security and standby comparisons. For those runs and the separate two-node qualification, see [the v0.9.8 benchmark results](../../docs/operations/benchmarks.md#v098-live-kvm).

## Prerequisites

1. **SDK dependencies** for the E2B drivers (use the Node.js version pinned in [`validation/sdk/package.json`](../sdk/package.json); run from the repository root):
   ```sh
   npm --prefix validation/sdk ci --ignore-scripts
   ```
2. **Local test helpers** (needed for local DNS/HTTPS test fixtures or multi-controller L4 load balancing):
   ```sh
   go build -o /tmp/cellglen-l4lb ./validation/benchmarks/cmd/l4lb
   go build -o /tmp/cellglen-mock-infra ./validation/benchmarks/cmd/mock-infra
   ```
3. **Disposable lab layout**: Use dedicated Linux `x86_64` KVM execution hosts, prepared `base` and `python` templates as needed, and SSH access where the suite inspects or faults remote processes. Reproduce the benchmark's storage setup for comparisons (for example, XFS with `reflink=1`). These scripts assume suite-specific service layouts and limits beyond a default `cellglen init` or `cellglen up`. Read the script's settings and verify the lab's capacity before running.

## Suites

| Script | Workload | Destructive effects | Topology |
| --- | --- | --- | --- |
| `density-and-burst.mjs` | Burst/lifecycle (`bench1`), data-plane (`bench2`), idle + active 32 MiB density (`bench3`), idle-only (`bench3_idle`) | Deletes all visible sandboxes during teardown | Single KVM host |
| `restart-recovery.mjs` | Ramp active dirty-RAM VMs, inject `SIGTERM` and `SIGKILL` with in-flight creates, verify survival and reaping | Kills/restarts node daemon and deletes all visible sandboxes | Single KVM host |
| `soak-24h.mjs` | Long-running mixed creates, execs, files, brokered HTTPS, policy updates, pauses, snapshots, forks, aborts | Sustained churn and teardown of test sandboxes | Single KVM host + mock fixtures |
| `overcommit-soak.mjs` | 400-VM overcommit soak with memory spike, `SIGTERM`, and `SIGKILL` fault injection | Kills/restarts node daemon and deletes visible sandboxes | Single KVM host |
| `ha-chaos.mjs` | 4 controllers + 2 gateways + PG16 + L4 LB + ~400 VMs across 12 fault rounds (partial/all controller kills, gateway kill, PG16 crash, node kill) | Kills controllers/gateways/node-agent, crashes PG16, deletes all visible sandboxes | Control host + 1 remote KVM host |
| `cluster-2node-functional.mjs` | Dual-worker placement, E2B SDK parity, shared `/secrets`, egress & SSRF checks | Creates and tears down test sandboxes and secrets | Control host + 2 remote KVM hosts |
| `cluster-2node-scale.mjs` | Dual-worker scaling (`--only=burst\|dataplane\|ops\|active\|idle`) | High-volume create/delete across both workers | Control host + 2 remote KVM hosts |
| `cluster-2node-chaos-and-eviction.mjs` | Dual-worker 500-VM chaos (`--only=chaos`) and live `--force-offline` eviction (`--only=eviction`; runs both by default) | Kills controllers/PG16/gateways/workers, fences and removes `node-2` from cluster | Control host + 2 remote KVM hosts |
| `baremetal-extreme.mjs` | Single-host bare-metal sweep (`--only=single,burst,dataplane,active_suspend,idle`) | Drives host near memory saturation and deletes all created sandboxes | Single bare-metal KVM host |
| `telemetry.sh` | Periodic read-only host & daemon sampler (`RSS`, `PSS`, FDs, VMM/netns counts, OOM check) | None (read-only sampler) | Execution host |

## Illustrative Lab Invocations

Substitute your disposable lab values and load API keys from private `0600` files (never hardcode keys in shell history).

### 1. Single-host density, burst, and throughput

```sh
export NODE_EXTRA_CA_CERTS="/path/to/ca.crt"
export CELLGLEN_API_URL="https://kvm-host.example.test:18443"
export CELLGLEN_API_KEY="$(tr -d '\n' < /path/to/private/api-key)"
export BENCH_SSH_TARGET="cellglen-lab@kvm-host.example.test"
export BENCH_DEPLOY_DIR="/var/lib/cellglen"
node validation/benchmarks/density-and-burst.mjs
```

Supported `--only=` stage selectors for `density-and-burst.mjs`: `bench1` (burst + lifecycle), `bench2` (data-plane throughput), `bench3` (idle + active density), `bench3_idle` (idle density only).

### 2. Parallel restart recovery (`SIGTERM` + `SIGKILL`)

```sh
export TARGET_VMS=300 DIRTY_MB=44 BENCH_CELLGLEN_BIN="/usr/local/bin/cellglen"
node validation/benchmarks/restart-recovery.mjs
```

### 3. Multi-controller HA chaos & two-worker lab suites

`ha-chaos.mjs` targets a lab with four controllers, two gateways, PostgreSQL 16 and one remote worker. The `cluster-2node-*` scripts target a separate two-worker setup. These drivers assume lab-specific paths, L4 listener ports (commonly `:19440`/`:19441`), fixtures and a combined CA. Inspect each script's inputs and verify which deployment it will target before running. The eviction stage of `cluster-2node-chaos-and-eviction.mjs` uses out-of-band fencing access (`NODE2_ROOT_SSH`) to the disposable second worker and runs by default unless excluded.

### 4. Single-host bare-metal sweep (run on the bare-metal execution host)

Requires elevated `maxTimeoutSeconds >= 14400`, `maxConcurrentGuestRequests: 4096` (for `dataplane`), and high `maxInstances` / `slots` in the lab config:

```sh
export CELLGLEN_ORIGIN="https://127.0.0.1:19443"
export CELLGLEN_CA_FILE="/srv/cellglen-bm/deploy/tls/ca.crt"
export CELLGLEN_API_KEY_FILE="/srv/cellglen-bm/deploy/client/api-key"
node validation/benchmarks/baremetal-extreme.mjs --only=single,burst
node validation/benchmarks/baremetal-extreme.mjs --only=dataplane
node validation/benchmarks/baremetal-extreme.mjs --only=active_suspend --create-conc=20 --delete-conc=20
node validation/benchmarks/baremetal-extreme.mjs --only=idle --create-conc=24 --delete-conc=24
```

### 5. Host telemetry sampler (run on the execution host)

```sh
./validation/benchmarks/telemetry.sh /var/lib/cellglen /tmp/telemetry.jsonl 30 /sys/fs/cgroup/cellglen-workload
```

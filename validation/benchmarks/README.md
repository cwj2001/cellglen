# CellGlen Release Benchmark & Chaos Suite

Repeatable benchmark, endurance soak, restart-recovery, and multi-controller HA chaos harnesses used to qualify CellGlen releases (`v0.1.0+`). Every script runs against a real Firecracker KVM execution host via the official E2B JavaScript SDK installed in `../sdk`.

## Prerequisites

1. **SDK dependencies** (installed once):
   ```sh
   cd validation/sdk && npm ci
   ```
2. **Built helpers** (optional, needed for offline egress/broker testing or multi-controller L4 load balancing):
   ```sh
   go build -o /tmp/cellglen-l4lb ./validation/benchmarks/cmd/l4lb
   go build -o /tmp/cellglen-mock-infra ./validation/benchmarks/cmd/mock-infra
   ```
3. **Target host**: Linux `x86_64` KVM host with passwordless SSH (`BENCH_SSH_TARGET` / `HA_SSH_TARGET`), XFS `reflink=1`, `base` and `python` Firecracker templates, and high-density host tuning documented in [`docs/operations/benchmarks.md`](../../docs/operations/benchmarks.md).

## Suites

| Script | Workload | Key Measurements |
| --- | --- | --- |
| `density-and-burst.mjs` | Single-host idle ramp (up to 1,000 VMs), active 32 MiB working-set ramp (until 4 GiB reserve `503`), `16..1,000` cold-start burst backpressure, 64-way fork/pause/resume/policy updates, and 100-VM data-plane throughput | Max idle & active VMs, P50/P95/P99 latency, creates/s, Firecracker & helper PSS, `503` backpressure with 0 `500`s, zero-residue teardown |
| `restart-recovery.mjs` | Ramp active dirty-RAM VMs (default 300 × 44 MiB), inject `SIGTERM` and `SIGKILL` (with 8 concurrent in-flight creates), verify surviving execs and abandoned `starting` record reaping | Stop/boot/total recovery ms, VM survival count, abandoned record auto-reap, zero host residue |
| `soak-24h.mjs` | Long-running continuous mixed workload (creates, execs, file I/O, wildcard brokered HTTPS, live policy updates, pauses, snapshots, forks, mid-create aborts, negative probes) | 24h stability, 0 HTTP `500`, flat RSS/FD trend, bounded audit SQLite growth |
| `overcommit-soak.mjs` | High-density 400-VM overcommit soak holding 320 dirty-RAM guests with scheduled memory-pressure spike, `SIGTERM`, and `SIGKILL` fault injection | Memory-pressure `503` without OOM, recovery under churn, zero residue |
| `ha-chaos.mjs` | 4 active-active controllers + 2 standalone `data-gateway`s + PostgreSQL 16 + L4 TLS-passthrough LB + ~400 live VMs across 12 escalating chaos rounds (single/double/triple controller `SIGKILL`s for 30–65 s, rolling 100% replacement, `gw-1` kill, 45 s total 4-controller blackout, 35 s PG16 `-m immediate` hard crash + zero-restart controller self-healing, compound 2-controller + remote `node-agent` `SIGKILL`) | Continuous gateway data-plane continuity (`exec` + 64 KiB file integrity), control-plane failover with 0 HTTP `500`, PG16 zero live sandbox rows, zero-residue teardown |
| `cluster-2node-functional.mjs` | 3-host, 2-KVM-worker functional, E2B SDK v2.55.0, and zero-trust security regression across both execution workers | Cross-node balanced placement, dual-worker E2B SDK matrix (exec, files, PTY, inotify `watchDir`, same-ID pause/resume, snapshot+fork), cross-controller PG16 `/secrets` vault, dynamic & static brokered HTTPS, unconditional `403` control-plane SSRF hard block, audit secret-free check, PG16 zero live sandbox rows |
| `cluster-2node-scale.mjs` | 3-host, 2-KVM-worker horizontal scaling & density suite (`--only=burst\|dataplane\|ops\|active\|idle`) | `16..1,500` cold-start burst scaling across 2 workers, 200-VM dual-gateway `exec` / 64 KiB file / 128-way brokered HTTPS, 64-way `pause`/`resume`/`updateNetwork`, active `32 MiB`/VM headroom spillover ceiling, high-density idle ceiling, PSS breakdown, zero-residue teardown |
| `cluster-2node-chaos-and-eviction.mjs` | 3-host, 2-KVM-worker 500-VM HA chaos (`--only=chaos`) + live `--force-offline` eviction drill (`--only=eviction`) | 2/4, 3/4, 4/4 controller blackouts, 35 s PG16 hard crash, `gw-1` kill, rolling `node-1` & `node-2` `SIGKILL` (peer zero-error continuity + parallel recovery), plus negative guards (`node_not_draining`, `node_reachable_not_quiescent`, `cannot_remove_last_node`), stale-controller `503 configuration_superseded` drift protection, and zero-error rolling config sync |
| `baremetal-extreme.mjs` | Uncapped single-host bare-metal extreme suite (`--only=single,burst,dataplane,active_suspend,idle`) | `N=1×30` sequential restore latency + `steps_ms`, `16..5,000` cold-start burst + simultaneous `DELETE`, `64..8,192` data-plane concurrency ladder (`exec` + `64 KiB` files), uncapped `32 MiB`/VM active dirty-RAM ceiling + in-place ~90%-density multi-tier `pause`/`resume` & `hibernate`/overcommit/`connect`, and uncapped idle density ramp |
| `telemetry.sh` | Periodic host & daemon sampler (`RSS`, `PSS`, open FDs, Firecracker/helper counts, netns/veth/cgroup counts, SQLite sizes, dmesg OOM check) | JSONL time series for soak trend analysis |

## Example Commands

### 1. Single-host density, burst, and throughput
```sh
export NODE_EXTRA_CA_CERTS=/path/to/ca.crt
export CELLGLEN_API_URL=https://<kvm-host>:18443
export CELLGLEN_API_KEY=<api-key>
export BENCH_SSH_TARGET=<service-user>@<kvm-host>
export BENCH_DEPLOY_DIR=/var/lib/cellglen
node validation/benchmarks/density-and-burst.mjs
```
Use `--only=burst`, `--only=idle`, `--only=active`, `--only=ops`, or `--only=dataplane` to run a single stage.

### 2. 300-VM parallel restart recovery (`SIGTERM` + `SIGKILL`)
```sh
export NODE_EXTRA_CA_CERTS=/path/to/ca.crt
export CELLGLEN_API_URL=https://<kvm-host>:18443
export CELLGLEN_API_KEY=<api-key>
export BENCH_SSH_TARGET=<service-user>@<kvm-host>
export BENCH_DEPLOY_DIR=/var/lib/cellglen
export BENCH_CELLGLEN_BIN=/usr/local/bin/cellglen
export TARGET_VMS=300
export DIRTY_MB=44
node validation/benchmarks/restart-recovery.mjs
```

### 3. 20-minute 4-controller + 2-gateway + PG16 + 400-VM HA chaos soak
Bootstrap a 4-controller + 2-gateway cluster with `cellglen cluster init`, `node-bundle`, `controller-bundle`, `gateway-bundle`, and `join`, start `l4lb` in front of the controllers (`:19440`) and gateways (`:19441`), then run:
```sh
export NODE_EXTRA_CA_CERTS=/tmp/cellglen-ha-chaos/combined-ca.crt
export HA_BASE_DIR=/tmp/cellglen-ha-chaos
export HA_PGDATA=/tmp/cellglen-ha-chaos/pgdata
export HA_CTRL_HOST=<controller-host-ip>
export HA_SSH_TARGET=<service-user>@<kvm-worker-host>
export HA_NODE_DIR=/tmp/cellglen-ha-chaos/node-1
export HA_NODE_BIN=/usr/local/bin/cellglen
export HA_CGROUP_ROOT=/sys/fs/cgroup/cellglen-workload
export RESIDENT_TARGET=360
export CHURN_TARGET=40
export DIRTY_MB=24
export DURATION_SEC=1200
node validation/benchmarks/ha-chaos.mjs
```

### 4. Multi-worker (2 KVM hosts) functional, scaling, chaos, and live `--force-offline` eviction
```sh
export NODE_EXTRA_CA_CERTS=/tmp/cellglen-2node/combined-ca.crt
export CLUSTER_CTRL_IP=<control-host-ip>
export CTRL_HOST=<control-host-ip>
export NODE1_SSH=<service-user>@<kvm-worker-1>
export NODE2_SSH=<service-user>@<kvm-worker-2>
export NODE2_ROOT_SSH=root@<kvm-worker-2>

node validation/benchmarks/cluster-2node-functional.mjs
node validation/benchmarks/cluster-2node-scale.mjs --only=burst,dataplane,ops
node validation/benchmarks/cluster-2node-scale.mjs --only=active
node validation/benchmarks/cluster-2node-scale.mjs --only=idle
node validation/benchmarks/cluster-2node-chaos-and-eviction.mjs
```

### 5. Uncapped single-host bare-metal extreme benchmark (run on the bare-metal execution host)
```sh
export CELLGLEN_ORIGIN=https://127.0.0.1:19443
export CELLGLEN_CA_FILE=/srv/cellglen-bm/deploy/tls/ca.crt
export CELLGLEN_API_KEY_FILE=/srv/cellglen-bm/deploy/client/api-key
node validation/benchmarks/baremetal-extreme.mjs --only=single,burst
node validation/benchmarks/baremetal-extreme.mjs --only=dataplane
node validation/benchmarks/baremetal-extreme.mjs --only=active_suspend --create-conc=20 --delete-conc=20
node validation/benchmarks/baremetal-extreme.mjs --only=idle --create-conc=24 --delete-conc=24
```

### 6. Host telemetry sampler (run on the execution host)
```sh
./validation/benchmarks/telemetry.sh /var/lib/cellglen /tmp/telemetry.jsonl 30 /sys/fs/cgroup/cellglen-workload
```

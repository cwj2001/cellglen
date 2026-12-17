# Benchmarks and capacity sizing

All measurements below come from separate CellGlen v0.1.0 development runs (not one run of the packaged release). Displayed MiB totals and per-VM means are independently rounded; percentiles are shown as recorded. Use these baselines to plan tests on your own hardware, not as capacity or latency guarantees.

Benchmark harnesses live in [`validation/benchmarks/`](https://github.com/cwj2001/cellglen/blob/main/validation/benchmarks/README.md) — **destructive tests intended only for dedicated, disposable test deployments.**

## Summary of observed development results

<p class="docs-diagram docs-diagram-compact" tabindex="0">
  <img src="../public/readme/benchmarks-light.svg#gh-light-mode-only" alt="CellGlen v0.1.0 measured development baselines across bare-metal active density, data-plane throughput, dual-worker scaling, 24-hour soak, and 20-minute HA chaos" />
  <img src="../public/readme/benchmarks-dark.svg#gh-dark-mode-only" alt="CellGlen v0.1.0 measured development baselines across bare-metal active density, data-plane throughput, dual-worker scaling, 24-hour soak, and 20-minute HA chaos" />
</p>

| Workload | Observed result | Environment |
| --- | --- | --- |
| Single-host active density (`32 MiB` dirty RAM/VM) | `4,989` live VMs (`94.7%` RAM, `0` OOM; final 11/500 creates returned `502`) | 104 vCPU / 376.3 GiB bare metal (Ubuntu 24.04) |
| Single-host density (nested KVM) | `1,000` idle (`4,838 MiB` free) / `429` active `32 MiB` (`3,991 MiB` free, `0` OOM) | 16 vCPU / 31.1 GiB no-swap nested KVM (Rocky 9.8) |
| Template-based sandbox creation (`N=1 × 30`, `base`) | `206.2 ms` median (`min 196.1 ms`; post-teardown `210.9 ms`) | 104 vCPU bare metal (loopback) |
| Cold-start burst (`probe_interfaces=false`) | `28.07/s` at `N=64` (`64/64`); `128/128` at `25.25/s`; `476` at `N=5,000` | 104 vCPU bare metal (loopback) |
| Data plane (500 live `base` VMs) | `2,592.4 ops/s` exec (`c=128`), `1,163.6 rt/s` 64 KiB file (`c=1,024`); `0.0%` err through `c=2,048` (`1,120.7` / `691.9`) | 104 vCPU bare metal (`maxConcurrentGuestRequests: 4096`) |
| 24-hour mixed soak | `461,892` creates, `627,891` brokered, `0` HTTP `500`s (`113–119 MiB` RSS, `123.5 MiB` peak) | 16 vCPU / 31.1 GiB nested KVM |
| 300-VM active controller restart (`44 MiB`/VM) | `24.5 s` (`SIGTERM`), `21.2 s` (`SIGKILL` + 8 in-flight creates); `0` residue | 16 vCPU / 31.1 GiB nested KVM |
| 20-min 4-ctrl + 2-gw + PG16 + ~400-VM chaos | `564,416` execs, `0` `500`s; `0` gw errors during `45 s` blackout & `35 s` PG16 crash (`82–86 ms` self-heal); `0` live sandbox rows in PG16 | 2-host nested KVM (16 exec / 5 file resets at `gw-1` kill instant) |
| Two-worker scaling (48 vCPU / 93.1 GiB workers) | `22.22/s` (`N=32`), `512/512` zero `503`s, `740.7 ops/s` exec, `1,251` active, `1,981` idle | 3-host nested KVM (2 workers) |

## Test environment (nested KVM baseline)

| Parameter | Single-host setup |
| --- | --- |
| Execution host | 16 vCPU (Xeon Gold 5218 @ 2.30 GHz), 31,833 MiB (31.1 GiB) RAM, no swap, XFS (`reflink=1`) |
| OS & kernel | Rocky Linux 9.8, Linux `5.14.0-687.17.1.el9_8.x86_64` |
| Load generator | Node.js HTTP/1.1 client + mock DNS & HTTPS upstream on a separate LAN host |
| Sandboxes | 1 vCPU, 512 MiB RAM, 1,024 MiB disk (`base` / `python`); `envd`, `httpPorts: [8080]`, egress allowlist, audit, TLS credential brokering |
| High-density profile | `measured-headroom`, 4 GiB reserve, 27 GiB pool, `startupCPUMilliPerVCPU: 500`, `startupMemoryPercent: 10`, `maxInstances: 1000`, 1,024 slots, ports 4000–6999 |

## Single-node density (nested KVM)

### Idle and light workloads

- Added 100 sandboxes per wave (16 concurrent creates) to **1,000 live VMs**: `26,995 MiB` used / `4,838 MiB` available, `369.1 s` total (999 first-attempt successes + one audit-persistence `502`; a separate 1,000-VM run recorded `1,000/1,000` with zero errors).
- Both runs passed `180/180` probes during a 3-minute hold (P95 `257–349 ms` and `261–342 ms`). Full teardown took `335.1 s` and `341.4 s` with zero host residue (1 shared NAT chain, `23` controller FDs).
- At 1,000 VMs, Firecracker PSS totaled `11,226 MiB` (`11.23 MiB/VM`); helpers totaled `7,122 MiB` (`1,860 MiB` proxy + `5,262 MiB` audit = `7.12 MiB/VM`).

<details>
<summary>Full 100 → 1,000 idle ramp table (all 50/50 exec probes passed at every step)</summary>

| Live VMs | Add 100 | Creates/s | Create P95 | `Sandbox.list` | 50-way exec P50 / P95 | RAM used / avail (MiB) | FC PSS (MiB) | Proxy + audit PSS (MiB) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 10.2 s | 9.80 | 1.72 s | 39 ms | 505 / 559 ms | 5,335 / 26,498 | 726 | 188 + 553 |
| 200 | 13.3 s | 7.52 | 2.12 s | 108 ms | 194 / 363 ms | 7,710 / 24,123 | 1,791 | 374 + 1,230 |
| 300 | 16.8 s | 5.95 | 2.62 s | 255 ms | 199 / 421 ms | 10,248 / 21,585 | 2,926 | 559 + 1,967 |
| 400 | 20.7 s | 4.83 | 3.33 s | 442 ms | 157 / 381 ms | 12,787 / 19,046 | 4,074 | 743 + 2,729 |
| 500 | 26.2 s | 3.82 | 4.19 s | 693 ms | 284 / 411 ms | 15,483 / 16,350 | 5,225 | 928 + 3,503 |
| 600 | 33.8 s | 2.96 | 5.49 s | 1.01 s | 178 / 344 ms | 18,030 / 13,803 | 6,391 | 1,114 + 4,136 |
| 700 | 44.6 s | 2.24 | 7.35 s | 1.38 s | 293 / 465 ms | 20,384 / 11,449 | 7,599 | 1,300 + 4,588 |
| 800 | 55.0 s | 1.82 | 8.78 s | 1.98 s | 194 / 398 ms | 22,556 / 9,277 | 8,775 | 1,487 + 4,833 |
| 900 | 66.7 s | 1.50 | 10.49 s | 2.38 s | 242 / 470 ms | 24,753 / 7,080 | 9,981 | 1,674 + 5,053 |
| 1,000 | 81.8 s | 1.22 | 13.08 s | 2.77 s | 228 / 471 ms | 26,995 / 4,838 | 11,226 | 1,860 + 5,262 |

</details>

### Active working sets (`32 MiB` dirty RAM/VM)

- Reached 400 VMs with zero refusals and stopped cleanly at **429 live VMs** (`3,991 MiB` available; `0` OOM kills; excess creates returned `503`).
- `120/120` exec probes passed over a 2-minute hold (P95 `166–185 ms`); deleting all 429 VMs took `35.9 s` with zero residue (`23` controller FDs).

| Live VMs | `Sandbox.list` | 50-way exec P50 / P95 | RAM used / avail (MiB) | FC PSS: total / mean (MiB) | Proxy + audit PSS (MiB) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 50 | 21 ms | 141 / 165 ms | 6,140 / 25,693 | 2,058 / 41.15 | 97 + 312 |
| 100 | 27 ms | 150 / 185 ms | 8,959 / 22,873 | 4,211 / 42.11 | 190 + 686 |
| 200 | 110 ms | 125 / 157 ms | 14,844 / 16,988 | 8,672 / 43.36 | 377 + 1,449 |
| 300 | 237 ms | 136 / 180 ms | 20,800 / 11,033 | 13,188 / 43.96 | 563 + 2,216 |
| 400 | 431 ms | 129 / 161 ms | 26,331 / 5,502 | 17,685 / 44.21 | 751 + 2,558 |
| 429 | 729 ms | 240 / 276 ms | 27,842 / 3,991 | 19,062 / 44.43 | 805 + 2,503 |

## Create bursts, lifecycle ops, and data plane (nested KVM)

Simultaneous `POST /v2/sandboxes` bursts from an empty node recorded **0 `500`/`502` responses, 0 socket resets, and 0 kernel errors** (P50/P95 measure `201` responses; all exec probes passed; `N=1,000` deleted cleanly with `23` controller FDs):

| Concurrent requests | `201` | `503` | Wall time | Creates/s | `201` P50 / P95 | Delete all |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 16 | 0 | 1.53 s | 10.46 | 1.38 / 1.52 s | 1.0 s |
| 32 | 32 | 0 | 3.30 s | 9.70 | 2.56 / 3.25 s | 1.6 s |
| 64 | 60 | 4 | 5.80 s | 10.34 | 3.61 / 5.63 s | 2.5 s |
| 128 | 59 | 69 | 5.58 s | 10.57 | 3.43 / 5.42 s | 2.5 s |
| 256 | 93 | 163 | 9.03 s | 10.30 | 4.69 / 8.62 s | 3.8 s |
| 512 | 128 | 384 | 13.88 s | 9.22 | 7.23 / 12.98 s | 5.0 s |
| 800 | 178 | 622 | 22.18 s | 8.03 | 9.68 / 21.30 s | 7.7 s |
| 1,000 | 195 | 805 | 26.01 s | 7.50 | 10.68 / 24.36 s | 8.5 s |

| 64-way lifecycle op (all 16/16 follow-up probes passed) | Completed | Wall time | Ops/s | P50 / P95 |
| --- | ---: | ---: | ---: | ---: |
| Fork from shared snapshot | 64/64 | 5.52 s | 11.59 | 3.04 / 5.41 s |
| Resident pause | 64/64 | 0.61 s | 104.9 | 591 / 600 ms |
| Resident resume | 64/64 | 1.00 s | 64.0 | 959 / 986 ms |
| Live network policy replace w/ dynamic broker (3 waves) | 192/192 | 5.23 s | 36.7 | 1.59 / 1.82 s |

Data-plane sweep against 100 microVMs (controller RSS `104–126 MiB`; at 128-way brokered HTTPS, 64 succeeded and 64 got `503` at the default [guest forwarding limit](#guest-forwarding-limit); a separate run saw `540.5` exec/s at 400-way and `298.5` file rt/s at 200-way):

| Workload | Concurrency | Completed | Wall time | Completed/s | P50 / P95 / P99 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `commands.run` (`echo ok`) | 50 / 100 / 200 / 400 | 100% | 0.56–0.77 s | 87.7 / 147.1 / 357.1 / **519.5** | 400-way: 505 / 718 / 723 ms |
| 64 KiB file write + read | 50 / 100 / 200 | 100% | 0.23–0.73 s | 217.4 / 178.6 / **274.0** | 200-way: 582 / 694 / 708 ms |
| Brokered HTTPS (wildcard) | 32 / 64 / 128 | 32/32, 64/64, 64/128 | 0.89 / 0.94 / 0.43 s | 36.0 / **68.1** / 148.8* | 64-way: 485 / 925 / 934 ms |

*\*`148.8/s` counts the 64 admitted completions only.*

## Single-host endurance and restart tests

### 24-hour mixed soak (`maxInstances: 40`, 26 workers, `24 h 01 min`)

- **Volume**: `461,892` creates (`297,245` `base`, `164,647` `python`, `5.34/s`), `313,975` execs, `634,711` file ops, `627,891` broker calls (`605,136` wildcard), `34,925` policy updates, `66,935` pauses, `44,866` snapshots, `19,477` forks, `55,253` mid-create aborts, `169,377` negative probes, and `166,173` app-port requests.
- **Stability**: **0 HTTP `500`s, 0 kernel errors**; controller RSS stayed `113–119 MiB` (`123.5 MiB` peak); audit SQLite held at `40.0 MiB` soft target (`48 MiB` / 12,288-page ceiling).

### 2-hour 400-VM fault baseline vs. parallelized 300-VM restart

- **2-hour baseline**: ramped 400 VMs in `149.2 s` (`list` `748 ms`, `50/50` probes P95 `628 ms`), held 320 resident VMs (`44 MiB` dirty RAM each) through `9,142` creates/deletes, `10,752` execs, `14,053` file ops, `1,589` wildcard broker calls, `788` policy updates, `1,084` pauses, `540` forks, `90` hibernations, `638` aborts, and `112/112` negative probes with **0 `500`s / 0 OOMs**.
- **Parallelized 300-VM follow-up** (separate **no-churn** run, 150 `base` + 150 `python` × `44 MiB`, ramped in `82.5 s`, `30/30` probes P95 `77 ms`): parallelized template hashing, audit reattachment, and readiness proofs yielded **5.4–5.8×** shorter stop-to-ready times relative to the churn-loaded 2-hour baseline (cross-run comparison under different background workloads):

| Check | 2h churn baseline (~290 VMs) | Parallelized 300-VM follow-up (no churn) |
| --- | --- | --- |
| Empty-node start (2 templates) | ~`22 s` | **`14.0 s`** cold / **`11.2 s`** warm |
| Memory pressure (min 30) | RAM `23.1 → 25.2 GiB`; `10/10` probes, `0` OOM | — |
| `SIGTERM` restart to `/readyz` | `132 s` (295→290 VMs, `0` `500`s) | **`24.5 s`** (`0.32 s` + `24.1 s`; `300/300` live, P95 `200 ms`) |
| `SIGKILL` crash to `/readyz` | `123.5 s` (293→290 VMs; `10` abandoned reaped) | **`21.2 s`** (`0.11 s` + `21.0 s`; `300/300` live, P95 `170 ms`, `8/8` reaped) |
| Zero-residue teardown | `0` residue (`23` FDs, `71 MiB` RSS) | `13.4 s`, `0` residue (`24` FDs, `61.3 MiB` RSS) |

## Multi-host HA failover, chaos, and two-worker scaling

### 1. Dedicated 2-host Day-2 drill (PG16 + 2 controllers + gateway + 1 worker)

- **Failover & vault**: Cross-controller secret resolution, lifecycle ops, and gateway file/exec passed; killing 1 controller at 10 VMs let the survivor create 8 more (`18/18` gateway probes ok); `64/64` creates finished in `5.82 s` (`11.00/s`), gateway exec hit `155.8 ops/s` (`c=32`).
- **Drain, rotation & guard**: Drain flipped both `/readyz` to `ready: true, admitting: false` (existing VMs stayed reachable; deleting both unblocked `drain --wait`, exit `0`); overlapping API key rotation + revocation (`401`/`200`), `--cert-days 180` leaf renewal across all 4 daemons, and `cannot_remove_last_node` (exit `2`) all passed with zero residue.

### 2. 20-minute 4-controller, 2-gateway, 400-VM chaos soak (`ha-chaos.mjs`)

- **Setup**: Host A (`32 vCPU / 64 GiB`: PG 16.16, 4 controllers, 2 gateways, L4 TLS-passthrough LB) + remote `node-1` (`16 vCPU / 31.1 GiB`, `maxInstances: 450`, `memoryPolicy: "measured-headroom"`). Ramped **400 VMs** (360 × `24 MiB` dirty RAM + 40 churn) in `93.3 s` (`9,929 MiB` RAM free).
- **Pre-chaos dual-gateway sweep**: `commands.run` reached **`253.0 ops/s`** (`c=64`, P95 `242.0 ms`) and `245.7 ops/s` (`c=128`); 64 KiB file reached **`191.6 ops/s`** (`c=64`, P95 `319.0 ms`).
- **20-minute (`1,220.3 s`) totals** (40 gateway + 13 control workers; 12 prolonged `30–65 s` fault rounds — control-plane churn pauses during total blackout and remote node restart, and Round 10 waits synchronously on SSH for `node-1` recovery): **`564,432` execs** (`564,416` ok, P50 `54.0 ms` / P95 `101.1 ms`), **`75,557` 64 KiB file round trips** (`75,552` ok, 0 mismatches, P95 `303.3 ms`), plus `2,118` creates, `2,132` deletes, `558` pauses, `556` resumes, `382` PG secrets, `367` live policy updates, `31` snapshots, `28` forks, and `1,064` aborts — **0 HTTP `500`s** (~400-VM `list` P50 `1,572 ms` / P95 `1,874 ms`).

| Fault round (20-min soak, ~400 VMs) | Observed result |
| --- | --- |
| 9 partial controller `SIGKILL` windows (1–3 of 4 down `30–65 s`) | **`202,799`** execs + **`27,227`** file ops (`0` gw errors, `0` `500`s); `/readyz` `248–376 ms`, admit `24–68 ms`. |
| Gateway `SIGKILL` (`gw-1` down `45 s`) | Only `16` exec + `5` file resets during 12 ms kill instant; `gw-2` sustained **`20,895` + `2,961`** (`0` err); `gw-1` revived in `222 ms`. |
| All 4 controllers `SIGKILL` (`45 s`, 3× lease) | **`31,116`** execs + **`1,937`** file ops (`0` gw errors); `/readyz` `322–368 ms`, admit `46–49 ms`. |
| PG16 hard crash (`-m immediate`, `35 s`) | **`17,772`** execs + **`2,502`** file ops (`0` gw errors); `0` ctrl crashes; **`82–86 ms`** zero-restart self-heal after `335 ms` WAL recovery. |
| Compound crash (2 ctrls `45 s` + `node-1` at 406 VMs) | `406/406` VMs stayed live; `node-1` recovered in **`30.1 s`** (`29.8 s` listen); post-recovery `7,278` + `935` (`0` err); `12` abandoned reaped. |
| Live PG16 audit & teardown | `406` VMs across all 4 ctrls (`50/50` probes P95 `87.1 ms`), **7 cold PG tables / 0 live sandbox rows**. `406` deleted in `29.7 s`; 1 mid-blackout `suspension-pending` VM auto-reaped on lease expiry → **0 host residue** (`node-1` `21` FDs / `67.0 MiB` RSS; ctrls `11–12` FDs / `30.3–31.9 MiB`; gws `8–10` FDs / `25.9–33.4 MiB`). |

### 3. Three-host dual-worker qualification (`cluster-2node-*.mjs`)

Control host (PG 16.16, 4 controllers, 2 gateways, L4 LB) + **`node-1`** (`16 vCPU / 31.1 GiB` Xeon 5218, `slots: 2048`, `maxInstances: 1500`) + **`node-2`** (`32 vCPU / 62.0 GiB` Xeon 5120, `slots: 4096`, `maxInstances: 3000`) — both nested KVM with `memoryPolicy: "measured-headroom"`.

- **Functional parity (`11/11` in `30 s`)**: `8/8` balanced creates, E2B `v2.55.0` workflows (`exec`, files, PTY, `watchDir`, pause/resume, snapshot+fork), cross-controller PG `/secrets` metadata lookup (`16 ms`) and dynamic broker injection on both workers, cloud-metadata and raw control-plane IP egress blocks, invalid static placeholder and non-loopback control-plane broker SSRF `403` rejections, `302` non-follow, live policy scrubbing, and **0 live sandbox rows in PG16**.

| Scaling workload | 1 worker (16C / 31.1G) | 2 workers (48C / 93.1G) | Scaling / notes |
| --- | ---: | ---: | --- |
| Cold-start `N=16` / `N=32` / `N=128` / `N=256` | `9.58` / `10.22` / `10.46` / `10.02/s` | `17.98` / **`22.22`** / `19.45` / `17.70/s` | **2.12×** peak (`N=32` `1.44 s`, `16/16` split); 1 transient `502` in `N=64` (`63/64`) |
| Cold-start `N=512` | `349/512` (`163` `503`s) | **`512/512`** (`0` `503`s, `16.34/s`) | `31.33 s`, `256/256` split |
| Extreme `N=1,000` / `N=1,500` | `364–370` `201`s + `503`s | `768–771` `201`s (`node-1` 461–465, `node-2` 306–307) + `232–729` `503`s | Bounded by 30 s queue (`0` `500`s; see `rtnl_lock` note) |
| Dual-gw `commands.run` (200 VMs) | `391–540.5 ops/s` | **`740.7 ops/s`** (`400/400` P95 `502 ms`; `600/600` P95 `742 ms`) | **1.37–1.89×** |
| Dual-gw 64 KiB file / Brokered HTTPS | `130.7–298.5 rt/s` / `64/64` | **`312.5 rt/s`** (`400/400`) / **`128/128`** (`27.5 ops/s`) | 100% SHA-256 verified; clean **2.0×** default 64/node cap |
| 64-way `pause` / `resume` / `updateNetwork` | — | `64/64` in `0.49 s` / `0.55 s` / `0.67 s` | `8/8` live broker verification |
| Active density (`32 MiB`/VM) | `429` (`0` OOM) | **`1,251` VMs** (`node-1: 375`, `node-2: 876`, `0` OOM) | **2.92×**; `64/64` probes P95 `387 ms`; FC PSS `54.56–54.79 MiB` |
| Idle density (`base`, nested KVM) | `1,000` (`0` OOM) | **`1,981` VMs** (`990` + `991`; `39,534 MiB` free on `node-2`) | `100/100` probes; teardown `303.8 s`; peak `2,095` before L0 cliff |

- **500-VM dual-worker chaos** (`253` + `247` VMs × `24 MiB`, `41.5 s` ramp; `152,456` execs, `15,755` file ops, `1,047` churn creates; **`500/500` survived, `0` OOM**):
  - Partial/total controller kills: `37,016` + `3,936` (2–3 down) and **`26,193/26,193`** (`0` err, 45 s 4-of-4 blackout; recovered in `0.37 s`).
  - PG16 `-m immediate` (35 s): `18,169` execs (1 transient error) + `1,979/1,979` file; **`0.39 s`** zero-restart self-heal. `gw-1` kill (45 s): `2` resets; revived in `0.27 s`.
  - **Rolling worker `SIGKILL`s (25 s each)**: killing `node-1` kept `node-2` at **`9,236/9,236` exec (`0` err), `765/765` file, `138` creates** (`node-1` recovered in **`24.17 s`**); killing `node-2` kept `node-1` at **`9,401/9,401` exec (`0` err), `799/799` file, `138` creates** (`node-2` recovered in **`21.02 s`**).
- **Live `--force-offline` eviction drill (16 VMs, 8/8 split)**: Guard 1 rejected stopped non-draining `node-2` (`node_not_draining`, exit `5`); `node drain node-2` routed `6/6` new creates to `node-1`; Guard 2 rejected reachable draining `node-2` (`node_reachable_not_quiescent`, exit `5`); after out-of-band fencing, `--force-offline` succeeded (exit `0`, PG rev `2 → 3`), stale `ctrl-2..4` reported `503 configuration_superseded` until rolling-synced while `node-1` probes ran `29/29` (`0` err); Guard 3 rejected removing sole `node-1` (`cannot_remove_last_node`, exit `2`). Zero host residue across all three hosts.

## Bare-metal measurements (104 vCPU / 376 GiB)

Standalone pre-release run (commit `ef269d5a`, loopback `127.0.0.1:19443`) on Alibaba Cloud `ecs.ebmg6.26xlarge`: dual Xeon 8269CY (**104 vCPU**, `hypervisor_flags=0`), **376.3 GiB RAM** (no swap), Ubuntu 24.04 / Linux `6.8.0-151`, `ulimit -n 1048576`, 150 GiB XFS (`reflink=1`), `memoryPolicy: "measured-headroom"`, `memoryPoolBytes: 338.7 GiB`, `maxInstances: 16000`, `slots: 16000`, `maxSnapshots: 2000`, `startupCPUMilliPerVCPU: 500`, `maxConcurrentGuestRequests: 4096`, `Set probe_interfaces false`.

- **Sequential `base` create (`N=1 × 30`)**: `min 196.1 ms`, **`P50 206.2 ms`**, `P95 214.2 ms`, `P99 215.7 ms` (`vmm_restore 60 ms`, `network 95 ms`, `disk 1 ms`, `envd_init 12 ms`, `delete 93.5 ms`; post-teardown retest `P50 210.9 ms`, one `1,085.2 ms` outlier).
- **`sudo probe_interfaces` 509× fix**: Setting `Set probe_interfaces false` in `/etc/sudo.conf` dropped single `sudo` calls at 1,300 VMs from `4,585 ms` (`99.8%` in netlink `getifaddrs()`) to **`9 ms`**, cutting `N=2,000` burst wall time `3.1×` (`55.04 s → 17.74 s`) and bulk deletes `5×–9.7×`.

<details>
<summary>Full bare-metal cold-start burst ladder (N = 16 .. 5,000; all 16/16 probes passed, zero residue)</summary>

| Concurrent | `201` | `503` | `502` | Wall time | Creates/s | `201` P50 / P99 | Delete all (pass-1 `204`s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 16 | 16 | 0 | 0 | 1.34 s | 11.94 | 603 / 1,330 ms | 0.45 s (`35.6/s`) |
| 32 | 32 | 0 | 0 | 1.55 s | 20.65 | 1,053 / 1,527 ms | 0.82 s (`39.0/s`) |
| 64 | **64** | 0 | 0 | 2.28 s | **28.07** | 2,062 / 2,211 ms | 64-way: **1.49 s (`43.0/s`)** |
| 128 | **128** | 0 | 0 | 5.07 s | 25.25 | 3,675 / 4,939 ms | 128-way: **2.77 s (`46.2/s`)** |
| 256 | 201 | 55 | 0 | 8.96 s | 22.43 | 4,982 / 8,722 ms | 201-way: **4.33 s (`46.4/s`)** |
| 512 | 222 | 290 | 0 | 10.90 s | 20.37 | 6,889 / 10,617 ms | 222-way: **4.63 s (`48.0/s`)** |
| 1,000 | 249 | 747 | 4 | 13.58 s | 18.34 | 7,918 / 12,819 ms | 5.61 s (`44.4/s`) |
| 2,000 | 286 | 1,705 | 9 | 17.74 s | 16.12 | 8,654 / 17,077 ms | 6.36 s (`45.0/s`) |
| 3,000 | 339 | 2,645 | 16 | 23.96 s | 14.15 | 11,515 / 23,630 ms | 7.63 s (`44.4/s`) |
| 4,000 | 455 | 3,499 | 46 | 38.58 s | 11.79 | 16,418 / 37,933 ms | 10.42 s (`43.7/s`) |
| 5,000 | **476** | 4,486 | 38 | 42.48 s | 11.21 | 19,047 / 41,416 ms | 11.18 s (`42.6/s`) |

</details>

### Data-plane concurrency sweep (500 live `base` VMs, `maxConcurrentGuestRequests: 4096`)

| Workload | Concurrency | Completed | Error rate | Throughput | P50 / P95 / P99 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Direct `envd` `exec` | 64 | 2,048 / 2,048 | 0.0% | 2,381.4 ops/s | 24.6 / 46.4 / 59.5 ms |
| Direct `envd` `exec` | **128** | 2,048 / 2,048 | 0.0% | **2,592.4 ops/s** | **43.8 / 117.1 / 184.5 ms** |
| Direct `envd` `exec` | 1,024 | 4,096 / 4,096 | 0.0% | 1,905.1 ops/s | 371.8 / 1,023 / 1,049 ms |
| Direct `envd` `exec` | **2,048** | **8,192 / 8,192** | **0.0%** | 1,120.7 ops/s | 1,422 / 3,818 / 4,190 ms |
| Direct `envd` `exec` | 4,096 | 15,570 / 16,384 | 4.97% (`socket hang up`) | 968.9 ops/s | 3,451 / 7,482 / 8,025 ms |
| `64 KiB` file write + read | 128 | 1,024 / 1,024 | 0.0% | 1,101.1 rt/s (137.6 MiB/s) | 107.2 / 179.2 / 210.2 ms |
| `64 KiB` file write + read | **1,024** | 2,048 / 2,048 | 0.0% | **1,163.6 rt/s (145.5 MiB/s)** | 758.8 / 1,035 / 1,095 ms |
| `64 KiB` file write + read | **2,048** | **4,096 / 4,096** | **0.0%** | 691.9 rt/s (86.5 MiB/s) | 2,199 / 3,759 / 4,287 ms |
| `64 KiB` file write + read | 4,096 | 5,596 / 8,192 | 31.69% (`socket hang up`) | 367.4 rt/s (45.9 MiB/s) | 4,990 / 9,438 / 9,581 ms |

### Active density (`4,989` VMs), 90% multi-tier suspension, and idle check

- **Active dirty-RAM ceiling (`32 MiB`/VM, `python`)**: Ramped in 500-VM waves to **`4,989` live VMs** (`356.3 GiB` / `94.7%` RAM used, `20.0 GiB` avail, **`0` OOM**, `32/32` probes, `89%` CPU idle; final `11/500` creates returned `502`). Linear Firecracker PSS **`54.54 MiB/VM`** (`265.7 GiB`); helpers `10.43 MiB/VM` (`3.30` proxy + `7.13` audit = `50.8 GiB` / `52,022 MiB`); controller `909.6 MiB` RSS / `30,075` FDs (`GET /v2/sandboxes?limit=100` `1,463.7 ms`).
- **Resident `pause → connect` at `4,490` VMs (90% ceiling)**: Tested widths `W = 1, 16, 64, 128, 256` + `3×64` cycles passed **100%** (`W=1`: pause `27.7 ms`, resume `396.2 ms`; `W=16`: `180 ms` [`84.2/s`] / `3.70 s`; `W=64`: `864.5 ms` / `14.99 s`; `W=256`: `3.46 s` [`70.0/s`] / `59.85 s` [`4.26/s`]; `16/16` dirty-RAM holders alive).
- **Hibernate (`X-CellGlen-Suspend-Level: hibernate`) at `4,490` VMs**: `W=1` dumped `511 MiB` in `4.82 s` and restored in `3.43 s`. On 200 GiB ESSD PL1 (`~200–250 MiB/s` write), 16-way parallel dumps finished `34/64` (`2.32 GiB`) and `63/128` (`4.29 GiB`) before `operationTimeoutSeconds=60s` (`502` on timed-out waves); bursting **`63/63` new VMs** into reclaimed RAM passed `10/10` probes.
- **Full teardown (`4,490` VMs)**: **`4,490/4,490` in `131.98 s` (`34.02/s`, P50 `563.6 ms`, P99 `926.6 ms`)** with **0 host residue**.
- **Idle `base` check**: Ramped past `500`, `1,000`, and **`1,500` recorded VMs** (`1,908` live before instance release, `50/50` probes, `97%` CPU idle, `0` OOM); Firecracker PSS `10.97 MiB/VM`, helpers `13.69 MiB/VM` (`3.30` proxy + `10.39` audit; `~32.3 MiB/VM` host RAM delta).

## Observed bottlenecks and sizing

- **Synchronous `netns`/`veth`/`nft` setup (`rtnl_lock` & `nf_tables commit_mutex`)**: Reflink clones stayed `1–10 ms`, while synchronous network setup rose from `510–524 ms` (`0–100` VMs) to `3,846–3,908 ms` (`900–1,000` VMs) and capped 104-vCPU create throughput at `28.1/s` (`0.46–1.6/s` at `2,000–4,989` VMs). The adaptive network limiter decoupled teardown concurrency (`222/222` deletes in `4.63 s`, `4,490/4,490` in `131.98 s`).
- **Memory & helper budget**: Size for active working sets plus **`7.1–13.7 MiB/VM`** of per-sandbox helpers (`7.12 MiB` on Rocky 9.8, `10.43–13.69 MiB` on Ubuntu 24.04).
- **Hibernate disk bandwidth**: Full-RAM hibernation writes `~511 MiB` per 512 MiB VM; align concurrency with block write throughput and set any custom `worker.operationTimeoutSeconds` before initializing a node (changing it later alters journal identity).
- **Listing & restart sizing**: Measure fleet listing under load. With parallel startup checks, empty-node verification took `11.2–14.0 s`, and restarting with 300 live VMs returned `/readyz` in `21.2–24.5 s` total (which already includes template verification and audit-stream reattachment).
- **Nested-KVM ~1,000-VM/host cliff**: Cap nested KVM at `maxInstances <= 900` and use bare-metal KVM for higher density (expand controlled stepping diagnostics below).

<details>
<summary>Nested-KVM controlled +1 stepping diagnostics (suspected L0 shadow-EPT contention)</summary>

On cloud nested-KVM `node-2` (32 vCPU / 62 GiB), controlled `+1` stepping remained calm through `1,000` VMs (`r=14`, `68%` idle, `38.6 GiB` free), nudged at `1,001` (`r=45`), and triggered a sudden `VMRESUME` slowdown at `1,002` (`r=653`, `us=76%`, `id=1%`, L1 `kvm/exits` flat at `58k–62k/s`). Deleting 10 VMs (`1,009 → 999`) restored `r=8, id=69%`. Adding 50 cgroups (`nr_descendants=1,042`) at `992` VMs and setting `halt_poll_ns=0` had no effect; bare-metal KVM (`hypervisor_flags=0`) scaled linearly to `4,989` active VMs.

</details>

### Guest forwarding limit

Default `maxConcurrentGuestRequests` is `64` per node. On high-core bare-metal hosts serving hundreds of concurrent commands or transfers, raise it in `node-agent.json` or `sandboxd.json` (e.g., `1024–4096`; the 104-vCPU run used `4096` and hit `2,592.4 ops/s` with `0.0%` errors through `c=2,048`) after measuring latency and refusal rates under your own workload.

### Network and host settings for dense hosts

- **`/etc/sudo.conf` & `/dev/kvm`**: Configure `Set probe_interfaces false` (host-wide; review for IP-based sudoers or pass `--skip-sudoers`) and `/dev/kvm` jail access — see [Host jail invariants](../getting-started/installation.md#host-jail-invariants).
- **IPv4 neighbor table**: Start with `net.ipv4.neigh.default.gc_thresh1=2048`, `gc_thresh2=4096`, `gc_thresh3=8192` (`16384 / 32768 / 65536` for 4,000–16,000 bare-metal slots). `cellglen doctor` checks `gc_thresh3 >= 3 × maxInstances + 128`.
- **Port reservation**: Keep forwarded ports outside `net.ipv4.ip_local_port_range` and add `15353` / `18080` to `net.ipv4.ip_local_reserved_ports` if they overlap (`port_range_overlap` in `doctor`).
- **Unmanaged `cgv*` veths**: Apply the [NetworkManager / `systemd-networkd` exclusion](day-two.md#high-density-host-and-certificate-checks) so host network daemons ignore sandbox veth churn.

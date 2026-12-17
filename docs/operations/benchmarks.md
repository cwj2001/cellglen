# Benchmarks and capacity sizing

These measurements cover workloads run during CellGlen v0.1.0 development. Results come from separate runs, not one run of the packaged release, and do not establish variation across repeated runs or hardware. Displayed MiB totals and per-VM means are independently rounded; percentiles are shown as recorded. Use them to plan tests on your own hosts, not as capacity or latency guarantees.

Benchmark harnesses live in [`validation/benchmarks/`](https://github.com/cwj2001/cellglen/blob/main/validation/benchmarks/README.md) — **destructive tests intended only for dedicated, disposable test deployments.**

## Summary of observed development results

| Workload | Observed result | Environment |
| --- | --- | --- |
| Single-host active density (`32 MiB` dirty RAM/VM) | `4,989` live VMs (`94.7%` RAM, `0` OOM; final 11/500 creates returned `502` under memory pressure) | 104 vCPU / 376.3 GiB bare metal (Ubuntu 24.04) |
| Single-host idle & active density (nested KVM) | `1,000` idle (`4,838 MiB` free) / `429` active `32 MiB` (`3,991 MiB` free, `0` OOM) | 16 vCPU / 31.1 GiB no-swap nested KVM (Rocky 9.8) |
| Template-based sandbox creation (`N=1 × 30`, `base`) | `206.2 ms` median (`min 196.1 ms`; post-teardown retest `210.9 ms`) | 104 vCPU bare metal (loopback) |
| Cold-start burst (`probe_interfaces=false`) | `28.07 creates/s` at `N=64` (`64/64`); `128/128` at `25.25/s`; `476` created at `N=5,000` | 104 vCPU bare metal (loopback) |
| Data-plane concurrency (500 live VMs) | `2,592.4 ops/s` exec (`c=128`), `1,163.6 rt/s` 64 KiB file (`c=1,024`); `0.0%` errors through `c=2,048` (`1,120.7 ops/s` / `691.9 rt/s`) | 104 vCPU bare metal (`maxConcurrentGuestRequests: 4096`) |
| 24-hour mixed soak | `461,892` creates, `627,891` brokered requests, `0` HTTP `500`s (`113–119 MiB` typical RSS, `123.5 MiB` peak) | 16 vCPU / 31.1 GiB nested KVM |
| 300-VM active restart recovery (`44 MiB`/VM) | `24.5 s` (`SIGTERM`), `21.2 s` (`SIGKILL` + 8 in-flight creates); `0` host residue | 16 vCPU / 31.1 GiB nested KVM |
| 20-minute 4-ctrl + 2-gw + PG16 + ~400-VM chaos | `564,416` execs, `0` HTTP `500`s; `0` gateway errors during `45 s` all-controller blackout & `35 s` PG16 crash (`82–86 ms` self-heal); `0` live sandbox rows in PG16 | 2-host nested KVM (16 exec / 5 file resets at `gw-1` kill instant) |
| Two-worker scaling (48 vCPU / 93.1 GiB combined) | `22.22 creates/s` (`N=32`), `512/512` zero `503`s, `740.7 ops/s` exec, `1,251` active VMs, `1,981` idle VMs | 3-host nested KVM (2 workers) |

## Test environment

| Parameter | Single-host setup |
| --- | --- |
| Execution host | 16 vCPU (Intel Xeon Gold 5218 at 2.30 GHz), 31,833 MiB (31.1 GiB) RAM, no swap, XFS with reflink support |
| OS and kernel | Rocky Linux 9.8, Linux `5.14.0-687.17.1.el9_8.x86_64` |
| Load generator | Node.js HTTP/1.1 client and mock DNS and HTTPS upstream on a separate LAN host |
| Sandboxes | Firecracker microVMs with 1 vCPU, 512 MiB configured RAM, 1,024 MiB disk, and `base` or `python` templates; `envd`, `httpPorts: [8080]`, allowlist egress, audit, and TLS credential brokering |
| High-density settings | `memoryPolicy: "measured-headroom"`, 4 GiB host reserve, `memoryPoolBytes` set to 27 GiB, `startupCPUMilliPerVCPU: 500`, `startupMemoryPercent: 10`, `maxInstances: 1000`, 1,024 helper slots, and forwarded ports 4000–6999 |

## Single-node density

### Idle and light workloads

The idle ramp added 100 sandboxes at a time using 16 concurrent creates. The run reached the configured target of **1,000 live microVMs**, with 26,995 MiB (26.4 GiB) used and 4,838 MiB (4.7 GiB) available. The measured ramp took 369.1 seconds and recorded 999 first-attempt successes and one `502` from the audit persistence check. That run passed 180/180 exec probes during a three-minute hold (P95 257–349 ms).

A separate 1,000-VM run recorded 1,000/1,000 server-side creates with no failures or controller warnings and passed 180/180 probes during its three-minute hold (P95 261–342 ms). Deleting the 1,000 sandboxes took 335.1 and 341.4 seconds, respectively. The teardown checks found no remaining Firecracker processes, per-sandbox helpers, network namespaces, slot interfaces, workload cgroups, or VM NAT set entries; one shared NAT chain remained and the controller had 23 open file descriptors.

| Live VMs | Time to add 100 | Creates/s | Create P95 | `Sandbox.list` | 50-way exec P50 / P95 | Host RAM used / available (MiB) | Firecracker PSS (MiB) | Proxy + audit PSS (MiB) |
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

All 50 exec probes succeeded at each step. At 1,000 VMs, proportional set size (PSS) was 11,226 MiB for Firecracker, 1,860 MiB for helper proxies, and 5,262 MiB for audit helpers. Together the helpers accounted for 7,122 MiB (7.0 GiB, or 7.12 MiB per VM).

### Active working sets

Each guest allocated and touched 32 MiB of nonzero memory. The host reached 400 VMs without capacity refusals and peaked at **429 live VMs** before the 4 GiB headroom check began refusing creates with `503`. At that point, 3,991 MiB was available and no kernel OOM kills were observed. All 120 exec probes in a two-minute hold succeeded (P95 166–185 ms). Deleting the 429 sandboxes took 35.9 seconds. Checks found no remaining Firecracker processes, per-sandbox namespaces, slot interfaces, or VM NAT set entries; the controller had 23 open file descriptors.

| Live VMs | `Sandbox.list` | 50-way exec P50 / P95 | Host RAM used / available (MiB) | Firecracker PSS: total / mean per VM (MiB) | Proxy + audit PSS (MiB) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 50 | 21 ms | 141 / 165 ms | 6,140 / 25,693 | 2,058 / 41.15 | 97 + 312 |
| 100 | 27 ms | 150 / 185 ms | 8,959 / 22,873 | 4,211 / 42.11 | 190 + 686 |
| 200 | 110 ms | 125 / 157 ms | 14,844 / 16,988 | 8,672 / 43.36 | 377 + 1,449 |
| 300 | 237 ms | 136 / 180 ms | 20,800 / 11,033 | 13,188 / 43.96 | 563 + 2,216 |
| 400 | 431 ms | 129 / 161 ms | 26,331 / 5,502 | 17,685 / 44.21 | 751 + 2,558 |
| 429 | 729 ms | 240 / 276 ms | 27,842 / 3,991 | 19,062 / 44.43 | 805 + 2,503 |

## Create and lifecycle bursts

The Node.js load generator started each burst from an empty node and sent simultaneous `POST /v2/sandboxes` requests over independent HTTPS/1.1 connections. Throughput counts successful creates over the full burst duration. The create P50 and P95 are for `201` responses only, not the `503` refusals.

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

These bursts recorded no `500` or `502` responses, socket resets, controller warnings, or kernel errors. Live exec probes succeeded (16/16 for the smallest burst, 20/20 at each other level), as did the post-burst recovery checks. The 1,000-request burst left no Firecracker processes, slot namespaces or interfaces, or VM NAT set entries after deletion; the controller had 23 open file descriptors.

| Operation (64 concurrent) | Completed | Wall time | Operations/s | P50 / P95 |
| --- | ---: | ---: | ---: | ---: |
| Fork from one shared snapshot | 64/64 | 5.52 s | 11.59 | 3.04 / 5.41 s |
| Resident pause | 64/64 | 0.61 s | 104.9 | 591 / 600 ms |
| Resident resume | 64/64 | 1.00 s | 64.0 | 959 / 986 ms |
| Replace running network policy with dynamic broker rules (three waves) | 192/192 | 5.23 s | 36.7 | 1.59 / 1.82 s |

Fork and resume each passed 16/16 follow-up exec probes. The network updates passed 16/16 live TLS header injection probes, with no controller warnings.

## Data-plane throughput

The load generator sent short commands, 64 KiB file round trips and brokered HTTPS requests to a pool of 100 microVMs. File probes checked readback bytes. The broker upstream used wildcard test destinations.

| Workload | Concurrency | Completed | Wall time | Completed/s | P50 / P95 / P99 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `commands.run` (`echo ok`) | 50 | 50/50 | 0.57 s | 87.7 | 499 / 557 / 561 ms |
| `commands.run` (`echo ok`) | 100 | 100/100 | 0.68 s | 147.1 | 260 / 669 / 676 ms |
| `commands.run` (`echo ok`) | 200 | 200/200 | 0.56 s | 357.1 | 450 / 542 / 549 ms |
| `commands.run` (`echo ok`) | 400 | 400/400 | 0.77 s | 519.5 | 505 / 718 / 723 ms |
| File write and read | 50 | 50/50 | 0.23 s | 217.4 | 177 / 223 / 223 ms |
| File write and read | 100 | 100/100 | 0.56 s | 178.6 | 309 / 531 / 544 ms |
| File write and read | 200 | 200/200 | 0.73 s | 274.0 | 582 / 694 / 708 ms |
| Brokered HTTPS | 32 | 32/32 | 0.89 s | 36.0 | 824 / 888 / 891 ms |
| Brokered HTTPS | 64 | 64/64 | 0.94 s | 68.1 | 485 / 925 / 934 ms |
| Brokered HTTPS | 128 | 64/128 | 0.43 s | 148.8 | 361 / 421 / 424 ms |

During the command tests, controller RSS ranged from 104 MiB at 50 concurrent requests to 126 MiB at 400. In the 128-request brokered HTTPS burst, only 64 requests completed successfully; the other 64 received `503` at the default [guest forwarding limit](#guest-forwarding-limit). The 148.8/s figure counts successful completions, not all attempted requests. A separate run observed 540.5 short commands/s and 298.5 file round trips/s at the corresponding 400- and 200-request levels.

## Single-host endurance and restart tests

The 24-hour mixed-workload run used `maxInstances: 40` and 26 concurrent load workers. Over 24 h 01 min (2,841 telemetry samples), it recorded 461,892 creates (297,245 `base`, 164,647 `python`, averaging 5.34/s), 313,975 execs, 634,711 file operations, and 627,891 broker requests (605,136 to wildcard subdomains). It also recorded 34,925 policy updates, 66,935 pauses, 44,866 snapshots, 19,477 forks, 55,253 mid-create aborts, 169,377 negative requests, and 166,173 application-port requests. No HTTP `500` or kernel errors were recorded. Controller RSS was generally 113–119 MiB, peaking at 123.5 MiB. The audit database reached the 40.0 MiB soft retention target; the SQLite database-page ceiling is 48 MiB (12,288 pages at 4 KiB).

The two-hour mixed-workload run first reached 400 live VMs in 149.2 seconds with no create errors. Listing took 748 ms, and 50/50 exec probes succeeded (P50 580 ms, P95 628 ms). The host had one shared NAT chain and 400 VM NAT set entries. The workload kept 320 guests resident with 44 MiB of dirty RAM each and recorded 9,142 creates and 9,142 deletes, 10,752 execs, 14,053 file operations, 1,589 wildcard broker requests, 788 policy updates, 1,084 pauses, 540 forks, 90 hibernations, and 638 mid-create aborts. All 112 negative probes passed; the run recorded no HTTP `500` or kernel errors.

| Check | Observed result |
| --- | --- |
| Memory pressure after 30 min | RAM used rose from 23.1 to 25.2 GiB; 10/10 probes succeeded; no OOM kill. |
| Graceful node restart after 60 min | With 295 live VMs before `SIGTERM`, 290 were present after recovery. Readiness returned in 132 s, with no HTTP `500`. |
| Forced node restart after 90 min | With 293 live VMs before `SIGKILL`, 290 were present after recovery in 123.5 s. The node cleaned up all 10 abandoned starting records (nine instances and one snapshot). |
| Teardown | No remaining VMs, per-sandbox helpers, network namespaces, slot interfaces, workload cgroups, VM NAT set entries, or VM directories. Controller: 23 file descriptors and 71 MiB RSS. |

A follow-up restart test on the same host after parallelizing template artifact hashing, per-VM audit-stream reattachment, and readiness proofs started 300 live VMs (150 `base` and 150 `python`, each with 44 MiB of dirty RAM, in 82.5 seconds; 30/30 exec probes passed at P95 77 ms) and measured stop-to-ready restart times without background churn:

| Check | Observed result |
| --- | --- |
| Empty-node start (two templates) | 14.0 s on a cold page cache and 11.2 s on a warm page cache (down from about 22 s). |
| Graceful node restart (`SIGTERM`, 300 live VMs) | Stop 0.32 s, boot to `/readyz` 24.1 s, total 24.5 s. All 300 VMs stayed running; 300/300 listed and 30/30 exec probes passed (P95 200 ms). |
| Forced node restart (`SIGKILL`, 300 live VMs + 8 in-flight creates) | Kill 0.11 s, boot to `/readyz` 21.0 s, total 21.2 s. All 300 ready VMs listed and passed 30/30 exec probes (P95 170 ms); all 8 abandoned `starting` records were automatically reaped after the abandonment grace period. |
| Teardown | Deleting all 300 sandboxes took 13.4 s. No remaining VMs, per-sandbox helpers, network namespaces, slot interfaces, workload cgroups, VM NAT set entries, or VM directories; controller had 24 file descriptors and 61.3 MiB RSS. |

## Dual-controller failover and standalone gateway

The two-host setup used PostgreSQL 16.16, two active controllers, and a standalone data gateway on one host, with one remote Firecracker KVM execution node running the `base` and `python` templates. It did not measure scaling across multiple execution nodes.

| Check | Observed result |
| --- | --- |
| Shared vault and management | A secret created on one controller was listed and resolved for a running network update on the other. Cross-controller pause, management connect, snapshot, fork, and metrics checks passed, as did command and 64 KiB file round-trip checks through the gateway. |
| Controller failover | With 10 sandboxes live, one controller was stopped with `SIGKILL`. The surviving controller created 8 more; all 18/18 command probes through the standalone gateway succeeded. After restart, the first controller returned `/readyz` with HTTP `200`, observed all 18 sandboxes, and removed all 18. This tests the surviving controller and gateway paths, not uninterrupted service through the failed controller. |
| Create burst and gateway exec | 64/64 sandboxes were created in 5.82 s across the two controllers (11.00 VMs/s; no `503` or other errors). The standalone gateway completed 120/120 execs at 155.8 operations/s with 32 concurrent clients. |
| Drain and ready | With two sandboxes active, both controllers reported `ready: true, admitting: false` during drain. New creates returned `503`; existing sandboxes remained reachable through the gateway. Deleting both sandboxes unblocked `node drain --wait` (exit `0`). `node ready` restored admission. |
| API key rotation | After replica refresh and restart, both controllers accepted both keys. After revocation and another refresh and restart, both refused the old key (`401`) and accepted the new one (`200`). |
| Leaf certificate renewal | New serial numbers were checked on all four daemons after renewal and bundle refresh (`--cert-days 180`). A canary was created through one controller, checked through the gateway, and deleted through the other controller. |
| Last-node guard and cleanup | `cluster node-remove --publish --dry-run` refused to remove the sole worker (`cannot_remove_last_node`, exit `2`). No Firecracker processes, sandbox network namespaces, slot interfaces, or VM NAT set entries remained after the run. |

### 20-minute 4-controller, 2-gateway, and 400-VM chaos soak

A higher-pressure two-host chaos test (`validation/benchmarks/ha-chaos.mjs`) ran PostgreSQL 16.16, four active-active controllers, two active-active standalone data gateways, and an L4 TLS-passthrough load balancer (`validation/benchmarks/cmd/l4lb`) on Host A (32 vCPU / 64 GiB) against the same 16-vCPU, 31.1 GiB nested KVM execution host running one remote `node-agent` (`maxInstances: 450`, `measured-headroom`, `base` and `python` templates). It first ramped **400 live microVMs** (360 resident guests each writing 24 MiB of dirty RAM plus a 40-VM lifecycle churn pool) across all four controllers in `93.3 s` with zero errors (`9,929 MiB` host RAM available; all four controllers agreed on `400` VMs).

Before fault injection, a gateway concurrency sweep across the 360 resident VMs through both standalone gateways recorded:

| Gateway workload (two gateways behind L4 LB) | Concurrency | Completed | Wall time | Completed/s | P50 / P95 / P99 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `commands.run` (`echo ok`) | 32 | 32/32 | 0.217 s | 147.5 | 167.6 / 210.6 / 214.7 ms |
| `commands.run` (`echo ok`) | 64 | 64/64 | 0.253 s | 253.0 | 143.9 / 242.0 / 248.9 ms |
| `commands.run` (`echo ok`) | 128 | 128/128 | 0.521 s | 245.7 | 297.3 / 500.2 / 507.8 ms |
| 64 KiB file write and readback | 32 | 32/32 | 0.212 s | 150.9 | 195.5 / 204.1 / 204.1 ms |
| 64 KiB file write and readback | 64 | 64/64 | 0.334 s | 191.6 | 262.7 / 319.0 / 324.3 ms |

Over the subsequent **20-minute (`1,220.3 s`) soak** holding ~400 live VMs under 40 concurrent gateway workers (28 exec + 12 64 KiB file round-trip) and 13 control-plane workers, the cluster completed **564,432** gateway execs (`564,416` succeeded; P50 `54.0 ms`, P95 `101.1 ms`, P99 `189.0 ms`, `0` HTTP `500`/`503`), **75,557** 64 KiB file round-trips (`75,552` succeeded; `0` byte mismatches; P50 `166.3 ms`, P95 `303.3 ms`), **2,118** creates, **2,132** deletes, **558** pauses, **556** resumes, **382** shared PG16 secrets, **367** live `updateNetwork` updates (routed across surviving controllers), **31** snapshots, **28** forks, and **1,064** mid-create aborts with **zero HTTP `500`s and zero unexpected errors** (paginated ~400-VM `Sandbox.list` P50 `1,572 ms`, P95 `1,874 ms`). Twelve prolonged fault rounds were injected (control-plane churn workers pause during total blackout and remote node restart; the compound remote `node-1` restart waits synchronously on SSH recovery while Rounds 1–9 and 11–12 run asynchronously under live gateway load):

| Fault injection (20-minute chaos soak, ~400 live VMs) | Observed result |
| --- | --- |
| Nine partial controller `SIGKILL` rounds (1, 2, or 3 of 4 controllers down 30–65 s, including a 65 s 1→2→3 cascade, a 60 s 3-of-4 outage leaving 1 surviving controller, and rolling 100% replacement) | **202,799** execs + **27,227** 64 KiB file round-trips inside outage windows with **0 gateway errors** and **0 HTTP `500`s** on surviving controllers. Restarted controllers returned `/readyz` in `248–376 ms` and resumed admission in `24–68 ms`. |
| Standalone gateway `SIGKILL` (`gw-1` down 45 s) | All `16` exec and `5` file transport errors of the entire 20-minute run occurred in the 12 ms kill instant on `gw-1`'s in-flight TCP sockets; failover onto `gw-2` then sustained **20,895** execs + **2,961** 64 KiB file round-trips over 43 s with **0 errors** (`gw-1` revived in `222 ms`). |
| Total control-plane blackout (all 4 controllers `SIGKILL`ed for 45 s, 3× `nodeLeaseSeconds`) | **31,116** execs + **1,937** 64 KiB file round-trips strictly inside the 45 s blackout with **0 gateway errors**. All four controllers returned `/readyz` in `322–368 ms` and re-admitted in `46–49 ms` upon restart. |
| PostgreSQL 16 hard crash (`pg_ctl stop -m immediate` for 35 s) | **17,772** execs + **2,502** 64 KiB file round-trips strictly inside the 35 s crash with **0 gateway errors**. All four controllers stayed alive (`0` crashes) and self-healed to admitting in **`82–86 ms`** after PG16 WAL recovery (`335 ms`) without restarting any controller; post-crash secret create/delete passed. |
| Compound crash (`SIGKILL` 2 controllers for 45 s + `SIGKILL` remote `node-1` under 406 live VMs) | All `406` Firecracker processes stayed running; `node-1` recovered in **`30.1 s`** (`29.8 s` boot to listen), surviving controllers re-admitted `node-1` cleanly, post-recovery traffic in the round window completed `7,278` execs + `935` file round-trips with `0` errors, and `12` abandoned `starting` records auto-reaped after the abandonment grace period. |
| Live PG16 audit and zero-residue teardown | All four controllers agreed on `406` live VMs and `50/50` post-chaos gateway probes passed (P50 `47.5 ms`, P95 `87.1 ms`). Live PG16 inspection at `406` VMs confirmed 7 cold tables in schema `cellglen` (9 total rows, **0 live sandbox rows**). Deleting all `406` listed VMs took `29.7 s`; one sandbox interrupted mid-`resume` during the total blackout remained tracked in `suspension-pending` (`diagnostics backlog`) and was automatically reaped on lease expiry (`expiresAt`), leaving 0 Firecracker processes, 0 helpers, 0 namespaces, 0 `cgv*` interfaces, 0 VM NAT set entries, 0 workload cgroups, 0 VM dirs, and 0 suspension witnesses (`node-1`: 21 FDs / `67.0 MiB` RSS; controllers: 11–12 FDs / `30.3–31.9 MiB` RSS; gateways: 8–10 FDs / `25.9–33.4 MiB` RSS). |

## Multi-worker cluster qualification (two remote KVM nodes)

A three-host qualification suite (`validation/benchmarks/cluster-2node-{functional,scale,chaos-and-eviction}.mjs`) ran PostgreSQL 16.16, four active-active controllers, two standalone data gateways, and the L4 TLS-passthrough load balancer (`validation/benchmarks/cmd/l4lb`) on the control host against two heterogeneous remote nested-KVM Linux execution hosts (not bare metal):

- **`node-1`**: 16 vCPU Intel Xeon Gold 5218 @ 2.30 GHz (Cascade Lake, nested KVM), 31.1 GiB RAM, XFS `reflink=1`, `slots: 2048`, `maxInstances: 1500`, `memoryPoolBytes: 27 GiB`, `measured-headroom`, `base` and `python` templates.
- **`node-2`**: 32 vCPU Intel Xeon Gold 5120 @ 2.20 GHz (Skylake, nested KVM), 62.0 GiB RAM, XFS `reflink=1`, `slots: 4096`, `maxInstances: 3000`, `memoryPoolBytes: 56 GiB`, `measured-headroom`, `base` and `python` templates.

### Two-worker functional tests

All **11/11** checks in `cluster-2node-functional.mjs` passed across both workers (`30 s` total):

- **Placement & E2B v2.55.0 SDK parity:** 16 concurrent creates split evenly (`8/8`). Full `commands.run`, binary file I/O, PTY, `watchDir` inotify, same-ID `betaPause`/resume, and snapshot+fork passed on both `node-1` and `node-2` through the L4 LB and dual gateways.
- **Shared PG16 vault & egress/broker controls:** Secret metadata for an entry created on `ctrl-1` was retrieved on `ctrl-2` (`16 ms`), and the vault value was resolved for dynamic broker injection via `updateNetwork()` on both workers without leaking into guest `env` or `egress audit` output. Cloud metadata (`169.254.169.254`), raw control-plane IPs, invalid static placeholders (`403`), and broker SSRF toward the non-loopback control-plane IP (`403`, unconditionally blocked even when allowed in guest `allowOut`) were rejected on both workers; upstream `302` redirects were returned directly to the guest without following. Live policy swaps scrubbed the static placeholder from env and revoked the old static origin. PostgreSQL 16 retained 7 cold tables with **0 live sandbox rows**.

### Horizontal scaling: 1 KVM worker vs 2 KVM workers

| Workload | 1 KVM worker (16C / 31.1 GiB) | 2 KVM workers (48C / 93.1 GiB combined) | Scaling / Notes |
| --- | ---: | ---: | --- |
| Cold-start burst `N=16` | 16/16 (`9.58/s`) | 16/16 (`17.98/s`, `0.89 s`, P50 `821 ms`, `8/8` split) | **1.88×** |
| Cold-start burst `N=32` | 32/32 (`10.22/s`) | **32/32 (`22.22/s`, `1.44 s`, P50 `1,306 ms`, `16/16` split)** | **2.12×** peak burst rate |
| Cold-start burst `N=128` | 128/128 (`10.46/s`) | 128/128 (`19.45/s`, `6.58 s`, `64/64` split) | **1.86×** |
| Cold-start burst `N=256` | 256/256 (`10.02/s`) | 256/256 (`17.70/s`, `14.46 s`, `128/128` split) | **1.77×** |
| Cold-start burst `N=512` | 349/512 (`163` `503`s) | **512/512 (`0` `503`s, `16.34/s`, `31.33 s`, `256/256` split)** | Absorbs 512-way burst cleanly |
| Extreme burst `N=1,000` / `N=1,500` | 364–370 `201` + `503`s | 768–771 `201` (`node-1`: 461–465, `node-2`: 306–307) + `232–729` `503`s (`0` `500`s) | Bounded by 30 s startup queue; see `rtnl_lock` note below |
| Dual-gateway `commands.run` (200-VM pool) | 391–540.5 ops/s | **740.7 ops/s** at 400-way (`400/400`, P50 `327 ms`, P95 `502 ms`) and 600-way (`600/600`, P50 `504 ms`, P95 `742 ms`) | **1.37–1.89×** across observed single-worker baselines |
| Dual-gateway `64 KiB` file round trips | 130.7–298.5 rt/s | **312.5 rt/s** at 400-way (`400/400`, P50 `958 ms`, P95 `1,252 ms`) | 100% SHA-256 verified |
| Brokered HTTPS (`static.mock.test`) | 64/64 (64/128 at 128-way) | **128/128** (`64/64` per node, `27.5 ops/s`, P50 `3,140 ms`) | Clean **2.0×** scaling of default 64/node forwarding limit |
| 64-way lifecycle ops (`32` + `32` split) | — | `pause`: **64/64** (`0.49 s`, P50 `467 ms`); `resume`+verify: **64/64** (`0.55 s`, P50 `488 ms`); `updateNetwork`: **64/64** (`0.67 s`, P50 `600 ms`, live broker verify `8/8`) | Zero errors across both workers |
| Active density (`32 MiB` dirty RAM / VM) | 429 VMs (`0` OOM) | **1,251 active VMs** (`node-1`: `375` [avail `4,065 MiB`], `node-2`: `876` [avail `3,883 MiB`]; **`0` OOM**; `64/64` probes P50 `184 ms` / P95 `387 ms`) | **2.92×**; automatic spillover to `node-2` once `node-1` hit ~4 GiB reserve |
| Idle density (`base` VMs, nested KVM) | 1,000 VMs (`0` OOM) | **1,981 live VMs** (`node-1`: `990` [avail `6,030 MiB`, 42% CPU idle], `node-2`: `991` [avail **`39,534 MiB`**, **79% CPU idle**]; `100/100` sampled exec probes passed, P50 `412 ms` / P95 `853 ms`; `GET /v2/sandboxes?limit=1000` `607.7 ms`; **`0` OOM**; `1,981/1,981` zero-residue teardown in `303.8 s`) | **2.0×** on nested KVM; peak `2,095` observed before L0 nested-KVM cliff (see below) |

At `1,251` active VMs (`32 MiB` dirty RAM/VM), `smaps_rollup` PSS averaged `54.79 MiB` (`node-1`) and `54.56 MiB` (`node-2`) per Firecracker process (`1.83–2.10 MiB` per `vmm-helper proxy`, `3.51–4.99 MiB` per `vmm-helper net-audit`). At `1,981` idle VMs, Firecracker PSS averaged `11.56 MiB` (`node-1`) and `11.47 MiB` (`node-2`). One transient `502` occurred in the `N=64` burst (`63/64`, `0.038%` across 2,664 unretried creates) with zero `failed_step` entries on either worker.

### Dual-worker 500-VM HA chaos and live `--force-offline` eviction drill

`cluster-2node-chaos-and-eviction.mjs` provisioned **500 live resident dirty-RAM VMs** (`24 MiB`/VM; `node-1: 253`, `node-2: 247` in `41.5 s`) under 16 continuous gateway `exec` workers, 4 continuous `64 KiB` file workers, and 4 continuous control-plane churn workers (`152,456` gateway `exec`s, `15,755` `64 KiB` file round trips, and `1,047` churn creates total):

| Multi-worker chaos / Day-2 drill | Observed result |
| --- | --- |
| 2-of-4 and 3-of-4 controller `SIGKILL` (45 s each) | `37,016` execs + `3,936` file round trips across both workers with **0 gateway errors**; surviving controllers handled `249` balanced churn creates. |
| 4-of-4 total controller blackout (45 s) | **`23,716` execs + `2,477` `64 KiB` file round trips (`26,193/26,193`) across both workers with 0 gateway errors** (P50 `9.5–10.9 ms`); all 4 controllers recovered in `0.37 s`. |
| PostgreSQL 16 `-m immediate` hard crash (35 s) | `18,169` execs (1 transient error) + `1,979/1,979` file round trips; all 4 controllers **self-healed in `0.39 s`** with zero controller restarts. |
| Standalone gateway `gw-1` `SIGKILL` (45 s) | `22,079` execs (2 in-flight socket resets at kill instant) + `2,366/2,366` file round trips; `gw-1` revived in `0.27 s`. |
| Rolling `node-1` `SIGKILL` (25 s down while `node-2` stays online) | **`node-2` sustained `9,236/9,236` execs (0 err), `765/765` file round trips (0 err), and absorbed `138` new churn creates seamlessly**; `node-1` parallel-recovered all `253` dirty-RAM VMs back to `online` in **`24.17 s`**. |
| Rolling `node-2` `SIGKILL` (25 s down while `node-1` stays online) | **`node-1` sustained `9,401/9,401` execs (0 err), `799/799` file round trips (0 err), and absorbed `138` new churn creates seamlessly**; `node-2` parallel-recovered all `247` dirty-RAM VMs back to `online` in **`21.02 s`**. |
| Post-chaos resident survival | **`500/500`** (`253/253` `node-1` + `247/247` `node-2`, dirty-RAM holder processes intact), **`0` OOM kills**. |
| Live `--force-offline` eviction drill (16 live VMs, 8/8 split) | Guard 1 rejected non-draining stopped `node-2` (`node_not_draining`, exit `5`). Audited `node drain node-2` routed `6/6` new creates to `node-1` while keeping `8/8` `node-2` VMs reachable. Guard 2 rejected draining-but-reachable `node-2` (`node_reachable_not_quiescent`, exit `5`). After out-of-band fencing of `node-2`, `cluster node-remove --node-id node-2 --publish --force-offline` succeeded (exit `0`, PG revision `2 → 3`). Stale `ctrl-2..4` automatically reported `503 {"reason":"configuration_superseded"}` until rolling-synced to `4/4` healthy and `gw-1..2` to `2/2` healthy while continuous `node-1` gateway probes ran **`29/29` (0 errors)**. Guard 3 refused removing sole remaining `node-1` (`cannot_remove_last_node`, exit `2`). |

All three hosts returned to **0 Firecracker processes, 0 `vmm-helper` processes, 0 network namespaces, 0 `cgv*` interfaces, 0 workload cgroups, 0 VM NAT set entries, and 0 OOM kills** after teardown.

## Bare-metal measurements (104 vCPU / 376 GiB)

To measure physical hardware behavior without nested-KVM overhead, a standalone bare-metal run (commit `ef269d5a`, single-host loopback HTTPS/1.1 client on `127.0.0.1:19443`) was executed on an Alibaba Cloud `ecs.ebmg6.26xlarge` bare-metal server:

| Parameter | Bare-metal single-host setup |
| --- | --- |
| Execution host | Dual-socket Intel Xeon Platinum 8269CY @ 2.50 GHz (**104 vCPU**, `hypervisor_flags=0`), **385,312 MiB (376.3 GiB) RAM**, no swap, 150 GiB XFS (`reflink=1`) |
| OS and kernel | Ubuntu 24.04 LTS, Linux `6.8.0-151-generic`, `ulimit -n 1048576` |
| High-density settings | `memoryPolicy: "measured-headroom"`, `memoryPoolBytes: 338.7 GiB` (90% RAM), `maxInstances: 16000`, `slots: 16000`, `maxSnapshots: 2000`, `maxConcurrentGuestRequests: 4096`, `startupCPUMilliPerVCPU: 500`, `Set probe_interfaces false` in `/etc/sudo.conf` |

### Sequential template creation and cold-start burst sweep

- **Single-VM sequential creation from prepared `base` template (`N=1 × 30`):** `min = 196.1 ms`, **`P50 = 206.2 ms`**, `P95 = 214.2 ms`, `P99 = 215.7 ms` (`vmm_restore` P50 `60 ms`, `network` P50 `95 ms`, `disk` P50 `1 ms`, `envd_init` P50 `12 ms`, delete P50 `93.5 ms`, `5/5` probes). In a second post-teardown pass (`Set probe_interfaces false`), `P50` was `210.9 ms` (`P95 = 222.1 ms`) with one `1,085.2 ms` tail outlier (`envd_wait = 879 ms`).
- **Burst ladder (`N = 16..5,000`, with `Set probe_interfaces false` in `/etc/sudo.conf`):**

| Concurrent requests | `201` | `503` | `502` | Wall time | Creates/s | `201` P50 / P99 | Delete all (pass-1 `204`s, `clean=true`) |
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

All bursts passed `16/16` live exec probes and returned to zero host residue (`clean=true`). Disabling `sudo`'s default `probe_interfaces` (`Set probe_interfaces false`) cut single `sudo` invocations at 1,300 VMs from `4,585 ms` (`99.8%` in netlink `getifaddrs()`) to **`9 ms` (`509×`)**, cutting `N=2,000` burst wall time by `3.1×` (`55.04 s → 17.74 s`) and bulk delete wall time by `5×–9.7×`.

### Data-plane concurrency sweep (500 live VMs, `maxConcurrentGuestRequests: 4096`)

| Workload (500 live `base` VMs) | Concurrency | Completed | Error rate | Throughput | P50 / P95 / P99 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Direct `envd` `exec` | 64 | 2,048 / 2,048 | 0.0% | 2,381.4 ops/s | 24.6 / 46.4 / 59.5 ms |
| Direct `envd` `exec` | **128** | 2,048 / 2,048 | 0.0% | **2,592.4 ops/s** | **43.8 / 117.1 / 184.5 ms** |
| Direct `envd` `exec` | 1,024 | 4,096 / 4,096 | 0.0% | 1,905.1 ops/s | 371.8 / 1,023 / 1,049 ms |
| Direct `envd` `exec` | **2,048** | **8,192 / 8,192** | **0.0%** | 1,120.7 ops/s | 1,422 / 3,818 / 4,190 ms |
| Direct `envd` `exec` | 4,096 | 15,570 / 16,384 | 4.97% (`socket hang up`) | 968.9 ops/s | 3,451 / 7,482 / 8,025 ms |
| `64 KiB` file write + readback | 128 | 1,024 / 1,024 | 0.0% | 1,101.1 rt/s (137.6 MiB/s) | 107.2 / 179.2 / 210.2 ms |
| `64 KiB` file write + readback | **1,024** | 2,048 / 2,048 | 0.0% | **1,163.6 rt/s (145.5 MiB/s)** | 758.8 / 1,035 / 1,095 ms |
| `64 KiB` file write + readback | **2,048** | **4,096 / 4,096** | **0.0%** | 691.9 rt/s (86.5 MiB/s) | 2,199 / 3,759 / 4,287 ms |
| `64 KiB` file write + readback | 4,096 | 5,596 / 8,192 | 31.69% (`socket hang up`) | 367.4 rt/s (45.9 MiB/s) | 4,990 / 9,438 / 9,581 ms |

### Active working-set ceiling (`4,989` VMs), 90%-saturation multi-tier suspension, and idle comparison

- **Active dirty-RAM ceiling (`32 MiB`/VM touched anonymous pages, `python` template):** The single bare-metal host ramped linearly in 500-VM batches (`500 → 1,000 → 1,500 → 2,000 → 2,500 → 3,000 → 3,500 → 4,000 → 4,500`) to **`4,989` live microVMs** (`364,810 MiB` / **`356.3 GiB`** used = **`94.7%`** of physical RAM, `20.0 GiB` available, **`0` OOM kills**, `32/32` live exec probes passing, `89%` CPU idle). Across the entire ramp, Firecracker PSS held strictly linear at **`54.54 MiB/VM`** (`265.7 GiB` total), `vmm-helper proxy` averaged `3.30 MiB/VM` (`16.1 GiB`), `vmm-helper net-audit` averaged `7.13 MiB/VM` (`34.7 GiB`), and the controller used `909.6 MiB` RSS and `30,075` FDs (`GET /v2/sandboxes?limit=100` `1,463.7 ms`). At the `4,989` saturation point, the final 11/500 creates returned `502` under host memory pressure.
- **Multi-tier suspension at 90% of physical ceiling (`4,490` active dirty-RAM VMs resident in the background):**
  - **Resident `pause → connect`:** `W = 1, 16, 64, 128, 256` and `3 × 64` back-to-back cycles all completed **100% with zero failures** (`W=1`: pause `27.7 ms`, resume `396.2 ms`; `W=16`: pause P50 `180 ms` [`84.2/s`], resume P50 `3.70 s`; `W=64`: pause P50 `864.5 ms`, resume P50 `14.99 s`; `W=256`: pause P50 `3.46 s` [`70.0/s`], resume P50 `59.85 s` [`4.26/s`]), with **`16/16` background 32 MiB dirty-page holder processes verified alive** after every wave and cycle.
  - **Hibernate (`pause` with `X-CellGlen-Suspend-Level: hibernate`) → RAM reclaim → overcommit → `connect`:** Single-VM probe at `4,490` live VMs hibernated in `4.82 s` (`511 MiB` full RAM dump on XFS) and restored via `connect` in `3.43 s` with the dirty-page process alive (`true`). Under concurrent hibernation (`W=64` and `W=128`), 16 concurrent `512 MiB` memory writes saturated the 200 GiB ESSD PL1 cloud disk's sustained write bandwidth (`~200–250 MiB/s`), completing `34/64` (`2.32 GiB` RAM reclaimed) and `63/128` (`4.29 GiB` RAM reclaimed) before hitting `operationTimeoutSeconds=60s` (`502` on timed-out waves); bursting **`63/63` brand-new VMs** directly into the reclaimed hibernation RAM succeeded with `10/10` live exec probes.
  - **Full API teardown of all `4,490` active VMs:** Completed **`4,490/4,490` (`204` on pass 1) in `131.98 s` (`34.02 VMs/s`, P50 `563.6 ms`, P99 `926.6 ms`)** with verified **zero host residue** (`0` Firecracker, `0` helpers, `0` netns, `0` `cgv*`, `0` VM NAT entries, `0` OOM kills).
- **Idle density check (past the nested-KVM 1,001 cliff):** Ramping idle `base` VMs cleanly passed `500`, `1,000`, and **`1,500`** recorded steps (reaching `1,908` live VMs before the scheduled instance release window) with **`50/50` probes passing**, `97%` CPU idle, and **`0` OOM kills**. At `1,500` idle VMs, Firecracker PSS averaged **`10.97 MiB/VM`**, `vmm-helper proxy` `3.30 MiB/VM`, and `vmm-helper net-audit` `10.39 MiB/VM` (`~32.3 MiB/VM` total host RAM delta).

## Observed bottlenecks and sizing

- **Startup and teardown (`rtnl_lock`, `sudo`, and `nf_tables commit_mutex`):** In the 16-way idle ramp, sampled network setup rose from 510–524 ms at 0–100 VMs to 3,846–3,908 ms at 900–1,000 VMs; VMM restore rose from 266–271 ms to 3,349–3,810 ms, while reflink disk copies stayed under 10 ms. Even on the 104-vCPU bare-metal host, synchronous `netns`/`veth`/`nft` setup on the cold-start critical path capped single-node create throughput at `28.1/s` (`0.46–1.6/s` at 2,000–4,989 live VMs). In two-worker extreme bursts (`N=1,000–1,500`), 32-vCPU `node-2` (admitting up to 64 simultaneous netns/`nft` setups) saw higher `rtnl_lock` contention than 16-vCPU `node-1` (`307` vs `461` completions within the 30 s startup queue window). Bounding bulk teardown concurrency avoids queuing behind Linux's serialized `nf_tables commit_mutex` (on bare metal, the adaptive helper network limiter cleared `222/222` simultaneous deletes in `4.63 s` and `4,490/4,490` active VMs in `131.98 s`).
- **Nested-KVM ~1,000-VM/host cliff:** On these cloud nested-KVM hosts (L0 KVM hypervisor running L1 Rocky Linux guests), controlled `+1` stepping on `node-2` (32 vCPU / 62 GiB) remained calm through `1,000` VMs (`r=14`, `68%` CPU idle, `38.6 GiB` RAM still free), nudged at `1,001` (`r=45`), and triggered a sudden `VMRESUME` slowdown at `1,002` (`r=653`, `us=76%`, `id=1%`, while L1 `kvm/exits` stayed flat at `58k–62k/s`); deleting 10 VMs (`1,009 → 999`) immediately restored `r=8, id=69%`. Creating 50 populated cgroups (`nr_descendants=1,042`) at `992` VMs had no effect (`id=67%`), nor did `halt_poll_ns=0`. The suspected explanation is L0 nested-KVM shadow-EPT/VMCS working-set thrashing rather than CellGlen or host RAM; bare-metal KVM without nested virtualization scaled linearly to **`4,989` active 32 MiB working-set VMs** (`94.7%` of 376 GiB RAM, `0` OOM) on one host.
- **Memory and helper overhead:** Size for resident application working sets, not idle VMs or configured RAM alone. Include per-sandbox helper processes (`vmm-helper proxy` + `vmm-helper net-audit` totaled `10.43 MiB/VM` = `50.8 GiB` [`52,022 MiB`] at `4,989` active VMs on Ubuntu 24.04, `13.69 MiB/VM` vs `10.97 MiB/VM` for Firecracker at `1,500` idle VMs, and `7.12 MiB/VM` at `1,000` idle VMs on Rocky 9.8).
- **Hibernate disk bandwidth:** Full-RAM hibernation writes the configured guest memory file (`~511 MiB` per 512 MiB VM) to `worker.home`. On block storage with bounded sequential write bandwidth (e.g., ~200–250 MiB/s), keep concurrent hibernations aligned with disk throughput on existing nodes; if a larger `worker.operationTimeoutSeconds` is needed, set it before initializing a new or replacement node (changing worker config on an existing node changes its persisted journal identity and prevents reopening).
- **Listing and restart:** Measure fleet listing under load rather than extrapolating the low-density timings. With parallel startup checks, an empty node-agent start spent 14.0 s cold (11.2 s warm) verifying files for two templates, and restarting with 300 live VMs returned `/readyz` in 21.2–24.5 s (down from 123.5–132 s before parallelization). Include template checks and reattaching VM audit streams when sizing maintenance windows.

### Guest forwarding limit

The default `maxConcurrentGuestRequests` is 64 per execution node. Long-lived requests occupy slots longer than short commands. On high-core bare-metal hosts serving hundreds of concurrent commands or file transfers, raise `maxConcurrentGuestRequests` in `node-agent.json` or the local `sandboxd.json` (for example, `1024–4096`; the 104-vCPU bare-metal benchmark used `4096` and achieved `2,592.4 ops/s` exec throughput with zero errors up to `2,048` concurrent requests). Measure memory, latency, and refusal rates at your intended concurrency before raising it in production.

### Network and host settings for dense hosts

- **`/etc/sudo.conf` and `/dev/kvm` permissions:** See [Host jail invariants](../getting-started/installation.md#host-jail-invariants) for `/etc/sudo.conf` (`Set probe_interfaces false`, host-wide—review if the host uses IP-based sudoers rules; pass `--skip-sudoers` to manage manually) and `/dev/kvm` access for jailed VMM UIDs (host permission policy or equivalent ACLs; checked by `cellglen doctor`).
- **IPv4 neighbor table:** The high-density test used `net.ipv4.neigh.default.gc_thresh3=8192`, with `gc_thresh1=2048` and `gc_thresh2=4096` as separate lower thresholds in the same sysctl group (and `16384 / 32768 / 65536` for 4,000–16,000 slots on bare metal). Use that profile as a starting point for a comparable host. The `arp_neighbor_table` check in `cellglen doctor` compares `gc_thresh3` with `3 × maxInstances + 128`, an estimate that includes room for non-sandbox neighbors.
- **Ports:** Keep the configured forwarded-port range outside `net.ipv4.ip_local_port_range`. If the slot DNS and broker ports (`15353` and `18080`) fall inside it, add them to `net.ipv4.ip_local_reserved_ports` without removing existing reservations. `cellglen doctor` reports conflicts under `port_range_overlap`.
- **NetworkManager and `systemd-networkd`:** If installed, use the [unmanaged-interface configuration](day-two.md#high-density-host-and-certificate-checks) for `cgv*` host veths (both NetworkManager and `systemd-networkd` / `networkd-dispatcher` on Ubuntu hosts). It stops host network managers from reacting to every sandbox veth creation/deletion.

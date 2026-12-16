# Benchmarks and capacity sizing

These measurements cover workloads run during CellGlen v0.1.0 development. Results come from separate runs, not one run of the packaged release. Repeatable harnesses for these suites live in [`validation/benchmarks/`](https://github.com/cwj2001/cellglen/blob/main/validation/benchmarks/README.md). Use them to plan tests on your own hosts, not as capacity or latency guarantees.

## Test environment

| Parameter | Single-host setup |
| --- | --- |
| Execution host | 16 vCPU (Intel Xeon Gold 5218 at 2.30 GHz), 31,833 MiB (31.1 GiB) RAM, no swap, XFS with reflink support |
| OS and kernel | Rocky Linux 9.8, Linux `5.14.0-687.17.1.el9_8.x86_64` |
| Load generator | Node.js HTTP/1.1 client and mock DNS and HTTPS upstream on a separate LAN host |
| Sandboxes | Firecracker microVMs with 1 vCPU, 512 MiB configured RAM, 1,024 MiB disk, and `base` or `python` templates; `envd`, `httpPorts: [8080]`, allowlist egress, audit, and TLS credential brokering |
| High-density settings | `memoryPolicy: "measured-headroom"`, 4 GiB host reserve, `memoryPoolBytes` set to 27 GiB, `startupCPUMilliPerVCPU: 500`, `startupMemoryPercent: 10`, `maxInstances: 1000`, 1,024 helper slots, and forwarded ports 4000–6999 |

The tables report observed wall time, completed operations, and latency percentiles where recorded. The workloads below identify the driver and starting conditions where known. The development records do not specify a common warm-up policy or percentile estimator across runs, so the percentiles are shown as recorded, not pooled or recomputed. Displayed MiB totals and per-VM means are independently rounded. The runs do not establish variation across repeated runs or hardware.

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

All 50 exec probes succeeded at each step. The 600-VM figure is a completed step in this ramp, not the density ceiling. At 1,000 VMs, proportional set size (PSS) was 11,226 MiB for Firecracker, 1,860 MiB for helper proxies, and 5,262 MiB for audit helpers. Together the helpers accounted for 7,122 MiB (7.0 GiB, or 7.12 MiB per VM).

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

## Observed bottlenecks and sizing

- **Startup and teardown:** In the 16-way idle ramp, sampled network setup rose from 510–524 ms at 0–100 VMs to 3,846–3,908 ms at 900–1,000 VMs. VMM restore rose from 266–271 ms to 3,349–3,810 ms. Reflink disk copies were under 10 ms in those samples. Host profiling during teardown showed time in namespace cleanup, systemd, NetworkManager, and udev. Allow for longer deletion windows when testing high density.
- **Memory:** Size for resident application working sets, not idle VMs or the configured RAM alone. Include the node and per-sandbox helper processes. The 32 MiB working-set test reached the headroom threshold well before the idle ramp's target.
- **Listing and restart:** Measure fleet listing under load rather than extrapolating the low-density timings. With parallel startup checks, an empty node-agent start spent 14.0 s cold (11.2 s warm) verifying files for two templates, and restarting with 300 live VMs returned `/readyz` in 21.2–24.5 s (down from 123.5–132 s before parallelization). Include template checks and reattaching VM audit streams when sizing maintenance windows.

### Guest forwarding limit

The default `maxConcurrentGuestRequests` is 64 per execution node. Long-lived requests occupy slots longer than short commands. If the forwarding limit is the bottleneck, measure memory, latency, and refusal rates at your intended concurrency before raising it in `node-agent.json` or the local `sandboxd.json`.

### Network settings for dense hosts

- **IPv4 neighbor table:** The high-density test used `net.ipv4.neigh.default.gc_thresh3=8192`, with `gc_thresh1=2048` and `gc_thresh2=4096` as separate lower thresholds in the same sysctl group. Use that profile as a starting point for a comparable host. The `arp_neighbor_table` check in `cellglen doctor` compares `gc_thresh3` with `3 × maxInstances + 128`, an estimate that includes room for non-sandbox neighbors.
- **Ports:** Keep the configured forwarded-port range outside `net.ipv4.ip_local_port_range`. If the slot DNS and broker ports (`15353` and `18080`) fall inside it, add them to `net.ipv4.ip_local_reserved_ports` without removing existing reservations. `cellglen doctor` reports conflicts under `port_range_overlap`.
- **NetworkManager:** If installed, use the [unmanaged-interface configuration](day-two.md#high-density-host-and-certificate-checks) for `cgv*` host veths. It stops NetworkManager from managing matching interfaces, not udev from processing their events.

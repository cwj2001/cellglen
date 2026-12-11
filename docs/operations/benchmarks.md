# Benchmarks, capacity sizing, and measured bottlenecks

This page records verified **CellGlen v0.1.0** single-node performance, density, extreme-concurrency, and long-running soak benchmarks measured on a real Linux KVM host. Every table below contains only validated runs with full zero-leak teardown verification — no synthetic projections or invalid trial runs are included.

Use these baselines both for v0.1.0 capacity planning and as an apples-to-apples reference for future v0.2 optimizations.

## Test environment

| Parameter | Measured host configuration |
| :--- | :--- |
| **Target host** | 16 vCPU (`Intel Xeon Gold 5218 @ 2.30 GHz`), **31.8 GiB RAM** (`31,833 MiB`), **`Swap = 0`**, XFS with reflink CoW |
| **OS & kernel** | Rocky Linux 9.8, Linux `5.14.0-687.17.1.el9_8.x86_64` |
| **Load generator** | Separate LAN host (Node.js HTTP/1.1 client + isolated DNS/HTTPS mock upstream; zero client CPU/RAM/port contention on the target host) |
| **Sandbox spec** | Firecracker microVM, `1 vCPU`, `512 MiB` declared RAM, `1024 MiB` disk, `base` / `python` templates, `envd` + `httpPorts: [8080]`, nftables allowlist egress + audit + transparent TLS credential broker |
| **Key node settings** | `memoryPolicy: "measured-headroom"` (4 GiB system safety reserve), `memoryPoolBytes: 27 GiB`, `startupCPUMilliPerVCPU: 500`, `startupMemoryPercent: 10`, `maxInstances: 1000`, `slots: 1024`, `portMin..portMax: 4000..6999`, `ulimit -n: 655350` |
| **Host sysctls** | `net.ipv4.neigh.default.gc_thresh1=2048 gc_thresh2=4096 gc_thresh3=8192`, `net.ipv4.ip_local_reserved_ports=15353,18080` |

---

## 1. Maximum stable single-node density (step-climb benchmark)

Two workload profiles were climbed on commit `9721fcc4` (and `578ea17f` for the active working-set profile) until hitting either the configured `1,000`-VM target or the `measured-headroom` 4 GiB safety floor.

### Profile A: Idle / light-agent microVMs (`0 → 1,000` live microVMs)

- **Peak sustained density**: **`1,000 / 1,000` live Firecracker microVMs** on one 16c / 31.8 GiB (`Swap = 0`) node (`RAM used = 26.4 GiB`, `4.7 GiB` free, `dmesg_err = 0`).
- **Total 0 → 1,000 ramp time**: **`369.1s` (6m 09s)** in 16-way concurrent waves (`999 / 1,000` first-try creates; the single `502` at `600 → 700` was traced to the synchronous `egress-audit.sqlite` write probe documented in [Bottleneck #3](#_3-synchronous-audit-persistence-probe-on-every-startup)).
- **3-minute steady hold at 1,000 live microVMs**: 6/6 rounds × 30-way random `exec` probes = **`180 / 180` PASS** (`P95 = 257–349 ms`, `fc = 1,000`, `dmesg = 0`).
- **Full teardown & zero-leak audit**: `deleted = 1,000` in `335.1s` → `fc = 0`, `vmm-helper = 0`, `netns = 0`, `cgv = 0`, `cg_children = 0`, `vmnat_elems = 0`, `nft_chains = 1`, `controller_fds = 23`, `RAM used = 3.5 GiB` (`avail = 28.3 GiB`).

| Live VMs | +100 step time | Throughput | Create P95 | `Sandbox.list` | 50-way `exec` (P50 / P95) | Host RAM used / avail | `firecracker` PSS (avg) | `vmm-helper` PSS (`proxy` + `audit`) | `dmesg` |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **100** | `10.2s` | `9.80 /s` | `1.72s` | `39 ms` | `50/50` (`505 / 559 ms`) | `5,335 / 26,498 MiB` | `726 MiB` (`7.26 MiB`) | `188 + 553 MiB` | `0` |
| **200** | `13.3s` | `7.52 /s` | `2.12s` | `108 ms` | `50/50` (`194 / 363 ms`) | `7,710 / 24,123 MiB` | `1,791 MiB` (`8.96 MiB`) | `374 + 1,230 MiB` | `0` |
| **300** | `16.8s` | `5.95 /s` | `2.62s` | `255 ms` | `50/50` (`199 / 421 ms`) | `10,248 / 21,585 MiB` | `2,926 MiB` (`9.75 MiB`) | `559 + 1,967 MiB` | `0` |
| **400** | `20.7s` | `4.83 /s` | `3.33s` | `442 ms` | `50/50` (`157 / 381 ms`) | `12,787 / 19,046 MiB` | `4,074 MiB` (`10.18 MiB`) | `743 + 2,729 MiB` | `0` |
| **500** | `26.2s` | `3.82 /s` | `4.19s` | `693 ms` | `50/50` (`284 / 411 ms`) | `15,483 / 16,350 MiB` | `5,225 MiB` (`10.45 MiB`) | `928 + 3,503 MiB` | `0` |
| **600** | `33.8s` | `2.96 /s` | `5.49s` | `1.01s` | `50/50` (`178 / 344 ms`) | `18,030 / 13,803 MiB` | `6,391 MiB` (`10.65 MiB`) | `1,114 + 4,136 MiB` | `0` |
| **700** | `44.6s` | `2.24 /s` | `7.35s` | `1.38s` | `50/50` (`293 / 465 ms`) | `20,384 / 11,449 MiB` | `7,599 MiB` (`10.86 MiB`) | `1,300 + 4,588 MiB` | `0` |
| **800** | `55.0s` | `1.82 /s` | `8.78s` | `1.98s` | `50/50` (`194 / 398 ms`) | `22,556 / 9,277 MiB` | `8,775 MiB` (`10.97 MiB`) | `1,487 + 4,833 MiB` | `0` |
| **900** | `66.7s` | `1.50 /s` | `10.49s` | `2.38s` | `50/50` (`242 / 470 ms`) | `24,753 / 7,080 MiB` | `9,981 MiB` (`11.09 MiB`) | `1,674 + 5,053 MiB` | `0` |
| **1,000** | `81.8s` | `1.22 /s` | `13.08s` | `2.77s` | `50/50` (`228 / 471 ms`) | `26,995 / 4,838 MiB` | `11,226 MiB` (`11.23 MiB`) | `1,860 + 5,262 MiB` | `0` |

### Profile B: Active working-set microVMs (`32 MiB` non-zero dirty RAM per VM)

Each sandbox immediately allocates and touches `32 MiB` of non-zero random memory pages inside the guest (representing an active Python/Node agent workload).

- **Maximum stable density**: **`429` live microVMs** (`400` with zero capacity refusals; at `429`, host RAM reached **`27,842 / 31,833 MiB`**, leaving `3,991 MiB` available — cleanly triggering `measured-headroom`'s 4 GiB safety gate with **`0` Linux OOM**).
- **2-minute steady hold at 429 live microVMs**: 4/4 rounds × 30-way `exec` probes = **`120 / 120` PASS** (`P95 = 166–185 ms`, `fc = 429`, `dmesg = 0`).
- **Full teardown**: `deleted = 429` in **`35.9s`** → `fc = 0`, `netns = 0`, `cgv = 0`, `vmnat_elems = 0`, `controller_fds = 23`.

| Live VMs | `Sandbox.list` | 50-way `exec` (P50 / P95) | Host RAM used / avail | `firecracker` PSS (avg) | `vmm-helper` PSS (`proxy` + `audit`) | `measured-headroom` |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **50** | `21 ms` | `50/50` (`141 / 165 ms`) | `6,140 / 25,693 MiB` | `2,058 MiB` (`41.15 MiB`) | `97 + 312 MiB` | Admitting |
| **100** | `27 ms` | `50/50` (`150 / 185 ms`) | `8,959 / 22,873 MiB` | `4,211 MiB` (`42.11 MiB`) | `190 + 686 MiB` | Admitting |
| **200** | `110 ms` | `50/50` (`125 / 157 ms`) | `14,844 / 16,988 MiB` | `8,672 MiB` (`43.36 MiB`) | `377 + 1,449 MiB` | Admitting |
| **300** | `237 ms` | `50/50` (`136 / 180 ms`) | `20,800 / 11,033 MiB` | `13,188 MiB` (`43.96 MiB`) | `563 + 2,216 MiB` | Admitting |
| **400** | `431 ms` | `50/50` (`129 / 161 ms`) | `26,331 / 5,502 MiB` | `17,685 MiB` (`44.21 MiB`) | `751 + 2,558 MiB` | Admitting |
| **429** | `729 ms` | `50/50` (`240 / 276 ms`) | `27,842 / 3,991 MiB` | `19,062 MiB` (`44.43 MiB`) | `805 + 2,503 MiB` | **503 gate engaged (0 OOM)** |

### Measured impact of the v0.1.0 `O(N²) → O(N)` netlink fix (`578ea17f` → `9721fcc4`)

Replacing per-interface `net.Interface.Addrs()` dumps (`O(N²)` `RTM_GETADDR` kernel dumps) in `vmm-helper` with a single `64 KiB` netlink dump coordinated under `host-if.lock` eliminated quadratic scaling and `NLM_F_DUMP_INTR` failures at high density:

| +100 step | Before (`578ea17f`, O(N²)) | After (`9721fcc4`, O(N)) | Speedup |
| :---: | :---: | :---: | :---: |
| `200 → 300` | `42.2s` (`2.37 /s`) | **`16.8s` (`5.95 /s`)** | **2.51×** |
| `300 → 400` | `81.3s` (`1.23 /s`) | **`20.7s` (`4.83 /s`)** | **3.93×** |
| `400 → 500` | `136.9s` (`0.73 /s`) | **`26.2s` (`3.82 /s`)** | **5.23×** |
| `500 → 600` | Stalled at `588` (`199.2s`, `8` × 502) | **`33.8s` (`2.96 /s`, `0` errors)** | **>6.7×** |
| **Max idle density** | `588` VMs | **`1,000` VMs** | **+70% tested cap** |

---

## 2. Extreme burst concurrency & over-capacity stampede

Each tier starts from a clean `0`-VM node and fires `C` simultaneous `POST /v2/sandboxes` requests over independent HTTPS/1.1 connections (commit `578ea17f`, `startupCPUMilliPerVCPU: 500`, default bounded `StartupOverflow` queue).

### Burst create concurrency (`C = 16 → 1,000` simultaneous requests)

| Burst `C` | `201` Created | `503` Backpressure | `500` / `502` / Reset | Wall time | Throughput | `201` P50 / P95 | Live `exec` probe | Drain to `0` | Post-burst self-heal | `ctrl` WARN / `dmesg` |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **16** | `16` | `0` | `0 / 0 / 0` | `1.53s` | **`10.46 /s`** | `1.38s / 1.52s` | `16/16` | `1.0s` | PASS | `0 / 0` |
| **32** | `32` | `0` | `0 / 0 / 0` | `3.30s` | **`9.70 /s`** | `2.56s / 3.25s` | `20/20` | `1.6s` | PASS | `0 / 0` |
| **64** | `60` | `4` | `0 / 0 / 0` | `5.80s` | **`10.34 /s`** | `3.61s / 5.63s` | `20/20` | `2.5s` | PASS | `0 / 0` |
| **128** | `59` | `69` | `0 / 0 / 0` | `5.58s` | **`10.57 /s`** | `3.43s / 5.42s` | `20/20` | `2.5s` | PASS | `0 / 0` |
| **256** | `93` | `163` | `0 / 0 / 0` | `9.03s` | **`10.30 /s`** | `4.69s / 8.62s` | `20/20` | `3.8s` | PASS | `0 / 0` |
| **512** | `128` | `384` | `0 / 0 / 0` | `13.88s` | **`9.22 /s`** | `7.23s / 12.98s` | `20/20` | `5.0s` | PASS | `0 / 0` |
| **800** | `178` | `622` | `0 / 0 / 0` | `22.18s` | **`8.03 /s`** | `9.68s / 21.30s` | `20/20` | `7.7s` | PASS | `0 / 0` |
| **1,000** | `195` | `805` | `0 / 0 / 0` | `26.01s` | **`7.50 /s`** | `10.68s / 24.36s` | `20/20` | `8.5s` | PASS | `0 / 0` |

**Takeaway**: Even under an instantaneous **1,000-way stampede**, admission backpressure holds throughput steady (`7.5–10.6 VMs/s`) without collapse, rejects excess load cleanly with retryable `503` (`0` HTTP `500`, `0` `502`, `0` socket resets, `0` warnings, `0` OOM), passes 100% of post-burst probes and self-healing checks, and drains to `fc=0, netns=0, cgv=0, vmnat=0, ctrl_fds=23` in `8.5s`.

### Concurrent lifecycle bursts (64-way)

| Operation | Concurrency | Success | Wall time | Throughput | P50 / P95 | Verification |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Snapshot Fork** (from 1 shared snapshot) | `64` | **`64 / 64`** | `5.52s` | **`11.59 /s`** | `3.04s / 5.41s` | `16/16` exec PASS |
| **Resident Pause** | `64` | **`64 / 64`** | `0.61s` | **`104.9 /s`** | `591 ms / 600 ms` | All paused cleanly |
| **Resident Resume** | `64` | **`64 / 64`** | `1.00s` | **`64.0 /s`** | `959 ms / 986 ms` | `16/16` exec PASS |
| **Dynamic Broker `updateNetwork`** (3 × 64 waves) | `64` | **`192 / 192`** | `5.23s` | **`36.7 /s`** | `1.59s / 1.82s` | `16/16` live TLS header injection PASS; **`0` controller warnings** |

---

## 3. Extreme data-plane concurrency (100-VM broker-enabled pool)

| Workload | Concurrency `C` | Success | Wall time | Throughput | P50 / P95 / P99 | Notes |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **`commands.run`** (`echo ok`) | `50` | `50 / 50` | `0.57s` | `87.7 ops/s` | `499 / 557 / 561 ms` | `ctrl RSS 104 MiB` |
| **`commands.run`** (`echo ok`) | `100` | `100 / 100` | `0.68s` | `147.1 ops/s` | `260 / 669 / 676 ms` | `ctrl RSS 111 MiB` |
| **`commands.run`** (`echo ok`) | `200` | `200 / 200` | `0.56s` | `357.1 ops/s` | `450 / 542 / 549 ms` | `ctrl RSS 121 MiB` |
| **`commands.run`** (`echo ok`) | `400` | **`400 / 400`** | `0.77s` | **`519.5 ops/s`** | `505 / 718 / 723 ms` | `ctrl RSS 126 MiB` (prior run: `540.5 ops/s`) |
| **`files.write` + `files.read`** (64 KiB) | `50` | `50 / 50` | `0.23s` | `217.4 rt/s` | `177 / 223 / 223 ms` | Verified full 64 KiB byte integrity |
| **`files.write` + `files.read`** (64 KiB) | `100` | `100 / 100` | `0.56s` | `178.6 rt/s` | `309 / 531 / 544 ms` | Verified full 64 KiB byte integrity |
| **`files.write` + `files.read`** (64 KiB) | `200` | **`200 / 200`** | `0.73s` | **`274.0 rt/s`** | `582 / 694 / 708 ms` | Prior run: `298.5 rt/s` |
| **TLS Credential Broker HTTPS** | `32` | `32 / 32` | `0.89s` | `36.0 ops/s` | `824 / 888 / 891 ms` | Wildcard `*.mock.test` dynamic header injection |
| **TLS Credential Broker HTTPS** | `64` | **`64 / 64`** | `0.94s` | **`68.1 ops/s`** | `485 / 925 / 934 ms` | Wildcard `*.mock.test` dynamic header injection |
| **TLS Credential Broker HTTPS** | `128` | `64 / 128` | `0.43s` | `148.8 ops/s` | `361 / 421 / 424 ms` | Excess 64 cleanly rejected (`503`) by default `maxConcurrentGuestRequests = 64` (see [Bottleneck #5](#_5-default-maxconcurrentguestrequests-64-on-high-density-nodes)) |

---

## 4. Long-running stability & chaos soak tests

### A. 24-hour continuous 6-track soak (`maxInstances = 40`, 26 concurrent workers)

- **Duration**: `24h 01m` (`86,460s`), `2,841` telemetry samples.
- **Volume**: **`461,892` sandbox creates** (`base` 297,245 + `python` 164,647; avg `5.34 /s`), **`313,975` execs**, **`634,711` file ops**, **`627,891` dynamic credential broker reqs** (`605,136` wildcard subdomains), **`34,925` live `updateNetwork`**, **`66,935` pauses**, **`44,866` snapshots**, **`19,477` forks**, **`55,253` mid-create aborts**, **`169,377` negative fuzz requests**, **`166,173` app-port proxy reqs**.
- **Invariants**: **`http500Count = 0`**, **`dmesg_err = 0`**, Controller RSS completely flat (`113–119 MiB`, peak `123.5 MiB`), `egress-audit.sqlite` strictly bounded at `40.0 MiB` ring cap.
- **Bugs uncovered & fixed in v0.1.0**: H12 `SIGKILL` abandoned `starting` instance/snapshot bindings & witness-file prefix GC (`b43806aa`).

### B. 2-hour 400-VM extreme overcommit + chaos soak (`86675348`, `25 GiB / 31.8 GiB` real RAM)

- **Stage 1 (400-VM peak)**: `400 / 400` live (`0` errors, `149.2s`), `Sandbox.list = 400` in `748 ms`, 50-way `exec` = **`50 / 50`** (`P50 580 ms / P95 628 ms`), `nft_chains = 1`, `vmnat_elems = 400`.
- **Stage 2 (2h mixed overcommit + 320 resident VMs holding 44 MiB dirty RAM each)**: **`9,142` creates / `9,142` kills**, **`10,752` execs**, **`14,053` file ops**, **`1,589` wildcard broker reqs**, **`788` `updateNetwork`**, **`1,084` pauses**, **`540` forks**, **`90` hibernates**, **`638` mid-create aborts**, **`112 / 112` security negative probes PASS (`0` assertion failures)**, **`http500Count = 0`**, **`dmesg_err = 0`**.
- **Chaos drills**:
  - **H1 (T=30m RAM spike)**: `23.1 → 25.2 GiB` (`6.6 GiB` avail), `10/10` probes OK, `0` OOM.
  - **H2 (T=60m `SIGTERM` under 295 live VMs)**: clean recovery in `132s` (`295 → 290` live VMs re-adopted, `/readyz` ready, `0` HTTP 500).
  - **H3 (T=90m `SIGKILL` under 293 live VMs)**: clean recovery in `123.5s` (`293 → 290` live VMs re-adopted) + **10/10 abandoned `starting` bindings (9 instances + 1 snapshot) automatically reaped**.
- **Stage 3 quiescent zero-leak audit**: `fc = 0`, `vmm-helper = 0`, `netns = 0`, `cgv = 0`, `cg_dirs = 0`, `vmnat_elems = 0`, `home/vms = 0`, `controller_fds = 23`, `RSS = 71 MiB`, `RAM = 3.4 GiB`.
- **Bugs uncovered & fixed in v0.1.0**: Linux global ARP `gc_thresh3` (`df861296`), `update_network` broker close+rebind `EADDRINUSE` & `ip_local_port_range` collision (`578ea17f`), and `hostAddresses()` `O(N²)` netlink dump (`bfa5bd17`, `9721fcc4`).

---

## 5. Measured bottlenecks & optimization roadmap (v0.2 targets)

Every bottleneck below was directly observed and quantified during the benchmarks above.

### 1. Short-lived `sudo vmm-helper` spawns & CLI invocations (primary throughput & high-density latency bottleneck)
- **Evidence**: Startup step breakdown from `controller.log` on `9721fcc4`:
  - `0..100 VMs` (`total = 1,334 ms`): `network = 510 ms`, `vmm_restore = 266 ms`, `disk = 4.4 ms`, `envd = 501 ms`.
  - `400..500 VMs` (`total = 2,897 ms`): `network = 970 ms`, `vmm_restore = 845 ms`, `disk = 6.6 ms`, `envd = 472 ms`.
  - `900..1,000 VMs` (`total = 9,348 ms`): `network = 3,908 ms`, `vmm_restore = 3,349 ms`, `disk = 9.2 ms`, `envd = 402 ms`.
- **Root cause**: Each sandbox lifecycle invokes `sudo vmm-helper` 5–6 times (`net-plan`, `net-up`, `net-audit`, `spawn`, `boot`, `net-down`) plus `ip` / `nft` subprocesses, consuming ~1.5 host core-seconds per create (capping 16 vCPU throughput at `~10.5 VMs/s`) and serializing host veth/nft mutations under `host-if.lock` / `host-nft.lock` (making 1,000-VM drain take `335s`).
- **Control-plane observation**: `cellglen serve` itself uses only `~0.20 vCPU` and `~121 MiB` RSS under full load. Therefore single-node throughput scales nearly linearly when adding data nodes (`N × ~10 VMs/s`).
- **v0.2 target**: Replace short-lived `sudo vmm-helper` invocations with a long-lived privileged helper daemon over Unix domain sockets + direct Go netlink/nftables syscalls. Expected impact: `25–40+ VMs/s` on 16 vCPU and sub-second create/drain at 1,000 VMs.

### 2. Per-sandbox resident `vmm-helper` processes (primary high-density RAM overhead)
- **Evidence**: Exact `/proc/*/smaps_rollup` PSS at **1,000 live idle microVMs**:
  - `1,000 × firecracker`: **`11,226 MiB` (`11.23 MiB / VM`)**
  - `1,000 × vmm-helper proxy`: **`1,860 MiB` (`1.86 MiB / VM`)**
  - `1,000 × vmm-helper net-audit`: **`5,262 MiB` (`5.26 MiB / VM`)**
  - `1 × cellglen`: **`~121 MiB`** fixed
- **Root cause**: Every live sandbox runs 2 dedicated Go helper binaries (`proxy` + `net-audit`), consuming **`7.12 MiB / VM` (`6.96 GiB` at 1,000 VMs — ~39% of total workload RAM)** and `2,000` extra OS processes.
- **v0.2 target**: Multiplex per-slot TCP proxying and NFLOG audit reading inside one shared resident helper daemon. Expected impact: reclaim `~6.5–7 GiB` at 1,000 VMs, raising 32 GiB single-node idle capacity to `~1,400–1,600` VMs.

### 3. Synchronous audit persistence probe on every startup
- **Evidence**: The lone `1 / 1,000` creation `502` during the 0 → 1,000 climb (`live = 600..700`) logged: `failed_step=network total_ms=5993 error="egress audit persistence unavailable: context deadline exceeded"`.
- **Code path**: `internal/nodeagent/egress_audit.go` (`checkEgressAuditPersistence`) runs a synchronous 5-second SQLite write probe into `egress-audit.sqlite` on every startup while concurrent audit streams and 30-second counter pollers contend for the same SQLite writer lock.
- **v0.2 target**: Coalesce / cache recent healthy persistence probes (e.g., 1s window) or decouple audit writes onto a dedicated batched writer goroutine.

### 4. Serial audit stream re-attachment on full-node restart
- **Evidence**: Restarting a node holding ~295 live microVMs took `132s` (`SIGTERM`) and `123.5s` (`SIGKILL`).
- **Root cause**: Startup recovery re-attaches per-slot `vmm-helper net-audit` readers serially across all live slots (and previously triggered `O(N²)` `hostAddresses()` dumps per slot; already substantially improved by `9721fcc4`, though still serial).
- **v0.2 target**: Bounded parallel re-attachment during recovery (and instant single-process multiplexing with the resident helper daemon), targeting `< 15s` recovery at 300+ live VMs.

### 5. Default `maxConcurrentGuestRequests = 64` on high-density nodes
- **Evidence**: In Bench 2, `commands.run` reached `400 / 400 (519–540 ops/s)` for fast commands, while `128` simultaneous slower TLS broker `curl` calls hit `64 / 128` (`503` backpressure on the excess 64).
- **Code path**: `internal/nodeagent/forwarding_budget.go` (`defaultMaxConcurrentGuestRequests = 64`).
- **Guidance**: Operators running `200+` sandboxes per node with heavy concurrent guest streaming or broker traffic should explicitly raise `maxConcurrentGuestRequests` (e.g., `256`–`512`) in `sandboxd.json` / `node-agent.json`.

### 6. Host Linux kernel defaults for high density
- **`net.ipv4.neigh.default.gc_thresh3`** (default `1024`): Linux's IPv4 ARP table is shared globally across all network namespaces; each microVM consumes ~3 entries (host veth, netns veth, tap0), overflowing around ~340 VMs. Checked automatically by `cellglen doctor` (`arp_neighbor_table`).
- **`net.ipv4.ip_local_port_range`** (often `10000..65000` on cloud distros): overlaps fixed per-slot DNS (`15353`) and credential broker (`18080`) ports. Mitigated in code (`578ea17f`) and checked automatically by `cellglen doctor` (`port_range_overlap`); reserving `net.ipv4.ip_local_reserved_ports=15353,18080` is still recommended.
- **`fs.inotify.max_user_instances`** (default `128`): raise to `>= 1024` on high-density hosts.

### 7. Multi-node horizontal scaling (next validation milestone)
- Because single-node create throughput (`~10.5 VMs/s`) is 100% bounded by local data-node KVM/helper execution while the controller consumes `< 0.25 vCPU`, adding data nodes is expected to scale cluster throughput linearly (`N × ~10 VMs/s`). Multi-node PostgreSQL 16 + dual-controller HA + standalone `data-gateway` scaling and burst-scheduling balance will be recorded here once the second KVM test host is benchmarked.

# Benchmarks, capacity sizing, and measured bottlenecks

This page records verified **CellGlen v0.1.0** single-node performance, density, extreme-concurrency, and long-running soak benchmarks measured on a real Linux KVM host, together with every optimization already landed in v0.1.0 and a complete code- and kernel-level bottleneck catalog for v0.2.

Every table below contains only validated runs with full zero-leak teardown verification — no synthetic projections or invalid trial runs are included.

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

Two workload profiles were climbed until hitting either the configured `1,000`-VM target or the `measured-headroom` 4 GiB safety floor.

### Profile A: Idle / light-agent microVMs (`0 → 1,000` live microVMs)

- **Peak sustained density**: **`1,000 / 1,000` live Firecracker microVMs** on one 16c / 31.8 GiB (`Swap = 0`) node (`RAM used = 26.4 GiB`, `4.7 GiB` free, `dmesg_err = 0`).
- **Baseline 0 → 1,000 ramp (`9721fcc4`)**: **`369.1s` (6m 09s)** in 16-way concurrent waves (`999 / 1,000` first-try creates; the single `502` at `600 → 700` was caused by the `100 ms` `egress-audit.sqlite` persistence probe).
- **Post-surgical re-verification (`ca26a8e9`: `KillSlot` + `reserveNetwork` cache + `1s` / `_busy_timeout=1000` audit probe)**: **`1,000 / 1,000` server-side creates with `0` failures and `0` controller warnings** (eliminating the `egress_audit_unavailable` `502`), `180 / 180` 3-minute hold probes PASS (`P95 = 261–342 ms`), full zero-leak teardown (`fc = 0, netns = 0, cgv = 0, vmnat = 0, ctrl_fds = 23`). Drain wall time remained `~335–341s`, which led directly to kernel CPU profiling and pinpointing the Linux `netns` / `/run/netns` mount-table bottleneck in [Section 6](#_6-pinpointed-bottleneck-map-v0-2-optimization-roadmap).
- **3-minute steady hold at 1,000 live microVMs**: 6/6 rounds × 30-way random `exec` probes = **`180 / 180` PASS** (`P95 = 257–349 ms`, `fc = 1,000`, `dmesg = 0`).
- **Full teardown & zero-leak audit**: `deleted = 1,000` in `335.1s` (`9721fcc4`) / `341.4s` (re-verification) → `fc = 0`, `vmm-helper = 0`, `netns = 0`, `cgv = 0`, `cg_children = 0`, `vmnat_elems = 0`, `nft_chains = 1`, `controller_fds = 23`, `RAM used = 3.5 GiB` (`avail = 28.3 GiB`).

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
| **TLS Credential Broker HTTPS** | `128` | `64 / 128` | `0.43s` | `148.8 ops/s` | `361 / 421 / 424 ms` | Excess 64 cleanly rejected (`503`) by default `maxConcurrentGuestRequests = 64` (see [Guardrail #8](#_8-default-maxconcurrentguestrequests-64-on-high-density-nodes)) |

---

## 4. Long-running stability & chaos soak tests

### A. 24-hour continuous 6-track soak (`maxInstances = 40`, 26 concurrent workers)

- **Duration**: `24h 01m` (`86,460s`), `2,841` telemetry samples.
- **Volume**: **`461,892` sandbox creates** (`base` 297,245 + `python` 164,647; avg `5.34 /s`), **`313,975` execs**, **`634,711` file ops**, **`627,891` dynamic credential broker reqs** (`605,136` wildcard subdomains), **`34,925` live `updateNetwork`**, **`66,935` pauses**, **`44,866` snapshots**, **`19,477` forks**, **`55,253` mid-create aborts**, **`169,377` negative fuzz requests**, **`166,173` app-port proxy reqs**.
- **Invariants**: **`http500Count = 0`**, **`dmesg_err = 0`**, Controller RSS completely flat (`113–119 MiB`, peak `123.5 MiB`), `egress-audit.sqlite` strictly bounded at `40.0 MiB` ring cap.

### B. 2-hour 400-VM extreme overcommit + chaos soak (`86675348`, `25 GiB / 31.8 GiB` real RAM)

- **Stage 1 (400-VM peak)**: `400 / 400` live (`0` errors, `149.2s`), `Sandbox.list = 400` in `748 ms`, 50-way `exec` = **`50 / 50`** (`P50 580 ms / P95 628 ms`), `nft_chains = 1`, `vmnat_elems = 400`.
- **Stage 2 (2h mixed overcommit + 320 resident VMs holding 44 MiB dirty RAM each)**: **`9,142` creates / `9,142` kills**, **`10,752` execs**, **`14,053` file ops**, **`1,589` wildcard broker reqs**, **`788` `updateNetwork`**, **`1,084` pauses**, **`540` forks**, **`90` hibernates**, **`638` mid-create aborts**, **`112 / 112` security negative probes PASS (`0` assertion failures)**, **`http500Count = 0`**, **`dmesg_err = 0`**.
- **Chaos drills**:
  - **H1 (T=30m RAM spike)**: `23.1 → 25.2 GiB` (`6.6 GiB` avail), `10/10` probes OK, `0` OOM.
  - **H2 (T=60m `SIGTERM` under 295 live VMs)**: clean recovery in `132s` (`295 → 290` live VMs re-adopted, `/readyz` ready, `0` HTTP 500).
  - **H3 (T=90m `SIGKILL` under 293 live VMs)**: clean recovery in `123.5s` (`293 → 290` live VMs re-adopted) + **10/10 abandoned `starting` bindings (9 instances + 1 snapshot) automatically reaped**.
- **Stage 3 quiescent zero-leak audit**: `fc = 0`, `vmm-helper = 0`, `netns = 0`, `cgv = 0`, `cg_dirs = 0`, `vmnat_elems = 0`, `home/vms = 0`, `controller_fds = 23`, `RSS = 71 MiB`, `RAM = 3.4 GiB`.

---

## 5. Optimizations completed & verified in v0.1.0

Every bug and bottleneck below was discovered during real-host stress testing, fixed, verified with `-race` tests, and confirmed on `kvm-test-node`:

| Fix / Optimization | Commit | Root cause eliminated | Verified impact |
| :--- | :---: | :--- | :--- |
| **Shared host NAT `vmnat_ifaces` set** | `v0.1.0` base | Per-VM host `nft` masquerade chains caused linear host-table growth (`160 → 200` VMs) | Constant `nft_chains = 1` from `1` to `1,000` live VMs |
| **`SIGKILL` abandoned `starting` binding reaper** | `b43806aa` | Hard node crash mid-create left orphaned `starting` rows and witness files | `10 / 10` abandoned bindings auto-reaped in H3 `SIGKILL` drill |
| **Host ARP `gc_thresh3` preflight check** | `df861296` | Default Linux `gc_thresh3 = 1024` overflowed global ARP cache around ~340 VMs | Surfaced automatically by `cellglen doctor` (`arp_neighbor_table`); unblocked `1,000` VMs |
| **In-place broker listener epoch drop & ephemeral port guard** | `578ea17f` | Close+rebind during `updateNetwork` hit transient `EADDRINUSE` via `fork..execve` `O_CLOEXEC` window + `ip_local_port_range` colliding with `15353`/`18080` | `192 / 192` 64-way `updateNetwork` PASS with `0` warnings; `cellglen doctor` checks `port_range_overlap` |
| **Single `64 KiB` netlink dump + `host-if.lock` + 15s audit attach deadline** | `bfa5bd17`, `9721fcc4` | `hostAddresses()` called `iface.Addrs()` per interface (`O(N²)` `RTM_GETADDR` dumps) and hit kernel `NLM_F_DUMP_INTR` under concurrent veth mutations | **`2.5×–6.7×` speedup**, `0` `NLM_F_DUMP_INTR`, lifted tested idle cap from `588` → **`1,000` VMs** |
| **Exact `--slot` passthrough on `Kill`/`KillSlot`, `reserveNetwork` slot cache, `1s` audit persistence probe & `_busy_timeout=1000`** | `ca26a8e9` | `Driver.Kill` omitted `--slot` on `status`/`kill`/`clean` (3× `O(N)` `slots/*.json` scans); `reserveNetwork` re-read all `networks/*.json` under `networks.lock`; `checkEgressAuditPersistence` (`100 ms`) & `_busy_timeout=100` tripped under 650+ concurrent audit streams | **`1,000 / 1,000` server-side creates with `0` `egress_audit_unavailable` `502`s** and `0` warnings; zero userspace `O(N)` scans in `Remove` and `reserveNetwork` |
| **Multi-controller HA `data/secrets.key` provisioning & distribution** | `3420cf6d` | Active-active PG16 HA controllers generated independent random `data/secrets.key` files, causing cross-controller secret decryption (`400: secret resolution failed`) on `updateNetwork` / `create` | `cluster init` + `controller-bundle` + `join` (`--update` / `--replace-secrets-key`) + `doctor` distribute and guard one shared `0600` key (zero leakage into node/gateway bundles); verified end-to-end in live PG16 dual-controller HA drill |

---

## 5a. PostgreSQL 16 + Active-Active Dual-Controller HA + Standalone `data-gateway` + Day-2 Drill (`3420cf6d`)

Provisioned strictly via the real `cellglen cluster` CLI (`cluster init`, `controller-bundle`, `node-bundle`, `gateway-bundle`, `cluster join`, `cluster publish`) across two hosts:
- **Control + Data-Gateway host**: PostgreSQL 16.16 + two active-active controllers (`ctrl-1`, `ctrl-2`) + standalone `gw-1` (`cellglen serve gateway`).
- **Remote KVM worker host (`kvm-test-node`)**: `node-1` (`cellglen serve node-agent`, `base` + `python` templates, Firecracker KVM).

| Drill stage | What was tested live | Verified result |
| :--- | :--- | :--- |
| **Stage 1: Shared PG16 vault, standalone gateway & cross-controller ops** | `Secret.create` on `ctrl-1` → `Secret.list` & live `updateNetwork` decryption on `ctrl-2`; `gw-1` exec, 64 KiB file roundtrip, `python3`, multi-node controller-IP SSRF hard-deny (`403 ssrf_blocked`); cross-controller `pause` → auto-resume `connect`, `snapshot`, `fork`, `metrics`; Day-2 `node sandboxes`, `snapshot list`, `egress audit` | **PASS** (100% cross-controller parity, 0 secret leakage) |
| **Stage 2: Active-active failover (`SIGKILL ctrl-1`)** | `10` live sandboxes running → `SIGKILL ctrl-1` → `ctrl-2` creates `8` new sandboxes while `ctrl-1` is dead → `18 / 18` commands execute via standalone `gw-1` → `ctrl-1` restarts, returns `/readyz = 200`, observes all `18` sandboxes, drains `18 / 18` | **PASS** (zero-downtime failover & clean recovery) |
| **Stage 3: Dual-controller burst + gateway throughput** | `64`-way concurrent create split across `ctrl-1` + `ctrl-2` (`base` + `python`) + `120` remote execs through standalone `gw-1` (32-way worker pool inside default `maxConcurrentGuestRequests = 64`) | **`64 / 64` created in `5.82s` (`11.00 VMs/s`, `0` 503s, `0` errors)**; **`120 / 120` `gw-1` execs at `155.8 ops/s`** |
| **Stage 4a: `node drain --wait` & `node ready`** | `2` active sandboxes → `node drain --wait` → both controllers report `/readyz` `ready=true, admitting=false` → new creates return `503` while existing workloads run via `gw-1` → deleting active sandboxes unblocks `drain --wait` (exit `0`) → `node ready` restores `admitting=true` | **PASS** |
| **Stage 4b: Zero-downtime API key rotation** | `cluster rotate-api-key` → `controller-bundle` + `cluster join --update` on `ctrl-2` → verify BOTH old & new keys return `200` on `ctrl-1` & `ctrl-2` → `--revoke-previous` + refresh → old key `401`, new key `200` on both | **PASS** |
| **Stage 4c: Full 4-daemon leaf cert renewal** | `cluster renew-certs --cert-days 180` on `ctrl-1` + regenerated `controller-bundle`, `gateway-bundle`, `node-bundle` applied via `cluster join --update` across all 4 daemons → new cert serials verified on all 4 → canary `create(ctrl-2) → exec(gw-1) → kill(ctrl-1)` | **PASS** |
| **Stage 4d: Last-node guard & zero-leak audit** | `cluster node-remove --publish --dry-run` on sole worker refuses with `cannot_remove_last_node` (exit `2`); post-drill host audit on `kvm-test-node` | **PASS** (`fc=0 netns=0 cgv=0 vmnat=0`) |

---

## 6. Pinpointed bottleneck map & v0.2 optimization roadmap

Every remaining superlinear latency curve, throughput ceiling, and RAM overhead in v0.1.0 has been traced to exact code paths and Linux kernel CPU profiles.

### Startup latency breakdown by density (`controller.log`, 16-way concurrent waves)

| Live VM range | Total create | `node_resources` | `native_restore` | `network` | `disk` (reflink) | `vmm_restore` | `envd` (boot+init+health) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`0..100`** | `1,334–1,350 ms` | `1.5–1.7 ms` | `46.7–50.7 ms` | `510–524 ms` | `4.4–4.8 ms` | `266–271 ms` | `497–501 ms` |
| **`400..500`** | `2,897–3,059 ms` | `315–363 ms` | `235–236 ms` | `963–970 ms` | `6.5–6.6 ms` | `845–903 ms` | `472–637 ms` |
| **`900..1,000`** | `9,348–9,665 ms` | `429–658 ms` | `993–1,019 ms` | `3,846–3,908 ms` | `9.1–9.2 ms` | `3,349–3,810 ms` | `402–578 ms` |

**Key takeaway**: **`disk` (`< 10 ms`) and Firecracker Guest + `envd` (`~400–580 ms`) are completely `O(1)` up to 1,000 VMs.** Every multi-second regression lives in the host-side privileged helper, Linux namespace/mount teardown, and node-agent catalog layers below.

---

### P0 — Primary throughput, high-density latency, drain & RAM bottlenecks

#### 1. Short-lived `sudo vmm-helper` / `ip` / `nft` spawns + 3× redundant `enforcementDigest()`
- **Affected stages**: Create throughput ceiling (`~10.5 VMs/s` on 16 vCPU), `network` (`510 ms → 3,908 ms`), `vmm_restore` (`266 ms → 3,810 ms`), `Drain` (`5× sudo vmm-helper` per delete).
- **Exact code paths**:
  - Single create invokes `sudo vmm-helper` 5–6 times (`net-plan`, `status`, `net-up`, `net-audit`, `spawn`, `boot`) plus internal `ip -batch` and `nft` subprocesses.
  - Across `net-up` (`cmd/vmm-helper/main.go:433`), `spawn` (`cmd/vmm-helper/lifecycle.go:151` → `inspectNetworkBeforeBoot`), and `boot` (`cmd/vmm-helper/first_execution.go:70,124` → `inspectNetwork` + `hostAddresses`), a single sandbox runs **3 full `enforcementDigest()` passes (~15 `nft` subprocesses + 3 rounds of `host-nft.lock` contention) and 5–6 host-wide `hostAddresses()` netlink dumps** within a few hundred milliseconds.
  - Note: `cellglen serve` control plane uses only `~0.20 vCPU` and `~121 MiB` PSS at full load, so adding data nodes scales cluster create throughput nearly linearly (`N × ~10 VMs/s`).
- **v0.2 target**: Replace short-lived `sudo vmm-helper` / `ip` / `nft` subprocesses with a long-lived privileged helper daemon over Unix domain sockets using direct Go netlink/nftables syscalls, and verify enforcement once per atomic slot transition. Target: `25–40+ VMs/s` on 16 vCPU and sub-second create at 1,000 VMs.

#### 2. Linux `/run/netns` shared mount table, `CLONE_NEWNS`, single-threaded `cleanup_net`, and unmanaged `cgv*` veths
- **Affected stages**: **1,000-VM `Drain` (`335–341s`; `0.70 VMs/s` at 950 VMs accelerating to `> 10 VMs/s` below 230 VMs, `load1 = 50.8`)**, `vmm_restore` (`CLONE_NEWNS` mount-table copy), and high-density `network`.
- **Empirical kernel CPU proof (`ps -eo cputime,comm` on `kvm-test-node`)**:
  - `systemd` (PID 1): **`1h 32m 27s`** cumulative CPU
  - `kworker/u64:1-netns`: **`1h 28m 40s`** (single-threaded kernel netns cleanup workqueue)
  - `NetworkManager`: **`1h 28m 05s`** + `systemd-udevd`: **`37m 55s`**
  - `rcu_exp_gp_kthr`: **`10m 48s`** (RCU expedited grace periods on netns/veth teardown)
- **Root cause**:
  1. `ip netns add` bind-mounts `/run/netns/cgvm-<n>` inside `/run/netns` (`shared:11` on Rocky Linux 9). Every mount/umount wakes `systemd` PID 1 to re-read and re-parse the entire `N`-entry `/proc/self/mountinfo` (`O(N²)` across 1,000 creates or deletes).
  2. `vmm-helper jail` (`cmd/vmm-helper/jail.go:53,147`) runs `CLONE_NEWNS` + `MS_REC|MS_PRIVATE` + `pivot_root` + `umount2(".", MNT_DETACH)`, copying, privatizing, and detaching all `N` `/run/netns/cgvm-*` mounts under the kernel's global `namespace_sem` on every single VM spawn.
  3. `ip netns del` (`cmd/vmm-helper/main.go:229`) serializes in Linux's single-threaded `cleanup_net` workqueue (`net_mutex` + `rtnl_lock` + RCU grace periods).
  4. Without an explicit NetworkManager unmanaged rule, `NetworkManager` and `systemd-udevd` inspect every transient `cgv*` veth add/delete event.
- **v0.2 target**:
  - Hold live network namespaces by pinned file descriptor inside the resident helper daemon (or mount inside a private unshared directory invisible to `systemd` and jail `CLONE_NEWNS`), eliminating `O(N)` mount-table propagation completely.
  - Ship NetworkManager unmanaged (`interface-name:cgv*`) and udev ignore drop-ins in `cellglen host setup`.
  - Batch or pace concurrent teardown waves to avoid thundering-herd `rtnl_lock` / `cleanup_net` contention.

#### 3. Root helper `O(N)` `slots/*.json` scans in `withID(slot=0)` and `reserveSlot(ids.lock)`
- **Affected stages**: `native_restore` (`46.7 ms → 1,019 ms` at 900..1,000 VMs) and `network` (`reserveSlot` under node-wide lock).
- **Exact code paths**:
  - `internal/worker/fc_engine.go:659` (`f.driver.Alive(i.ID)`) invokes `sudo vmm-helper status --id <id>` with `slot = 0`. In `cmd/vmm-helper/authority.go:354-404`, `withID(..., slot=0)` opens, stats, and JSON-decodes **every `slots/*.json` file**; because a brand-new sandbox ID does not exist yet, every create hits the 100% worst-case full scan.
  - `cmd/vmm-helper/authority.go:270-309` (`reserveSlot`) holds the node-wide exclusive `ids.lock` and scans + JSON-decodes **all `N` `slots/*.json` files** on every `net-up` to enforce global ID uniqueness (`O(N²)` under concurrent creates).
- **v0.2 target**: Maintain a root-owned `O(1)` by-ID index (`slots/by-id/<id>` atomic link/file or in-memory index inside the resident helper daemon) so both `Alive` and `reserveSlot` run in constant `O(1)` time without weakening root custody invariants.

#### 4. Per-sandbox resident `vmm-helper` processes (`7.12 MiB / VM` RAM overhead)
- **Affected stage**: Single-node memory density (`31.8 GiB` host).
- **Exact `/proc/*/smaps_rollup` PSS at 1,000 live idle microVMs**:
  - `1,000 × firecracker`: **`11,226 MiB` (`11.23 MiB / VM`)**
  - `1,000 × vmm-helper proxy`: **`1,860 MiB` (`1.86 MiB / VM`)**
  - `1,000 × vmm-helper net-audit`: **`5,262 MiB` (`5.26 MiB / VM`)**
  - `1 × cellglen`: **`~121 MiB`** fixed
- **Root cause**: Every live sandbox runs 2 dedicated Go helper binaries (`proxy` + `net-audit`), consuming **`7.12 MiB / VM` (`6.96 GiB` at 1,000 VMs — ~39% of total workload RAM)** and `2,000` extra OS processes.
- **v0.2 target**: Multiplex per-slot TCP proxying and NFLOG audit reading inside one shared resident helper daemon. Expected impact: reclaim `~6.5–7 GiB` at 1,000 VMs, raising 32 GiB single-node idle capacity to `~1,400–1,600` VMs.

---

### P1 — Control-plane query, persistence contention & restart recovery bottlenecks

#### 5. `GET /v2/sandboxes` (`Sandbox.list`: `39 ms → 2,771 ms` at 1,000 VMs)
- **Affected stage**: Fleet listing latency and node-agent lock contention at high VM counts.
- **Exact code paths**:
  - `internal/server/list.go:105` → `internal/server/execution.go:754`: fetches every page (`limit=256`) across all nodes regardless of the caller's `limit` filter.
  - `internal/nodeagent/executor.go:169-172` holds the node-wide mutex **`a.mu.Lock()`** across the entire `readLocked` page scan in `internal/nodeagent/catalog.go:158-235`.
  - For every running sandbox in the page, `catalog.go:227` calls `applicableObservationFromBindingAt()` (`internal/nodeagent/envd_observation.go:43-84`), which **before** checking the in-memory `observationProofs` memo executes: (1) a 3-table SQLite join (`operations JOIN intents` + `EXISTS(authority)`), (2) a disk read of `outcomes/<sha256>.json` (`internal/nodeagent/completion_witness.go:138-155`), and (3) a full-payload SHA-256 hash. At 1,000 VMs, a single `Sandbox.list` performs **1,000 SQL queries + 1,000 disk file reads + 1,000 SHA-256 computations** while holding `a.mu`!
- **v0.2 target**: Memoize verified observation proofs by immutable binding generation/version (avoiding per-list SQL + `outcomes/*.json` re-reads), move catalog reads off `a.mu` onto a read-only SQLite snapshot connection, and push pagination/filters down to node agents.

#### 6. Synchronous `egress-audit.sqlite` write probe on every startup (mitigated in v0.1.0; deeper optimization for v0.2)
- **Evidence**: On `9721fcc4`, `checkEgressAuditPersistence` (`100 ms` context timeout + `_busy_timeout=100` in `_journal_mode=DELETE`) triggered a lone `1 / 1,000` `502` (`egress_audit_unavailable`) at `600 → 700` live VMs when 16 concurrent creates and 650+ live audit streams contended on `egressaudit.Store.mu`. Raising both to `1s` / `_busy_timeout=1000` eliminated all failures in the 1,000-VM re-verification (`0 / 1,000`).
- **Exact code paths**: `internal/nodeagent/egress_audit.go:174-187`, `internal/nodeagent/executor.go:400`, `internal/egressaudit/store.go:142`, `internal/egressaudit/health.go:29-75` (executes `DELETE` eviction + `16 KiB` `persistence_probe` insert/delete + `fsync` under `s.mu` twice per create).
- **v0.2 target**: Coalesce healthy persistence probes over a bounded window (e.g., `1s`) and decouple audit record writes onto a dedicated batched writer goroutine.

#### 7. Serial audit stream re-attachment & sequential template SHA-256 verification on full-node restart
- **Evidence**:
  - Restarting a node holding ~295 live microVMs took `132s` (`SIGTERM`) and `123.5s` (`SIGKILL`) re-attaching NFLOG audit streams serially.
  - Cold-restarting `node-agent` with 2 templates (`base` + `python`: `3.0 GiB` logical / `1.15 GiB` sparse `rootfs.ext4` + `snapshot.mem`) spent `~22s` sequentially SHA-256 verifying template files before opening its listener.
- **Exact code path**: `SetEgressAuditObserver` (`internal/worker/fc_engine.go:417-441`) serially loops over `networks/*.json` and spawns `sudo vmm-helper net-audit` one slot at a time; template verification hashes template artifacts sequentially at startup.
- **v0.2 target**: Bounded parallel audit re-attachment (or instant multiplexing inside the resident helper daemon) and parallel multi-core template SHA-256 verification, targeting `< 15s` recovery at 300+ live VMs and `< 4s` cold template startup.

---

### P2 — Intentional guardrails & high-density host OS tuning

#### 8. Default `maxConcurrentGuestRequests = 64` on high-density nodes
- **Evidence**: In Bench 2, `commands.run` reached `400 / 400 (519–540 ops/s)` for fast commands, while `128` simultaneous slower TLS broker `curl` calls hit `64 / 128` (`503` backpressure on the excess 64).
- **Exact code path**: `internal/nodeagent/forwarding_budget.go:14` (`defaultMaxConcurrentGuestRequests = 64`).
- **Guidance**: Intentional per-node anti-DoS guardrail. Operators running `200+` sandboxes per node with heavy concurrent guest streaming or broker traffic should explicitly raise `maxConcurrentGuestRequests` (e.g., `256`–`512`) in `sandboxd.json` / `node-agent.json`.

#### 9. Host Linux kernel & daemon tuning for high density (`300–1,000` VMs)
- **`net.ipv4.neigh.default.gc_thresh3`** (default `1024`): Linux's IPv4 ARP table is shared globally across all network namespaces; each microVM consumes ~3 entries (host veth, netns veth, tap0), overflowing around ~340 VMs. Raise to `2048 / 4096 / 8192`. Checked automatically by `cellglen doctor` (`arp_neighbor_table`).
- **`net.ipv4.ip_local_port_range`** (often `10000..65000` on cloud distros): overlaps fixed per-slot DNS (`15353`) and credential broker (`18080`) ports. Mitigated in code (`578ea17f`) and checked automatically by `cellglen doctor` (`port_range_overlap`); reserving `net.ipv4.ip_local_reserved_ports=15353,18080` is still recommended.
- **`fs.inotify.max_user_instances`** (default `128`): raise to `>= 1024` on high-density hosts.
- **NetworkManager unmanaged rule** (recommended on RHEL/Rocky/Fedora/Ubuntu hosts running NetworkManager): add `/etc/NetworkManager/conf.d/99-cellglen-unmanaged.conf` with:
  ```ini
  [keyfile]
  unmanaged-devices=interface-name:cgv*
  ```
  to stop NetworkManager and `systemd-udevd` from probing every transient sandbox veth interface.

#### 10. Multi-node horizontal scaling (next validation milestone)
- PostgreSQL 16 + active-active dual-controller HA + standalone `data-gateway` + single remote KVM worker (`node-1`) is now verified end-to-end above (`11.00 VMs/s` 64-way burst, `155.8 ops/s` gateway exec, zero-downtime `SIGKILL` failover). Because create throughput is 100% bounded by per-node KVM/helper execution while controllers consume `< 0.25 vCPU`, adding a second KVM worker node (`node-2`) is expected to scale cluster throughput linearly (`~20 VMs/s`). Two-worker scaling and live cross-node `--force-offline` eviction will be recorded here once the second KVM host is provisioned.

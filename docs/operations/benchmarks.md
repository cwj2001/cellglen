# Benchmarks and capacity sizing

Start with the [v0.9.9 solo benchmarks](#v099-live-kvm), [v0.9.8 live KVM qualification and benchmarks](#v098-live-kvm) or [v0.9.7 warm standby qualification](#v097-live-kvm). Earlier release comparisons and bare-metal, HA, and soak baselines follow. MiB totals and per-VM means are independently rounded. Benchmark on your own hardware to size production workloads.

Benchmark harnesses live in [`validation/benchmarks/`](https://github.com/cwj2001/cellglen/blob/main/validation/benchmarks/README.md) — **destructive tests intended only for dedicated, disposable test deployments.**

<a id="v099-live-kvm"></a>

## v0.9.9 Profile A: solo ASB v2 benchmarks

Candidate `daf3d8ff` ran alone on nested KVM (16 vCPUs, 31 GiB). Each guest had 1 vCPU, 512 MiB RAM and a 1,024 MiB disk. The benchmark used `hybrid` memory with UFFD hot sets enabled and standby disabled. The Alpine 3.25.0 pair used the **same root disk**. Its v0.9.8 baseline is a solo run, not the concurrent-load fork run below. The Debian pair compares `python:3.12-slim` (glibc) with a historical v0.9.6 image, not an identical disk.

| Metric | Alpine v0.9.8 | Alpine v0.9.9 | Debian v0.9.6 | Debian v0.9.9 |
| --- | ---: | ---: | ---: | ---: |
| 16-way dirty fork branch P50 (ms) | 7,495.9 | 3,384.5 | 3,161.0 | 3,907.6 |
| 50 dirty turns, wall time (s) | 186.45 | 170.50 | 167.58 | 164.20 |
| Wake + Tool P50 (ms) | 1,766.4 | 1,505.6 | 1,558.1 | 1,427.9 |
| Wake alone P50 (ms) | 251.0 | 259.4 | 272.5 | 255.0 |
| Post-wake tool P50 (ms) | 1,502.7 | 1,243.6 | 1,284.3 | 1,169.6 |
| Cold Ready P50, bare / hardened (ms) | 122.3 / 125.0 | 126.9 / 122.3 | 126.1 / 128.8 | 114.4 / 113.1 |
| Warm Exec P50 (ms) | 29.70 | 29.50 | 22.81 | 24.56 |
| Tool-verified burst, bare / hardened (ops/s) | 12.10 / 12.73 | 12.72 / 13.21 | 12.21 / 12.44 | 9.49 / 11.43 |

- **Same-disk gains:** Alpine dirty fork branch P50 fell by `4.11 s` (about `55%`). Wake + Tool P50 fell `260.8 ms` (`14.8%`), largely in tool execution. Total time for 50 turns fell `8.6%`. Treat the small shifts in Alpine Ready, Warm Exec and wake alone as noise-band parity.
- **Historical comparison:** Debian Wake + Tool P50 was `8.4%` lower, but fork P50 was `746.6 ms` higher and missed the `3.5 s` target. Burst throughput was lower in both modes. Image differences prevent attributing these changes solely to the runtime.
- **Harness caveat:** Stock `agent-sandbox-bench` sent both token headers to `envd` and received `401`. The measured run patched the client to send only `X-Access-Token` when available on `49983`. Four suites per image produced eight results; all `52/52` results in the comparison cohort passed `validate-result --require-same-host`. Both images completed all 16 branches and 50 turns without errors and passed `10/10` security probes including restore checks.

<a id="v098-live-kvm"></a>

## v0.9.8 live KVM qualification and benchmark results

### Two-node live KVM qualification

Run `run-20270101T222132.741408627Z` tested candidate `1d023c7b` across Suites N, P, and S. The run finished `passed_with_skips` and verified `168/168` created sandboxes absent. The guest image lacked `s3fs`, so `N3-binding` and `N3-legacy` were skipped.

| Suite N: Networked standby | Result |
| --- | --- |
| N1 Ready latency | Cold P50 `310.2 ms` vs. hardened standby P50 `148.5 ms` (`-52.1%`), P99 `163.5 ms` |
| N2 live `PUT /network` | `71.2 ms`; policy generation `1` → `2`; `7` audit records, `0` drops, no gap |
| N3 bursts | Burst-32: `32/32` warm. Burst-64: `32` warm and `32` cold, `0` errors |
| N3 slot pressure | `10/10` expected standbys evicted |

| Suite P: Performance | Result |
| --- | --- |
| P1 parallel fork | `16/16` children ready in `2.326 s` wall time; child Ready P50 `2.168 s` |
| P2 hibernation | `20/20` turns produced merged `FCSDC1` RAM parents of `9.16–9.97 MB` (`8.73–9.51 MiB`); Wake P50 `424.7 ms`, first-to-last drift `-5.1%` |
| P3 CPU burst | `cpu.max.burst=100000 µs`; `5/5` dirty-exec trials at `32 MiB`, P50 `80.934 ms` |

| Suite S: Real memory cgroup OOM | Result |
| --- | --- |
| Sandbox details | `GET /v2/sandboxes/{id}` returned `200` with `state="failed"` and `errorCode="oom_killed"`; legacy `GET /sandboxes/{id}` returned `404` and `/health` returned `502` |
| Actions | `6/6` returned `410 Gone` in `3.7–5.7 ms`: connect, pause, suspend, resume, timeout, and exec |
| Cleanup and diagnostics | All `19/19` host custody counters were `0` before `DELETE`. Deletion returned `204` in `11.75 ms`; `/logs` retained the OOM summary |

### Single-host `agent-sandbox-bench` (`asb`): v0.9.8 vs. v0.9.6

These runs used candidate `19c10e55` before final review changes, not the release commit. All suites passed `validate-result --require-same-host` with zero residue. Changes below compare each profile with `v0.9.6` on the same host, except for standby, which compares with `v0.9.8` cold starts.

#### Profile A: Compute-16c (16 vCPU / 31 GiB, 7/7 suites)

| Workload | v0.9.8 | Change vs. v0.9.6 |
| --- | --- | --- |
| Cold Ready P50, bare / hardened | `125.87 ms` / `128.24 ms` | `-3.0%` / `-3.2%` |
| Hardened First-Tool P50 | `282.13 ms` | `-8.7%` |
| Bare burst | `30.02 ops/s`, `0/24` errors | `+16.5%` |
| Hardened burst | `28.91 ops/s`, `0/24` errors | `+10.1%` |
| SWE-bench Wake P50 | `172.70 ms` | `-24.8%` |
| 50-turn Wake P50, v1 / v2 dirty | `215.89 ms` / `247.06 ms` | `-18.8%` / `-9.3%` |
| Density | `40/40` live, VMM PSS `54.10 MiB/VM` | `-6.1%` per VM |
| Secprobe v2 | `10/10`, including checks after restore | Unchanged |
| Networked standby (12) | Hardened Ready P50 `119.47 ms` (`-6.8%` vs. cold); `28/68` warm claims | — |

Profile A ran `rl-tree-fork-16x` under concurrent cluster load. Branch P50 was `5,395.7 ms` (v1) and `5,044.0 ms` (v2 dirty), compared with `3,913.2 ms` for v1 in isolation on the same host.

#### Profile B: HighMem-32c (32 vCPU / 62 GiB, 4/4 suites)

| Workload | v0.9.8 | Change vs. v0.9.6 |
| --- | --- | --- |
| Cold Ready P50, bare / hardened | `139.10 ms` / `140.09 ms` | `-15.7%` / `-14.1%` |
| Hardened burst | `24.41 ops/s`, `0/24` errors | `+20.0%` |
| 50-turn Wake P50, v1 | `228.72 ms` | `-25.6%` |
| Wake drift, turn 1 → 50 | `216.1 ms` → `216.0 ms` (`-0.04%`) | `+32.7%` drift in `v0.9.6` |
| 16× fork, v1 | Branch P50 `2,515.30 ms`, wall time `3.58 s` | `-21.1%` P50 |
| Density | `100/100` live, `0` errors; VMM PSS `53.55 MiB/VM`, total control PSS `99.36 MiB` | — |
| Networked standby (20) | Hardened Ready P50 `137.70 ms`; `39/68` warm claims | — |

Both single-host profiles used a lightweight Alpine image. Standby added a loopback RPC between separate controller and node-agent processes, while cold starts ran in one embedded process. Warm claim counts cover the full lifecycle suite, including bursts, not just the serial Ready samples.

<a id="v097-live-kvm"></a>

## v0.9.7 live KVM warm standby qualification

Run `run-20261231T175748.798816747Z` used two KVM nodes: a 16-vCPU Compute node and a 32-vCPU HighMem node. The standby trials used `CELLGLEN_FC_MEM_BACKEND=hybrid` with air-gapped `base-vsock`. Across the run, `235/235` sandboxes were created and verified absent, with `0` errors.

### S0–S1: Serial readiness and pool warmup

| Scenario | Result |
| --- | --- |
| S0 cold serial | Ready P50 `135.63 ms` |
| S1 warm serial | Ready P50 `79.66 ms` (`-41.3%` vs. cold) |
| S1 warmup to 16 standbys per node | `1.12 s` and `1.35 s` |
| S1 stateful lifecycle | Pause/resume and in-place rewind matched cold-create behavior |

### S2: Burst behavior

| Workload | Ready | Throughput | Ready P50 | Ready P99 |
| --- | ---: | ---: | --- | ---: |
| Cold Burst-32 | `32/32` | `43.65 VMs/s` | `226.52 ms` | `465.31 ms` |
| Warm Burst-32 | `32/32` (all warm) | `46.62 VMs/s` | `212.80 ms` | `335.94 ms` (`-27.8%`) |
| Mixed Burst-64 | `64/64` | `45.02 VMs/s` | `311.81 ms` (32 warm); `484.38 ms` (32 cold spillover) | — |

Mixed Burst-64 recorded `0` request errors and `0` transfer failures.

### S3–S4: Isolation, slot pressure, and restart

| Scenario | Result |
| --- | --- |
| S3 networked `base-v050` | `4/4` cold creates, `0` standby claims |
| S3 slot pressure (20 slots, 12 standbys) | `18/18` foreground creates, `10` slot-driven evictions, `0` unrecovered victims; pool replenished in `5.90 s` |
| S4 graceful restart | `0` leaked processes, slots, `native_owner` rows, or `native_binding` rows; both nodes recovered to `16/16` standbys in `1.20 s` and `1.31 s` |

<a id="v096-live-kvm"></a>

## v0.9.6 live KVM Wave A qualification

The two-node run used Wave A candidate `e039f97f`, before the final Helm validation changes and rebase. It was not repeated on the final release revision. The run created and verified absent `3,970/3,970` admitted sandboxes (`100%`), with `0` orphans. Deliberate admission rejections in the keyed PostgreSQL overload tests are not part of that count. Both hosts passed restoration checks and had no remaining VM processes, cgroups, or slots. Throughput counts ready VMs per wall-clock second, including client startup and excluding teardown.

### Air-gapped `base-vsock`

| Workload | Ready | Throughput |
| --- | ---: | ---: |
| Sync `c=64` | `64/64` | `88.31 VMs/s` |
| Sync `c=128` | `128/128` | `85.50 VMs/s` |
| Sync `c=256` | `256/256` | `81.06 VMs/s` |
| Sync `c=512` | `512/512` | `69.86 VMs/s` |
| Sync `c=1000` | `1000/1000` | `62.43 VMs/s` |
| Async `c=1000` | `1000/1000` | `60.73 VMs/s` |

Sync `c=1000` was `3.51%` below the `64.7 VMs/s` v0.9.5 reference. Async measures readiness, not HTTP `202` acceptance.

### Networked `base-v050` and warm namespaces

| Workload | Ready | Throughput | Warm-pool hits |
| --- | ---: | ---: | ---: |
| Burst `c=64` | `64/64` | `53.88 VMs/s` | `49/64` |
| Burst `c=128` | `128/128` | `61.06 VMs/s` | `105/128` |
| Rolling 300 creates, `c=64` | `300/300` | **`72.08 VMs/s`** | **`259/300` (`86.33%`)** |

The rolling wave used 16 warm slots per host. All `492/492` networked creates succeeded (`100%`), with `0` preparation and teardown errors. Separately, `5/589` external `net-prepared` diagnostic probes exceeded their `10 ms` deadline (`10.18–10.81 ms`). Those probes did not measure the worker's requests and no sandbox failed, but the diagnostic threshold made the qualification harness exit `1`.

### PostgreSQL pool sizing and placement

- **T7B (PostgreSQL 16):** With `MaxOpen=16` and `32`, `DB.Stats()` recorded zero pool waits in both keyed overload trials. At `c=128`, the higher cap admitted `27/256` creates vs. `21/256` (`+28.6%`); the metadata guard shed the remaining requests. At `c=192`, the corresponding counts were `19/384` and `15/384`.
- **T7C burst:** At `c=128`, the 32-CPU and 16-CPU nodes received `87:41` creates (`2.12:1`) with all `128` ready.
- **T7C rolling:** At `c=32`, the same nodes received `175:125` creates, with all `300` ready at `84.22 VMs/s`. The rolling placement split differed from the burst split.

### Step 0 runtime observability

Across the two nodes, `agent.sqlite` recorded `17,372` operations over `8,088` commit attempts (`2.15` per attempt); `resources.sqlite` recorded `27,790` over `16,821` (`1.65` per attempt). Startup logs recorded `7,287,200` UFFD prefill pages and `1,082,213` prefill ioctls across `3,970` ready VMs, averaging `1,835.6` pages (`7.17 MiB`) per VM.

<a id="v095-live-kvm"></a>

## v0.9.5 live KVM `T7` cold-restore and guest containment qualification

The `T7` burst qualification admitted all `3,920/3,920` VMs (`100%`) across two heterogeneous KVM execution nodes. Sync `201` measures creates that return ready. Async `202` records HTTP acceptance and readiness separately. Throughput is successful VMs divided by wall time, rounded to one decimal place.

The T7 harness reused an older `v0.9.2` report label. Its final benchmark binaries identify `4ef0651b`, the pre-squash `v0.9.5` candidate. These are candidate measurements, not a rerun on the final release tag.

| Workload | Succeeded | Throughput | Wall time | Ready P50 / P99 | Accept P99 |
| --- | --- | --- | --- | --- | --- |
| Sync `c=64` | `64/64` | **`75.1 VMs/s`** | `851.9 ms` | `518.42 ms` / `808.67 ms` | — |
| Sync `c=128` | `128/128` | **`82.8 VMs/s`** | `1,545.17 ms` | `733.09 ms` / `1,410.9 ms` | — |
| Sync `c=256` | `256/256` | **`71.0 VMs/s`** | `3,607.14 ms` | `1,223.78 ms` / `3,386.05 ms` | — |
| Sync `c=512` | `512/512` | **`62.4 VMs/s`** | `8,203.81 ms` | `2,604.15 ms` / `7,785.44 ms` | — |
| Sync `c=1000` | `1000/1000` | **`64.7 VMs/s`** | `15,446.04 ms` | `4,880.37 ms` / `13,717.41 ms` | — |
| Async `c=64` | `64/64` | `80.9 VMs/s` | `790.63 ms` | `527.19 ms` / `711.18 ms` | `171.98 ms` |
| Async `c=128` | `128/128` | `81.9 VMs/s` | `1,563.33 ms` | `748.11 ms` / `1,473.13 ms` | `393.9 ms` |
| Async `c=256` | `256/256` | `80.6 VMs/s` | `3,174.68 ms` | `1,378.87 ms` / `2,816.41 ms` | `772.66 ms` |
| Async `c=512` | `512/512` | `69.4 VMs/s` | `7,379.31 ms` | `2,902.42 ms` / `6,863.97 ms` | `2,167.01 ms` |
| Async `c=1000` | `1000/1000` | **`62.8 VMs/s`** | `15,923.83 ms` | `1,099.97 ms` / `4,265.94 ms` | `347.49 ms` |

Sync `c=1000` throughput was `2.30×` the `v0.9.3` baseline (`28.1 VMs/s`) and `+15.1%` over `v0.9.4` (`56.2 VMs/s`). At `c=128`, `c=256`, and `c=512`, Sync throughput was lower than in `v0.9.4`.

### Live guest PID 1 and workload containment

| Check | Verified `v0.9.5` result |
| --- | --- |
| PID 1 and cgroup v2 budgets | `envd` was PID 1; `/user` had `pids.max=360` and `/pty` had `pids.max=180`, both with `cpu.weight=20`. |
| Signal-driven orphan reaping | Reaped `50/50` orphaned grandchildren (`ZOMBIES=0`). |
| Saturated user workload group | With `USER_CUR=360`, `/exec` returned `HTTP 500` without falling back to the root cgroup. `/health` returned `204` in `9.78 ms`; `/pty` ran in `8.9 ms` in its own group. |
| Recovery | The guest recovered after the fork-bomb test (`RECOVERED=1`, `USER_CUR=2`). |

### Four-way single-node ablation

The ablation compared Layer 1 host binaries and templates, the new guest template alone, the candidate host build with the new template, and that same candidate with `halt_poll_ns=0`. With the new guest template and the host's original `halt_poll_ns=200000`, the candidate host build that bypassed UFFD demand deferral (`W4a`) fell from `42.5 VMs/s` to `38.5 VMs/s` at Sync `c=512` compared with the Layer 1 host build. Forcing `halt_poll_ns=0` (`W2c`) on the candidate raised Sync `c=64` P50 from `628 ms` to `779 ms` without an idle CPU saving. Neither change shipped.

<a id="v094-live-kvm"></a>

## v0.9.4 live KVM `T7` Layer 1 cold-restore throughput

The `T7` burst qualification admitted all `3,920/3,920` VMs (`100%`) across two heterogeneous KVM execution nodes. Sync `201` measures creates that return ready; Async `202` ready P99 measures time to readiness, not HTTP acceptance latency.

| Workload | Metric | `v0.9.3` baseline | Verified `v0.9.4` result | Speedup |
| --- | --- | --- | --- | --- |
| Sync `c=128` | Throughput | `54.1 VMs/s` | **`90.1 VMs/s`** | **`1.67×`** |
| Sync `c=256` | Throughput | `36.9 VMs/s` | **`76.6 VMs/s`** | **`2.07×`** |
| Sync `c=512` | Throughput; P50 / P99 | `28.7 VMs/s`; `7.38 s` / `17.37 s` | **`69.2 VMs/s`**; `2.69 s` / `6.85 s` | **`2.41×`** throughput |
| Sync `c=1000` | Throughput; P50 | `28.1 VMs/s`; `10.27 s` | **`56.2 VMs/s`**; `5.30 s` | **`2.00×`** throughput |
| Async `c=1000` | Ready P99 | `10.04 s` | **`4.04 s`** | **`2.49×`** faster readiness at P99 |

<a id="v093-live-kvm"></a>

## v0.9.3 live KVM qualification and 9-track heavy regression & chaos suite

Live KVM verification ran on bare-metal `Node-HighMem` (32 vCPU / 62.5 GiB RAM, `Swap=0`, XFS `reflink=1`) and `Node-Compute` (16 vCPU / 31.1 GiB RAM, `Swap=0`, `systemd 252`) with Firecracker, native `vmm-jailer`, resident `vmm-helper daemon`, local PostgreSQL 16, and MinIO S3 across more than `5,000` real microVMs (`0` regressions vs. `v0.9.1`/`v0.9.2`).

| Track | Workload | Baseline (`v0.9.1` / `v0.9.2`) | Verified `v0.9.3` result | Verdict |
| --- | --- | --- | --- | --- |
| **H1: `vmm-helper` 64 & 256-slot wave sweep** | Full `64` and `256` warm/teardown orphan slots + `2` live VMs under `SIGKILL` & `SIGTERM` | Sequential `64`-slot sweep `2,848 ms` (`~11.4 s` extrapolated for `256`) | `64`-slot sweep **`904 ms`** (drain `625 ms`); **`256`-slot sweep `3,106 ms`** (drain `2,125 ms`, **`3.15×–3.67×`** faster); `2/2` live VMs untouched | **PASS** |
| **H2: `64`-VM high-density `hybrid` vs. `uffd`** | `64` concurrent `base-vsock` (`1c/512M`) live VMs (`smaps_rollup` PSS + create P95) | `uffd`: total PSS `2,206.31 MiB` (`34.47 MiB`/VM), create P95 `838.66 ms` | **`hybrid`**: total PSS **`975.83 MiB`** (`15.25 MiB`/VM, min `4.15 MiB`, **`-55.8%`**, `1.20 GiB` saved), create P95 **`522.50 ms`** (`-37.7%`), `64/64` healthy | **PASS** |
| **R2: `64`-way `fork-from-step` + `S3-FIFO`** | `64` branches × `32 MiB` dirty RAM (`18.16 MiB` `FCSDC1`) A/B + `32 MiB` anti-scan | `v0.9.1`: fork `2,171.4 ms`, verify P50 `8,233.5 ms`, `rchar 2,336.0 MiB`, CPU `18.60 s` | Fork **`2,001.5 ms`** (`-7.8%`), verify P50 **`8,141.1 ms`**, `rchar` **`1,506.8 MiB`** (`-35.5%`), CPU **`17.26 s`** (`-7.2%`), hit **`99.16%`**, anti-scan `97.25%`/`95.40%` | **PASS** |
| **R3: `T1` remote `CGUFFD2` (`1.5 GiB` dirty)** | `2c/4G` cold-cache 3-round A/B vs. archive unpack | `v0.9.2`: publish `74.28 s`, ready P50 `1,702.1 ms`, TTFT `2,598.1 ms`, S3 `88.20 MiB` | Publish **`53.88 s`** (`-27.5%`), ready P50 **`1,675.3 ms`** (**`6.05×`**), TTFT **`2,553.9 ms`** (**`4.22×`**), S3 **`87.19 MiB`** (`-82.4%`, `archives 0.00 MiB`), `3/3` SHA-256 | **PASS** |
| **R4: `T4` `1 GiB` S3 volume + batch delete** | `256 MiB` publish + `16 MiB` incremental + fence + volume delete | `v0.9.2`: pub1 `4,925.2 ms`, pub2 `4,395.7 ms` (`93.54%` skip); serial delete `>1,000` RPCs | Pub1 **`4,846.7 ms`**, pub2 **`4,436.9 ms`** (`93.54%` skip), fence `3→4`; **256 MiB batch delete `441.7 ms` / `5` S3 RPCs (`200×+` reduction)** | **PASS** |
| **R5: `T7` 2-node heterogeneous bursts (`c=64..1000`)** | `16c/24G/400` + `32c/48G/800` Sync `201` + Async `202` + `80 ms` PG AIMD | `v0.9.2`: Sync `c=1000` P50 `14.02 s` / P99 `37.46 s`; Async `c=1000` ready P99 `10.82 s` | Sync `c=1000` `1000/1000` P50 **`10.27 s`** (`-26.7%`) / P99 **`33.78 s`** (`-9.8%`); Async `c=1000` accept P99 **`509.3 ms`** / ready P99 **`10.04 s`** (`-7.2%`), `0` VM startup failures; AIMD P50 `-15.3%` | **PASS** |
| **R6: Real `systemd 252` `F1`–`F5` fault drill** | `vmm-helper` `SIGKILL`, `7×` `node-agent` `SIGKILL`, broken helper, egress fence, PG blackhole | `v0.9.1`: `5/5` PASS (`4 s` helper reconnect window) | `7/7` `SIGKILL` restarts in `40.1 s` (`2/2` live VMs intact), `0.93 s` egress self-heal, `10.28 s` PG fail-fast + `3.03 s` auto-recovery, **`16 s` helper reconnect window** verified (`0.98 s` recovery) | **PASS** |
| **R7: `1:4` RAM oversubscription (`2.4×–2.5×` RAM)** | `16× 4c/8G` (`76.2 GiB`) + `240× 1c/512M` (`73.1 GiB`) on `31.1 GiB` `Swap=0` host | `v0.9.1`: `0` host daemons killed, `100%` canaries & siblings | `240` VMs packed in `5.27 s`, `1,585` memcg OOM events / `+79` kills, `0` host daemons harmed, `20/20` victims reclaimed, `20/20` innocents intact, `663/663` (`100%`) canaries, `4/4` post-storm creates | **PASS** |
| **V1–V7: `v0.9.3` feature & kernel cgroup suite** | `50`-round wake, `8`-way fork, read-only metrics/PG gateway, root kernel `cgroup v2` tests | New in `v0.9.3` | `50`-round wake P50 **`154.0 ms`** (`50/50` `validation=0 ms`); `8`-way fork **`266.35 ms`** (`33.29 ms`/branch); read-only metrics & PG gateway PASS; **`134/134` live kernel `cgroup v2` tests PASS** | **PASS** |

<a id="v092-live-kvm"></a>

## v0.9.2 live KVM qualification and 10-track benchmark suite

Live KVM verification ran on bare-metal `Node-Compute` (16 vCPU / 31.1 GiB RAM, `Swap=0`, XFS) and `Node-HighMem` (32 vCPU / 62.5 GiB RAM, `Swap=0`, XFS `reflink=1`) with Firecracker, native `vmm-jailer`, resident `vmm-helper daemon`, local PostgreSQL 16, and MinIO S3.

### Release qualification (`Q1`–`Q7`, `7/7` PASS)

| Track | Scope | Verified `v0.9.2` result | Verdict |
| --- | --- | --- | --- |
| **Q1: Differentiated QoS & DNS exemption** | Stream 2 `templateQoS` (`16 MiB/s`), tightening-only override (`4 MiB/s`), live volume attach, 60-SYN flood | Widening rejected `400 qos_exceeds_policy`; `16 MiB/s` measured `rootfs=17.01` / `vol0=17.40` / `netTX=17.52 MiB/s`; `4 MiB/s` measured `rootfs=4.03` / `vol0=3.93` / `netTX=3.82 MiB/s`; internal DNS `5/5` zero starvation | **PASS** |
| **Q2: `ready` + `paused` OOM across restart** | Kernel memcg OOM on `ready` and resident `paused` VMs, followed by full `node-agent` restart | Both reclaimed automatically; post-restart `/logs` preserved `state=removed, oomKilled=true, reason="oom_killed", signal=9, tailLen=25` | **PASS** |
| **Q3: Bounded `serial.log` compaction** | `1.70 MiB` guest `/dev/ttyS0` burst on XFS | In-place `FALLOC_FL_COLLAPSE_RANGE` compacted to `696 KiB` (`917 KiB` blocks, `< 1 MiB`) preserving tail diagnostics | **PASS** |
| **Q4: Helper `dnsSem=64` flood isolation** | 160 blackhole DNS queries saturating `dnsSem=64` alongside creates & `policy-apply` | `6/6` concurrent creates (`P50 297.9 ms`), `3/3` live `cellglen host policy-apply` + `SIGHUP`, `/readyz 200`, `0` false integrity fences | **PASS** |
| **Q5: Long-lived HTTP TCP upgrade tunnels** | Remote (controller → node) and local embedded tunnels held `> 10 s` | `12.64 s` bidirectional echo (`13/13` blocks, `212,992 B`) 100% SHA-256 intact past the 10 s setup deadline | **PASS** |
| **Q6: S3 volume pre-`HEAD` removal** | 1 GiB S3 object volume (`256 MiB` publish + `16 MiB` incremental edit) | Chunk `HEAD` requests cut `1,028 → 0` and `67 → 0` (`-50%` S3 chunk RPCs); create `-18.4%`, publish `-13.3%` / `-11.9%`, `93.54%` dedup skip | **PASS** |
| **Q7: Air-gapped FUSE dual-VM consistency** | Resident workers on `base-vsock` (`ip` only `lo`), 64 KiB overwrite/read | Host-orchestrated `100/100` (`P50 23.61 ms`); pure in-guest ping-pong `200/200` (`RTT P50 15.70 ms`, `0` stale reads) | **PASS** |

### Ten-track bare-metal KVM benchmark suite (`T1`–`T10`, `10/10` PASS)

| Track | Workload | Key `v0.9.2` bare-metal KVM results | Verdict |
| --- | --- | --- | --- |
| **T1: `CGUFFD2` remote Range UFFD vs. archive unpack** | `2 vCPU / 4 GiB` (`1.5 GiB` dirty RAM, `16 MiB` hot + cold probes, 3 cold-cache rounds) | Ready P50 **`1,702.1 ms`** vs. `10,233.0 ms` (**`6.01×`**); TTFT P50 **`2,598.1 ms`** vs. `10,863.0 ms` (**`4.18×`**); S3@TTFT **`88.20 MiB`** vs. `495.54 MiB` (**`-82.2%`**, `archives=0.00 MiB`, `uffd-meta=0.02 MiB`, `160` Range GETs); `3/3` hot + cold SHA-256 PASS | **PASS** |
| **T2: Shared `ro0` vs. private rootfs copies** | `32` concurrent VMs × `512 MiB` incompressible corpus (`uffd`, XFS `reflink=1`, `drop_caches`) | Host `Cached` delta **`+583.81 MiB`** vs. `+17,024.19 MiB` (**`29.2×`** lower); `df` delta **`+7.37 MiB`** vs. `+550.76 MiB` (**`74.7×`** lower); wall **`25.64 s`** vs. `85.02 s` (**`3.32×`** faster); `32/32` SHA-256, RO write rejected | **PASS** |
| **T3: Air-gapped `AF_VSOCK` FUSE** | `base-vsock` (`interfaces=["lo"]`): 256 MiB seq, `1,000 × 4 KiB`, dual-VM consistency | Seq W **`141.10 MiB/s`** / R **`106.06 MiB/s`**; `4 KiB` P50 create `1.51 ms` / read `2.33 ms` / del `0.94 ms`; dual-VM `100/100` (`P50 21.52 ms`) & pure in-guest `200/200` (`RTT P50 15.54 ms`) | **PASS** |
| **T4: S3 256 KiB chunked volume** | 1 GiB volume: empty init → 256 MiB write → cross-VM stage → +16 MiB edit → fencing | Empty `9` meta chunks (`5.4 KiB`); Pub #1 `128.39 MiB` (`4.93 s`); Stage `4.21 s` (`128.33 MiB`); Pub #2 **`8.03 MiB`** (`67` chunks, **`93.54%`** dedup skip); live `force-detach` `409`, post-fence `FenceToken 3 → 4` | **PASS** |
| **T5: Guest `envd` execution & security** | 4× CPU short exec (`200×`), grandchild pipes, 256 KiB PTY replay (`10×`), 6 tar/symlink bombs | `200/200` tail intact (`0` empty, P50 `27.60 ms`); PTY replay `10/10` (`262,144 B`, P50 `5.13 ms`) vs. ConnectRPC contrast; `6/6` attacks blocked (`400`/`413`, 70 MiB gzip bomb cut in `7.7 ms`) | **PASS** |
| **T6: `SIGKILL node-agent` crash boundary** | `8` VMs/group (`file` vs. `uffd`) | `file`: `readyz 431.4 ms`, **`8/8`** original PIDs & guest state survived; `uffd`: `readyz 1,174.8 ms`, full quarantine reclaim **`1,791.1 ms`** (`8/8 reason=signaled`), `0` FC/slot/cgroup leaks, fresh create `162.2 ms` | **PASS** |
| **T7: Stateless 2-node cluster scheduling & AIMD** | Heterogeneous `16c/24G/400` + `32c/48G/800`: Sync `201` vs. Async `202` (`c=64..1000`), P2C, 80 ms PG AIMD | All 10 burst levels **`100.0%`** (`3,920/3,920`, `0` errors); `Async c=1000` accept P99 **`529.3 ms`** (**`70.8×`** faster than Sync `37.46 s`), ready P99 **`10.82 s`** (**`3.46×`**), exact `400:600` spillover; 80 ms PG unkeyed `128/128` (`0` shed), AIMD ON protected admitted P50 `-17.1%` / P99 `-11.2%` | **PASS** |
| **T8: Zero-PG gateway, dual streams & self-fencing** | 2 HA Controllers + 1 Zero-PG GW + 3 Nodes: Stream 2 rollback, `409` self-fence (8 VMs), 3-state partition & failover, Stream 1 expiry | GW `/exec 59.31 ms`; Stream 2 rollback `4.92 ms` (LKG prop `222 ms`); `409` 8-VM local teardown **`261.8 ms`**, GW drop **`265.7 ms`** (`401`, `fc=0`); State A / 55% breaker / State C `0` relocations; State B `2/2` in `2.77 s` (`ctrl-1 succeeded=2, ctrl-2 skipped=2`); Stream 1 expiry `+43.26 ms` (`503`) | **PASS** |
| **T9: OCI template supply chain** | 4 paths (`11.52 MiB` gz layer / `32 MiB` v3 bundle), 8× dedup, live KVM LRU, 4,096 scale | First import E2E `6,344.5 ms` → same-content reuse **`10.11 ms`** (**`627×`**, `0` S3 PUT); cold node fetch `2,719.6 ms` → local hit P50 **`100.97 ms`** (**`26.9×`**, `0` S3 GET); `8 → 1` dedup (`5.49 s`); pinned `v1` protected & idle `v2` evicted for `v3`; 4,096 scale unit tests PASS | **PASS** |
| **T10: 1,000-VM 6-stage observability** | `1,000` live KVM VMs across `66` templates (booted `62.64 s`): OFF → cgroup → Prom 64-tpl → Outbox → OTLP `0/10/100%` → downstream HTTP 503 outage | Seamless 1,000-VM reattach `13.84 s`; full stack `< 0.75%` of 32-core host CPU; Prom scrape P50 **`6.73 ms`** (`195.8 KiB`, `64` named + `1` overflow bucket); OTLP 100% `930` spans (`0` dropped); during 503 outage `/exec` P99 **`26.94 ms`** (`120/120` zero degradation), drained `80/80` in `9.20 s` (`0` loss) | **PASS** |

<a id="v091-live-kvm"></a>

## v0.9.1 adversarial limit-break and core-service crash-recovery qualification

Live KVM qualification ran on `Node-Compute` (16 vCPU / 31.0 GiB RAM / `SwapTotal: 0 kB`, Cascade Lake-SP, Rocky Linux 9, `systemd 252`, cgroup v2 unified hierarchy) and `Node-HighMem` (32 vCPU / 62.5 GiB RAM, Skylake-SP) with Firecracker `v1.17.0`, guest kernel `vmlinux-6.18.56`, native `vmm-jailer`, and resident `vmm-helper daemon`.

### Adversarial limit-break qualification (`P1`–`P6`, `6/6` PASS)

| Probe | Adversarial workload | `v0.9.0` baseline | `v0.9.1` hardened | Verdict |
| --- | --- | --- | --- | --- |
| **P1: `1:4` RAM oversubscription OOM storm** | `16× spec-4c8g` surging `76.2 GiB` and `240× 512M` surging `74.8 GiB` (`2.41×` RAM) on 31 GiB `Swap=0` host | Peak RAM `99.76%`; `15` global OOM kills (`6` host daemons + `node-agent` `SIGKILL`ed at `adj=0`); `0/20` siblings alive; `MemoryPressure` never fired | `node-agent=-900`, `vmm-helper=-900`, `245/245 firecracker=+500`; peak RAM `86.18%`/`87.79%` (`3.88–4.40 GiB` free); **`0` host daemons killed**; **`81/81` memcg OOM kills auto-reclaimed** with `reason=oom_killed` preserved in `/logs` (`0` `ledger_unavailable`); **`20/20` (`100%`) innocent siblings** & **`726/726` (`100%`) canaries** alive (P50 `7.5 ms`); `MemoryPressure` auto-fired & auto-cleared; `245/245` deletes `204` (`2.52 s`); `4/4` post-OOM creates `201` | **PASS** |
| **P2: Host disk `100%` full (`ENOSPC`)** | Isolated `3 GiB` XFS loopback (`4× spec-4c8g` writing to `0.1 MiB` free) | `99.98%` full, `4/4` deletes `204`, recovered `13.88%` | `100.0%` full (`0.1 MiB` free), `DiskPressure` auto-fired (`accepting=false`, creates `503`), `2/2` canaries alive (`37–47 ms`), `4/4` deletes `204` (`212–942 ms`, zero SQLite deadlock), reclaimed to `13.9%` & auto-recovered (`accepting=true`, `2/2` creates `201`) | **PASS** |
| **P3: Sustained `100%` CPU saturation** | `16× spec-4c8g` (`64` vCPU = `4×` on 16 cores) spinning 100%; controlled A/B `N=10` vs. `N=10` (`startupWeight=1000 → 100`) | Create P50 `8,194 ms`, `1/3` failure | Post-admission boot under `load1=50.88` took **`102 ms`** (`vmm_restore=40 ms`, `envd_init=56 ms`); controlled A/B proved `startupWeight=1000` cut P50 **`-42.5%`** (`246.2 → 141.5 ms`) and P95/Max **`3.65×`** (`846.7 → 232.1 ms`) with `100%` settled back to `cpu.weight=100`, `100%` canaries, `0` heartbeat drops | **PASS** |
| **P4: Disk sync I/O storm (`8× fdatasync`)** | `8×` VMs continuous `4K fdatasync` storm; `driveRateLimit` `{50 MiB/s, 1000 ops/s}` | Uncapped (`~1,893` `fdatasync/s`/VM); canary `1.24×` slower | `1500× 4K fdatasync` throttled **`12.9×`** to `146.6/s`; under `8×` storm canary slowdown **`0.77×`**, create slowdown **`1.07×`** (`96.2 → 102.9 ms`), host IO PSI `0.0` | **PASS** |
| **P5: Network bandwidth & `nf_conntrack` flood** | `4× base-v050`: 12 s TCP flood (`1 Gbps`/VM) + 12 s 16-way short-conn flood (`100/s burst 200`, `max 1024`) | `12.56 Gbps` total (`2.60–3.74 Gbps`/VM); sibling RTT P50 `4.68×`; `conntrack_delta = +42,621`, sibling P99 `12.59 ms` | **`1000.0–1005.8 Mbps`/VM** (`4.01 Gbps` total, within `0.2%`); sibling RTT P50 **`1.29×`** (`1.25 → 1.61 ms`); **`conntrack_delta = +5,412`** (**`7.88×` reduction**), sibling P99 **`2.91 ms`** (**`4.33×` faster**) | **PASS** |
| **P6: `64 MiB stdout` + SharedFS 8-way stress** | `64 MiB stdout` via `/exec` + 8 concurrent writers vs. `1 MiB / 64` inodes | `4,194,304 B`, `0 MiB` RSS delta; `1,048,576 B` / `64` inodes | Exact **`4,194,304 B`** (`4.00 MiB`) cap with **`0.0 MiB` `node-agent` RSS delta**; SharedFS exact **`1,048,576 B`** / **`64` inodes** (`0` leak) | **PASS** |

- **Empirical `Swap=0` `memory.high` A/B finding:** On `Swap=0` KVM hosts, crossing a finite workload `memory.high` (`21.6 GiB`) triggered `300,685` kernel anonymous-page reclaim stalls that froze `20/20` innocent siblings (`0/20` alive) without reclaiming RAM. Defaulting `memory.high=max` alongside finite `memory.max` + `memory.oom.group=0` on `Swap=0` hosts eliminated reclaim stalls (`high=0`), preserved `20/20` siblings and `726/726` canaries (`100%`), and cleanly terminated only offending VMs (`81/81`).

### Core-service automatic crash-recovery drill (`F1`–`F5`, `5/5` PASS on real `systemd 252`)

| Drill | Injected failure | Verified `v0.9.1` recovery result | Verdict |
| --- | --- | --- | --- |
| **F1: `vmm-helper` `SIGKILL` & restart decoupling** | `kill -9` on `cellglen-vmm-helper.service` + concurrent create at `t+250 ms` + `systemctl restart` + `socket-check --ping` under exclusive `LOCK_EX` | `/run/cellglen` inode unchanged (`RuntimeDirectoryPreserve=yes`); `node-agent` **`0` restarts** (`Wants=`); `2/2` running VMs uninterrupted; mid-crash create bridged via 4 s pre-dial backoff (**`HTTP 201`**, `2,415.4 ms`); root `socket-check --ping` under exclusive `LOCK_EX` completed in **`6.29 ms`** | **PASS** |
| **F2: `node-agent` `7×` consecutive `SIGKILL` storm** | `7×` consecutive `kill -9` in `39.7 s` (exceeding legacy `StartLimitBurst=3`) with `2` file-backed VMs active | **`7/7` automatic restarts** (`5.58–5.78 s` each, `0` `start-limit-hit`, `0` `ledger_unavailable`); `2/2` file-backed VMs survived with `/exec` & `DELETE 204` OK; post-storm create `201` (`94.0 ms`) | **PASS** |
| **F3a / F3b: Broken helper boot & `egressAdmissionFence`** | Broken `vmm-helper` during `node-agent` startup, then restored; non-monotonic egress narrowing with live VM, then drained with `0` incoming creates | F3a: failed closed (`NRestarts=2`, `0` `start-limit-hit`) and auto-recovered in **`4.02 s`** once helper returned. F3b: `/readyz 503` while keeping live VM running, then auto-healed in **`0.32 s`** with **`0` incoming creates** once drained | **PASS** |
| **F4: `Swap=0` `memory.high` reset & `boot-verify` gate** | Pre-seeded stale finite `memory.high` (`21.6 GiB`) + `host setup --replace --install-systemd`, followed by tampered `memory.max=max` | Automatically reset `memory.high` to **`max`** alongside finite `memory.max` (`28.09 GiB`) and `memory.oom.group=0`; `boot-verify` rejected tampered `memory.max=max` (`rc=1`) and passed after `boot-prepare` (`rc=0`) | **PASS** |
| **F5: PostgreSQL TCP SYN blackhole at controller start** | `iptables OUTPUT DROP` blackholing PostgreSQL port during `cellglen-controller.service` startup (no explicit `connect_timeout` in DSN), then lifted | Failed fast in **`10.28 s`** (default `connect_timeout=10`), retried cleanly (`NRestarts=2`, `0` `start-limit-hit`), and auto-recovered in **`3.55 s`** once lifted (`GET /v2/sandboxes -> 200`) | **PASS** |

<a id="v071-live-kvm"></a>

## v0.7.1 controlled ablation, 24-hour chaos soak, and 1,000-VM RAM cliff

Live KVM runs used Firecracker `v1.17.0`, guest kernel `vmlinux-6.18.56`, native `vmm-jailer`, resident `vmm-helper daemon`, XFS reflink, and `uffd` + `TemplateHotSet` on `Node-HighMem` (32 vCPU / 62.5 GiB, Skylake-SP) and `Node-Compute` (16 vCPU / 31.0 GiB, Cascade Lake-SP).

### Single-node five-way controlled ablation (`Node-HighMem`, 32 vCPU)

Each run issued 128 create requests (`0` errors across all runs). The ablation isolated `file` vs. `uffd`, `CELLGLEN_VMM_HELPER_WARM_POOL` sizing (`64` vs. `128`), and pre-allocated workspace volume slots (`0` vs. `4`).

| Configuration | Template | `c` | Admitted | Creates/s | P50 (ms) | P95 (ms) | P99 (ms) | Host CPU (core-ms/VM) | `delta_netns` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `file-clean` | `base-vsock` | 64 | 128/128 | 31.28 | 1,852.6 | 2,210.1 | 2,250.9 | 619.3 | 0 |
| `file-clean` | `base-v050` | 64 | 128/128 | 20.38 | 2,624.4 | 3,342.0 | 3,529.6 | 1,006.6 | 70 |
| `file-clean` | `base-v050` | 128 | 128/128 | 20.27 | 3,482.9 | 6,260.3 | 6,309.5 | 964.5 | 69 |
| `uffd-clean` (`wp=64`) | `base-vsock` | 128 | 128/128 | 56.25 | 1,398.3 | 2,222.4 | 2,254.1 | 295.6 | 0 |
| `uffd-clean` (`wp=64`) | `base-v050` | 128 | 128/128 | 32.75 | 1,722.2 | 3,309.7 | 3,348.8 | 438.7 | 104 |
| `uffd-full` (`0` vol slots) | `base-v050` | 128 | 128/128 | 38.47 | 1,577.6 | 3,260.3 | 3,312.1 | 389.9 | 64 |
| `uffd-full` (`4` vol slots) | `base-v050` | 128 | 128/128 | **38.92** | 1,542.9 | 3,162.3 | 3,230.1 | 385.2 | 64 |
| **`uffd-wp128`** | **`base-vsock`** | **64** | **128/128** | **63.65** | **871.6** | **1,089.2** | **1,102.9** | **241.3** | **0** |
| **`uffd-wp128`** | **`base-vsock`** | **128** | **128/128** | **65.78** | **1,056.2** | **1,909.3** | **1,942.5** | **236.2** | **0** |
| **`uffd-wp128`** | **`base-v050`** | **64** | **128/128** | **42.57** | **1,261.1** | **1,631.8** | **1,653.8** | **353.4** | **11** |
| **`uffd-wp128`** | **`base-v050`** | **128** | **128/128** | **40.34** | **1,706.3** | **3,122.6** | **3,159.7** | **379.9** | **19** |

- **Zero volume-slot overhead:** 4 pre-allocated workspace volume slots (`38.92/s`) matched 0 slots (`38.47/s`).
- **Warm-pool sizing:** Sizing `CELLGLEN_VMM_HELPER_WARM_POOL` to `128` for `c=128` cut hot-path `delta_netns` from `104` to `19`, lifting `netns c=128` from `32.75` to **`40.34/s` (`+23.2%`)** and setting a new single-node `base-vsock` high of **`65.78 creates/s`**.
- **Template build & sparse capture gains:** 9 mixed-spec templates across both nodes dropped from `623 s` to **`274 s` (`2.27×` faster)**; `spec-8c16g` on-disk size shrank from `17 GiB` to **`393 MiB` (`44.3×` smaller)**; `Node-HighMem` 5-template cold start dropped from `~245 s` to **`130 s` (`1.88×` faster)**.
- **Single-node operations & kernel `scaleByVcpu`:** `5/5` operational checks passed (live non-draining `policy-apply`, `SIGHUP` `sharedFS` reload, `40/40` PTY short commands with replay, async `202` idempotency + `409` mismatch + wait-on-exec); kernel cgroup v2 `cpu.max` verified `100000/100000`, `400000/100000`, and `800000/100000` on simultaneous `1c`/`4c`/`8c` VMs.

### Two-node 24-hour extreme chaos, mixed-spec & oversubscription soak (48 vCPU)

Dynamic-registry two-node cluster (`Node-HighMem` + `Node-Compute`, PostgreSQL 16, MinIO S3, standalone `data-gateway`) running continuously for **`24h 01m 58s`**:

- **Scale & mix:** **~49,000+ real KVM microVMs** created and destroyed (`15,926` rolling mixed-spec across `1c/512M`, `2c/4G`, `4c/8G`, `8c/16G`; `93` sawtooth burst waves with `27,679` admitted, `13,009` graceful `503` with `Retry-After`, and **`0` unexpected burst errors**; `912/912` async wait-on-exec OK).
- **Oversubscription & chaos:** **`46/46`** dual-node RAM+CPU oversubscription storms passed (`644/644` stress checks `corrupt=0`, `736/736` mid-storm creates `201`); **`41/41` (`100%`)** destructive chaos & operational drills passed (`live_policy_apply` ×7, `SIGHUP sharedFS` ×7, `active_drain_uncordon` ×7, `SIGKILL node-1` ×7, `SIGHUP controller` ×7, `PG 2s pause writeGuard` ×6); **`3,781/3,782` (`99.974%`)** continuous `W1`/`W2`/`W3`/Checkpoint/PTY feature cycles passed.
- **Persistent canary SLA:** Baseline **`161,497/161,633` (`99.916%`)**, P50 **`6.82 ms`**, P95 **`7.98 ms`**, P99 **`9.17 ms`**; storm **`6,660/6,660` (`100.0%`)**, P50 **`6.94 ms`**, P99 **`39.63 ms`**.
- **Zero leaks & zero errors:** `controller` `123.6 → 114.5 MiB` (`21 fd`), `data-gateway` `31.1 → 32.6 MiB` (`11 fd`), `Node-HighMem` `684.7 → 714.6 MiB` (`293 → 280 fd`, `vmm-helper` `32.9 → 34.8 MiB`), `Node-Compute` `299.5 → 285.5 MiB` (`200 → 190 fd`, `vmm-helper` `29.1 → 30.0 MiB`); `dmesg_oom = 0`, `event_sink_dropped = 0`, **`0` `ERROR` lines across all 7 daemon logs**, SQLite `PRAGMA integrity_check = ok`, `integrity_fences = 0`, and `0` orphan processes/netns/veths.

#### H0 vs. H24 calibration (two-node cluster, 48 vCPU)

| Workload | H0 Admitted | H0 Rate | H0 P50 / P99 (ms) | H24 Admitted | H24 Rate | H24 P50 / P99 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `sync_vsock_c128` | `128/128` | `89.71/s` | `650 / 1,275` | `128/128` | **`89.74/s`** | `660 / 1,283` |
| `sync_vsock_c256` | `256/256` | `78.04/s` | `1,228 / 2,996` | `256/256` | **`78.04/s`** | `1,256 / 2,994` |
| `async_vsock_c1000` (e2e ready) | `503/503` | `66.18/s` | `116 / 367` (sub) | `506/506` | **`66.43/s`** | `109 / 384` (sub) |
| `sync_netns_c128` | `128/128` | `59.55/s` | `966 / 1,993` | `128/128` | **`59.65/s`** | `918 / 2,013` |
| `sync_netns_c256` | `256/256` | `57.45/s` | `1,697 / 4,159` | `256/256` | `47.70/s` | `2,053 / 5,053` |
| `async_netns_c1000` (e2e ready) | `483/483` | `46.31/s` | `92 / 378` (sub) | `458/458` | **`50.04/s`** | `72 / 474` (sub) |

### Two-node 1,000-VM mixed-spec RAM cliff (`84.6%` / `86.9%`) & 450-VM simultaneous TTL storm

| Stage | Setup | Measured result |
| --- | --- | --- |
| **1,000-VM mixed-spec pack** | `700` on `Node-HighMem` + `300` on `Node-Compute` (`916× 1c/512M`, `60× 2c/4G`, `20× 4c/8G`, `4× 8c/16G` = `1,148` vCPU / `930 GiB` nominal = **`23.9×` vCPU / `9.9×` RAM oversubscription**) | `1,000/1,000` live (`46.3%` / `46.2%` baseline physical RAM); canaries `90/90` (`100%`, P50 `8.59 ms` / P99 `26.51 ms`). |
| **Sudden dirty-RAM cliff** | `44` mixed-size attackers (`1c`–`8c`: `+30 GiB` HighMem, `+15 GiB` Compute) + `32` mid-cliff create probes | Peak physical RAM **`84.58%`** (`54.17 GiB`) on `Node-HighMem` and **`86.87%`** (`27.65 GiB`) on `Node-Compute`. **`44/44` `corrupt=0`**; mid-cliff probes: `23` HTTP `201` + **`9` graceful HTTP `503`** (`measured-headroom`), `0` other errors; canaries **`402/402` (`100%`, P50 `8.63 ms`, P99 `43.19 ms`)**; **`dmesg_oom = 0`**. |
| **Live `TieredDemoter` & wake** | `120` paused Tier-1 VMs (`80` HighMem + `40` Compute) past `minIdleBeforeDemote=20s` (`tier1HighRAMPercent=75%`) | **`120/120` demoted** `paused → hibernated` as RAM crossed `75%` (`checkpoint_captures: 80 + 40 = 120`). **`16/16` sampled wakes passed** with intact marker files (P50 `851.9 ms`, P99 `961.4 ms`). |
| **450-VM simultaneous TTL storm** | `450` `base-vsock` VMs (`315` HighMem + `135` Compute, booted within `15.85 s`, `TTL=210 s`) expiring naturally via `expiryWheel` | **`450/450` (`100%`) reaped cleanly** in ~`15.5 s` (`fc_tot 896 → 446`); `20/20` sampled IDs returned `404`; `0` `ledger_unavailable`; `4/4` post-storm creates `201`; canaries **`715/715` (`100%`, P50 `6.91 ms`, P99 `8.64 ms`)**. |

<a id="v070-live-kvm"></a>

## v0.7.0 live KVM verification and single-node burst

**22/22 feature checks passed** on `Node-HighMem` (32 vCPU / 62.5 GiB) with Firecracker `v1.17.0`, guest kernel `vmlinux-6.18.56`, native `vmm-jailer`, and resident `vmm-helper daemon`.

| Track | Live result |
| --- | --- |
| W1 — Workspace volumes | Read-write attach **315.6 ms**, detach **337.4 ms**, Firecracker PID unchanged. Read-only writes failed with `Read-only file system`; cross-sandbox re-attach preserved data. A sparse-slot read-only volume survived hibernate (`204`) and resume (`200`). |
| W2 — Shared directories | Air-gapped `base-vsock` (`NO_NIC`, no `eth0`) and networked `base-v050` shared read-only `datasets` and read-write `collab` over vsock. Symlink escape attempts failed; `tar`/`cp`/`mv`/`rm` worked; the 1 MiB byte quota returned `ENOSPC`. Reconnect survived step capture, and a CID-3 guest woke into a different slot with shared access intact. |
| W3 — Gateway access | Static `[8080]` refused `8123` (`503`) and rejected `49983` (`400`). Live `any_app` policy reconciliation changed authenticated routing on the running sandbox from `403` to `200`; unauthenticated access stayed `401` and ranges including `49983` returned `400`. A signed, single-label SNI route passed `PING` / `+PONG_V070` without a local forwarder, rejected tampered SNI, and closed the open tunnel **51.4 ms** after sandbox delete. |

### Single-node create burst (`c=64`)

This is a burst sanity check, not a controlled release-to-release comparison. A dash means the metric was not reported.

| Template | Successful creates | Errors | Creates/s | P50 (ms) | P99 (ms) | `delta_netns` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `base-vsock` | 64/64 | 0 | **52.63** | 889.9 | 1,213.3 | 0 |
| `base-v050` (`netns`) | 64/64 | 0 | **39.83** | 1,164.4 | 1,603.5 | — |

<a id="v061-live-kvm"></a>

## v0.6.1 live KVM verification, UFFD hot-set, rewind, and async 202 bursts

Live KVM runs used Firecracker `v1.17.0` on the following hosts:

| Execution host | vCPUs / RAM | CPU family |
| --- | ---: | --- |
| `Node-HighMem` | 32 vCPU / 62.5 GiB | Skylake-SP |
| `Node-Compute` | 16 vCPU / 31.0 GiB | Cascade Lake-SP |

### Single-node feature verification: 13/13 PASS

| Feature | Verified result |
| --- | --- |
| L2-Diet jail mounts | Consolidated `/dev` and no `/kernel` mount on restore for `base-v050` and `base-vsock`; `0` netns delta. |
| UFFD `TemplateHotSet` | Live startup learning and sealing; first create `121.7 ms`, warm P50 `115.9 ms` / P95 `125.8 ms`. |
| Same-slot `rewind` | Exact `cgvm-*` netns inode retained (`same_netns=True`); **P50 `196.9 ms` / P95 `214.2 ms`** over five rounds, `100%` rollback and rogue-file purge. |
| Fork restore bootstrap | Single authenticated `POST /bootstrap/restore-v1`; `old_token=401`, `new_token=200`. |
| Async create and exec | `Prefer: respond-async` returned `202` in `7.78 ms`; immediate wait-on-exec converged in `126.78 ms`. `Idempotency-Key` replay succeeded; a mismatch returned `409`. |
| Async batch and cancellation | `8/8` batch items returned `202` in `15.29 ms`; `8/8` converged. `DELETE` during `starting` returned `204`, then `GET` returned `404`. |

### Single-node A/B: `v0.6.0` vs. `v0.6.1`

Both versions ran on `Node-HighMem` (32 vCPU). `c` is create-request concurrency, values are `v0.6.0` → `v0.6.1`, and a dash indicates no reported figure.

| Template | c | Creates/s | P50 (ms) | P95 (ms) | Host CPU (core-ms/VM) | `sandboxd` CPU (ms/VM) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `base-vsock` | `1` | `8.65 → 8.77` | — | `127.2 → 124.5` | `165.0 → 148.0` (`-10.3%`) | `47.0 → 43.0` |
| `base-vsock` | `32` | `58.38 → 59.36` | `504.1 → 438.6` (`-13.0%`) | — | `254.4 → 240.8` (`-5.3%`) | — |
| `base-vsock` | `64` | `60.40 → 62.14` (`+2.9%`) | — | `1,052.7 → 991.9` (`-5.8%`) | — | — |
| `base-vsock` | `128` | `60.62 → 62.27` (`+2.7%`) | `1,095.5 → 1,032.1` (`-5.8%`) | `2,059.4 → 1,988.0` (`-3.5%`) | — | `58.4 → 56.1` |
| `base-v050` (`netns`) | `1` | `6.30 → 6.48` (`+2.9%`) | — | `169.4 → 164.6` | `234.0 → 218.0` (`-6.8%`) | `62.0 → 52.0` (`-16.1%`) |
| `base-v050` (`netns`) | `32` | `27.41 → 37.13` (`+35.5%`) | `837.0 → 688.7` | `1,531.3 → 1,000.5` (`-34.7%`) | — | — |
| `base-v050` (`netns`) | `64` | `42.24 → 42.01` | `982.4 → 999.5` | `1,492.3 → 1,503.2` | — | — |
| `base-v050` (`netns`) | `128` | `43.89 → 39.73` | `1,537.1 → 1,791.9` | `2,840.6 → 3,057.8` | — | — |

`base-v050` throughput and latency improved at `c=32` but regressed at `c=64` and `c=128`.

### Two-node dynamic-registry cluster

The execution pool combined `Node-HighMem` (`maxInstances: 700`) and `Node-Compute` (`maxInstances: 350`) for 48 vCPU total. The controller used `nodes: []`, `capacity-v1`, `placementP2C: true`, and `writeGuard.mode: aimd`. Both matrices recorded `0` transport/timeout errors, `0` orphan VMs, and `Retry-After: 1` on `100%` of capacity `503`s.

#### Synchronous `201` creates

Throughput and percentiles count admitted creates. Throughput deltas, where shown, are relative to `v0.6.0`.

| Template | c | Admitted (shed) | Wall | Creates/s | P50 / P95 / P99 (max), ms | Placement (`Node-HighMem` / `Node-Compute`) | Cleanup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `base-vsock` | `64` | `64/64` (`0.0%`) | `0.69 s` | **`93.08`** (`+14.3%`) | `407 / 617 / 631 (631)` | `42 / 22` | `0.17 s` |
| `base-vsock` | `128` | `128/128` (`0.0%`) | `1.39 s` | **`92.35`** | `655 / 1,167 / 1,211 (1,251)` | `85 / 43` | `0.34 s` |
| `base-vsock` | `256` | `256/256` (`0.0%`) | `3.17 s` | **`80.72`** (`+3.8%`) | `1,243 / 2,795 / 2,907 (2,913)` | `192 / 64` | `0.67 s` |
| `base-vsock` | `1000` | **`522/1000`** (`478` fast-shed, `47.8%`) | `7.52 s` | **`69.46`** (`+12.1%`) | `2,551 / 6,322 / 6,736 (6,782)` | `335 / 187` | `1.19 s` |
| `base-v050` (`netns`) | `64` | `64/64` (`0.0%`) | `1.02 s` | **`62.61`** (`+15.5%`) | `578 / 955 / 966 (966)` | `42 / 22` | `0.23 s` |
| `base-v050` (`netns`) | `128` | `128/128` (`0.0%`) | `2.21 s` | **`57.90`** (`+5.8%`) | `1,017 / 2,021 / 2,079 (2,087)` | `85 / 43` | `0.49 s` |
| `base-v050` (`netns`) | `256` | `256/256` (`0.0%`) | `4.40 s` | **`58.17`** (`+17.7%`) | `1,814 / 3,946 / 4,107 (4,130)` | `170 / 86` | `0.87 s` |
| `base-v050` (`netns`) | `1000` | **`476/1000`** (`524` fast-shed, `52.4%`) | `8.25 s` | **`57.68`** (`+3.5%`) | `3,221 / 6,928 / 7,657 (7,682)` | `278 / 198` | `2.07 s` |

#### Asynchronous `202` creates with wait-on-exec

Requests used `Prefer: respond-async`. Submit latency measures admission only; end-to-end latency and creates/s measure readiness through the first exec.

| Template | c | Accepted (shed) | Submit P50 / P99 (wall) | Ready (failed) | Ready wall | Creates/s | End-to-end P50 / P99 | Placement (`Node-HighMem` / `Node-Compute`) | Cleanup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `base-vsock` | `256` | `256/256` (`0.0%`) | `63 ms` / **`130 ms`** (`0.34 s`) | `256/256` (`0`) | `2.84 s` | **`90.05`** | `1,581 ms` / `2,796 ms` | `134 / 122` | `0.53 s` |
| `base-vsock` | `1000` | **`990/1000`** (`1.0%`) | `104 ms` / **`299 ms`** (`1.36 s`) | `990/990` (`0`) | `15.98 s` | **`61.95`** | `6,709 ms` / `15,788 ms` | `640 / 350` | `2.69 s` |
| `base-v050` (`netns`) | `256` | `256/256` (`0.0%`) | `63 ms` / **`142 ms`** (`0.36 s`) | `256/256` (`0`) | `3.81 s` | **`67.14`** | `1,923 ms` / `3,758 ms` | `138 / 118` | `0.75 s` |
| `base-v050` (`netns`) | `1000` | **`992/1000`** (`0.8%`) | `110 ms` / **`235 ms`** (`1.24 s`) | `992/992` (`0`) | `22.77 s` | **`43.57`** | `9,268 ms` / `22,449 ms` | `642 / 350` | `5.34 s` |

<a id="v060-live-kvm"></a>

## v0.6.0 live KVM verification and burst performance

| Execution host | vCPUs / RAM | CPU family |
| --- | ---: | --- |
| `Node-HighMem` | 32 vCPU / 62.5 GiB | Skylake-SP |
| `Node-Compute` | 16 vCPU / 31.0 GiB | Cascade Lake-SP |

### Single node: `v0.5.0` vs. `v0.6.0`

The same `Node-HighMem` host ran both versions in comparable queue mode, with XFS reflink, UFFD, and default HTTP/1.1 keep-alive. `c` is concurrent create requests; throughput counts admitted creates.

**Feature verification: 21/21 PASS.** Checks covered `/livez`, `/readyz?verbose`, `/v2/cluster/events`, dynamic `httpPorts` and `traceparent`, reconnectable PTY with 256 KiB replay, archive bomb rejection and atomicity on interrupted tar uploads, `ScopedPortToken` and browser WebSocket origin enforcement (`403` for blocked origins, `101` for allowed upgrades), SIGHUP API-key hot reload, and the redacted `cellglen debug bundle`.

**AIMD write guard enabled (`c=128`):**

| Template | `v0.5.0` admitted / shed | `v0.6.0` admitted / shed | Creates/s (`v0.5.0` → `v0.6.0`) | CPU/VM (`v0.5.0` → `v0.6.0`) |
| --- | ---: | ---: | ---: | ---: |
| `base-vsock` | `17/111` (`86.7%` shed) | **`128/0` (`0.0%` shed)** | `48.47` → **`57.99` (`+19.6%`)** | — |
| `base-v050` (`netns`) | `35/93` (`72.7%` shed) | **`128/0` (`0.0%` shed)** | `31.72` → **`42.57` (`+34.2%`)** | `508.9` → **`337.4 core-ms/VM` (`-33.7%`)** |

**Pure burst throughput (write guard off):** Values are `v0.5.0` → `v0.6.0`; a dash indicates no figure reported.

| Template | Concurrency | Creates/s | P50 | P95 | CPU/VM |
| --- | ---: | ---: | ---: | ---: | ---: |
| `base-v050` (`netns`) | `1` | `5.36` → `6.30` (`+17.5%`) | — | `380` → `169.4 ms` | `-44.5%` |
| `base-v050` (`netns`) | `64` | `36.28` → `42.24` (`+16.4%`) | — | — | `-27.2%` |
| `base-v050` (`netns`) | `128` | `33.83` → **`43.89` (`+29.7%`)** | `1,898` → `1,537 ms` | `3,709` → `2,841 ms` | `504.4` → `335.4 core-ms/VM` (`-33.5%`) |
| `base-vsock` | `64` | `56.80` → `60.40` (`+6.3%`) | — | — | — |
| `base-vsock` | `128` | `56.07` → **`60.62` (`+8.1%`)** | `1,241` → `1,095 ms` | `2,225` → `2,059 ms` | `291.5` → `249.8 core-ms/VM` (`-14.3%`) |

### Two-node dynamic-registry cluster

The execution pool combined `Node-HighMem` (32 vCPU, `maxInstances: 512`) and `Node-Compute` (16 vCPU, `maxInstances: 256`) — 48 vCPU total — with `nodes: []`, `capacity-v1`, `placementP2C: true`, `writeGuard.mode: aimd`, and the default CoDel-style eight-wave startup buffer (`2 s` target / `6 s` maximum sojourn).

**Cluster operations smoke test: 8/8 PASS.** Checks covered `/readyz?verbose` and `/readyz?exclude=pg`, hardware fingerprints on both nodes (32 and 16 vCPUs), and active `POST /v2/nodes/{id}/drain` on `Node-HighMem`, which evicted all `4/4` live Firecracker VMs resident on that node with `remaining: 0`. The `ClusterEventLog` recorded the audit trail, new creates spilled over to `Node-Compute` during drain, and `POST /v2/nodes/{id}/ready` dynamically uncordoned `Node-HighMem` so creates succeeded on both nodes again.

**Burst and spillover:** `0` transport/timeout errors, `0` orphan VMs, and `100%` of capacity `503`s returned `Retry-After: 1`. Latency percentiles are for admitted creates.

| Template | Concurrency | Admitted | Wall time | Creates/s | P50 / P95 / P99 (Max) | Placement (`Node-HighMem` / `Node-Compute`) | Cleanup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `base-vsock` | `64` | **`64/64` (`0.0%` shed)** | `0.79 s` | **`81.40`** | `488 ms` / `695 ms` / **`714 ms`** (`714 ms`) | `42 / 22` | `0.18 s` |
| `base-vsock` | `128` | **`128/128` (`0.0%` shed)** | `1.38 s` | **`92.67`** | `705 ms` / `1,240 ms` / **`1,251 ms`** (`1,255 ms`) | `83 / 45` | `0.36 s` |
| `base-vsock` | `256` | **`256/256` (`0.0%` shed)** | `3.29 s` | **`77.77`** | `1,247 ms` / `2,856 ms` / **`2,934 ms`** (`3,000 ms`) | `187 / 69` | `0.78 s` |
| `base-vsock` | `1000` | **`501/1000`** (`499` fast-shed) | `8.08 s` | **`61.97`** | `2,674 ms` / `6,378 ms` / **`7,070 ms`** (`7,249 ms`) | `341 / 160` (`2.13:1`) | `1.42 s` |
| `base-v050` (`netns`) | `64` | **`64/64` (`0.0%` shed)** | `1.18 s` | **`54.21`** | `705 ms` / `1,107 ms` / **`1,116 ms`** (`1,116 ms`) | `42 / 22` | `0.26 s` |
| `base-v050` (`netns`) | `128` | **`128/128` (`0.0%` shed)** | `2.34 s` | **`54.73`** | `1,017 ms` / `2,051 ms` / **`2,187 ms`** (`2,198 ms`) | `85 / 43` | `0.52 s` |
| `base-v050` (`netns`) | `256` | **`256/256` (`0.0%` shed)** | `5.18 s` | **`49.42`** | `1,818 ms` / `4,724 ms` / **`4,890 ms`** (`4,900 ms`) | `170 / 86` (`1.98:1`) | `1.00 s` |
| `base-v050` (`netns`) | `1000` | **`465/1000`** (`535` fast-shed) | `8.35 s` | **`55.71`** | `3,454 ms` / `6,906 ms` / **`7,106 ms`** (`7,816 ms`) | `296 / 169` (`1.75:1`) | `1.89 s` |

## v0.5.0 real-KVM 2-node verification and `virtio-vsock` throughput (`main @ ab1579c8`)

Measured on real Firecracker `v1.17.0` nested-KVM hosts (`32c / 62.5 GiB` + `16c / 31.1 GiB` + PostgreSQL `16` + MinIO, default `sandboxd` HTTP/1.1 keep-alives ON, `7/7` tracks / `42/42` assertions PASS, `0` residue):

| Track | Workload | Key Results |
| --- | --- | --- |
| **S1** Air-gapped `virtio-vsock` vs. `netns` (`base-vsock` vs `base-v050`, UFFD) | Single create & pooled keep-alive reuse | Single create `142.69 ms` (`0` netns/veth/tap/nftables, guest `ifaces=lo`, `guest_cid: 3`); sequential `guestproxy` keep-alive requests ending with `process.Process/Start` `0` stream truncation |
| | `c=32` (`64` VMs, default keep-alive ON) | **`64/64`** (`0` `502`/`503`), **`54.41 creates/s` (`+50.9%` vs. `netns` `36.06/s`)**, P50 **`521.57 ms` (`-33.6%`)**, P95 **`605.85 ms` (`-34.3%`)**, P99 **`931.84 ms` (`-27.4%`)**, `0` netns/CID collisions |
| | `c=64` (`64` VMs, default keep-alive ON) | **`64/64`** (`0` `502`/`503`), **`46.84 creates/s` (`+37.0%` vs. `netns` `34.19/s`)**, P50 **`888.14 ms` (`-23.8%`)**, P95 **`1,248.30 ms` (`-32.1%`)**, P99 **`1,364.96 ms` (`-27.0%`)**, `0` netns/CID collisions |
| **S2** Dual RO `virtio-blk` & custom boot spec | `ro0` + `ro1` (`is_read_only: true, discard: false`) & `(2c, 1024 MiB)` | `base-ro0` (`197.28 ms`) & dual `ro0+ro1` verified RO in `GET /vm/config` and guest (`ro=1`, writes refused, host SHA-256 unchanged); custom `(2 vCPU, 1024 MiB)` cold boot `1,121.37 ms` |
| **S4** RL `fork-from-step` + `batch` + `S3-FIFO` | `1 -> 8` dirty (`16 MiB`) fork + batch create/rewind/delete | **`1 -> 8` in `511.97 ms` (`64.0 ms/branch`)**, `8/8` isolated SHA-256 verified, **`88%` `S3FIFOCache` hit ratio** (`1,792` hits / `256` misses); batch `4/4` create (`268.09 ms`) + `13/13` mixed ops (`404.61 ms`) |
| **S5** Zero-restart PG `NodeRegistry` + Gateway | Dynamic `register/label/fence/remove`, `Taints`, `NodeConditions` | Standalone `serve gateway` (`nodes: []`) hot-refreshed routing (`200 OK`); tainted nodes shed `503` unless tolerated; `HelperDegraded=True` shifted `4/4` new creates cleanly; `REDMetrics` & `AsyncEventSink` (`48` JSONL events) verified |
| **S6** `egressbroker` v2 + `parZstd` S3 | Streaming header/split-chunk redaction, `autoPause` & `parZstd` (`4` workers) | Single-chunk, `X-Echo-Auth` header & split-chunk scrubbed, `Accept-Encoding` stripped, unsolicited gzip failed closed (`502`); sealed dynamic rules survived `autoPause` wake (`548.20 ms`); `parZstd` S3 publish (`2,426.05 ms`) + restore (`1,718.61 ms`) `100%` SHA-256 verified |
| **S7** Ops hardening | `forwarding_budget 16/64`, `runtimeCPU` reboot unlock, `55%` breaker | `17th` stream shed `503` while quiet neighbor succeeded; empty-custody reboot unlock verified; `66.7%` fenced held `0` relocations, `25.0%` dead relocated remote VM in `4,212.57 ms` intact |

## v0.4.1 real-KVM heavy benchmark matrix (`main @ 9f0e1bd9`)

Measured on Firecracker `v1.17.0` (`vmlinux-6.18.56+`, Go `1.27.2`, stripped `19,576 B` C `vmm-jailer`, `uffd` backend, all `v0.4.1` features active including `5` `discard:true` drives, `virtio-balloon`, `PUT /entropy`, `/dev/shm`, and `/bootstrap/runtime-sync-v1`), `0` `500`/`502` errors, `0` OOM kills, `0` duplicate/orphan VMs:

| Track | Workload | Key Results |
| --- | --- | --- |
| **H1** high-concurrency, `c=1000` burst & true physical reclaim (`32c/62.5G`) | `c=256` (`256` `base-v041` VMs) | `256/0/0` (`0` `503`s), **`25.80 creates/s`**, P50 `4,612.3 ms`, P95 `9,557.2 ms`; delete **`257.89/s`** |
| | `c=1000` single-wave burst (`1,000` VMs) | **`519` `201` / `481` `503` (`48.1%` clean backpressure) / `0` errors**, `14.88 creates/s`, **`201` P50 `10,310.6 ms`** (`-5.5%` lower P50 vs `v0.3.1`) |
| | True end-to-end physical reclaim (`64` VMs @ `c=16`, `0.5 ms` sampling) | API `DELETE` P50 `68.9 ms` / P95 `137.8 ms`; **full physical reclaim (FC PID + cgroup + XFS clone + async `cgvm-*` netns gone & reusable): P50 `317.0 ms` / P95 `391.3 ms`** |
| **H2** `500`-VM density + `16`-worker parallel `virtio-balloon` | `500` live `base-v041` VMs (`c=32`) | `500/500` in `29.84 s` (`16.76/s`), idle FC PSS **`29.66 MiB/VM`** (`43.55 GiB` host RAM free) |
| | `16`-worker `PATCH /balloon` `128 MiB` across `100` dirty VMs | Dispatch **`44.3 ms`**, physical settle `2.22 s`, **`6,546.3 MiB` (`65.46 MiB/VM`, `+6.51 GiB` host `MemAvailable`) reclaimed**; `0` OOMs, `100/100` SHA-256 intact; `500`-VM delete `124.79/s` |
| **H3** `2c4G` heavy coding-agent + `/dev/shm` multi-process (`coding-v041`, `2 vCPU / 4 GiB RAM / 4 GiB ext4`) | Cold `c=1` (`N=10`) & `c=32` (`64` VMs = `128 vCPU / 256 GiB`) | Cold create **P50 `184.8 ms` / P95 `200.4 ms`**, idle `4 GiB` VM FC PSS **`30.91 MiB` (`0.75%`)**; `c=32` `64/0/0` (`73.60 MiB/VM` active PSS, `54.47 GiB` host RAM free) |
| | Dirty `2c4G` (`128M` server + `64M` `/dev/shm` + `32M` ext4) hibernate & wake | Host incremental PSS **released `92.27%`** (`100%` FC PSS); `292.57 MiB` dirty → **`9.41 MiB` `FCSDC1` (`31.09×`)**; **cold auto-wake TTFT P50 `831.9 ms` / P95 `859.3 ms`**; **`/prewarm` wake TTFT P50 `293.2 ms` / P95 `357.4 ms`** (`14/14` SHA-256 intact, live PID preserved) |
| **H4** 2-node cluster (`16c + 32c`) `c=128` + active-active PG16 `Idempotency-Key` | `c=128` (`256` VMs) striped across 2 controllers & 2 nodes | **`256/0/0`** in `5.25 s` = **`48.75 creates/s`** (**`+89.0%`** vs single-host), P50 `1,975.0 ms` / P95 `2,791.7 ms`; spread `109` (`42.6%`) / `147` (`57.4%`); delete **`454.08/s`** |
| | `32` keys × `4` concurrent retries (`128` reqs split 50/50 across Ctrl A & B) | **`128/128` `201`** in `0.58 s` (`220.7 req/s`), **exact `32` live VMs (`0` duplicates, `0` orphans, `32/32` 4-way ID/token match)** |

## v0.4.0 real-KVM single-host stress and 2-node cluster verification

All seven `v0.4.0` tracks passed on Firecracker `v1.17.0` (Go `1.27.2`, stripped `19,576 B` C `vmm-jailer`, `uffd` memory backend, template `base`/`base-v040` `1 vCPU / 512 MiB RAM / 1,024 MiB rootfs.ext4`) with `0` OOM kills, `0` stale-snapshot corruptions, `0` split-brain processes, and byte-for-byte host restoration afterwards.

| Host | CPU | vCPUs / RAM | Role |
| --- | --- | ---: | --- |
| `Node-HighMem` | Intel Xeon Gold 5120 @ 2.20 GHz (Skylake-SP) | `32` / `62.5 GiB` | Part A single host; `node-2` (`zone=b`) in Part B |
| `Node-Compute` | Intel Xeon Gold 5218 @ 2.30 GHz (Cascade Lake-SP) | `16` / `31 GiB` | `node-1` (`zone=a`) in Parts B1/B2 |
| `Host-Control` | Intel Xeon Gold 5120 @ 2.20 GHz (TSC-identical to `Node-HighMem`) | `32` / `62 GiB` | Controller + PostgreSQL `16` + MinIO; `node-1` in Part B3 |

### Part A — single host (`Node-HighMem`)

| Track | Workload | Result |
| --- | --- | --- |
| **A1** concurrency ladder vs. `v0.3.1` | Sequential `c=1` (`N=20`) | Create P50 **`152.6 ms`** (P99 **`176.8 ms`** vs `317.1 ms`, **`-44.2%`** tail); exec P50 **`31.7 ms`** (`-16.4%`); full lifecycle P50 **`233.2 ms`**; `strace -f`: `0` `cellglen` subprocesses, `0` `nft`/`ip`/`cp` forks |
| | `c=32` (`128` VMs) | `128/128` `201`, **`30.93 creates/s`**, P50 `930.2 ms`; delete `294.18/s` |
| | `c=64` (`128` VMs) | `128/128` `201`, **`29.43 creates/s`** (**`+10.8%`** vs `26.55/s`), P50 `1,843.6 ms` (`-16.9%`); delete `244.92/s` |
| | `c=128` (`128` VMs) | `128/128` `201`, **`30.05 creates/s`** (**`+14.0%`** vs `26.37/s`), P50 `2,253.7 ms` (`-44.0%`); delete `223.21/s`; `0` `503`s on every rung |
| **A2** `virtio-balloon` + UFFD | Boot `balloon.amount_mib=32`, `24` VMs @ `c=16` | `24/24` `201` at `27.59 creates/s` (P50 `520.0 ms`), `actual_mib=32` on all VMs, **`0` `UFFDIO_COPY` `EAGAIN` hangs** |
| | Runtime `PATCH /balloon` `160 MiB` on `24` dirty VMs | PSS `145.02 → 48.24 MiB/VM`: **`96.78 MiB/VM` (`2,322.74 MiB` total, `-66.7%`) reclaimed**; `8/8` hibernated (`FCSDC1`) and resumed (`451.4 ms` wake P50); `24/24` SHA-256 intact |
| **A3** volume auto-mount + E2B fixes | Two writable `32 MiB` volumes | Auto-mounted on boot (`/dev/vdb`, `/dev/vdc`, `0` manual `mount`), `100%` SHA-256 persistence across teardown and reattach (`BLKFLSBUF`) |
| | E2B 5-fix suite (`15/15`) | `secure` + `autoPauseMemory` → `201` (`156.6 ms`); FIFO `GET /files` → `400` (`1.5 ms`); `6,000` stdout lines (`216,000 B`) with `0` dropped bytes; nonblocking PTY `120x40`; dead `envd` port → `502` / app port → `410`; hibernated `autoPause` woke on `GET /files` (`237.4 ms`) and `commands.run` (`259.7 ms`) |
| **A4** `TieredDemoter` + `io.max` + Page Cache isolation | `10` × `512 MiB` VMs in a `4,096 MiB` `guaranteed` pool (**`125%` overcommit**) | `0` `503`s, `0` OOM kills (settled `hibernated=8, paused=2`); `io.max` active on `6/6` VMs; `6/6` dirty VMs woke with `100%` SHA-256 match; `56` `POSIX_FADV_DONTNEED` + `107` `sync_file_range` calls kept **`98.38%` of `12.0 GiB`** VM state out of host page cache |

### Part B — 2-node cluster (PostgreSQL `16` + MinIO)

| Track | Workload | Result |
| --- | --- | --- |
| **B1** label placement + combined burst | `nodeSelector` routing | `10/10` `zone=a` → `node-1`, `10/10` `zone=b` → `node-2`, `matchExpressions tier In [highmem]` → `node-2`, unmatched label → `503 no_matching_label_node` |
| | `c=64` (`128` VMs) across `16c + 32c` | `128/128` `201` in `3.43 s` = **`37.33 creates/s`** (**`+26.8%`** vs single-node `c=64`), P50 `1,211.7 ms` (`-34.3%`); spread `41` / `87` VMs (`1 : 2.12`, matching `16c : 32c`); delete **`408.30/s`** |
| **B2** cross-node control and data plane | Batch `GET /sandboxes/metrics` | Both nodes aggregated in `8.2 ms`; unauthenticated → `401` |
| | mTLS `checkpoints/step` + `rewind` | `219.3–225.1 ms` (`zone=a`), `265.1–288.1 ms` (`zone=b`); generation `0 → 1 → 2` with identical `sandboxID` and `envdAccessToken` and exact RAM + disk state |
| | Raw TCP tunnel (`tcpPorts`) | `101` upgrade `6.93–7.42 ms`; **`64 KiB`** binary echo `3.24–4.09 ms`; `CloseWrite` half-close FIN `0.65–0.83 ms` |
| **B3** cross-node MinIO restore + failover | `manifest v2` remote hibernate (`32 MiB` RAM + `8 MiB` disk dirty) | `49.31 MiB` archive in `5,784.0 ms`; `CGUFFD1` companion: `414` zstd + `1,634` `SparseZero` chunks |
| | `RangeChunkUFFDBacking` restore on `node-2` | **`2,230.6 ms`** (`1,380.9 ms` archive fallback); `179` S3 `Range` GETs to boot, `358` GETs / `54.59 MiB` of `512 MiB` after full verification; `100%` SHA-256 match |
| | Dead-node failover | Fenced `node-1` relocated by `NodeFailoverController` in **`5,392.4 ms`**; `0` split-brain processes; atomic S3 pin swap; `409 → 204 → 200` pin lifecycle |

> [!TIP]
> **Heterogeneous nested-KVM pools**: Raw Firecracker snapshot load between `2.30 GHz` and `2.20 GHz` nested Intel KVM hosts failed with `Could not set TSC scaling within the snapshot` because the outer hypervisor did not expose `KVM_CAP_TSC_CONTROL`. Part B3 therefore used two TSC-identical hosts. On such hosts, group checkpoint/failover pools by CPU SKU and TSC frequency with `nodeLabels` / `nodeSelector` (see [limits](../reference/limits.md)).

<a id="v031-memory-baseline"></a>

## v0.3.1 vs. v0.3.0 comparison (nested KVM)

Measured apples-to-apples on a 32 vCPU / 62.5 GiB nested-KVM Linux host (Firecracker `v1.17.0`, template `base` `1 vCPU / 512 MiB RAM / 1,024 MiB rootfs.ext4`, default-deny Netlink `nf_tables` + NFLOG audit, `measured-headroom`, XFS `reflink=1`, resident `vmm-helper daemon`, stripped `20 KiB` C `vmm-jailer`; `strace -f` verified **`0` `nft`, `0` `ip`, `0` `cp`, and `0` Go `vmm-helper jail` forks**):

| Workload | Metric | `v0.3.0` (`file` / `uffd`) | `v0.3.1` (`file` / `uffd`) | Delta (`v0.3.1` vs `v0.3.0`) |
| --- | --- | ---: | ---: | --- |
| Sequential create (`N=20`) | Create P50 | `231.1 ms` / `221.5 ms` | **`137.0 ms`** / **`151.2 ms`** | **-40.7% (`file`) / -31.7% (`uffd`)** |
| Concurrent create (`c=32`, `500` VMs, `0` `503`s) | Throughput / P50 (`uffd`) | `14.90/s` / `2,018 ms` | **`17.39/s`** / **`1,399.0 ms`** | **+16.7% / -30.7% P50** |
| Concurrent create (`c=64`, `256` VMs, `0` `503`s) | Throughput / P50 (`uffd`) | `16.74/s` / `3,612 ms` | **`26.55/s`** / **`2,219.4 ms`** | **+58.6% (`1.59×`) / -38.6% P50** |
| Concurrent create (`c=128`, `256` VMs, `0` `503`s) | Throughput (`uffd`) | `20.01/s` | **`26.37/s`** | **+31.8%** |
| Concurrent create (`c=256`, `256` VMs, `0` `503`s) | Throughput (`uffd`) | `22.16/s` | **`25.93/s`** | **+17.0%** |
| Single-wave `c=1000` burst | `201 Created` (`uffd`, rate / P50) | `466` (`12.82/s` / `16,477 ms`) | **`540`** (**`15.74/s` / `10,909.0 ms`**) | **+15.9% VMs / +22.8% / -33.8% P50** |
| Parallel delete (`c=128`) | Delete throughput | `67–75/s` | **`132–305.6/s`** | **3.5×–4.5× faster** |
| Cold Time-to-First-Tool-Result (TTFT) | `Ready + echo ok` / Heavy exec (`uffd`) | — | **`194.0–195.6 ms`** / **`541.9–639.0 ms`** | Only `3.8%–10.0%` of `512 MiB` faulted |
| Local dirty wake (`32M RAM + 8M ext4`) | Cold wake P50 (`uffd`, `0 B` RAM disk write) | `771.1 ms` | **`512.7 ms`** (`412–423 ms` pure 32M RAM) | **-33.5% (`1.50×`), `0 B` RAM write** |
| Local dirty wake (`128M RAM + 8M ext4`) | Cold wake P50 (`file` vs `uffd`) | — | `1,888.3 ms` (`file`) / **`1,122.1 ms`** (`uffd`) | **`1.68×` faster on `uffd`** |
| Speculative `/prewarm` (`202` in `1.0 ms`) | Settled client `FirstExec` (`32M` / `128M`) | `771.1 ms` *(unwarmed)* | **`28.8 ms`** / **`31.4 ms`** | **`26.8×` / `36.6×` faster** |
| `HotChunkHint` prefetch (`FCSDC1`) | Pager fault service time (`32M` / `128M`) | `34.5 ms` / `30.4 ms` *(cold)* | **`19.6 ms`** / **`17.9 ms`** | **-43.2% / -41.1% fault time** |
| 64-branch Tree-Fork (`SharedChunkCache`) | Cache hit / Compressed read / `verifyExec` P50 | `0%` / `1,096.6 MiB` / `3,230.3 ms` | **`98.79%`** / **`16.70 MiB`** / **`1,585.0 ms`** | **`65.7×` less disk I/O, `2.04×` P50** |
| 25-round hibernate-wake stability | First-5 vs last-5 wake / Bundle / FDs | — | `377.6` vs `390.3 ms` / `11.7–13.7 MiB` / `0` leak | **Zero drift, zero bloat, zero leak** |
| 500-VM idle density (`file` vs `uffd`) | FC PSS (`file` / `uffd`) & boot wall | `10.9` / `30.5 MiB/VM` | **`10.02`** (`50.55 s`) / **`30.59 MiB/VM`** (**`25.29 s`**) | **`2.00×` faster boot on `uffd`** |

See [memory backend selection](#memory-backend-selection) for how to apply this historical comparison.

## v0.2.0 vs. v0.1.0 comparison (nested KVM)

All `v0.2.0` comparisons ran apples-to-apples against `v0.1.0` (`c7518f21`) using Firecracker `v1.17.0`, template `base` (`1 vCPU / 512 MiB RAM / 1,024 MiB rootfs.ext4`), default-deny egress with allowlist ceiling and NFLOG audit, `measured-headroom`, XFS (`reflink=1`), and the resident `vmm-helper daemon` (`/run/cellglen/vmm-helper.sock`, `CELLGLEN_VMM_HELPER_WARM_POOL=32`, **`0` `sudo` invocations**).

### Lifecycle, bursts, and 250-VM steady state

Measured on `Node-HighMem` (32 vCPU Xeon Gold 5120 @ 2.20 GHz, 62 GiB RAM, Rocky Linux 9.4; `v0.2.0 @ 263ea59e`, `WARM_POOL=32`):

| Workload | Metric | `v0.1.0` | `v0.2.0` | Delta |
| --- | --- | ---: | ---: | --- |
| Sequential create (`N=20`) | P50 / P95 / P99 (`network` P50) | `491.3 / 1,211.7 / 1,246.5 ms` (`154.0 ms`) | **`315.7 / 320.4 / 321.4 ms`** (`70.0 ms`) | **-36% / -74% / -74%** |
| Sequential exec / delete (`N=20`) | Exec P50 / Delete P50 | `11.8 ms` / `208.9 ms` | **`9.8 ms`** / **`54.7 ms`** (`0/20` err) | **-17% / 3.8× faster** |
| Burst `c=64` | Create / Delete throughput (`0%` err) | `9.38/s` / `32.82/s` | **`10.42/s`** / **`53.64/s`** | **+11% / 1.6×** |
| Burst `c=256` | Create / Delete throughput (`0%` err) | `7.77/s` / `8.99/s` (`28.49 s`) | **`8.57/s`** / **`45.99/s`** (`5.57 s`) | **+10% / 5.1× faster** |
| `250` live VMs steady state | Total CellGlen processes | `1,001` (`750` helpers/sudo) | **`252`** (`250 fc + 1 daemon + 1 cg`) | **-99.9% helpers** |
| `250` live VMs steady state | Control + helper PSS | `2,770.5 MiB` (`8,589 MiB` RSS) | **`150.3 MiB`** (`149.3 MiB` RSS) | **18.4× lower PSS** |
| `250` live VMs steady state | Loaded create / delete P50 | `760.1 ms` / `302.7 ms` | **`420.2 ms`** / **`73.4 ms`** | **-45% / 4.1× faster** |
| `250` live VMs steady state | `UpdateNetwork` P50 / Teardown (`c=64`) | `258.1 ms` / `20.68 s` (`12.1/s`) | **`113.6 ms`** / **`4.76 s`** (`52.5/s`) | **2.3× / 4.3× faster** |

### High-density single-host scaling (`1,000` idle / `532` & `950` active `32 MiB`)

Measured from a separate LAN Go load generator (`v0.2.0 @ 86e6c0a2`, `LimitNOFILE=131072`, exact same `32 MiB` guest `mempad` method giving `43.72–44.02 MiB/VM` Firecracker PSS, **`0` OOM kills**, **`0` `sudo` calls**, **`0` leaked FDs or host residue across `2,492` VM lifecycles**):

| Suite & Host | Metric | `v0.1.0` | `v0.2.0` | Delta |
| --- | --- | ---: | ---: | --- |
| **Idle `100 → 1,000`** *(16 vCPU / 31.1 GiB, exact same host)* | Live VMs (errors) / Total ramp | `1,000` (`1×502`) / `369.1 s` | **`1,000` (`0` err)** / **`188.9 s`** | **1.95× faster** |
| | Final wave `900 → 1,000` / Create P95 | `81.8 s` (`1.22/s`) / `13.08 s` | **`30.5 s` (`3.28/s`)** / **`5.06 s`** | **2.68× faster (-61% P95)** |
| | Helper / daemon PSS at `1,000` VMs | `7,122 MiB` | **`241.6 MiB`** (`220.0` cg + `21.6` vh) | **29.5× lower PSS** |
| | Host RAM used / available at `1,000` | `26,995` / `4,838 MiB` | **`16,394` / `15,439 MiB`** | **+10.35 GiB free** |
| | 50-way `exec` P50 / P95 (hold P95) | `228 / 471 ms` (`257–349 ms`) | **`97 / 169 ms`** (**`38–54 ms`**) | **2.8×–6.5× lower P95** |
| | Full `1,000`-VM teardown (`c=64`) | `335.1 s` (`2.98/s`) | **`21.57 s` API** (`46.36/s`, `21.94 s` drain) | **15.5× faster** |
| **Active `32 MiB` ceiling** *(16 vCPU / 31.1 GiB, exact same host)* | Max live VMs (`0` OOM, clean `503`) | `429` (`3,991 MiB` avail) | **`532`** (`4,008 MiB` avail) | **+103 VMs (+24.0%)** |
| | Helper / daemon PSS at ceiling | `3,308 MiB` | **`176.3 MiB`** (`152.2` cg + `24.1` vh) | **18.8× lower PSS** |
| | 50-way `exec` P50 / P95 (hold P95) | `240 / 276 ms` (`166–185 ms`) | **`53 / 73 ms`** (**`36–47 ms`**) | **3.8×–4.5× lower P95** |
| | Full ceiling teardown (`c=64`) | `35.9 s` (`11.9/s`) | **`12.66 s` API** (`42.02/s`, `14.38 s` drain) | **3.5× higher rate** |
| **Active `32 MiB` ceiling** *(32 vCPU / 62.5 GiB, `maxInstances=950`)* | Live VMs (`0` err, `0` OOM) / Ramp | `876` *(v0.1 2-node ceiling)* | **`950 / 950`** / **`244.4 s`** | **`16.85 GiB` RAM still free** |
| | Control + daemon PSS / RAM avail | `~6–9 GiB` / `~4 GiB` | **`266.7 MiB`** / **`17,255 MiB`** | `231.3` cg + `35.4` vh |
| | 50-way `exec` P50 / P95 / Teardown | `387 ms` P95 (64-way) / — | **`65 / 84 ms`** (hold `41–44 ms`) / **`21.43 s`** | `44.33/s`, `21.98 s` drain |

<details>
<summary>FD scaling, thread stability, and GET /v2/sandboxes behavior at 1,000 VMs</summary>

- **File descriptors**: `cellglen` uses `~3.1 FDs/VM` (`23 → 3,123 → 23` at `1,000` VMs) and `vmm-helper daemon` uses `1.0 FD/VM` (`16 → 1,016 → 16`), with flat OS threads (`22` `cellglen`, `35` steady / `78` peak `vmm-helper` on 16 vCPU; `37` / `73` on 32 vCPU).
- **Listing dense fleets**: single-call `GET /v2/sandboxes?limit=1000` scales linearly (`306.3 ms` at `1,000` idle VMs; `357.7 ms` at `950` active VMs), whereas default `limit=100` cursor pagination takes 10 pages (`2,850.4–3,213.9 ms`). Pass `limit=1000` when listing dense hosts.

</details>

### Local diff hibernation (`FCSDF1`) and incremental S3 checkpoints (`manifest v2`)

Measured on `Node-HighMem` against local MinIO and a counting proxy (`v0.2.0 @ 263ea59e`, confirmed on `86e6c0a2`):

| Workload | Metric | `v0.1.0` | `v0.2.0` | Delta |
| --- | --- | ---: | ---: | --- |
| Local hibernate — idle (`~0 MiB` dirty) | On-disk / R1 cache quota | `577.34 MiB` / `+~1,552 MiB` | **`0.52 MiB`** / **`+537–557 KB`** (`Shrink`) | **1,110× smaller** |
| | Hibernate / Restore P50 | `1,389.7 ms` / `1,280.6 ms` | **`294.1 ms`** / **`404.5 ms`** | **4.7× / 3.2× faster** |
| Local hibernate — dirty (`32 MiB` RAM + `8 MiB` ext4) | On-disk / R1 cache quota | `585.40 MiB` / `+~1,552 MiB` | **`25.26 MiB`** / **`+25.1–25.6 MiB`** (`Shrink`) | **23.2× smaller** |
| | Hibernate / Restore P50 | `977.7 ms` / `589.0 ms` | `1,471.2 ms` / `1,470.0 ms` (`6/6` SHA-256) | Trades ~0.5 s for 23× disk |
| S3 remote hibernate — cold base (`dirty 32M+8M`) | Publish (`template-<sha>` `v1` + `v2`) / Resume dl | `3,974 ms` / `60.14 MiB` | `4,584–4,892 ms` / **`25.0–25.5 MiB`** (`1,180–1,647 ms`) | **-58% resume S3 dl** (`0` base GETs) |
| S3 remote hibernate — warm base (`dirty 32M+8M`) | Upload & download / Latency | `60.14 MiB` / `3,974 ms` (`v1`) | **`25.32 MiB`** / **`3,282.8 ms`** (`v2`; `3,059.6 ms` on `86e6c0a2`) | **-58% S3 traffic, -17% faster** |
| S3 remote hibernate — warm base (`idle`) | Upload & download / Latency | `~36–60 MiB` / `~3,974 ms` (`v1`) | **`0.51 MiB`** / **`664.2 ms`** (`v2`; `694.5 ms` on `86e6c0a2`) | **6.0× faster, ~70–118× less S3** |
| Active remote-hibernated pin & GC | `DELETE` pinned / `checkpoint gc --grace 1s` | Unsupported | **`409 Conflict`** / swept `4/4` (`111.6 MiB`), kept `1` base | Enforced & verified |

### Sustained data-plane throughput (`500` live VMs, 32 vCPU nested KVM)

Measured on `Node-HighMem` (32 vCPU / 62.5 GiB, `500` live `base` VMs, `maxConcurrentGuestRequests: 4096`, LAN Go driver `throughputbench`; `v0.1.0 @ c7518f21` vs. `v0.2.0 @ 6f389281`):

| Workload | Metric | `v0.1.0` | `v0.2.0` (`6f389281`) | Delta |
| --- | --- | ---: | ---: | --- |
| Boot `500` live VMs (`c=32`) | Wall / Rate (`vmm-helper` PSS) | `98.45 s` / `5.08/s` (`4,749.8 MiB`) | **`68.87 s` / `7.26/s`** (**`22.0 MiB`**) | **+42.9% / 216× lower PSS** |
| Direct `exec` — sustained `c=1000` (`16,000` ops) | Throughput / P50 / P95 | *(plateaued `~1,170 ops/s`)* / `858.2 / 979.4 ms` | **`4,493.1 ops/s`** / **`89.8 / 904.9 ms`** | **3.84× throughput, 9.56× ↓ P50** |
| | Host CPU busy / `FC` / `cg` / `vh` cores | `54.2%` / `9.51` / `2.56` / `1.25` | **`92.8%`** / **`22.59`** / `3.61` / **`0.06`** | Guest-CPU saturated |
| `64 KiB` file RT — sustained `c=1000` (`6,000` RTs) | Throughput (`MiB/s`) / P50 / Err | *(plateaued `~608` / `76.0 MiB/s`)* / `1,595 ms` | **`1,764.5 rt/s` (`220.6 MiB/s`)** / **`316.5 ms`** / **`0.00%`** | **2.90× throughput, 5.04× ↓ P50** |
| `500`-VM teardown (`c=64`) | API wall / Rate (`0` errs) | `120.97 s` / `4.13/s` (`1×502`) | **`10.01 s` / `49.95/s`** (`14.34 s` drain) | **12.1× faster** |
| `c=1000` burst create + delete | `201`s (`creates/s`) / Delete rate | `267` (`7.21/s`) / `9.27/s` (`28.81 s`) | **`279`** (`8.15/s`, `1×502`*) / **`50.73/s`** (`5.50 s`) | **+13.0% / 5.47× delete** |
| Full-run `sudo vmm-helper` calls | `/var/log/secure` | `10,820` | **`0`** | **100% eliminated** |

*\*Across `36,480` total `exec` ops at `90–95%` host CPU, `10` (`0.027%`) returned `exitCode=0` with empty stdout due to a pre-existing `500 ms` guest `envd` pipe-drain cutoff under vCPU preemption; `file c=2048` saw `1/4,096` `502` (`0.003%` of file HTTP ops); the `c=1000` burst saw `1/1,000` `502` from the `1 s` egress-audit persistence probe timeout (clean rollback, `0` residue). All three are tracked for `v0.2.1`.*

<details>
<summary>Full c=64..2048 data-plane concurrency ladder (500 live VMs, v0.1.0 vs. v0.2.0 @ 6f389281)</summary>

| Concurrency | `exec` `v0.1.0` (`ops/s`, P50) | `exec` `v0.2.0` (`ops/s`, P50 / P95) | `64 KiB` file `v0.1.0` (`rt/s` / `MiB/s`) | `64 KiB` file `v0.2.0` (`rt/s` / `MiB/s`, P50) |
| ---: | ---: | ---: | ---: | ---: |
| `64` | `394.6` (`66.0 ms`) | `473.3` (`36.5 / 612.0 ms`) | `310.3` (`38.8`) | `409.8` (`51.2`, `123.3 ms`) |
| `128` | `1,183.8` (`107.3 ms`) | **`1,601.2`** (`35.6 / 259.9 ms`) | `656.4` (`82.1`) | **`1,344.5`** (`168.1`, `58.8 ms`) |
| `256` | `1,170.3` (`222.6 ms`) | **`2,061.3`** (`75.0 / 386.5 ms`) | `585.1` (`73.1`) | **`1,251.2`** (`156.4`, `147.8 ms`) |
| `512` | `1,119.1` (`446.0 ms`) | **`2,211.3`** (`142.8 / 641.1 ms`) | `628.2` (`78.5`) | **`1,594.8`** (`199.4`, `243.2 ms`) |
| `1,000` *(short burst)* | `1,169.6` (`858.2 ms`) | **`2,041.5`** (`258.4 / 1,484.2 ms`) | `607.9` (`76.0`) | **`1,007.7`** (`126.0`, `751.5 ms`) |
| `2,048` *(short burst)* | `1,298.3` (`1,542.4 ms`) | **`2,538.9`** (`484.6 / 2,204.5 ms`) | `617.8` (`77.2`) | **`845.0`** (`105.6`, `1,844.6 ms`) |
| **`1,000` (sustained)** | `~1,170` (`858.2 ms`) | **`4,493.1`** (**`89.8 / 904.9 ms`**) | `~608` (`76.0`) | **`1,764.5`** (**`220.6`**, **`316.5 ms`**) |

</details>

## Summary of v0.1.0 bare-metal, HA, and soak baselines

<p class="docs-diagram docs-diagram-svg" tabindex="0">
  <img src="../public/readme/benchmarks-light.svg#gh-light-mode-only" alt="CellGlen v0.1.0 measured development baselines across bare-metal active density, data-plane throughput, dual-worker scaling, 24-hour soak, and 20-minute HA chaos" />
  <img src="../public/readme/benchmarks-dark.svg#gh-dark-mode-only" alt="CellGlen v0.1.0 measured development baselines across bare-metal active density, data-plane throughput, dual-worker scaling, 24-hour soak, and 20-minute HA chaos" />
</p>

| Workload (`v0.1.0` baselines) | Observed result | Environment |
| --- | --- | --- |
| Single-host active density (`32 MiB` dirty RAM/VM) | `4,989` live VMs (`94.7%` RAM, `0` OOM; final 11/500 creates returned `502`) | 104 vCPU / 376.3 GiB bare metal (Ubuntu 24.04) |
| Single-host density (nested KVM) | `1,000` idle (`4,838 MiB` free) / `429` active `32 MiB` (`3,991 MiB` free, `0` OOM) | 16 vCPU / 31.1 GiB no-swap nested KVM (Rocky 9.8) |
| Template-based sandbox creation (`N=1 × 30`, `base`) | `206.2 ms` median (`min 196.1 ms`; post-teardown `210.9 ms`) | 104 vCPU bare metal (loopback) |
| Cold-start burst (`probe_interfaces=false`) | `28.07/s` at `N=64` (`64/64`); `128/128` at `25.25/s`; `476` at `N=5,000` | 104 vCPU bare metal (loopback) |
| Data plane — direct `exec` (500 live VMs) | `2,592.4 ops/s` (`c=128`); `0.0%` err through `c=2,048` (`1,120.7 ops/s`) | 104 vCPU bare metal (`maxConcurrentGuestRequests: 4096`) |
| Data plane — `64 KiB` file RT (500 live VMs) | `1,163.6 rt/s` (`c=1,024`); `0.0%` err through `c=2,048` (`691.9 rt/s`) | 104 vCPU bare metal (`maxConcurrentGuestRequests: 4096`) |
| 24-hour mixed soak | `461,892` creates, `627,891` brokered, `0` HTTP `500`s (`113–119 MiB` RSS) | 16 vCPU / 31.1 GiB nested KVM |
| 300-VM active restart (`44 MiB`/VM) | `24.5 s` (`SIGTERM`), `21.2 s` (`SIGKILL` + 8 in-flight creates); `0` residue | 16 vCPU / 31.1 GiB nested KVM |
| 20-min HA chaos (4 ctrls, 2 gws, PG16, ~400 VMs) | `564,416` execs, `0` `500`s; `0` gw err in `45 s` ctrl blackout & `35 s` PG crash (`0` live PG rows) | 2-host nested KVM (16 exec / 5 file resets at `gw-1` kill) |
| Two-worker scaling (48 vCPU / 93.1 GiB workers) | `22.22/s` (`N=32`), `512/512` zero `503`s, `740.7 ops/s` exec, `1,251` active, `1,981` idle | 3-host nested KVM (2 workers) |

## Capacity sizing and host tuning

- **Memory & helper budget**: With `v0.2.0`'s resident `vmm-helper daemon`, combined `cellglen` + `vmm-helper` overhead stays at **`~150–267 MiB` total** across `250–1,000` live VMs (`0` per-VM helpers, replacing `v0.1.0`'s `7.1–13.7 MiB/VM` helper cost). Size RAM for guest working sets plus at least the default `4 GiB` system reserve.
- **Warm netns pool & teardown**: In `v0.6.0`, `vmm-helper daemon` pre-warms up to `min(256, slots/2)` fresh blank namespaces (`CELLGLEN_VMM_HELPER_WARM_POOL`) with a `250 ms` refill quiet window. Teardown batches up to 32 slots before rechecking straggler `veth` interfaces; dirty namespaces do not return to the pool. Sustained create waves above the warm pool remain bounded by kernel `rtnl_lock` / `nf_tables` setup.
- **Hibernate disk & S3 sizing**: Local `FCSDF1` diff hibernation stores only dirty RAM pages and changed rootfs extents compressed with zstd (`0.52 MiB` idle, `25.26 MiB` with `32 MiB` RAM + `8 MiB` ext4 dirty vs. `~580 MiB` uncompressed in `v0.1.0`), and R1 disk quotas shrink immediately to actual compressed bytes. Remote hibernation (`manifest v2`) uploads the template base once per template and only the diff thereafter.
- **File descriptors (`LimitNOFILE`)**: `cellglen` uses `~3.1 FDs/VM` plus active data-plane connections, and `vmm-helper daemon` uses `1.0 FD/VM`. `cellglen-vmm-helper.service` sets `LimitNOFILE=1048576`; keep `LimitNOFILE >= 65536` on `cellglen-local.service` / `cellglen-node-agent.service` for dense hosts (`>300` VMs).
- **Listing & restart sizing**: Pass `limit=1000` to `GET /v2/sandboxes` on dense fleets (`306–358 ms` at `950–1,000` VMs). Parallel startup checks keep 300-VM restarts at `21.2–24.5 s`.
- **Nested-KVM ~1,000-VM/host cliff**: Cap nested KVM at `maxInstances <= 900` per worker and use bare-metal KVM for higher density (details below).

<details>
<summary>Nested-KVM controlled +1 stepping diagnostics (suspected L0 shadow-EPT contention)</summary>

On cloud nested-KVM `node-2` (32 vCPU / 62 GiB), controlled `+1` stepping remained calm through `1,000` VMs (`r=14`, `68%` idle, `38.6 GiB` free), nudged at `1,001` (`r=45`), and triggered a sudden `VMRESUME` slowdown at `1,002` (`r=653`, `us=76%`, `id=1%`, L1 `kvm/exits` flat at `58k–62k/s`). Deleting 10 VMs (`1,009 → 999`) restored `r=8, id=69%`. Adding 50 cgroups (`nr_descendants=1,042`) at `992` VMs and setting `halt_poll_ns=0` had no effect; bare-metal KVM (`hypervisor_flags=0`) scaled linearly to `4,989` active VMs.

</details>

### Memory backend selection

On Rocky Linux 9 / Linux `< 6.4`, prefer `file` for idle density. In the [500-VM `v0.3.1` comparison](#v031-memory-baseline), idle Firecracker PSS was **10.02 MiB/VM** with `file` versus **30.59 MiB/VM** with `uffd`. File-backed restore shares clean template pages, while UFFD faults populate private pages. These figures are workload-specific VMM PSS, not total host memory or new `v0.7.0` measurements.

Choose `uffd` for burst creation, lazy diff-hibernation restore, or S3 range restore. Linux `>= 6.4` exposes KSM `PR_SET_MEMORY_MERGE`; Linux `>= 6.7` preserves the jailer's opt-in across `execve`. Measure again on a KSM-enabled host rather than assuming the older-kernel PSS figures still apply. See [runtime configuration](../reference/configuration.md#firecracker-memory-backend-selection).

### Guest forwarding limit

Default `maxConcurrentGuestRequests` is `256` per node. On high-core hosts serving hundreds of concurrent commands or transfers, raise it in `node-agent.json` or `sandboxd.json` (e.g., `1024–4096`; `v0.2.0` on 32 vCPU nested KVM used `4096` and sustained `4,493.1 ops/s` `exec` and `220.6 MiB/s` file RT at `c=1,000`, while `v0.1.0` on 104-vCPU bare metal hit `2,592.4 ops/s` with `0.0%` errors through `c=2,048`) after measuring latency and refusal rates under your own workload.

### Network and host settings for dense hosts

- **Resident helper daemon & `/dev/kvm`**: Enable `cellglen-vmm-helper.service` (`cellglen doctor` checks `vmm_helper_daemon`) for `0` hot-path `sudo` calls and `0` per-VM helpers; keep `Set probe_interfaces false` for legacy `sudo` fallback and configure `/dev/kvm` jail access — see [Host jail invariants](../getting-started/installation.md#host-jail-invariants).
- **IPv4 neighbor table**: Start with `net.ipv4.neigh.default.gc_thresh1=2048`, `gc_thresh2=4096`, `gc_thresh3=8192` (`16384 / 32768 / 65536` for 4,000–16,000 bare-metal slots). `cellglen doctor` checks `gc_thresh3 >= 3 × maxInstances + 128`.
- **Port reservation**: Keep legacy `portMin..portMax` outside `net.ipv4.ip_local_port_range` and add slot DNS/broker ports `15353` / `18080` to `net.ipv4.ip_local_reserved_ports` if they overlap (`port_range_overlap` in `doctor`).
- **Unmanaged `cgv*` veths**: `cellglen host setup` installs `/etc/udev/rules.d/99-cellglen-net.rules` to suppress udev/systemd work on sandbox interfaces. Also apply the [NetworkManager / `systemd-networkd` exclusion](day-two.md#high-density-host-and-certificate-checks) so those daemons ignore sandbox veth churn.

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

### 1. Dedicated 2-host cluster operations drill (PG16 + 2 controllers + gateway + 1 worker)

- **Failover & vault**: Cross-controller secret resolution, lifecycle ops, and gateway file/exec passed; killing 1 controller at 10 VMs let the survivor create 8 more (`18/18` gateway probes ok); `64/64` creates finished in `5.82 s` (`11.00/s`), gateway exec hit `155.8 ops/s` (`c=32`).
- **Drain, rotation & guard**: Drain flipped both `/readyz` to `ready: true, admitting: false` (existing VMs stayed reachable; deleting both unblocked `drain --wait`, exit `0`); overlapping API key rotation + revocation (`401`/`200`), `--cert-days 180` leaf renewal across all 4 daemons, and `cannot_remove_last_node` (exit `2`) all passed with zero residue.

### 2. 20-minute 4-controller, 2-gateway, 400-VM chaos soak (`ha-chaos.mjs`)

- **Setup**: Host A (`32 vCPU / 64 GiB`: PG 16.16, 4 controllers, 2 gateways, L4 TLS-passthrough LB) + remote `node-1` (`16 vCPU / 31.1 GiB`, `maxInstances: 450`, `memoryPolicy: "measured-headroom"`). Ramped **400 VMs** (360 × `24 MiB` dirty RAM + 40 churn) in `93.3 s` (`9,929 MiB` RAM free).
- **Pre-chaos dual-gateway sweep**: `commands.run` reached **`253.0 ops/s`** (`c=64`, P95 `242.0 ms`) and `245.7 ops/s` (`c=128`); 64 KiB file reached **`191.6 ops/s`** (`c=64`, P95 `319.0 ms`).
- **20-minute (`1,220.3 s`) data plane** (40 gateway + 13 control workers across 12 prolonged `30–65 s` fault rounds): **`564,432` execs** (`564,416` ok, P50 `54.0 ms` / P95 `101.1 ms`) and **`75,557` 64 KiB file round trips** (`75,552` ok, `0` mismatches, P95 `303.3 ms`) — **0 HTTP `500`s**.
- **Concurrent control churn**: `2,118` creates, `2,132` deletes, `558` pauses, `556` resumes, `382` PG secrets, `367` live policy updates, `31` snapshots, `28` forks, and `1,064` aborts (~400-VM `list` P50 `1,572 ms` / P95 `1,874 ms`; control churn pauses during full blackout and remote node restart, and Round 10 waits synchronously on SSH for `node-1`).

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

- **Functional parity (`11/11` in `30 s`)**: `8/8` balanced creates, full E2B `v2.55.0` workflows (`exec`, files, PTY, `watchDir`, pause/resume, snapshot+fork), and cross-controller PG `/secrets` lookup (`16 ms`) + dynamic broker injection on both workers.
- **Security & zero-churn checks**: verified cloud-metadata and control-plane IP blocks, invalid static placeholder and broker SSRF `403` rejections, `302` non-follow, live policy scrubbing, and **0 live sandbox rows in PG16**.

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
- **Live `--force-offline` eviction drill (`16` VMs, `8/8` split, `0` residue across all 3 hosts)**:
  - **Guard 1 (`node_not_draining`, exit `5`)**: rejected stopped non-draining `node-2`; draining `node-2` then routed `6/6` new creates to `node-1`.
  - **Guard 2 (`node_reachable_not_quiescent`, exit `5`)**: rejected reachable draining `node-2`.
  - **Fenced eviction & Guard 3**: after out-of-band fencing, `--force-offline` committed PG rev `2 → 3` (exit `0`), stale `ctrl-2..4` returned `503 configuration_superseded` until synced while `node-1` stayed `29/29` (`0` err), and Guard 3 rejected removing sole `node-1` (`cannot_remove_last_node`, exit `2`).

## Bare-metal measurements (104 vCPU / 376 GiB)

| Parameter | Bare-metal setup (pre-release commit `ef269d5a`) |
| --- | --- |
| Host & OS | Alibaba Cloud `ecs.ebmg6.26xlarge`: dual Xeon 8269CY (**104 vCPU**, `hypervisor_flags=0`), **376.3 GiB RAM** (no swap), Ubuntu 24.04 / Linux `6.8.0-151`, 150 GiB XFS (`reflink=1`), `ulimit -n 1048576` |
| Profile & client | Custom pre-start JSON profile (exceeding `init`/`cluster` CLI provisioning caps of `1,024` instances/snapshots and default `3,600 s` lease max): loopback `127.0.0.1:19443`, `memoryPolicy: "measured-headroom"`, `memoryPoolBytes: 338.7 GiB`, `maxInstances: 16000`, `slots: 16000`, `maxSnapshots: 2000`, expanded `portMin..portMax` covering `>= maxInstances * (1 + len(httpPorts))` ports, `maxTimeoutSeconds >= 14400`, `startupCPUMilliPerVCPU: 500`, `maxConcurrentGuestRequests: 4096`, `Set probe_interfaces false` |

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

| Scenario | Result | Memory / latency breakdown |
| --- | --- | --- |
| **Active ceiling (`32 MiB`/VM, `python`)** | **`4,989` live VMs** (`94.7%` / `356.3 GiB` used, **`0` OOM**, `32/32` probes) | Final `11/500` creates returned `502`; FC PSS `54.54 MiB/VM` (`265.7 GiB`), helpers `10.43 MiB/VM` (`3.30` proxy + `7.13` audit = `50.8 GiB` / `52,022 MiB`), controller `909.6 MiB` RSS / `30,075` FDs, `list` `1,463.7 ms`, `89%` CPU idle |
| **Resident `pause → connect` at `4,490` VMs (90%)** | **100% pass** across `W = 1, 16, 64, 128, 256` + `3×64` cycles | `W=1`: `27.7 ms` / `396.2 ms`; `W=16`: `180 ms` (`84.2/s`) / `3.70 s`; `W=64`: `864.5 ms` / `14.99 s`; `W=256`: `3.46 s` (`70.0/s`) / `59.85 s` (`4.26/s`); `16/16` dirty-RAM holders alive |
| **Hibernate at `4,490` VMs (`ESSD PL1 ~200–250 MiB/s`)** | `W=1` `4.82 s` dump (`511 MiB`) / `3.43 s` restore; burst **`63/63`** into reclaimed RAM | 16-way parallel dumps hit `34/64` (`2.32 GiB`) and `63/128` (`4.29 GiB`) before `operationTimeoutSeconds=60s` (`502` on timed-out waves); `10/10` probes passed |
| **Full teardown (`4,490` VMs)** | **`4,490/4,490` in `131.98 s`** (`34.02/s`), **0 host residue** | P50 `563.6 ms`, P99 `926.6 ms` |
| **Idle `base` check** | **`1,500` recorded** (`1,908` live pre-release, `50/50` probes, `0` OOM) | FC PSS `10.97 MiB/VM`, helpers `13.69 MiB/VM` (`3.30` proxy + `10.39` audit), `~32.3 MiB/VM` host RAM delta, `97%` CPU idle |

#!/usr/bin/env bash
# Dedicated Linux KVM node only. See validation/qualification/README.md.
set -euo pipefail
umask 077

if [[ ${1:-} == --help ]]; then
    cat <<'HELP'
FC_BIN=/absolute/firecracker CELLGLEN_BIN=/absolute/cellglen \
WORKDIR=/absolute/private/test-deployment FC_SHA256="$TRUSTED_DIGEST" \
  qualify_fc_v119_shared_memfd.sh [matrix|unsafe-thp]
Optional: PYTHON (python3), CYCLES (100), TEMPLATE_ID (controller default).
Prepare WORKDIR/controller.json and WORKDIR/api-key; see README.md.
HELP
    exit 0
fi
phase=${1:-matrix}
if [[ $# -gt 1 || ( $phase != matrix && $phase != unsafe-thp ) ]]; then
    printf '%s\n' 'Expected matrix or unsafe-thp; see --help.' >&2
    exit 2
fi
: "${FC_BIN:?Set FC_BIN to the pinned Firecracker binary}"
: "${CELLGLEN_BIN:?Set CELLGLEN_BIN to the CellGlen binary}"
: "${WORKDIR:?Set WORKDIR to a dedicated private deployment directory}"
: "${FC_SHA256:?Set FC_SHA256 from a trusted release checksum}"
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
export PYTHONPATH="$repo/sdk/python/src${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONDONTWRITEBYTECODE=1
exec "${PYTHON:-python3}" -B - "$phase" "$FC_BIN" "$CELLGLEN_BIN" "$WORKDIR" "$FC_SHA256" <<'PY'
import hashlib
import ipaddress
import json
import math
import os
import re
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import httpx
from cellglen import CellGlenClient, HTTPError, NotFoundError


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def private_file(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_uid == os.getuid() and info.st_nlink == 1, f"Expected private 0600 file: {path.name}")
    return path


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def firecracker_pids():
    running = {}
    for path in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            argv = path.read_bytes().split(b"\0")
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
        if argv[0] and os.path.basename(argv[0]) in (b"firecracker", os.fsencode(fc.name)):
            index = argv.index(b"--id") + 1 if b"--id" in argv else 0
            running[int(path.parent.name)] = os.fsdecode(argv[index])
    return running


def rss(pid):
    data = Path(f"/proc/{pid}/status").read_text()
    match = re.search(r"^VmRSS:\s+(\d+) kB$", data, re.M)
    require(match is not None, "Could not read live process RSS")
    return int(match[1])


def ram_fds(pid, size):
    names = set()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            name = os.readlink(fd)
            if name.startswith("/memfd:") and fd.stat().st_size == size:
                names.add(fd.stat().st_ino)
        except (FileNotFoundError, ProcessLookupError):
            continue
    return names


def config_state(info):
    return info.cellglen_state or info.state


def guest(box, *argv):
    result = box.exec(argv, timeout_ms=20000)
    require(result.exit_code == 0 and not result.timed_out and not result.stdout_truncated,
            f"Guest command failed: {argv[0]}, exit {result.exit_code}")
    return result.stdout


def artifact(previous):
    new = set(snapshots.glob("*/hibernation.json")) - previous
    require(len(new) == 1, "Could not identify a unique new hibernation artifact")
    path = new.pop()
    meta = json.loads(path.read_text())
    require(meta["schema"] == "firecracker.hibernation/1" and meta["mode"] == "diff",
            "Expected a completed compact diff capture")
    require((path.parent / "complete").is_file(), "Capture is not committed")
    mem = path.parent / meta["memPayload"]["file"]
    with mem.open("rb") as stream:
        require(stream.read(8) == b"FCSDC1\n\0", "Expected FCSDC1 RAM diff")
    disk = path.parent / meta["rootfsPayload"]["file"]
    with subprocess.Popen(["zstd", "-dc", "--", str(disk)], stdout=subprocess.PIPE) as zstd:
        try:
            require(zstd.stdout.read(8) == b"FCSDF1\n\0", "Expected FCSDF1 rootfs diff")
        finally:
            if zstd.poll() is None:
                zstd.terminate()
    return meta["memLogicalBytes"]


def append_journal(event):
    with (run_dir / "resources.jsonl").open("a") as stream:
        stream.write(json.dumps(event) + "\n")
        stream.flush()
        os.fsync(stream.fileno())


def assert_absent(client, sandbox_id):
    try:
        client.get(sandbox_id)
    except NotFoundError:
        return
    raise RuntimeError("Deleted sandbox is still present in the controller")


def sample(client, service, mode, ordinal, *, shared):
    key = f"fc119-{run_dir.name}-{mode}-{ordinal}"
    append_journal({"mode": mode, "createKey": key})
    box = client.create(template_id, timeout=lease, idempotency_key=key, storageMode="none",
                        metadata={"qualification": key})
    try:
        append_journal({"mode": mode, "sandboxID": box.id, "createKey": key})
        # A new VM must never expose the previous VM's RAM or disk canary.
        guest(box, "test", "!", "-e", marker)
        guest(box, "test", "!", "-e", disk_marker)
        before = rss(service.pid)
        history = []
        for generation in (1, 2):
            if generation == 1:
                live_pids = [pid for pid, sid in firecracker_pids().items() if sid == box.id]
                require(len(live_pids) == 1, "Could not identify the running Firecracker process")
            guest(box, "dd", "if=/dev/urandom", f"of={marker}", "bs=1M", "count=8")
            box.put_file(disk_marker, os.urandom(32))
            digests = guest(box, "sha256sum", marker, disk_marker)
            previous = set(snapshots.glob("*/hibernation.json"))
            require(config_state(box.hibernate()) == "hibernated", "Sandbox did not hibernate")
            require(box.id not in firecracker_pids().values(), "Hibernate left a live Firecracker process")
            size = artifact(previous)
            fds_before = ram_fds(service.pid, size)
            require(not fds_before, "Guest RAM memfd persisted after hibernation")
            apply = time.monotonic_ns()
            require(config_state(box.resume()) == "running", "Sandbox did not resume")
            restore_ms = (time.monotonic_ns() - apply) / 1e6
            live_pids = [pid for pid, sid in firecracker_pids().items() if sid == box.id]
            require(len(live_pids) == 1, "Restore did not produce exactly one Firecracker process")
            require(guest(box, "sha256sum", marker, disk_marker) == digests,
                    f"Generation {generation} lost dirty memory or disk contents")
            fds = ram_fds(service.pid, size)
            require(len(fds) == int(shared), f"Unexpected SharedMemfd handoff in {mode} mode")
            current_rss = rss(service.pid)
            history.append({"generation": generation, "restoreMs": restore_ms, "firecrackerRssKiB": rss(live_pids[0]),
                            "controllerRssKiB": current_rss, "controllerRssDeltaKiB": current_rss - before,
                            "sharedMemfd": bool(fds)})
    finally:
        box.delete()
        assert_absent(client, box.id)
        require(box.id not in firecracker_pids().values(), "Delete left a live Firecracker process")
        if "size" in locals():
            require(not ram_fds(service.pid, size), "Delete leaked the guest RAM memfd")
        append_journal({"mode": mode, "deleted": box.id})
    return history


@contextmanager
def controller(mode):
    env = {**os.environ, "CELLGLEN_FC_SHARED_MEMFD": mode, "CELLGLEN_FC_MEM_BACKEND": "uffd"}
    with (run_dir / f"{mode}.log").open("wb") as log:
        with subprocess.Popen([str(cellglen), "serve", "controller", "-config", str(config_path)],
                              env=env, stdout=log, stderr=subprocess.STDOUT, start_new_session=True) as service:
            try:
                deadline = time.monotonic() + 60
                with httpx.Client(trust_env=False, verify=verify, timeout=2) as probe:
                    while True:
                        require(service.poll() is None, f"Controller exited during {mode} startup; see its private log")
                        try:
                            if probe.get(origin + "/readyz").is_success:
                                break
                        except httpx.TransportError:
                            pass
                        require(time.monotonic() < deadline, f"Controller was not ready in {mode} mode")
                        time.sleep(0.25)
                with CellGlenClient(origin, api_key, max_retries=0, timeout=request_timeout,
                                    transport=httpx.HTTPTransport(verify=verify, trust_env=False)) as client:
                    require(not client.list(limit=1).items and not firecracker_pids(),
                            "Dedicated test controller must start without retained sandboxes or VMMs")
                    yield client, service
            finally:
                if service.poll() is None:
                    service.terminate()
                    try:
                        service.wait(timeout=30)
                    except subprocess.TimeoutExpired:
                        service.kill()
                        service.wait()
                        raise RuntimeError("Controller did not stop gracefully; retained resources need inspection")


def incompatible_on():
    with controller("on") as (client, _):
        key = f"fc119-{run_dir.name}-unsafe-on"
        append_journal({"mode": "on", "createKey": key})
        box = None
        try:
            try:
                box = client.create(template_id, timeout=lease, storageMode="none", idempotency_key=key)
                append_journal({"mode": "on", "sandboxID": box.id, "createKey": key})
                require(config_state(box.hibernate()) == "hibernated", "Could not prepare incompatible restore")
                artifact(set())
            except HTTPError as error:
                if box is not None or error.status_code not in (502, 503):
                    raise
                # Template creation itself can use UFFD and fail before admission returns an ID.
            else:
                try:
                    box.resume()
                except HTTPError as error:
                    require(error.status_code in (502, 503), "Unexpected status for incompatible SharedMemfd")
                else:
                    raise RuntimeError("SharedMemfd=on did not fail closed on incompatible shmem THP")
            require(not firecracker_pids(), "Rejected UFFD start left a live Firecracker process")
        finally:
            if box is not None:
                box.delete()
                assert_absent(client, box.id)
                append_journal({"mode": "on", "deleted": box.id})
        require(not client.list(limit=1).items, "Rejected SharedMemfd operation left a sandbox")


def stats(values):
    ordered = sorted(values)
    return {f"p{p}": round(ordered[math.ceil(len(ordered) * p / 100) - 1], 3) for p in (50, 99)}


def measure(mode, count, shared):
    data = []
    with controller(mode) as (client, service), (run_dir / f"{mode}.jsonl").open("w") as samples:
        for ordinal in range(1, count + 1):
            rows = sample(client, service, mode, ordinal, shared=shared)
            samples.write(json.dumps({"cycle": ordinal, "restores": rows}) + "\n")
            samples.flush()
            data.extend(rows)
            if ordinal % 10 == 0 or ordinal == count:
                print(f"{mode}: {ordinal}/{count} cycles", flush=True)
    return {"cycles": count, "restores": len(data),
            **{column: stats([row[column] for row in data]) for column in
               ("restoreMs", "firecrackerRssKiB", "controllerRssKiB", "controllerRssDeltaKiB")}}


def interrupted(signum, _frame):
    # Unwind the active cycle and stop only the controller we started.
    raise SystemExit(128 + signum)


phase, fc_arg, cellglen_arg, work_arg, digest = sys.argv[1:]
require(all(Path(path).is_absolute() for path in (fc_arg, cellglen_arg, work_arg)), "Use absolute paths")
fc, cellglen, work = (Path(path).resolve(strict=True) for path in (fc_arg, cellglen_arg, work_arg))
require(all(path.is_file() and os.access(path, os.X_OK) for path in (fc, cellglen)), "Both binaries must be executable files")
require(re.fullmatch(r"[0-9a-fA-F]{64}", digest) and sha256(fc) == digest.lower(), "Firecracker SHA-256 mismatch")
banner = subprocess.check_output([str(fc), "--version"], text=True, timeout=10).splitlines()[0].strip()
require(re.fullmatch(r"(?:Firecracker\s+)?v?1\.19\.\d+(?:\+[\w.-]+)?", banner), "Expected a stable Firecracker v1.19.x release")
require(stat.S_ISCHR(Path("/dev/kvm").stat().st_mode), "No /dev/kvm character device")
require(work.is_dir() and work.stat().st_uid == os.getuid() and stat.S_IMODE(work.stat().st_mode) == 0o700,
        "WORKDIR must be owned by the service user and mode 0700")
config_path = private_file(work / "controller.json")
api_key = private_file(work / "api-key").read_text().strip()
config = json.loads(config_path.read_text())
worker = config["worker"]
require(not config.get("nodes") and not config.get("nodeRegistry", {}).get("enabled") and not config.get("postgresDsnFile"),
        "Use only a disposable embedded controller with its local database")
require(not config.get("tcpTlsListen"), "Do not configure a separate public TCP listener")
require(api_key and hashlib.sha256(api_key.encode()).hexdigest() == config.get("apiKeySha256"),
        "Qualification key does not match controller.json")
require(Path(worker["firecracker"]).resolve(strict=True) == fc, "Controller does not select FC_BIN")
helper = json.loads(Path("/etc/cellglen/vmm-helper.json").read_text())
require(Path(helper["firecracker"]).resolve(strict=True) == fc, "The VMM helper does not select FC_BIN")
home = Path(worker["home"]).resolve()
require(Path(helper["home"]).resolve() == home, "Worker and VMM helper must share the qualification runtime home")
require(home.is_relative_to(work) and Path(config["dataDir"]).resolve().is_relative_to(work),
        "Worker and controller state must be inside WORKDIR")
snapshots = home / "snapshots"
require(not set(snapshots.glob("*/hibernation.json")) and not firecracker_pids(),
        "Stop existing Firecracker workloads and use a clean qualification deployment")
subprocess.run(["zstd", "--version"], stdout=subprocess.DEVNULL, check=True, timeout=5)

host, port = config["listen"].rsplit(":", 1)
address = ipaddress.ip_address(host.strip("[]"))
require(address.is_loopback, "The qualification controller must listen on an explicit loopback IP")
port = int(port)
require(1 <= port <= 65535, "Controller port must be between 1 and 65535")
with socket.socket(socket.AF_INET6 if address.version == 6 else socket.AF_INET) as listener:
    listener.bind((str(address), port))
tls = bool(config.get("tls"))
origin = f"{'https' if tls else 'http'}://{config['listen']}"
verify = ssl.create_default_context(cafile=os.environ.get("SSL_CERT_FILE")) if tls else True
os.environ["NO_PROXY"] = "*"
os.environ["no_proxy"] = "*"

kernel = os.uname().release
version = re.match(r"^(\d+)\.(\d+)", kernel)
require(version is not None, f"Cannot determine kernel version from {kernel!r}")
major, minor = map(int, version.groups())
shmem_thp = Path("/sys/kernel/mm/transparent_hugepage/shmem_enabled")
policy = shmem_thp.read_text().strip() if shmem_thp.exists() else "unavailable"
safe = (major, minor) >= (6, 4) or (
    policy.count("[") == 1 and policy.count("]") == 1
    and any(tok in ("[never]", "[advise]") for tok in policy.split())
)
require(safe == (phase == "matrix"), "Matrix needs safe shmem THP; unsafe-thp needs an incompatible host policy on Linux <6.4")
cycles = int(os.environ.get("CYCLES", "100"))
require(1 <= cycles <= 10000, "CYCLES must be between 1 and 10000")
template_id = os.environ.get("TEMPLATE_ID") or config.get("templateId")
require(isinstance(template_id, str) and template_id, "Set TEMPLATE_ID or configure a default templateId")
lease = min(int(config["maxTimeoutSeconds"]), 900)
require(lease >= 120, "Controller must allow at least a 120-second sandbox lifetime")
request_timeout = int(worker["operationTimeoutSeconds"]) + 30
marker = "/dev/shm/cellglen-fc119-canary"
disk_marker = "/tmp/cellglen-fc119-canary"
run_dir = Path(tempfile.mkdtemp(prefix=f"fc119-{phase}-", dir=work))
print(f"Private qualification evidence: {run_dir}", flush=True)
for signum in (signal.SIGINT, signal.SIGTERM):
    signal.signal(signum, interrupted)
summary = {"phase": phase, "firecracker": banner, "firecrackerSHA256": digest.lower(), "kernel": kernel,
           "cellglenSHA256": sha256(cellglen), "shmemTHP": policy, "templateID": template_id}
if phase == "matrix":
    summary["off"] = measure("off", cycles, shared=False)
    summary["auto"] = measure("auto", cycles, shared=True)
    summary["on"] = measure("on", 1, shared=True)
    summary["firecrackerRssMedianSavingsKiB"] = (summary["off"]["firecrackerRssKiB"]["p50"]
                                                - summary["auto"]["firecrackerRssKiB"]["p50"])
else:
    incompatible_on()
    summary["onRejected"] = True
    summary["autoFallback"] = measure("auto", 1, shared=False)
require(not firecracker_pids(), "Qualification left a live Firecracker process")
summary["status"] = "smoke" if phase == "matrix" and cycles < 100 else "passed"
(run_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
print(json.dumps(summary, indent=2))
PY

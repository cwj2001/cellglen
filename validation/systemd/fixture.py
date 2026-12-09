#!/usr/bin/env python3
"""Synthetic foreground service. Used only by the explicitly gated manager CLI.

No native work. Every main/child blocks on a credential-checked custody handshake
before continuing. The sole child identity survives main generations in this
case's private directory; a restart never substitutes a different child.
"""
import json
import os
from pathlib import Path
import signal
import socket
import sys
import time


def identity(pid):
    text = Path(f"/proc/{pid}/stat").read_text()
    return {"pid": pid, "birth": int(text[text.rfind(")") + 2:].split()[19]),
            "cgroup": Path(f"/proc/{pid}/cgroup").read_text()}


def private_json(path, value, exclusive=False):
    flags = os.O_WRONLY | os.O_CREAT | (os.O_EXCL if exclusive else os.O_TRUNC)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w") as target:
        json.dump(value, target)
        target.flush()
        os.fsync(target.fileno())


def event(config, kind, **extra):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(10)
        channel.connect(config["socket"])
        message = {"token": config["token"], "kind": kind, **extra}
        channel.sendall(json.dumps(message).encode() + b"\n")
        if channel.recv(16) != b"owned\n":
            raise RuntimeError("custody not acknowledged")


def main():
    if (len(sys.argv) != 5
            or sys.argv[1] != "serve"
            or sys.argv[2] not in ("controller", "node-agent", "gateway")
            or sys.argv[3] != "-config"):
        return 64
    config = json.loads(Path(sys.argv[4]).read_text())
    directory = Path(sys.argv[4]).parent
    signal.signal(signal.SIGALRM, lambda *_: os._exit(71))
    signal.setitimer(signal.ITIMER_REAL, max(0.001, config["deadline"] - time.monotonic()))
    signal.signal(signal.SIGTERM, signal.SIG_IGN if config["mode"] in ("hung", "gateway")
                  else lambda *_: sys.exit(0))
    signal.signal(signal.SIGUSR1, lambda *_: os._exit(23))
    event(config, "main")
    if config["mode"] == "refusal":
        return 24
    child_record = directory / "child.json"
    if child_record.exists():
        original = json.loads(child_record.read_text())
        # Only the CLI holds the original pidfd. It validates this original
        # record before acknowledging reuse; never probe or adopt a recycled PID.
        event(config, "reuse", child=original)
    else:
        # The supervising CLI bounds each case to one main and one child.
        event(config, "fork_planned")
        child = os.fork()
        if child == 0:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            signal.signal(signal.SIGUSR1, signal.SIG_IGN)
            signal.setitimer(signal.ITIMER_REAL, max(0.001, config["deadline"] - time.monotonic()))
            original = identity(os.getpid())
            private_json(child_record, original, exclusive=True)
            event(config, "child")
            while True:
                signal.pause()
        # Disclose the original fork result too; no waitpid on any other PID.
        event(config, "fork", child=child)
    event(config, "ready")
    while True:
        signal.pause()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        # The manager owns this fixture's private journal stream; no raw secrets.
        raise SystemExit(70)

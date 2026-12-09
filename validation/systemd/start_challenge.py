#!/usr/bin/env python3
"""Private test-only StartUnit/JobRemoved receipt; no caller-selectable commands.

Copied beside one canonical budget case (2 or 5), then invoked with no arguments
by the nonroot collector through its existing authorized sudo. This is not an
installer, general privileged bus client, or stable start-limit-flag API.
"""
import ctypes as C
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys
import time


DESTINATION = b"org.freedesktop.systemd1"
OBJECT = b"/org/freedesktop/systemd1"
INTERFACE = b"org.freedesktop.systemd1.Manager"


class Unknown(Exception):
    pass


class BusError(C.Structure):
    _fields_ = [("name", C.c_char_p), ("message", C.c_char_p), ("_need_free", C.c_int)]


def material(path, uid, mode, directory=False):
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if (not kind(info.st_mode) or info.st_uid != uid or
            stat.S_IMODE(info.st_mode) != mode or (not directory and info.st_nlink != 1)):
        raise Unknown()
    return info


def own_unit():
    if len(sys.argv) != 1 or os.geteuid() != 0:
        raise Unknown()
    value = os.environ.get("SUDO_UID", "")
    if not re.fullmatch(r"[1-9][0-9]{0,9}", value):
        raise Unknown()
    uid = int(value)
    if uid > 4294967294 or uid == 65535:
        raise Unknown()
    source = Path(os.path.abspath(__file__))
    if source.name != "start_challenge.py":
        raise Unknown()
    case = source.parent
    if case.name not in ("2", "5"):
        raise Unknown()
    run = case.parent
    matched = re.fullmatch(r"run-([0-9a-f]{16})", run.name)
    if not matched:
        raise Unknown()
    for parent in source.parents:
        if stat.S_ISLNK(parent.lstat().st_mode):
            raise Unknown()
    material(source, uid, 0o600)
    for parent in (case, run, run.parent):
        material(parent, uid, 0o700, True)
    name = "cellglen-accept-" + matched.group(1) + "-" + case.name + ".service"
    original = case / name
    material(original, uid, 0o600)
    runtime = Path("/run/systemd/system")
    for parent in (Path("/run"), Path("/run/systemd"), runtime):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise Unknown()
    link = runtime / name
    before = link.lstat()
    if not stat.S_ISLNK(before.st_mode) or before.st_uid != 0 or os.readlink(link) != str(original):
        raise Unknown()
    fd = os.open(original, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        held = os.fstat(fd)
        after = original.lstat()
        target = link.stat()
        if ((held.st_dev, held.st_ino) != (after.st_dev, after.st_ino) or
                (held.st_dev, held.st_ino) != (target.st_dev, target.st_ino) or
                (before.st_dev, before.st_ino) != (link.lstat().st_dev, link.lstat().st_ino)):
            raise Unknown()
    finally:
        os.close(fd)
    return name


def receipt(unit, deadline):
    # ABI: upstream systemd252 src/systemd/sd-bus.h. Only the declared fixed
    # operation below is available; there is no dynamic method or destination.
    lib = C.CDLL("libsystemd.so.0")
    ptr, char, integer = C.c_void_p, C.c_char_p, C.c_int
    handler_type = C.CFUNCTYPE(integer, ptr, ptr, C.POINTER(BusError))
    definitions = {
        "sd_bus_open_system": ([C.POINTER(ptr)], integer),
        "sd_bus_set_method_call_timeout": ([ptr, C.c_uint64], integer),
        "sd_bus_add_match": ([ptr, C.POINTER(ptr), char, handler_type, ptr], integer),
        "sd_bus_call_method": ([ptr, char, char, char, char, C.POINTER(BusError), C.POINTER(ptr), char], integer),
        "sd_bus_message_read": ([ptr, char], integer),
        "sd_bus_process": ([ptr, C.POINTER(ptr)], integer),
        "sd_bus_wait": ([ptr, C.c_uint64], integer),
        "sd_bus_message_unref": ([ptr], ptr),
        "sd_bus_slot_unref": ([ptr], ptr),
        "sd_bus_close_unref": ([ptr], ptr),
        "sd_bus_error_free": ([C.POINTER(BusError)], None),
    }
    for name, (arguments, result) in definitions.items():
        function = getattr(lib, name)
        function.argtypes, function.restype = arguments, result
    bus, slot = ptr(), ptr()
    candidates = []
    invalid_signal = []

    def remaining():
        value = int((deadline - time.monotonic()) * 1000000)
        if value <= 0:
            raise Unknown()
        return value


    def checked(result):
        if result < 0:
            raise Unknown()
        return result

    def signal_received(message, _data, _error):
        # The message and its strings are borrowed; copy inside this callback.
        try:
            number = C.c_uint32()
            path, target, outcome = char(), char(), char()
            checked(lib.sd_bus_message_read(message, b"uoss", C.byref(number),
                                           C.byref(path), C.byref(target), C.byref(outcome)))
            copied = (number.value, path.value.decode("ascii"),
                      target.value.decode("ascii"), outcome.value.decode("ascii"))
            if copied[2] != unit:
                return 0
            if len(candidates) >= 4:
                raise Unknown()
            candidates.append(copied)
        except BaseException:
            invalid_signal.append(True)
        return 1

    callback = handler_type(signal_received)

    def call(member, signature=None, *arguments):
        checked(lib.sd_bus_set_method_call_timeout(bus, remaining()))
        error, reply = BusError(), ptr()
        try:
            checked(lib.sd_bus_call_method(bus, DESTINATION, OBJECT, INTERFACE,
                                           member, C.byref(error), C.byref(reply), signature, *arguments))
            return reply
        except BaseException:
            if reply:
                lib.sd_bus_message_unref(reply)
            raise
        finally:
            lib.sd_bus_error_free(C.byref(error))

    try:
        checked(lib.sd_bus_open_system(C.byref(bus)))
        checked(lib.sd_bus_set_method_call_timeout(bus, remaining()))
        match = ("type='signal',sender='org.freedesktop.systemd1',"
                 "path='/org/freedesktop/systemd1',interface='org.freedesktop.systemd1.Manager',"
                 "member='JobRemoved'").encode("ascii")
        checked(lib.sd_bus_add_match(bus, C.byref(slot), match, callback, None))
        reply = call(b"Subscribe")
        lib.sd_bus_message_unref(reply)
        reply = call(b"StartUnit", b"ss", char(unit.encode("ascii")), char(b"replace"))
        try:
            path = char()
            checked(lib.sd_bus_message_read(reply, b"o", C.byref(path)))
            requested = path.value.decode("ascii")
        finally:
            lib.sd_bus_message_unref(reply)
        found = re.fullmatch(r"/org/freedesktop/systemd1/job/([1-9][0-9]*)", requested)
        if not found:
            raise Unknown()
        number = int(found.group(1))
        while True:
            remaining()
            if invalid_signal:
                raise Unknown()
            for job_id, job_path, target, result in candidates:
                if job_path == requested:
                    if job_id != number or target != unit:
                        raise Unknown()
                    return {"version": 1, "kind": "manager_job_removed", "unit": unit,
                            "job": requested, "id": job_id, "result": result}
            count = len(candidates)
            progress = checked(lib.sd_bus_process(bus, None))
            if progress == 0 and len(candidates) == count and not invalid_signal:
                checked(lib.sd_bus_wait(bus, remaining()))
    finally:
        # Keep callback alive through slot removal; callback messages aren't ours.
        if slot:
            lib.sd_bus_slot_unref(slot)
        if bus:
            lib.sd_bus_close_unref(bus)


def main():
    # Kernel termination also bounds a blocked connect/Hello before method
    # timeout can be configured. Missing output is UNKNOWN, never a refusal.
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.setitimer(signal.ITIMER_REAL, 10)
    deadline = time.monotonic() + 10
    try:
        unit = own_unit()
        result = receipt(unit, deadline)
    except BaseException:
        result = {"version": 1, "kind": "unknown", "error": "challenge_receipt_unavailable"}
    try:
        os.write(1, (json.dumps(result, separators=(",", ":")) + "\n").encode())
    except OSError:
        return 1
    return 0 if result["kind"] == "manager_job_removed" else 1


if __name__ == "__main__":
    raise SystemExit(main())

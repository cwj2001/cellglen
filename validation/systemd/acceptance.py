#!/usr/bin/env python3
"""Optional REAL system-manager synthetic process acceptance; NOT native qualification.

Never discovered as an offline test. Invocation (only after separate approval):
  python3 validation/systemd/acceptance.py --run-dir EXISTING_PRIVATE_ABS \
    --stop-timeout-seconds 31 --restart-delay-seconds 1 --start-limit 3 \
    --cases hung_main,gateway_escalation,startup_refusal --execute-system-manager

Up to six sequential cases, selected by known unique --cases IDs in canonical
order (omission requests the full six): normal stop, same-name restart, crash
budget, hung main, gateway escalation, startup refusal. Max TWO fixture processes
live concurrently. Under the admitted unchanged systemd252/kernel/policy premise,
the full planned birth bound is 6*start_limit+5+1 (24 at budget3); the +1 is one
observed unexpected challenge hello, frozen before ACK and followed by cohort
abort. This is NOT a hard fork fence against backend/pre-exec/host faults.
One renderer invocation per selected case, exact unit bytes, unique basenames.
No persistent installation,
native/KVM/provider/PG/network, cgroup migration, foreign signals, journal reads,
manager-wide reset, or service policy overrides. Runtime links/reloads, starts,
stops, and exact-unit failed-state resets are real effects. Run files and raw
command streams remain private and retained, including after success.

The accepted finite policy subset is stop31..60, delay1..5, budget2..5. This is
admission for a bounded synthetic experiment, not a change to renderer policy.
The whole run has a 300-second absolute deadline, reserving stop_timeout+30
seconds for cleanup. Fixtures carry expiry alarms; a stopped unexpected main
may remain UNKNOWN if its original manager stop cannot be settled.
A single uncertain mutation is NEVER replayed: inspect the original unit. On
unexplained outcome stop cases, retain evidence, stop only the proven original
unit as safety cleanup, and signal only original pidfds. Unknown custody is not
reported as clean. No waitpid on manager-owned mains or their children.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shlex
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
RENDERER = ROOT / "operations/systemd/render.py"
FIXTURE = Path(__file__).with_name("fixture.py")
CHALLENGE = Path(__file__).with_name("start_challenge.py")
SYSTEMCTL = "/usr/bin/systemctl"
BUSCTL = "/usr/bin/busctl"
SUDO = "/usr/bin/sudo"
SYSTEM_RUNTIME = Path("/run/systemd/system")
SYSTEM_RUNTIME_PARENTS = (Path("/run"), Path("/run/systemd"), SYSTEM_RUNTIME)
QUALIFICATION = {
    "synthetic_process_semantics_only": True,
    "node_native_guest": "not_tested", "readiness": "not_tested",
    "journal_release_evidence": "not_tested", "physical_host": "not_tested",
    "five_row_core_chain": "not_established",
}
CASES = (("normal_stop", "node", "normal"),
         ("same_unit_restart", "node", "normal"),
         ("crash_budget", "node", "normal"),
         ("hung_main", "node", "hung"),
         ("gateway_escalation", "gateway", "gateway"),
         ("startup_refusal", "node", "refusal"))


class Failure(Exception):
    pass


class RefusalParser(argparse.ArgumentParser):
    def error(self, _message):
        raise Failure("invalid_arguments")

PULL_INS = ("Wants", "Requires", "BindsTo")
UNSUPPORTED_PULL_INS = ("Requisite", "Upholds")
STOP_PROPAGATION = ("RequiredBy", "RequisiteOf", "BoundBy", "ConsistsOf", "PropagatesStopTo")
EFFECT_PROPERTIES = ("Job", "DropInPaths", "OnFailure", "OnSuccess", "FailureAction",
                     "SuccessAction", "StartLimitAction", "JobTimeoutAction",
                     "PropagatesStopTo", "BoundBy", "ConsistsOf", "Conflicts", "ConflictedBy",
                     "Triggers", "TriggeredBy", "RequiredBy", "RequisiteOf", "StopWhenUnneeded",
                     "Following", *PULL_INS, *UNSUPPORTED_PULL_INS)
UNIT_NAME_ARRAY_PROPERTIES = frozenset((
    "Wants", "Requires", "BindsTo", "Requisite", "Upholds", "Conflicts", "ConflictedBy",
    "RequiredBy", "RequisiteOf", "BoundBy", "ConsistsOf", "PropagatesStopTo",
    "OnSuccess", "OnFailure", "Triggers", "TriggeredBy"))
MAX_DEPENDENCIES = 128
MAX_DEVICE_UNITS = 128
MAX_DEVICE_INVENTORY_BYTES = 1024 * 1024
SUPPORTED_START_SUFFIXES = (".service", ".slice", ".target", ".socket", ".timer",
                            ".path", ".mount", ".automount", ".scope", ".device")

ALL_CASE_IDS = tuple(case[0] for case in CASES)
BUDGET_CASE_IDS = frozenset(("crash_budget", "startup_refusal"))


def select_cases(value):
    if value is None:
        return ALL_CASE_IDS
    requested = value.split(",")
    if not requested or any(name not in ALL_CASE_IDS for name in requested) or len(set(requested)) != len(requested):
        raise Failure("invalid_case_selection")
    return tuple(name for name in ALL_CASE_IDS if name in requested)


def selected_outcome(selected, passed, cleanup):
    success = tuple(passed) == tuple(selected) and cleanup
    return {"ok": bool(success), "selected_cases": list(selected), "passed_cases": list(passed),
            "cases_passed": len(passed), "cases_total": len(selected),
            "full_matrix_cases_total": len(CASES),
            "full_matrix": bool(success and tuple(selected) == ALL_CASE_IDS)}


def selected_birth_bounds(selected, budget):
    children = sum(name != "startup_refusal" for name in selected)
    healthy_mains = sum(budget if name in BUDGET_CASE_IDS else 2 if name == "same_unit_restart" else 1
                        for name in selected)
    challenge_extra = int(any(name in BUDGET_CASE_IDS for name in selected))
    return {"max_main_births_healthy_path": healthy_mains, "max_child_births": children,
            "max_unexpected_challenge_mains": challenge_extra,
            "max_total_fixture_births": len(selected) * budget + children + challenge_extra}


def main_registration(existing, budget, challenge_dispatched, unexpected_already_seen):
    if existing < budget:
        return "ordinary"
    if existing == budget and challenge_dispatched and not unexpected_already_seen:
        return "challenge_extra"
    raise Failure("main_birth_bound_exceeded")


def budget_terminal(state, budget, original_main_pid, expected_exit):
    """Necessary terminal observations, not by themselves proof of refusal."""
    return (state.get("ActiveState") == "failed" and state.get("SubState") == "failed" and
            no_job(state) and state.get("MainPID") == "0" and state.get("NRestarts") == str(budget) and
            state.get("ExecMainPID") == str(original_main_pid) and
            state.get("ExecMainCode") == "1" and state.get("ExecMainStatus") == str(expected_exit) and
            state.get("CollectMode") == "inactive" and state.get("Restart") == "on-failure" and
            state.get("StartLimitBurst") == str(budget) and
            state.get("StartLimitIntervalUSec") in ("5min", "300s") and state.get("DropInPaths") == "")


def manager_receipt_result(receipt, unit):
    if (not isinstance(receipt, dict) or set(receipt) !=
            {"version", "kind", "unit", "job", "id", "result"} or
            receipt["version"] != 1 or receipt["kind"] != "manager_job_removed" or
            receipt["unit"] != unit or type(receipt["id"]) is not int or
            not 1 <= receipt["id"] <= 4294967295 or
            receipt["job"] != "/org/freedesktop/systemd1/job/" + str(receipt["id"])):
        raise Failure("excess_start_reply_unknown")
    if not isinstance(receipt["result"], str):
        raise Failure("excess_start_reply_unknown")
    return receipt["result"]


def assess_excess_start_refusal(before, after, receipt, budget, original_main_pid,
                               expected_exit, before_count, after_count, extra_seen, unit):
    if manager_receipt_result(receipt, unit) != "failed" or extra_seen:
        raise Failure("excess_start_not_refused")
    if (before_count != budget or after_count != budget or
            not budget_terminal(before, budget, original_main_pid, expected_exit) or
            not budget_terminal(after, budget, original_main_pid, expected_exit)):
        raise Failure("excess_start_refusal_unproven")

def no_job(state):
    """Missing job evidence is unknown; observed empty/zero means no job."""
    return state.get("Job") in ("", "0")


def settled(state):
    return no_job(state) and state.get("ActiveState") in ("inactive", "failed")


def cleanup_action(start_dispatched, stop_dispatched, state):
    """A possibly queued original start needs one stop, even while inactive."""
    if start_dispatched and not stop_dispatched:
        return "stop"
    if stop_dispatched:
        return "settled" if settled(state) else "wait"
    if not settled(state):
        raise Failure("unexpected_unstarted_unit_activity")
    return "settled"


def needs_failed_reset(state):
    """Inactive/collected units need no reset; missing settlement is not proof."""
    if not settled(state) or state.get("MainPID") != "0":
        raise Failure("original_job_not_settled")
    return state.get("ActiveState") == "failed"


def collected_unit_state(state):
    """Cache absence says nothing about release of the original runtime link."""
    return (state.get("LoadState") == "not-found" and not state.get("FragmentPath") and
            state.get("ActiveState") == "inactive" and no_job(state) and
            state.get("MainPID") == "0" and state.get("ControlGroup") == "")


def validate_dependency_name(name):
    # These are literal argv values following '--', not command options.
    if (not name or len(name) > 256 or len(os.fsencode(name)) > 255 or
            "/" in name or any(ord(char) < 33 or ord(char) == 127 for char in name)):
        raise Failure("invalid_dependency_name")
    return name


def decode_unit_names(value):
    """Invert v252 shell_maybe_quote(str, 0), without unit/C/Unicode unescaping."""
    if not isinstance(value, str):
        raise Failure("invalid_unit_name_array")
    try:
        names = shlex.split(value, comments=False, posix=True)
    except ValueError:
        raise Failure("invalid_unit_name_array") from None
    for name in names:
        validate_dependency_name(name)
        if re.fullmatch(r"[A-Za-z0-9:_.@\\-]+", name) is None:
            raise Failure("invalid_unit_name_array_character")
    return tuple(names)


def same_effective_snapshot(before, after):
    if before.keys() != after.keys():
        return False
    for key, value in before.items():
        other = after[key]
        if key in UNIT_NAME_ARRAY_PROPERTIES:
            value = frozenset(decode_unit_names(value))
            other = frozenset(decode_unit_names(other))
        if value != other:
            return False
    return True


def parse_device_inventory(raw):
    """Exact v252 busctl ListUnitsByPatterns asas reply, without alias rows."""
    if len(raw) > MAX_DEVICE_INVENTORY_BYTES:
        raise Failure("device_inventory_byte_bound_exceeded")
    try:
        message = json.loads(raw)
    except (ValueError, UnicodeError):
        raise Failure("invalid_device_inventory_schema") from None
    if (not isinstance(message, dict) or set(message) != {"type", "data"} or
            message["type"] != "a(ssssssouso)" or not isinstance(message["data"], list) or
            len(message["data"]) != 1 or not isinstance(message["data"][0], list)):
        raise Failure("invalid_device_inventory_schema")
    rows = message["data"][0]
    if len(rows) > MAX_DEVICE_UNITS:
        raise Failure("device_inventory_count_bound_exceeded")
    inventory, paths = {}, set()
    for row in rows:
        if (not isinstance(row, list) or len(row) != 10 or
                any(not isinstance(row[index], str) for index in (0, 1, 2, 3, 4, 5, 6, 8, 9)) or
                type(row[7]) is not int or not 0 <= row[7] <= 4294967295):
            raise Failure("invalid_device_inventory_schema")
        name = validate_dependency_name(row[0])
        if (not name.endswith(".device") or name in inventory or row[6] in paths or
                re.fullmatch(r"/org/freedesktop/systemd1/unit/[A-Za-z0-9_]+", row[6]) is None or
                row[2] not in ("loaded", "not-found") or row[3] not in ("active", "inactive", "failed") or
                (row[2] == "not-found" and row[3] != "inactive")):
            raise Failure("invalid_device_inventory_schema")
        if row[7] != 0 or row[8] != "" or row[9] != "/":
            raise Failure("device_inventory_job_not_empty")
        if row[5]:
            validate_dependency_name(row[5])
            if not row[5].endswith(".device"):
                raise Failure("unsupported_device_following")
        paths.add(row[6])
        inventory[name] = {"Id": name, "LoadState": row[2], "ActiveState": row[3],
                           "SubState": row[4], "Following": row[5],
                           "ObjectPath": row[6], "Job": "0"}
    return inventory


def parse_device_sysfs(raw):
    """get-property JSON carries a scalar string, not a message-body array."""
    if len(raw) > 8192:
        raise Failure("device_sysfs_byte_bound_exceeded")
    try:
        message = json.loads(raw)
    except (ValueError, UnicodeError):
        raise Failure("invalid_device_sysfs_schema") from None
    if (not isinstance(message, dict) or set(message) != {"type", "data"} or
            message["type"] != "s" or not isinstance(message["data"], str) or
            len(os.fsencode(message["data"])) > 4096):
        raise Failure("invalid_device_sysfs_schema")
    return message["data"]


def device_family(name, inventory):
    if inventory is None or name not in inventory or len(inventory) > MAX_DEVICE_UNITS:
        raise Failure("device_inventory_incomplete")
    sysfs = inventory[name].get("SysFSPath")
    if not isinstance(sysfs, str) or not sysfs:
        raise Failure("relevant_device_sysfs_missing")
    # Every canonical resident device must have an observed scalar property.
    # An observed empty property on an unrelated device is not a family member.
    if any(not isinstance(state.get("SysFSPath"), str) for state in inventory.values()):
        raise Failure("device_inventory_incomplete")
    for state in inventory.values():
        if (not no_job(state) or state.get("LoadState") not in ("loaded", "not-found") or
                state.get("ActiveState") not in ("active", "inactive", "failed")):
            raise Failure("device_inventory_state_or_job_unknown")
        following = state.get("Following", "")
        if following and (following not in inventory or not state["SysFSPath"] or
                          inventory[following]["SysFSPath"] != state["SysFSPath"]):
            raise Failure("device_inventory_following_incomplete")
    family = {member for member, state in inventory.items() if state["SysFSPath"] == sysfs}
    for member in family:
        state = inventory[member]
        if state.get("LoadState") != "loaded" or state.get("ActiveState") != "active" or not no_job(state):
            raise Failure("device_family_not_active_and_settled")
        if state.get("Following") and state["Following"] not in family:
            raise Failure("device_following_family_inconsistent")
    return family


def conflict_names(state):
    return set(decode_unit_names(state.get("Conflicts", ""))) | set(decode_unit_names(state.get("ConflictedBy", "")))


def stop_dependency_names(state):
    return set(name for key in STOP_PROPAGATION for name in decode_unit_names(state.get(key, "")))


def assess_redundant_stop(name, state, start_nodes):
    if name in start_nodes or not settled(state):
        raise Failure("effective_conflict_or_job_type_ambiguous")
    if name.endswith(".device"):
        raise Failure("unsupported_device_stop_following")
    if name.endswith(".swap") or not name.endswith(SUPPORTED_START_SUFFIXES) or state.get("Following"):
        raise Failure("unsupported_stop_transaction_unit_type")


def assess_start_safety(original, observations, device_inventory=None):
    """Conservative systemd252 START transaction subset, never a general planner."""
    if len(observations) > MAX_DEPENDENCIES:
        raise Failure("dependency_observation_bound_exceeded")
    for state in observations.values():
        if not no_job(state):
            raise Failure("dependency_job_unknown_or_pending")
        if state.get("LoadState") not in ("loaded", "not-found") or state.get("ActiveState") not in ("active", "inactive", "failed"):
            raise Failure("dependency_state_unknown")
        if state.get("LoadState") == "not-found" and state.get("ActiveState") != "inactive":
            raise Failure("dependency_state_unknown")
    root = observations[original]
    if root.get("LoadState") != "loaded" or root.get("ActiveState") not in ("inactive", "failed"):
        raise Failure("original_start_not_settled")
    if root.get("DropInPaths"):
        raise Failure("effective_dropins_not_reviewed")
    for key in ("OnFailure", "OnSuccess", "PropagatesStopTo", "BoundBy", "ConsistsOf", "Triggers", "TriggeredBy"):
        if decode_unit_names(root.get(key, "")):
            raise Failure("effective_unit_side_effects_not_reviewed")
    for key in ("RequiredBy", "RequisiteOf"):
        if key not in root or decode_unit_names(root[key]):
            raise Failure("effective_stop_dependents_not_empty")
    for key in PULL_INS:
        for dependency in decode_unit_names(root.get(key, "")):
            other = observations.get(dependency)
            if other is None:
                raise Failure("dependency_observation_missing")
            if other.get("LoadState") == "loaded" and other.get("StopWhenUnneeded") != "no":
                raise Failure("direct_dependency_may_stop_when_unneeded")
    for key in ("FailureAction", "SuccessAction", "StartLimitAction", "JobTimeoutAction"):
        if root.get(key, "none") not in ("", "none"):
            raise Failure("effective_manager_action_not_reviewed")
    # Expand the actual START pull-in closure first, including inactive jobs.
    # Conflict STOP closures are handled below, not traversed as START pull-ins.
    nodes, edges, pending = set(), set(), [original]
    while pending:
        name = pending.pop()
        if name in nodes:
            continue
        state = observations.get(name)
        if state is None:
            raise Failure("dependency_observation_missing")
        if any(decode_unit_names(state.get(key, "")) for key in UNSUPPORTED_PULL_INS):
            raise Failure("unsupported_transaction_relationship")
        if name.endswith(".swap") or not name.endswith(SUPPORTED_START_SUFFIXES):
            raise Failure("unsupported_transaction_unit_type")
        if name.endswith(".device"):
            family = device_family(name, device_inventory)
            for member in family:
                observed = observations.get(member)
                if observed is None or any(observed.get(key) != device_inventory[member].get(key)
                                           for key in ("LoadState", "ActiveState", "SubState", "Following")):
                    raise Failure("device_family_observation_incomplete")
                if member != name:
                    edges.add((name, member))
                    pending.append(member)
        elif state.get("Following"):
            raise Failure("unsupported_transaction_following")
        nodes.add(name)
        for key in PULL_INS:
            for dependency in decode_unit_names(state.get(key, "")):
                other = observations.get(dependency)
                if other is None:
                    raise Failure("dependency_observation_missing")
                if other.get("LoadState") == "not-found":
                    if key != "Wants":
                        raise Failure("required_dependency_unavailable")
                    continue
                edges.add((name, dependency))
                pending.append(dependency)
    stop_nodes = set()
    pending_stops = [conflict for name in nodes for conflict in conflict_names(observations[name])]
    while pending_stops:
        name = pending_stops.pop()
        if name in stop_nodes:
            continue
        state = observations.get(name)
        if state is None:
            raise Failure("stop_observation_missing")
        assess_redundant_stop(name, state, nodes)
        stop_nodes.add(name)
        # STOP propagation is expanded even on inactive nodes before v252
        # redundant-job removal. Active descendants cannot be hidden by GC.
        pending_stops.extend(stop_dependency_names(state))
    # v252 drops redundant foreign active START jobs and all incident edges.
    redundant = {name for name in nodes if name != original and observations[name]["ActiveState"] == "active"}
    remaining = nodes - redundant
    edges = {(source, target) for source, target in edges if source in remaining and target in remaining}
    # v252 GC is iterative indegree-zero pruning, NOT anchor reachability.
    # An orphan cycle deliberately survives this proof and therefore refuses.
    removed = set()
    while True:
        incoming = {target for _source, target in edges}
        orphaned = {name for name in remaining if name != original and name not in incoming}
        if not orphaned:
            break
        remaining -= orphaned
        removed |= orphaned
        edges = {(source, target) for source, target in edges if source in remaining and target in remaining}
    if remaining != {original}:
        raise Failure("foreign_transaction_job_would_survive")
    return {"start_nodes": sorted(nodes), "redundant_active": sorted(redundant),
            "garbage_collected": sorted(removed), "redundant_inactive_stops": sorted(stop_nodes)}


class PinnedUnitFragment:
    """Prove only the original source or its exact owned runtime-link spelling.

    Production hardcodes /run/systemd/system and root-owned trusted ancestors.
    Filesystem regressions explicitly supply their own nonprivileged directory
    and owner policy. No resolve(), alias search, or referent adoption is permitted.
    """
    def __init__(self, source, runtime_directory, unit, *, runtime_owner_uid, trusted_parents):
        self.source = Path(source)
        self.runtime_directory = Path(runtime_directory)
        self.runtime_link = self.runtime_directory / unit
        self.runtime_owner_uid = runtime_owner_uid
        self.trusted_parents = tuple(Path(path) for path in trusted_parents)
        if not self.trusted_parents or self.trusted_parents[-1] != self.runtime_directory:
            raise Failure("original_runtime_authority_invalid")
        self.uid = os.getuid()
        self.link_identity = None
        self.parent_authority = None
        self.fd = os.open(self.source, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            info = os.fstat(self.fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != self.uid or
                    stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise Failure("original_fragment_material_untrusted")
            self.identity = self.fingerprint(info)
            self.content = os.pread(self.fd, 65537, 0)
            if len(self.content) > 65536:
                raise Failure("original_fragment_size_exceeded")
            self.verify_source()
            self.runtime_parents()
            try:
                self.runtime_link.lstat()
            except FileNotFoundError:
                pass
            else:
                raise Failure("original_runtime_link_collision")
        except BaseException:
            os.close(self.fd)
            raise

    @staticmethod
    def fingerprint(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    def verify_source(self):
        before = self.fingerprint(self.source.lstat())
        held_before = self.fingerprint(os.fstat(self.fd))
        content = os.pread(self.fd, 65537, 0)
        held_after = self.fingerprint(os.fstat(self.fd))
        after = self.fingerprint(self.source.lstat())
        if not (before == held_before == held_after == after == self.identity) or content != self.content:
            raise Failure("original_fragment_identity_changed")

    @classmethod
    def trusted_parent_identities(cls, paths, owner_uid):
        identities = []
        for path in paths:
            info = path.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != owner_uid or
                    stat.S_IMODE(info.st_mode) & 0o022):
                raise Failure("original_runtime_parent_untrusted")
            identities.append(cls.fingerprint(info))
        return identities

    def runtime_parents(self):
        identities = self.trusted_parent_identities(self.trusted_parents, self.runtime_owner_uid)
        authority = [identity[:5] for identity in identities]
        if self.parent_authority is None:
            self.parent_authority = authority
        elif authority != self.parent_authority:
            raise Failure("original_runtime_parent_replaced")
        return identities

    def verify_runtime_link(self):
        parents_before = self.runtime_parents()
        before = self.runtime_link.lstat()
        if not stat.S_ISLNK(before.st_mode) or before.st_uid != self.runtime_owner_uid:
            raise Failure("original_runtime_link_untrusted")
        literal_target = os.readlink(self.runtime_link)
        self.verify_source()
        after = self.runtime_link.lstat()
        parents_after = self.runtime_parents()
        identity = self.fingerprint(before)
        if (literal_target != str(self.source) or identity != self.fingerprint(after) or
                parents_before != parents_after):
            raise Failure("original_runtime_link_changed")
        if self.link_identity is not None and identity != self.link_identity:
            raise Failure("original_runtime_link_replaced")
        self.link_identity = identity

    def verify_runtime_link_absent(self):
        before = self.runtime_parents()
        try:
            self.runtime_link.lstat()
        except FileNotFoundError:
            pass
        else:
            raise Failure("owned_runtime_link_retained")
        self.verify_source()
        if before != self.runtime_parents():
            raise Failure("original_runtime_parent_changed")

    def validate(self, fragment):
        if fragment == str(self.source):
            self.verify_source()
        elif fragment == str(self.runtime_link):
            self.verify_runtime_link()
        else:
            raise Failure("original_unit_fragment_changed")

    def close(self):
        os.close(self.fd)


def write_json(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as target:
        json.dump(value, target, sort_keys=True)
        target.write("\n")
        target.flush()
        os.fsync(target.fileno())


def proc_text(procfd, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=procfd)
    with os.fdopen(fd) as source:
        return source.read(65536)


def process_identity(pid, procfd):
    text = proc_text(procfd, "stat")
    return {"pid": pid, "birth": int(text[text.rfind(")") + 2:].split()[19]),
            "cgroup": proc_text(procfd, "cgroup")}


class Process:
    def __init__(self, pid, kind):
        self.pid, self.kind = pid, kind
        self.fd = os.pidfd_open(pid)
        self.procfd = None
        try:
            self.procfd = os.open(f"/proc/{pid}", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            self.original = process_identity(pid, self.procfd)
            if self.dead():
                raise Failure("process_exited_before_custody")
        except BaseException:
            os.close(self.fd)
            if self.procfd is not None:
                os.close(self.procfd)
            raise
        self.born = time.monotonic()

    def dead(self):
        return bool(select.select([self.fd], [], [], 0)[0])

    def unchanged(self):
        return not self.dead() and process_identity(self.pid, self.procfd) == self.original

    def send(self, sig):
        if not self.dead():
            if self.kind == "child" and not hasattr(self, "parent_original"):
                raise Failure("original_child_parent_unproven")
            if not self.unchanged():
                raise Failure("original_identity_changed")
            signal.pidfd_send_signal(self.fd, sig)

    def freeze_for_cleanup(self):
        self.send(signal.SIGSTOP)
        deadline = time.monotonic() + 2
        while not self.dead():
            text = proc_text(self.procfd, "stat")
            if text[text.rfind(")") + 2:].split()[0] in ("T", "t"):
                return
            if time.monotonic() >= deadline:
                break
            time.sleep(0.01)
        raise Failure("excess_main_stop_unconfirmed")


class Case:
    def __init__(self, runner, index, name, role, mode):
        self.runner, self.name, self.role, self.mode = runner, name, role, mode
        self.directory = runner.directory / str(index)
        self.directory.mkdir(mode=0o700)
        self.unit = f"cellglen-accept-{runner.token}-{index}.service"
        self.token = uuid.uuid4().hex
        self.path = self.directory / self.unit
        self.fragment = None
        self.processes, self.events = [], []
        self.listener = None
        self.link_attempted = False
        self.start_dispatched = False
        self.stop_dispatched = False
        self.custody_unknown = False
        self.mutation_uncertain = False
        self.sequence = 0
        self.challenge_dispatched = False
        self.challenge_extra_main = None
        self.pending_controls = []
        self.helper = self.directory / "start_challenge.py"
        self.helper_identity = None
        self.helper_content = None

    def log(self, event):
        self.events.append(event)
        self.runner.evidence.write(json.dumps({"case": self.name, **event}, sort_keys=True) + "\n")
        self.runner.evidence.flush()
        os.fsync(self.runner.evidence.fileno())

    def command(self, arguments, timeout=10, mutation=False, custody_poll=False):
        remaining = self.runner.remaining()
        if remaining <= 0:
            raise Failure("overall_deadline_exhausted")
        timeout = min(timeout, remaining)
        command = [SYSTEMCTL, "--system", "--no-pager", "--no-ask-password", *arguments]
        if custody_poll:
            if not mutation or arguments != ["challenge"] or self.name not in BUDGET_CASE_IDS:
                raise Failure("invalid_challenge_command")
            self.verify_helper()
            command = [SUDO, "-n", "/usr/bin/python3", "-I", "-B", str(self.helper)]
        elif mutation:
            allowed = (
                ["link", "--runtime", "--", str(self.path)],
                ["start", "--no-block", "--", self.unit],
                ["stop", "--no-block", "--", self.unit],
                ["reset-failed", "--", self.unit],
                ["disable", "--runtime", "--", self.unit],
            )
            if arguments not in allowed:
                raise Failure("foreign_or_unknown_mutation_refused")
            command = [SUDO, "-n", *command]
        self.sequence += 1
        stem = self.directory / ("command-" + str(self.sequence))
        stdout_fd = os.open(str(stem) + ".stdout", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        stderr_fd = os.open(str(stem) + ".stderr", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        self.log({"event": "dispatch", "operation": arguments[0]})
        with os.fdopen(stdout_fd, "wb") as out, os.fdopen(stderr_fd, "wb") as err:
            try:
                if not custody_poll:
                    completed = subprocess.run(command, stdout=out, stderr=err, timeout=timeout,
                                               env=self.runner.environment)
                    code = completed.returncode
                else:
                    # This is a synchronous manager start, but its fixture
                    # custody socket must be serviced while the reply is pending.
                    process = subprocess.Popen(command, stdout=out, stderr=err, env=self.runner.environment)
                    try:
                        deadline = time.monotonic() + timeout
                        while process.poll() is None:
                            while self.receive():
                                pass
                            if time.monotonic() >= deadline:
                                raise subprocess.TimeoutExpired(command, timeout)
                            time.sleep(0.01)
                        code = process.wait()
                        while self.receive():
                            pass
                    except BaseException:
                        if process.poll() is None:
                            try:
                                process.kill()
                                process.wait(timeout=1)
                            except (OSError, subprocess.TimeoutExpired):
                                self.pending_controls.append(process)
                                self.mutation_uncertain = True
                                self.log({"event": "unsettled_challenge_client", "pid": process.pid})
                        raise
            except subprocess.TimeoutExpired:
                code = None
        self.log({"event": "command_result", "operation": arguments[0], "code": code})
        return code, Path(str(stem) + ".stdout")

    def verify_helper(self):
        fd = os.open(self.helper, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            if (PinnedUnitFragment.fingerprint(info) != self.helper_identity or
                    PinnedUnitFragment.fingerprint(self.helper.lstat()) != self.helper_identity or
                    info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600 or
                    info.st_nlink != 1 or os.read(fd, 65537) != self.helper_content):
                raise Failure("challenge_helper_identity_changed")
        finally:
            os.close(fd)

    def mutate(self, arguments):
        try:
            result = self.command(arguments, mutation=True)
        except BaseException:
            self.mutation_uncertain = True
            raise
        if result[0] != 0:
            self.mutation_uncertain = True
        return result

    def show(self):
        properties = ("Id,FragmentPath,LoadState,ActiveState,SubState,Result,MainPID,"
                      "NRestarts,ControlGroup,InvocationID,ExecMainPID,ExecMainCode,ExecMainStatus,"
                      "CollectMode,Restart,StartLimitBurst,StartLimitIntervalUSec,"
                      + ",".join(EFFECT_PROPERTIES))
        code, raw = self.command(["show", "--property=" + properties, "--", self.unit])
        values = dict(line.split("=", 1) for line in raw.read_text().splitlines() if "=" in line)
        if code != 0 and not (code == 4 and values.get("LoadState") == "not-found"):
            raise Failure("original_unit_lookup_failed")
        if values.get("Id") != self.unit:
            raise Failure("original_unit_identity_unproven")
        fragment = values.get("FragmentPath", "")
        if fragment:
            if self.fragment is None:
                raise Failure("original_unit_fragment_unpinned")
            self.fragment.validate(fragment)
        self.log({"event": "original_lookup", "state": values})
        return values

    def owned(self):
        values = self.show()
        if not values.get("FragmentPath") or values.get("LoadState") != "loaded" or self.fragment is None:
            raise Failure("original_unit_link_unproven")
        self.fragment.verify_runtime_link()
        return values

    def cleanup_state(self):
        if self.fragment is None:
            raise Failure("original_unit_fragment_unpinned")
        self.fragment.verify_runtime_link()
        values = self.show()
        if values.get("FragmentPath"):
            if values.get("LoadState") != "loaded":
                raise Failure("original_unit_link_unproven")
        elif not collected_unit_state(values) or any(not process.dead() for process in self.processes):
            raise Failure("original_collected_state_unproven")
        if settled(values) and values.get("MainPID") != "0":
            raise Failure("original_current_main_unsettled")
        self.fragment.verify_runtime_link()
        return values

    def device_metadata(self, object_path=None):
        """Only two fixed unprivileged read-only D-Bus operations are available."""
        command = [BUSCTL, "--system", "--auto-start=no",
                   "--allow-interactive-authorization=no", "--json=short", "--no-pager", "--timeout=5"]
        if object_path is None:
            operation, maximum = "device_inventory", MAX_DEVICE_INVENTORY_BYTES
            command.extend(["call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
                            "org.freedesktop.systemd1.Manager", "ListUnitsByPatterns",
                            "asas", "0", "1", "*.device"])
        else:
            if re.fullmatch(r"/org/freedesktop/systemd1/unit/[A-Za-z0-9_]+", object_path) is None:
                raise Failure("invalid_device_object_path")
            operation, maximum = "device_sysfs", 8192
            command.extend(["get-property", "org.freedesktop.systemd1", object_path,
                            "org.freedesktop.systemd1.Device", "SysFSPath"])
        remaining = self.runner.remaining()
        if remaining <= 0:
            raise Failure("overall_deadline_exhausted")
        self.sequence += 1
        stem = self.directory / ("metadata-" + str(self.sequence))
        stdout_path, stderr_path = Path(str(stem) + ".stdout"), Path(str(stem) + ".stderr")
        self.log({"event": "metadata_dispatch", "operation": operation})
        with open(stdout_path, "xb") as out, open(stderr_path, "xb") as err:
            try:
                result = subprocess.run(command, stdout=out, stderr=err,
                                        timeout=min(5, remaining), env=self.runner.environment)
            except subprocess.TimeoutExpired:
                raise Failure("device_metadata_unavailable") from None
        if result.returncode != 0:
            raise Failure("device_metadata_unavailable")
        with open(stdout_path, "rb") as source:
            raw = source.read(maximum + 1)
        if len(raw) > maximum:
            raise Failure("device_metadata_byte_bound_exceeded")
        return raw

    def read_device_inventory(self):
        inventory = parse_device_inventory(self.device_metadata())
        for name in sorted(inventory):
            state = inventory[name]
            state["SysFSPath"] = parse_device_sysfs(self.device_metadata(state["ObjectPath"]))
        self.log({"event": "canonical_device_inventory", "devices": inventory})
        return inventory

    def preflight_dependencies(self):
        observations = {}
        inventory = None

        def read_state(name):
            if name == self.unit:
                return self.owned()
            validate_dependency_name(name)
            properties = "Id,LoadState,ActiveState,SubState," + ",".join(EFFECT_PROPERTIES)
            code, raw = self.command(["show", "--property=" + properties, "--", name])
            state = dict(line.split("=", 1) for line in raw.read_text().splitlines() if "=" in line)
            if code != 0 and not (code == 4 and state.get("LoadState") == "not-found"):
                raise Failure("dependency_observation_failed")
            if state.get("Id") != name:
                raise Failure("dependency_alias_not_reviewed")
            self.log({"event": "effective_dependency", "state": state})
            return state

        def observe(name):
            if name not in observations:
                if len(observations) >= MAX_DEPENDENCIES:
                    raise Failure("dependency_observation_bound_exceeded")
                observations[name] = read_state(name)
            return observations[name]

        pending, expanded = [self.unit], set()
        pending_stops, expanded_stops = [], set()
        while pending:
            name = pending.pop()
            if name in expanded:
                continue
            state = observe(name)
            expanded.add(name)
            if state.get("LoadState") != "loaded":
                continue
            if any(decode_unit_names(state.get(key, "")) for key in UNSUPPORTED_PULL_INS):
                raise Failure("unsupported_transaction_relationship")
            if name.endswith(".swap") or not name.endswith(SUPPORTED_START_SUFFIXES):
                raise Failure("unsupported_transaction_unit_type")
            if name.endswith(".device"):
                if inventory is None:
                    inventory = self.read_device_inventory()
                for member in device_family(name, inventory):
                    observe(member)
                    pending.append(member)
            elif state.get("Following"):
                raise Failure("unsupported_transaction_following")
            for conflict in conflict_names(state):
                observe(conflict)
                pending_stops.append(conflict)
            for key in PULL_INS:
                for dependency in decode_unit_names(state.get(key, "")):
                    other = observe(dependency)
                    if other.get("LoadState") == "loaded":
                        pending.append(dependency)
        while pending_stops:
            name = pending_stops.pop()
            if name in expanded_stops:
                continue
            state = observe(name)
            assess_redundant_stop(name, state, expanded)
            expanded_stops.add(name)
            for dependency in stop_dependency_names(state):
                observe(dependency)
                pending_stops.append(dependency)
        proof = assess_start_safety(self.unit, observations, inventory)
        self.log({"event": "systemd252_transaction_admission", **proof})
        # A stable manager/configuration is a premise, not a version-derived
        # promise. Reobserve all <=128 identities, including root and frontier.
        for name, previous in observations.items():
            fresh = read_state(name)
            if not same_effective_snapshot(previous, fresh):
                raise Failure("effective_transaction_state_changed")
        if inventory is not None and self.read_device_inventory() != inventory:
            raise Failure("device_inventory_or_family_changed")

    def prepare(self):
        binaries = self.directory / "bin"
        binaries.mkdir(mode=0o700)
        # Exact fixture bytes; no wrapper, shell, unit override or external binary input.
        source = FIXTURE.read_text()
        if source.startswith("#!/usr/bin/env python3\n"):
            source = "#!" + sys.executable + " -I\n" + source.split("\n", 1)[1]
        target = binaries / "cellglen"
        target.write_text(source)
        target.chmod(0o700)
        if self.name in BUDGET_CASE_IDS:
            data = CHALLENGE.read_bytes()
            if len(data) > 65536:
                raise Failure("challenge_helper_size_exceeded")
            fd = os.open(self.helper, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as target:
                target.write(data)
                target.flush()
                os.fsync(target.fileno())
            self.helper_identity = PinnedUnitFragment.fingerprint(self.helper.lstat())
            self.helper_content = data
        address = str(self.directory / "s")
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(address)
        os.chmod(address, 0o600)
        self.listener.listen(4)
        self.listener.setblocking(False)
        config = {"socket": address, "token": self.token, "mode": self.mode,
                  "deadline": self.runner.deadline}
        for role in ("controller", "node", "gateway"):
            write_json(self.directory / (role + ".json"), config)
        output = self.directory / "generated"
        command = [sys.executable, str(RENDERER), "--uid", str(os.getuid()),
                   "--bin-dir", str(binaries), "--config-dir", str(self.directory),
                   "--output-dir", str(output), "--stop-timeout-seconds", str(self.runner.stop),
                   "--restart-delay-seconds", str(self.runner.delay), "--start-limit", str(self.runner.budget)]
        with open(self.directory / "renderer.stdout", "xb") as out, open(self.directory / "renderer.stderr", "xb") as err:
            result = subprocess.run(command, stdout=out, stderr=err, timeout=10,
                                    env=self.runner.environment)
        if result.returncode != 0:
            raise Failure("renderer_refused")
        # Rename only the selected unit basename. Its bytes are untouched.
        (output / ("cellglen-" + self.role + ".service")).rename(self.path)
        self.fragment = PinnedUnitFragment(
            self.path, SYSTEM_RUNTIME, self.unit, runtime_owner_uid=0,
            trusted_parents=SYSTEM_RUNTIME_PARENTS)
        self.log({"event": "original_fragment_pinned", "identity": self.fragment.identity,
                  "sha256": hashlib.sha256(self.fragment.content).hexdigest(),
                  "runtime_link": str(self.fragment.runtime_link)})
        before = self.show()
        if before.get("LoadState") != "not-found" or before.get("FragmentPath"):
            raise Failure("unique_unit_collision")
        self.link_attempted = True
        code, _ = self.mutate(["link", "--runtime", "--", str(self.path)])
        # Link dispatch is not replayed even if the command reply is uncertain.
        self.owned()
        if code != 0:
            self.mutation_uncertain = True
            raise Failure("runtime_link_reply_uncertain")

    def receive(self):
        if self.listener is None or not select.select([self.listener], [], [], 0)[0]:
            return False
        connection, _ = self.listener.accept()
        with connection:
            connection.settimeout(2)
            pid, uid, _gid = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid != os.getuid():
                raise Failure("unexpected_peer_uid")
            data = b""
            while not data.endswith(b"\n") and len(data) <= 4096:
                chunk = connection.recv(4096)
                if not chunk:
                    break
                data += chunk
            message = json.loads(data)
            if message.get("token") != self.token:
                raise Failure("unexpected_peer_token")
            kind = message.get("kind")
            process = next((p for p in self.processes if p.pid == pid and not p.dead()), None)
            extra_main = False
            if kind in ("main", "child"):
                if process is not None:
                    raise Failure("duplicate_process_handshake")
                if sum(not p.dead() for p in self.processes) >= 2:
                    raise Failure("concurrent_process_bound_exceeded")
                if kind == "child" and any(p.kind == "child" for p in self.processes):
                    raise Failure("duplicate_child_birth")
                if kind == "main":
                    registration = main_registration(
                        len(self.mains()), self.runner.budget, self.challenge_dispatched,
                        self.runner.unexpected_challenge_main)
                    extra_main = registration == "challenge_extra"
                    if extra_main:
                        self.runner.unexpected_challenge_main = True
                if kind == "main" and self.mains() and self.mode != "refusal":
                    previous = self.mains()[-1]
                    if not self.ready(len(self.mains())) or not previous.dead() or not self.child().unchanged():
                        raise Failure("restart_original_custody_unsettled")
                process = Process(pid, kind)
                self.processes.append(process)
                if kind == "child":
                    text = proc_text(process.procfd, "stat")
                    parent_pid = int(text[text.rfind(")") + 2:].split()[1])
                    parents = [p for p in self.mains() if p.pid == parent_pid and p.unchanged()]
                    if len(parents) != 1 or parents[0].original["cgroup"] != process.original["cgroup"]:
                        raise Failure("original_child_parent_unproven")
                    process.parent_original = parents[0].original
                    self.log({"event": "child_parent_birth", "child": process.original,
                              "parent": process.parent_original})
                if not any(line.split(":", 2)[-1] == "/" + self.unit or
                           line.split(":", 2)[-1].endswith("/" + self.unit)
                           for line in process.original["cgroup"].splitlines()):
                    raise Failure("unexpected_service_cgroup")
                if extra_main:
                    if process.original["cgroup"] != self.mains()[0].original["cgroup"]:
                        raise Failure("excess_main_original_cgroup_changed")
                    self.challenge_extra_main = process
                    # No ACK, disk log, or connection close before kernel-stop
                    # confirmation: this main cannot exit/restart/fork first.
                    process.freeze_for_cleanup()
                    self.log({"event": "excess_main_stopped", "identity": process.original})
            elif process is None or process.kind != "main":
                raise Failure("untracked_event_sender")
            if kind == "reuse":
                children = [p for p in self.processes if p.kind == "child"]
                if len(children) != 1 or message.get("child") != children[0].original or not children[0].unchanged():
                    raise Failure("original_child_not_preserved")
            elif kind == "fork":
                self.log({"event": "original_fork", "parent": pid, "child": message.get("child")})
            elif kind not in ("main", "child", "ready", "fork_planned"):
                raise Failure("unexpected_fixture_event")
            self.log({"event": kind, "identity": process.original, "time": time.monotonic()})
            if extra_main:
                return True
            connection.sendall(b"owned\n")
        return True

    def wait(self, predicate, seconds):
        deadline = time.monotonic() + seconds
        while True:
            if self.runner.remaining() <= 0:
                raise Failure("overall_deadline_exhausted")
            while self.receive():
                pass
            if predicate():
                return
            if time.monotonic() >= deadline:
                raise Failure("bounded_wait_expired")
            time.sleep(0.05)

    def mains(self):
        return [p for p in self.processes if p.kind == "main"]

    def child(self):
        children = [p for p in self.processes if p.kind == "child"]
        if len(children) != 1:
            raise Failure("original_child_custody_missing")
        return children[0]

    def ready(self, count):
        return sum(event["event"] == "ready" for event in self.events) >= count

    def start(self):
        self.preflight_dependencies()
        self.stop_dispatched = False
        self.start_dispatched = True
        code, _ = self.mutate(["start", "--no-block", "--", self.unit])
        # Query the same operation's unit, never start another or replay start.
        values = self.owned()
        if code != 0:
            self.mutation_uncertain = True
            raise Failure("start_reply_uncertain")
        return values

    def stop(self, check_semantics=True):
        observe = self.owned if check_semantics else self.cleanup_state
        observe()
        if self.stop_dispatched:
            raise Failure("stop_already_dispatched")
        self.stop_dispatched = True
        code, _ = self.mutate(["stop", "--no-block", "--", self.unit])
        observe()
        if code != 0:
            self.mutation_uncertain = True
            raise Failure("stop_reply_uncertain")
        self.wait(lambda: all(p.dead() for p in self.mains()), self.runner.stop + 10)
        self.wait(lambda: settled(observe()), 5)
        values = observe()
        if values.get("MainPID") != "0":
            raise Failure("original_current_main_unsettled")
        if not check_semantics:
            return
        if self.mains() and values.get("ExecMainPID") != str(self.mains()[-1].pid):
            raise Failure("stop_original_main_identity_unproven")
        if self.mode in ("hung", "gateway"):
            if (values.get("Result"), values.get("ExecMainCode"), values.get("ExecMainStatus")) != ("timeout", "2", "9"):
                raise Failure("main_sigkill_timeout_not_observed")
        elif self.mains() and values.get("ExecMainStatus") != "0":
            raise Failure("normal_stop_was_not_clean")

    def check_main(self):
        current = [p for p in self.mains() if not p.dead()]
        if len(current) != 1:
            raise Failure("main_custody_not_unique")
        values = self.owned()
        if values.get("MainPID") != str(current[0].pid):
            raise Failure("manager_main_pid_mismatch")
        group = values.get("ControlGroup")
        if not group or not any(line.split(":", 2)[-1] == group
                                for line in current[0].original["cgroup"].splitlines()):
            raise Failure("manager_cgroup_mismatch")
        return current[0]

    def execute(self):
        self.prepare()
        self.start()
        if self.mode == "refusal":
            self.wait(lambda: len(self.mains()) == self.runner.budget and all(p.dead() for p in self.mains()),
                      self.runner.budget * (self.runner.delay + 5) + 10)
            if any(p.kind == "child" for p in self.processes) or any(e["event"] == "ready" for e in self.events):
                raise Failure("refused_start_claimed_ready")
            self.verify_budget()
            return
        self.wait(lambda: self.ready(1) and any(p.kind == "child" for p in self.processes), 10)
        original_child = self.child()
        main = self.check_main()
        if self.name == "crash_budget":
            for count in range(1, self.runner.budget + 1):
                self.wait(lambda: self.ready(count), self.runner.delay + 10)
                main = self.check_main()
                self.log({"event": "crash_signal", "pid": main.pid, "time": time.monotonic()})
                main.send(signal.SIGUSR1)
                self.wait(main.dead, 5)
            self.verify_budget()
            if not original_child.unchanged():
                raise Failure("crash_lost_original_child")
        elif self.name == "same_unit_restart":
            self.stop()
            if not original_child.unchanged():
                raise Failure("stop_lost_original_child")
            self.start()
            self.wait(lambda: self.ready(2), self.runner.delay + 10)
            self.check_main()
            if len(self.mains()) != 2 or not original_child.unchanged() or not any(e["event"] == "reuse" for e in self.events):
                raise Failure("restart_did_not_preserve_original_child")
            self.stop()
        else:
            started = time.monotonic()
            self.stop()
            if self.mode in ("hung", "gateway") and time.monotonic() - started < self.runner.stop - 1:
                raise Failure("timeout_escalation_not_observed")
            if self.mode == "gateway":
                self.wait(original_child.dead, 5)
            elif not original_child.unchanged():
                raise Failure("node_stop_lost_original_child")
        self.log({"event": "case_observations_complete"})

    def verify_budget(self):
        if len(self.mains()) != self.runner.budget:
            raise Failure("incorrect_start_count")
        starts = [e["time"] for e in self.events if e["event"] == "main"]
        for earlier, later in zip(starts, starts[1:]):
            if later - earlier < self.runner.delay - 0.1:
                raise Failure("restart_delay_not_observed")
        if self.name not in BUDGET_CASE_IDS or any(not process.dead() for process in self.mains()):
            raise Failure("budget_main_completion_unproven")
        original = self.mains()[-1].pid
        expected_exit = 24 if self.mode == "refusal" else 23
        self.wait(lambda: budget_terminal(self.owned(), self.runner.budget, original, expected_exit),
                  self.runner.delay + 10)
        self.preflight_dependencies()
        before = self.owned()
        if not budget_terminal(before, self.runner.budget, original, expected_exit):
            raise Failure("budget_terminal_changed_before_challenge")
        if self.name == "crash_budget" and not self.child().unchanged():
            raise Failure("crash_lost_original_child")
        if self.challenge_dispatched:
            raise Failure("excess_start_challenge_already_dispatched")
        self.start_dispatched, self.stop_dispatched = True, False
        self.challenge_dispatched = True
        self.log({"event": "excess_start_challenge", "terminal_before": before})
        try:
            completion, received = self.command(["challenge"], mutation=True, custody_poll=True)
        except BaseException:
            self.mutation_uncertain = True
            raise
        if completion != 0:
            self.mutation_uncertain = True
            raise Failure("excess_start_reply_unknown")
        try:
            with open(received, "rb") as source:
                raw = source.read(16385)
            if len(raw) > 16384:
                raise Failure("excess_start_reply_unknown")
            receipt = json.loads(raw)
            outcome = manager_receipt_result(receipt, self.unit)
        except (ValueError, OSError, Failure):
            self.mutation_uncertain = True
            raise Failure("excess_start_reply_unknown") from None
        self.log({"event": "manager_challenge_receipt", "receipt": receipt})
        if outcome == "done":
            try:
                self.wait(lambda: self.challenge_extra_main is not None, 5)
            except BaseException:
                self.mutation_uncertain = True
                raise Failure("unexpected_start_prehandshake_custody_unknown") from None
        if outcome != "failed":
            if outcome != "done":
                self.mutation_uncertain = True
            raise Failure("excess_start_not_refused")
        end = time.monotonic() + self.runner.delay + 1
        after = self.owned()
        while True:
            while self.receive():
                pass
            assess_excess_start_refusal(
                before, after, receipt, self.runner.budget, original, expected_exit,
                self.runner.budget, len(self.mains()), self.challenge_extra_main is not None, self.unit)
            if any(not process.dead() for process in self.mains()):
                raise Failure("excess_start_main_custody_unsettled")
            if self.name == "crash_budget" and not self.child().unchanged():
                raise Failure("crash_lost_original_child")
            if time.monotonic() >= end:
                break
            if self.runner.remaining() <= 0:
                raise Failure("overall_deadline_exhausted")
            time.sleep(0.05)
            after = self.owned()
        self.log({"event": "excess_start_refused", "receipt": receipt, "terminal_after": after,
                  "main_count": len(self.mains()), "internal_start_limit_flag": "not_claimed"})

    def cleanup(self):
        clean = True
        self.runner.cleaning = True
        try:
            if self.link_attempted:
                action = cleanup_action(self.start_dispatched, self.stop_dispatched, self.cleanup_state())
                if action == "stop":
                    self.stop(check_semantics=False)
                elif action == "wait":
                    self.wait(lambda: settled(self.cleanup_state()), self.runner.stop + 10)
                if not settled(self.cleanup_state()):
                    raise Failure("original_job_not_settled")
            # Original pidfds only. Manager-owned processes are not ours to reap.
            while self.listener is not None and self.receive():
                pass
            for process in self.processes:
                process.send(signal.SIGKILL)
            self.wait(lambda: all(p.dead() for p in self.processes), 5)
            forks = {e["child"] for e in self.events if e["event"] == "original_fork"}
            children = {p.pid for p in self.processes if p.kind == "child"}
            if forks != children:
                raise Failure("fork_custody_unknown")
            planned = sum(e["event"] == "fork_planned" for e in self.events)
            if planned != len(children):
                raise Failure("planned_fork_custody_unknown")
            if self.link_attempted:
                state = self.cleanup_state()
                group = state.get("ControlGroup", "")
                if group:
                    if not group.startswith("/") or ".." in group.split("/") or not group.endswith("/" + self.unit):
                        raise Failure("own_cgroup_identity_unproven")
                    procs = Path("/sys/fs/cgroup" + group) / "cgroup.procs"
                    try:
                        if procs.read_text().strip():
                            raise Failure("own_cgroup_still_populated")
                    except FileNotFoundError:
                        pass  # The exact original empty group may already be collected.
                if not settled(state):
                    raise Failure("original_job_not_settled")
            for control in self.pending_controls:
                if control.poll() is None:
                    raise Failure("original_challenge_client_unsettled")
                control.wait()
            if self.mutation_uncertain:
                raise Failure("mutation_reply_uncertain_retained")
            if self.link_attempted:
                state = self.cleanup_state()
                if needs_failed_reset(state):
                    code, _ = self.mutate(["reset-failed", "--", self.unit])
                    if code != 0:
                        raise Failure("owned_reset_reply_uncertain")
                if not settled(self.cleanup_state()):
                    raise Failure("original_job_not_settled")
                # Manager GC is not link release: prove the exact link, then
                # observe filesystem absence after this one unlink dispatch.
                self.fragment.verify_runtime_link()
                code, _ = self.mutate(["disable", "--runtime", "--", self.unit])
                if code != 0:
                    self.show()
                    raise Failure("owned_unlink_reply_uncertain")
                self.fragment.verify_runtime_link_absent()
        except Exception:
            clean = False
            self.custody_unknown = True
            self.log({"event": "cleanup_unknown"})
        finally:
            if self.listener is not None:
                self.listener.close()
            for process in self.processes:
                os.close(process.fd)
                os.close(process.procfd)
            if self.fragment is not None:
                self.fragment.close()
            self.runner.cleaning = False
        return clean


class Runner:
    def __init__(self, args):
        self.stop, self.delay, self.budget = args.stop_timeout_seconds, args.restart_delay_seconds, args.start_limit
        self.token = uuid.uuid4().hex[:16]
        self.directory = Path(args.run_dir) / ("run-" + self.token)
        self.deadline = time.monotonic() + 300
        self.cleaning = False
        self.selected_cases = args.cases
        self.unexpected_challenge_main = False
        self.environment = {"PATH": "/usr/bin:/bin", "LC_ALL": "C",
                            "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": "cat"}
        self.evidence = None

    def remaining(self):
        deadline = self.deadline if self.cleaning else self.deadline - self.stop - 30
        return deadline - time.monotonic()

    def preflight_system_manager(self):
        # The one explicitly authorized privileged read-only prerequisite probe.
        # All later reads are unprivileged; only exact-owned mutations use sudo.
        command = [SUDO, "-n", SYSTEMCTL, "--system", "--no-pager", "show", "--property=Version"]
        self.evidence.write(json.dumps({"event": "system_manager_prerequisite_probe"}) + "\n")
        self.evidence.flush()
        os.fsync(self.evidence.fileno())
        stdout_path = self.directory / "manager-prerequisite.stdout"
        stderr_path = self.directory / "manager-prerequisite.stderr"
        remaining = self.remaining()
        if remaining <= 0:
            raise Failure("overall_deadline_exhausted")
        with open(stdout_path, "xb") as out, open(stderr_path, "xb") as err:
            try:
                result = subprocess.run(command, stdout=out, stderr=err,
                                        timeout=min(10, remaining), env=self.environment)
            except subprocess.TimeoutExpired:
                raise Failure("system_manager_sudo_prerequisite_unavailable") from None
        raw = stdout_path.read_bytes()
        if result.returncode != 0 or len(raw) > 4096 or not raw.startswith(b"Version=") or not raw[8:].strip():
            raise Failure("system_manager_sudo_prerequisite_unavailable")
        if re.fullmatch(rb"252(?:[ .+-][^\r\n]*)?", raw[8:].strip()) is None:
            raise Failure("systemd252_transaction_subset_required")
        self.evidence.write(json.dumps({"event": "system_manager_prerequisite_available"}) + "\n")
        self.evidence.flush()
        os.fsync(self.evidence.fileno())

    def execute(self):
        self.directory.mkdir(mode=0o700)
        evidence_fd = os.open(self.directory / "evidence.jsonl", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        self.evidence = os.fdopen(evidence_fd, "w")
        completed = []
        failure = None
        cleanup = True
        tracked_mains = tracked_children = 0
        try:
            self.preflight_system_manager()
            for index, (name, role, mode) in enumerate(CASES):
                if name not in self.selected_cases:
                    continue
                case = Case(self, index, name, role, mode)
                try:
                    case.execute()
                except Exception as error:
                    failure = str(error) if isinstance(error, Failure) else "unexpected_local_failure"
                finally:
                    cleanup = case.cleanup()
                    tracked_mains += len(case.mains())
                    tracked_children += sum(process.kind == "child" for process in case.processes)
                if failure or not cleanup:
                    break
                completed.append(name)
        finally:
            self.evidence.close()
        result = {"version": 1, **selected_outcome(self.selected_cases, completed, cleanup),
                  "cleanup": "complete" if cleanup else "unknown_custody_retained",
                  "qualification": QUALIFICATION, "run_token": self.token,
                  "max_concurrent_fixture_processes": 2,
                  **selected_birth_bounds(self.selected_cases, self.budget),
                  "overall_deadline_seconds": 300,
                  "tracked_main_births": tracked_mains, "tracked_child_births": tracked_children,
                  "unobserved_manager_births": "not_measured",
                  "birth_bound_basis": "conditional_trusted_systemd252_policy"}
        if failure:
            result["error"] = failure
        elif not cleanup:
            result["error"] = "cleanup_invariant_missing"
        result["proof_status"] = "passed_selected" if result["ok"] else "unknown"
        write_json(self.directory / "result.json", result)
        return result


def admission(argv):
    # Refuse before even looking up a manager/socket or opening the run directory.
    if "--execute-system-manager" not in argv:
        raise Failure("execution_not_authorized")
    parser = RefusalParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--stop-timeout-seconds", required=True)
    parser.add_argument("--restart-delay-seconds", required=True)
    parser.add_argument("--start-limit", required=True)
    parser.add_argument("--cases")
    parser.add_argument("--execute-system-manager", action="store_true", required=True)
    options = ("--run-dir", "--stop-timeout-seconds", "--restart-delay-seconds",
               "--start-limit", "--execute-system-manager")
    if (len(argv) not in (9, 11) or any(argv.count(option) != 1 for option in options) or
            argv.count("--cases") > 1):
        raise Failure("invalid_arguments")
    args = parser.parse_args(argv)
    args.cases = select_cases(args.cases)
    for name, minimum, maximum in (("stop_timeout_seconds", 31, 60),
                                   ("restart_delay_seconds", 1, 5), ("start_limit", 2, 5)):
        value = getattr(args, name)
        if not value.isascii() or not value.isdecimal() or not minimum <= int(value) <= maximum:
            raise Failure("policy_outside_bounded_experiment")
        setattr(args, name, int(value))
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise Failure("nonroot_exact_uid_required")
    raw = args.run_dir
    if not raw.startswith("/") or any(part in (".", "..") for part in raw.split("/")) or any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise Failure("private_absolute_run_dir_required")
    directory = Path(raw)
    # Reject symlink components rather than following a supplied authority.
    for path in (directory, *directory.parents):
        if path.is_symlink():
            raise Failure("symlink_run_dir_refused")
    info = directory.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise Failure("private_owned_run_dir_required")
    if len(os.fsencode(str(directory / ("run-" + "0" * 16) / "0/s"))) >= 104:
        raise Failure("run_dir_exceeds_unix_socket_bound")
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal") or not hasattr(socket, "SO_PEERCRED"):
        raise Failure("exact_process_custody_unavailable")
    if not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
        raise Failure("unified_cgroup_required")
    PinnedUnitFragment.trusted_parent_identities(SYSTEM_RUNTIME_PARENTS, 0)
    endpoint = Path("/run/systemd/private")
    endpoint_info = endpoint.lstat()
    if not stat.S_ISSOCK(endpoint_info.st_mode) or endpoint_info.st_uid != 0:
        raise Failure("exact_system_manager_socket_required")
    sudo_info = Path(SUDO).lstat()
    if (not stat.S_ISREG(sudo_info.st_mode) or sudo_info.st_uid != 0 or
            stat.S_IMODE(sudo_info.st_mode) & 0o022 or not os.access(SUDO, os.X_OK)):
        raise Failure("required_sudo_unavailable")
    if (not Path(SYSTEMCTL).is_file() or not Path(BUSCTL).is_file() or
            not sys.executable.startswith("/") or any(c.isspace() for c in sys.executable)):
        raise Failure("local_command_prerequisite_missing")
    return args


def main(argv=None):
    os.umask(0o077)
    args = None
    try:
        args = admission(sys.argv[1:] if argv is None else argv)
        def interrupted(_signum, _frame):
            raise Failure("interrupted")
        signal.signal(signal.SIGINT, interrupted)
        signal.signal(signal.SIGTERM, interrupted)
        result = Runner(args).execute()
        code = 0 if result["ok"] else 1
    except Exception as error:
        result = {"version": 1, "ok": False,
                  "error": str(error) if isinstance(error, Failure) else "local_prerequisite_failure",
                  "qualification": QUALIFICATION, "full_matrix": False}
        if args is not None:
            result.update(selected_outcome(args.cases, (), False))
        code = 2
    print(json.dumps(result, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())

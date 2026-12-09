#!/usr/bin/env python3
"""Finite, non-replaying qualification gates. See README.md for private plans."""
import argparse
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PG_TESTS = {
    'TestControllerHTTPSOwnerLifecycle': 'github.com/cwj2001/cellglen/internal/server',
    'TestPostgresDirectoryBindingRejectsEmptyReplacement': 'github.com/cwj2001/cellglen/internal/store',
    'TestPublishedConfigurationJoinsTwoPrivateControllersAndSurvivesClose': 'github.com/cwj2001/cellglen/internal/server',
    'TestPolicyReconcilerDiscoversCommittedDrainAfterControllerCloses': 'github.com/cwj2001/cellglen/internal/server',
}
GATES = ('unit', 'pg')
GO_ENVIRONMENT = ('GOCACHE', 'GOMODCACHE', 'GOPATH', 'GOROOT', 'GOTOOLCHAIN')


class Failure(Exception):
    pass


def need(value, code):
    if not value:
        raise Failure(code)


def private_identity(fd, directory=False):
    info = os.fstat(fd)
    need(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == (0o700 if directory else 0o600)
         and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1),
         'private_custody_required')
    return info


def fresh_private_file(path):
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        private_identity(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise


def private_created_directory(path, expected_identity):
    """Normalize only a freshly, exclusively created owned directory."""
    fd = os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
             and (info.st_dev, info.st_ino, info.st_uid) == expected_identity,
             'private_custody_required')
        # O_PATH works even when the caller's mask removed owner read/search.
        # Linux 5.14 cannot fchmod an O_PATH FD; this proc path names its held inode.
        os.chmod(f'/proc/self/fd/{fd}', 0o700)
        info = private_identity(fd, True)
        need((info.st_dev, info.st_ino, info.st_uid) == expected_identity, 'private_custody_required')
        return info
    finally:
        os.close(fd)


def metadata_lock(path):
    try:
        fd = fresh_private_file(path)
    except FileExistsError:
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        private_identity(fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BaseException:
        os.close(fd)
        raise


def private(path, directory=False, contents=True):
    path = Path(path)
    need(path.is_absolute(), 'absolute_private_path_required')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | (os.O_DIRECTORY if directory else 0))
    try:
        info = private_identity(fd, directory)
        if directory or not contents:
            return None
        need(info.st_size <= 4 << 20, 'private_input_too_large')
        with os.fdopen(os.dup(fd), 'rb') as stream:
            return stream.read()
    finally:
        os.close(fd)


def document(path):
    return json.loads(private(path))


def save(path, data):
    temporary = path.with_suffix('.pending')
    if os.path.lexists(path):
        private(path, contents=False)
    fd = fresh_private_file(temporary)
    with os.fdopen(fd, 'w') as stream:
        json.dump(data, stream, separators=(',', ':'))
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def executable(value):
    path = Path(value)
    need(path.is_absolute() and path.resolve() == path, 'absolute_real_executable_required')
    info = path.stat()
    need(stat.S_ISREG(info.st_mode) and os.access(path, os.X_OK), 'executable_required')
    return str(path)


def process_identity(pid):
    base = Path('/proc') / str(pid)
    text = (base / 'stat').read_text()
    fields = text[text.rfind(') ') + 2:].split()
    need(len(fields) >= 20 and fields[0] != 'Z', 'process_birth_unavailable')
    info = (base / 'exe').stat()
    need(base.stat().st_uid == os.geteuid(), 'process_uid_mismatch')
    return {'pid': pid, 'startTicks': fields[19], 'uid': os.geteuid(), 'exeDevice': info.st_dev, 'exeInode': info.st_ino}


def source_commit():
    # Never inherit Git routing, global configuration, credentials or user excludes.
    # This is a cooperative checkout fence, not a snapshot against hostile writers.
    env = {
        'PATH': '/usr/bin:/bin', 'LANG': 'C', 'HOME': '/nonexistent',
        'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
        'GIT_OPTIONAL_LOCKS': '0', 'GIT_NO_REPLACE_OBJECTS': '1',
        'GIT_TERMINAL_PROMPT': '0', 'GIT_ATTR_NOSYSTEM': '1',
    }
    args = ['/usr/bin/git', '-c', 'core.fsmonitor=false', '-c', 'core.untrackedCache=false',
            '-c', 'core.excludesFile=/dev/null', '-c', 'core.attributesFile=/dev/null',
            '-c', 'core.ignoreStat=false', '-c', 'core.checkStat=default',
            '-c', 'core.hooksPath=/dev/null']

    def query(*options):
        try:
            result = subprocess.run(args + list(options), cwd=ROOT, env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
        except (OSError, subprocess.SubprocessError):
            raise Failure('source_identity_unavailable') from None
        need(result.returncode == 0, 'source_identity_unavailable')
        return result.stdout

    need(query('rev-parse', '--show-toplevel').rstrip(b'\n') == os.fsencode(ROOT),
         'source_repository_root_required')
    revision = query('rev-parse', '--verify', '--end-of-options', 'HEAD^{commit}').strip()
    need(re.fullmatch(b'(?:[a-f0-9]{40}|[a-f0-9]{64})', revision), 'source_identity_unavailable')
    # Hidden index entries and nested repositories cannot be qualified by this fence.
    entries = query('ls-files', '-v', '--stage', '-z').split(b'\0')
    need(all(entry.startswith(b'H ') and entry[2:8] != b'160000' for entry in entries if entry),
         'source_checkout_not_frozen')
    need(not query('status', '--porcelain=v1', '-z', '--untracked-files=normal', '--ignore-submodules=none'),
         'source_checkout_not_frozen')
    need(query('rev-parse', '--verify', '--end-of-options', 'HEAD^{commit}').strip() == revision,
         'source_checkout_not_frozen')
    return revision.decode('ascii')


def go_events(path, required=None, reject_skips=False):
    required = {} if required is None else required
    passed, skipped, failed, packages, skipped_packages = set(), set(), set(), set(), set()
    package_states, test_states = {}, {}
    active = {}
    with path.open('rb') as stream:
        for line in stream:
            try:
                event = json.loads(line)
            except (ValueError, UnicodeError):
                raise Failure('invalid_go_event_stream')
            need(isinstance(event, dict), 'invalid_go_event_stream')
            action, name, package = event.get('Action'), event.get('Test'), event.get('Package')
            if action == 'build-fail':
                raise Failure('go_gate_failed_or_no_package_result')
            if action == 'build-output':
                need(isinstance(event.get('ImportPath'), str) and bool(event['ImportPath'])
                     and isinstance(event.get('Output'), str)
                     and 'Package' not in event and 'Test' not in event,
                     'invalid_go_event_stream')
                continue  # Compiler diagnostics never establish execution/completion.
            need(isinstance(package, str) and bool(package)
                 and (name is None or isinstance(name, str) and bool(name))
                 and action in ('start', 'run', 'pause', 'cont', 'pass', 'skip', 'fail', 'output'),
                 'invalid_go_event_stream')
            if action == 'start':
                need(name is None and package not in package_states, 'invalid_go_event_sequence')
                package_states[package] = 'running'
                active[package] = set()
                continue
            need(package_states.get(package) == 'running', 'invalid_go_event_sequence')
            if action == 'output':
                continue
            if name is not None:
                key = (package, name)
                previous = test_states.get(key)
                if action == 'run':
                    need(previous is None, 'invalid_go_event_sequence')
                    test_states[key] = 'running'
                    active[package].add(name)
                elif action == 'pause':
                    need(previous == 'running', 'invalid_go_event_sequence')
                    test_states[key] = 'paused'
                elif action == 'cont':
                    need(previous == 'paused', 'invalid_go_event_sequence')
                    test_states[key] = 'running'
                else:
                    need(previous == 'running' and action in ('pass', 'skip', 'fail'),
                         'invalid_go_event_sequence')
                    test_states[key] = action
                    active[package].remove(name)
                    if action == 'pass':
                        passed.add(key)
                    elif action == 'skip':
                        skipped.add(key)
                    else:
                        failed.add(key)
            else:
                need(action in ('pass', 'skip', 'fail'), 'invalid_go_event_sequence')
                need(not active[package], 'incomplete_go_event_stream')
                package_states[package] = action
                if action == 'pass':
                    packages.add(package)
                elif action == 'skip':
                    skipped_packages.add(package)
                else:
                    failed.add((package, ''))
    need(all(state != 'running' for state in package_states.values()), 'incomplete_go_event_stream')
    need(not failed and packages, 'go_gate_failed_or_no_package_result')
    need(not reject_skips or not (skipped or skipped_packages), 'required_gate_skipped')
    need(not reject_skips or passed, 'required_gate_no_tests_exercised')
    need({(package, name) for name, package in required.items()} <= passed, 'required_test_not_exercised')
    need(set(required.values()) <= packages, 'required_package_not_completed')
    return {'passedTests': len(passed), 'skippedTests': len(skipped), 'passedPackages': len(packages)}


def plan_gate(plan):
    need(isinstance(plan, dict), 'invalid_plan_schema')
    gate = plan.get('gate')
    need(gate in GATES and type(plan.get('version')) is int and plan['version'] == 1,
         'unsupported_plan_version_or_gate')
    need('cursor' not in plan, 'invalid_cursor_no_implicit_continuation')
    required = {'version', 'gate', 'go'}
    optional = {'goEnvironment'}
    if gate == 'pg':
        required.add('postgresDSNFile')
    need(required <= plan.keys() and plan.keys() <= required | optional,
         'invalid_plan_schema')
    need(all(isinstance(plan[key], str) and plan[key] for key in required - {'version'}),
         'invalid_plan_schema')
    environment = plan.get('goEnvironment', {})
    need(isinstance(environment, dict) and environment.keys() <= set(GO_ENVIRONMENT)
         and all(isinstance(value, str) and '\0' not in value for value in environment.values()),
         'invalid_go_environment')
    return gate


def command(plan, root):
    gate = plan_gate(plan)
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(root), 'LANG': 'C'}
    # Only explicit non-secret toolchain settings are propagated. Never inherit a DSN.
    env.update(plan.get('goEnvironment', {}))
    # Go consumers use the same qualified Python as this CLI, not an unrelated
    # system interpreter. Keep the rest of PATH fixed; never inherit caller PATH.
    env['PATH'] = str(Path(sys.executable).resolve().parent) + os.pathsep + env['PATH']
    go = executable(plan['go'])
    args = [go, 'test', '-json', '-count=1', '-timeout=10m']
    if gate == 'unit':
        args += ['./...']
    else:
        private(Path(plan['postgresDSNFile']).parent, True)
        private(plan['postgresDSNFile'], contents=False)
        env['CELLGLEN_TEST_POSTGRES_DSN_FILE'] = plan['postgresDSNFile']
        args += ['./internal/store', './internal/server']
    return args, env, 660


def settle_go_temp(custody):
    # A settled successful child permits only empty-directory removal. A passing
    # test process does not prove that all descendants or native resources ended.
    path = Path(custody['path'])
    try:
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700
                or (info.st_dev, info.st_ino, info.st_uid) !=
                (custody['device'], custody['inode'], custody['uid'])
                or info.st_uid != os.geteuid()):
            return 'retained_identity_unproven'
        path.rmdir()
        return 'removed_empty_after_success'
    except OSError as error:
        if error.errno in (errno.ENOTEMPTY, errno.EEXIST):
            return 'retained_nonempty_after_success'
        return 'retained_cleanup_unproven'


def discard_undispatched_temp(custody):
    # Only called before Popen. No child could have acquired this namespace.
    path = Path(custody['path'])
    info = path.lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
         and (info.st_dev, info.st_ino, info.st_uid) ==
         (custody['device'], custody['inode'], custody['uid']), 'undispatched_temp_identity_unproven')
    path.rmdir()  # Never recurse or remove a nonempty/replaced directory.


def run(plan_path, root, family=None):
    private(root, True)
    private(plan_path.parent, True)
    encoded = private(plan_path)
    plan = json.loads(encoded)
    plan_gate(plan)
    need(family is None or plan['gate'] == family, 'required_gate_family_mismatch')
    lock = metadata_lock(root / '.gate.lock')
    try:
        identity = hashlib.sha256(encoded).hexdigest()
        state_path = root / 'outcome.json'
        if state_path.exists():
            state = document(state_path)
            need(state['planSHA256'] == identity, 'stable_plan_identity_conflict')
            need(state['state'] == 'done', 'accepted_unknown_or_failed_no_replay')
            recorded = state.get('sourceCommit')
            need(isinstance(recorded, str) and re.fullmatch('(?:[a-f0-9]{40}|[a-f0-9]{64})', recorded)
                 and state['result'].get('sourceCommit') == recorded, 'source_identity_unrecorded')
            need(source_commit() == recorded, 'source_commit_mismatch')
            return state['result']
        claim = plan_path.with_name(plan_path.name + '.accepted.json')
        need(not os.path.lexists(claim), 'plan_already_accepted_no_new_run_identity')
        source = source_commit()
        args, env, timeout = command(plan, root)
        need(not (root / 'tmp').exists(), 'fresh_run_root_required')
        # Version probes have no test effects. Raw version output is never printed.
        version = subprocess.run([args[0], 'env', 'GOVERSION'], env=env, capture_output=True, timeout=15, check=True)
        need(version.stdout.strip() == b'go1.26.8', 'pinned_go_version_required')
        need(source_commit() == source, 'source_commit_mismatch')
        # This short per-plan lock coordinates different run roots. It covers
        # metadata only, never source probes, version probes, or child execution.
        plan_lock = metadata_lock(plan_path.with_name(plan_path.name + '.acceptance.lock'))
        custody = None
        try:
            need(private(plan_path) == encoded, 'stable_plan_identity_conflict')
            need(not os.path.lexists(claim), 'plan_already_accepted_no_new_run_identity')
            # Reserve the epoch before allocating any temporary directory.
            # A partial/failed claim stays in place and can never authorize replay.
            claim_fd = fresh_private_file(claim)
            try:
                temporary = Path(tempfile.mkdtemp(prefix='cgq-', dir='/tmp'))
                info = temporary.lstat()
                custody = {'path': str(temporary), 'device': info.st_dev, 'inode': info.st_ino,
                           'uid': info.st_uid, 'state': 'retained_no_replay'}
                private_created_directory(temporary, (info.st_dev, info.st_ino, info.st_uid))
                env['TMPDIR'] = str(temporary)
                acceptance = {'version': 1, 'planSHA256': identity, 'runDirectory': str(root),
                              'sourceCommit': source}
                if custody is not None:
                    acceptance['goTemp'] = custody
                with os.fdopen(os.dup(claim_fd), 'w') as stream:
                    json.dump(acceptance, stream)
                    stream.flush()
                    os.fsync(stream.fileno())
                directory_fd = os.open(claim.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
                state = {'version': 1, 'gate': plan['gate'], 'planSHA256': identity, 'sourceCommit': source,
                         'state': 'accepted', 'phase': 'dispatch'}
                if custody is not None:
                    state['goTemp'] = custody
                save(state_path, state)
            finally:
                os.close(claim_fd)
        except BaseException:
            if custody is not None:
                try:
                    discard_undispatched_temp(custody)
                except (OSError, Failure):
                    # If empty-only removal is unproven, retain the exact identity
                    # in the ordinary outcome rather than abandoning responsibility.
                    save(state_path, {'version': 1, 'gate': plan['gate'], 'planSHA256': identity,
                                      'sourceCommit': source, 'state': 'unknown',
                                      'phase': 'undispatched_custody_retained', 'goTemp': custody})
            raise
        finally:
            os.close(plan_lock)
        try:
            with (
                os.fdopen(fresh_private_file(root / 'stdout.private'), 'wb') as out,
                os.fdopen(fresh_private_file(root / 'stderr.private'), 'wb') as err,
            ):
                # Preserve the caller's Go fixture semantics; privacy comes from
                # explicit evidence modes and the separately owned private root.
                proc = subprocess.Popen(args, cwd=ROOT, env=env, stdout=out, stderr=err)
                state['process'] = {'pid': proc.pid, 'identity': 'unobserved_no_signal_authority'}
                state['phase'] = 'spawned'
                save(state_path, state)
                pidfd = os.pidfd_open(proc.pid)
                try:
                    # Very short children can exit before /proc observation: keep UNKNOWN, never rerun.
                    state['process'] = process_identity(proc.pid)
                    expected = os.stat(args[0])
                    need(state['process']['exeDevice'] == expected.st_dev
                         and state['process']['exeInode'] == expected.st_ino, 'child_executable_inode_mismatch')
                    state['phase'] = 'running'
                    save(state_path, state)
                    try:
                        code = proc.wait(timeout=timeout)
                    except subprocess.TimeoutExpired:
                        signal.pidfd_send_signal(pidfd, signal.SIGTERM)
                        try:
                            proc.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            pass
                        raise Failure('finite_phase_expired_ownership_retained')
                finally:
                    os.close(pidfd)
            need(code == 0, 'child_failed_private_evidence_retained')
            gate = plan['gate']
            counts = go_events(root / 'stdout.private', PG_TESTS if gate == 'pg' else None, gate == 'pg')
            result = {'version': 1, 'ok': True, 'gate': gate, 'sourceCommit': source, **counts,
                      'nativeFaultProof': False, 'physicalCleanup': 'not_established_by_gate',
                      'evidence': 'owned_private_run_directory'}
            need(source_commit() == source, 'source_commit_mismatch')
            if custody is not None:
                custody['state'] = settle_go_temp(custody)
            state.update(state='done', phase='complete', result=result)
            save(state_path, state)
            return result
        except BaseException:
            state.update(state='unknown', phase='retained_no_replay')
            save(state_path, state)
            raise
    finally:
        os.close(lock)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', required=True)
    parser.add_argument('--run-dir', required=True)
    parser.add_argument('--family', choices=GATES)
    options = parser.parse_args()
    try:
        result = run(Path(options.plan), Path(options.run_dir), options.family)
        print(json.dumps(result, separators=(',', ':')))
        return 0
    except Exception as error:
        code = str(error) if isinstance(error, Failure) else 'qualification_failed_private_evidence_retained'
        # A prerequisite failure is retained separately and never masquerades as
        # an accepted business operation or a successful skipped qualification.
        try:
            root = Path(options.run_dir)
            private(root, True)
            if not (root / 'outcome.json').exists():
                save(root / 'prerequisite.json', {'version': 1, 'ok': False, 'check': code})
        except Exception:
            pass  # Never disclose an unsafe/private path while reporting failure.
        print(json.dumps({'version': 1, 'ok': False, 'check': code}, separators=(',', ':')))
        return 1


if __name__ == '__main__':
    sys.exit(main())

#!/usr/bin/env python3
"""Invoke the candidate PG CLI once; publish only a fixed, secret-free projection.

The evidence directory must be new and outside the checkout. Its private subtree
retains inputs, acceptance, failures and raw output; only public/ may be uploaded.
The caller owns the DSN and its cleanup. No failed or unknown epoch is retried.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import traceback

import run as gate

ROOT = Path(__file__).resolve().parents[2]
PACKAGES = frozenset(gate.PG_TESTS.values())
# Privacy protocol, not a classifier for arbitrary CLI exception text. These
# fixed run.py PG rejection codes may be projected; everything else stays private.
CLI_FAILURE_CHECKS = frozenset({
    'child_failed_private_evidence_retained',
    'qualification_failed_private_evidence_retained',
    'finite_phase_expired_ownership_retained',
    'child_executable_inode_mismatch',
    'process_birth_unavailable',
    'pinned_go_version_required',
    'source_commit_mismatch',
    'source_checkout_not_frozen',
    'private_custody_required',
    'invalid_go_event_stream',
    'invalid_go_event_sequence',
    'incomplete_go_event_stream',
    'go_gate_failed_or_no_package_result',
    'required_gate_skipped',
    'required_gate_no_tests_exercised',
    'required_test_not_exercised',
    'required_package_not_completed',
})


def cli_failure_check(private):
    """Observe a bounded exact private failure protocol; never change the result."""
    try:
        descriptor = os.open(private / 'cli.stdout.private',
                             os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(descriptor, 'rb') as stream:
            identity = gate.private_identity(stream.fileno())
            if identity.st_size > 4096:
                return None
            encoded = stream.read(4097)
        if len(encoded) > 4096:
            return None
        # Keep pairs so duplicate JSON keys cannot masquerade as the exact schema.
        pairs = json.loads(encoded, object_pairs_hook=list)
        if not isinstance(pairs, list) or len(pairs) != 3:
            return None
        if any(not isinstance(pair, tuple) or len(pair) != 2 for pair in pairs):
            return None
        result = dict(pairs)
        if (set(result) == {'version', 'ok', 'check'}
                and type(result['version']) is int and result['version'] == 1
                and result['ok'] is False and isinstance(result['check'], str)
                and result['check'] in CLI_FAILURE_CHECKS):
            return result['check']
    except (Exception, KeyboardInterrupt):
        # This optional observer has no authority over the original CLI failure.
        pass
    return None


# Independent observation bounds, never qualification/deadline authority.
FAILURE_MAX_BYTES = 4 * 1024 * 1024
FAILURE_MAX_LINE = 64 * 1024
FAILURE_MAX_EVENTS = 20000


def failure_observation(private):
    """Project only registered identities from the original failed child's stream."""
    def empty(state):
        return {'state': state,
                'packages': {package: 'not_observed' for package in sorted(PACKAGES)},
                'tests': {name: 'not_observed' for name in gate.PG_TESTS}}

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError()
            result[key] = value
        return result

    def identity(info):
        return (info.st_dev, info.st_ino, info.st_uid, info.st_mode,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    descriptors = []
    try:
        # Pin both private directories, not just the final component.
        directory = os.open(private, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        descriptors.append(directory)
        gate.private_identity(directory, True)
        run = os.open('run', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                      dir_fd=directory)
        descriptors.append(run)
        gate.private_identity(run, True)
        descriptor = os.open('stdout.private', os.O_RDONLY | os.O_NOFOLLOW |
                             os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=run)
        descriptors.append(descriptor)
        before = gate.private_identity(descriptor)
        if before.st_size > FAILURE_MAX_BYTES:
            return empty('limit_exceeded')
        result = empty('observed')
        total = count = 0
        with os.fdopen(os.dup(descriptor), 'rb') as stream:
            while True:
                line = stream.readline(FAILURE_MAX_LINE + 1)
                if not line:
                    break
                total += len(line)
                count += 1
                if (len(line) > FAILURE_MAX_LINE or total > FAILURE_MAX_BYTES
                        or count > FAILURE_MAX_EVENTS):
                    return empty('limit_exceeded')
                if not line.endswith(b'\n'):
                    return empty('invalid_stream')
                try:
                    event = json.loads(line, object_pairs_hook=pairs,
                                       parse_constant=lambda value: (_ for _ in ()).throw(ValueError()))
                    if not isinstance(event, dict):
                        return empty('invalid_stream')
                    package, name, action = event.get('Package'), event.get('Test'), event.get('Action')
                    if not isinstance(package, str) or not isinstance(action, str):
                        return empty('invalid_stream')
                    if name is not None and not isinstance(name, str):
                        return empty('invalid_stream')
                    if package not in PACKAGES:
                        continue
                    if name is None:
                        statuses, key = result['packages'], package
                    elif gate.PG_TESTS.get(name) == package:
                        statuses, key = result['tests'], name
                    else:
                        continue
                    if action in ('pass', 'fail', 'skip'):
                        if statuses[key] not in ('not_observed', 'unfinished', action):
                            return empty('invalid_stream')
                        statuses[key] = action
                    elif action in ('start', 'run', 'pause', 'cont') and statuses[key] == 'not_observed':
                        statuses[key] = 'unfinished'
                except (ValueError, TypeError, UnicodeError, RecursionError):
                    return empty('invalid_stream')
        after = gate.private_identity(descriptor)
        current = os.stat('stdout.private', dir_fd=run, follow_symlinks=False)
        if identity(before) != identity(after) or identity(after) != identity(current):
            return empty('unavailable')
        return result
    except (Exception, KeyboardInterrupt):
        return empty('unavailable')
    finally:
        for descriptor in reversed(descriptors):
            try:
                os.close(descriptor)
            except OSError:
                pass


def observe_child_failure(private):
    # Even an observer implementation failure cannot replace the CLI verdict.
    try:
        return failure_observation(private)
    except (Exception, KeyboardInterrupt):
        return {'state': 'unavailable'}


class Rejected(Exception):
    pass


def require(condition, code):
    if not condition:
        raise Rejected(code)


def make_private_directory(path):
    path.mkdir(mode=0o700)
    identity = path.lstat()
    gate.private_created_directory(path, (identity.st_dev, identity.st_ino, identity.st_uid))


def open_private(path):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def write_private(path, value):
    descriptor = open_private(path)
    with os.fdopen(descriptor, 'w') as stream:
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())


def write_json(path, value):
    # Only this helper's new paths are published. A pending file is never in the
    # artifact allowlist; a late directory-sync failure removes our exact inode.
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    pending = path.name + '.pending'
    identity = None
    published = False
    try:
        descriptor = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=directory)
        try:
            identity = os.fstat(descriptor)
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, 'w') as stream:
                descriptor = None
                stream.write(json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n')
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            if descriptor is not None:
                os.close(descriptor)
        # link is atomic and exclusive: never overwrite an existing receipt.
        os.link(pending, path.name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        published = True
        os.unlink(pending, dir_fd=directory)
        os.fsync(directory)
    except BaseException:
        if identity is not None:
            for name in ((path.name, pending) if published else (pending,)):
                try:
                    current = os.stat(name, dir_fd=directory, follow_symlinks=False)
                    if (current.st_dev, current.st_ino) == (identity.st_dev, identity.st_ino):
                        os.unlink(name, dir_fd=directory)
                except FileNotFoundError:
                    pass
            try:
                os.fsync(directory)
            except OSError:
                pass
        raise
    finally:
        os.close(directory)


def accepted_result(private, source, returncode):
    """Validate private receipts and real Go events before releasing any projection."""
    require(returncode == 0, 'candidate_cli_failed')
    plan_path = private / 'plan.json'
    acceptance = gate.document(private / 'plan.json.accepted.json')
    outcome = gate.document(private / 'run' / 'outcome.json')
    result = gate.document(private / 'cli.stdout.private')
    identity = hashlib.sha256(gate.private(plan_path)).hexdigest()
    require(acceptance.get('version') == 1 and acceptance.get('planSHA256') == identity
            and acceptance.get('runDirectory') == str(private / 'run')
            and acceptance.get('sourceCommit') == source, 'acceptance_binding_invalid')
    require(outcome.get('version') == 1 and outcome.get('gate') == 'pg'
            and outcome.get('state') == 'done' and outcome.get('phase') == 'complete'
            and outcome.get('planSHA256') == identity and outcome.get('sourceCommit') == source
            and outcome.get('result') == result, 'outcome_binding_invalid')
    require(result.get('version') == 1 and result.get('ok') is True and result.get('gate') == 'pg'
            and result.get('sourceCommit') == source and result.get('nativeFaultProof') is False
            and result.get('physicalCleanup') == 'not_established_by_gate', 'candidate_result_invalid')
    counts = gate.go_events(private / 'run' / 'stdout.private', gate.PG_TESTS, True)
    require(all(type(result.get(key)) is int and result[key] == value for key, value in counts.items())
            and counts['skippedTests'] == 0, 'candidate_event_counts_invalid')
    return counts


def export_events(private, public):
    """Keep actual event identities/actions, never Output or arbitrary subtest names."""
    descriptor = open_private(public / 'go-events.jsonl')
    with os.fdopen(descriptor, 'w') as target, (private / 'run' / 'stdout.private').open('rb') as source:
        for line in source:
            event = json.loads(line)
            package, name, action = event.get('Package'), event.get('Test'), event.get('Action')
            if package not in PACKAGES or action not in ('start', 'run', 'pause', 'cont', 'pass', 'fail', 'skip'):
                continue
            if name is not None and gate.PG_TESTS.get(name) != package:
                continue
            projected = {'Action': action, 'Package': package}
            if name is not None:
                projected['Test'] = name
            target.write(json.dumps(projected, separators=(',', ':')) + '\n')


def execute(evidence, source):
    summary = {'version': 1, 'ok': False, 'gate': 'pg', 'invocation': 'not_dispatched',
               'qualification': 'not_observed', 'effects': 'not_assessed',
               'check': 'helper_prerequisite_failed'}
    private = public = None
    try:
        require(bool(re.fullmatch(r'(?:[a-f0-9]{40}|[a-f0-9]{64})', source)), 'source_commit_required')
        summary['expectedSourceCommit'] = source
        require(evidence.is_absolute(), 'absolute_evidence_directory_required')
        evidence = evidence.resolve()
        require(evidence != ROOT and ROOT not in evidence.parents and evidence not in ROOT.parents,
                'evidence_must_be_outside_checkout')
        # A new root is also this helper's no-replay fence. Never adopt old evidence.
        make_private_directory(evidence)
        gate.private(evidence, True)
        private, public = evidence / 'private', evidence / 'public'
        workflow = ROOT / '.github/workflows/regression.yml'
        summary['workflow'] = {'path': '.github/workflows/regression.yml',
                               'sha256': hashlib.sha256(workflow.read_bytes()).hexdigest()}
        for variable, key in (('GITHUB_RUN_ID', 'runID'), ('GITHUB_RUN_ATTEMPT', 'runAttempt')):
            value = os.environ.get(variable, '')
            if re.fullmatch(r'[0-9]+', value):
                summary['workflow'][key] = value
        workflow_source = os.environ.get('GITHUB_WORKFLOW_SHA', '')
        if re.fullmatch(r'(?:[a-f0-9]{40}|[a-f0-9]{64})', workflow_source):
            summary['workflow']['sourceCommit'] = workflow_source
        make_private_directory(private)
        make_private_directory(public)
        run = private / 'run'
        make_private_directory(run)
        dsn = Path(os.environ.get('CELLGLEN_TEST_POSTGRES_DSN_FILE', ''))
        gate.private(dsn, contents=False)
        gate.private(dsn.parent, True)
        require(gate.source_commit() == source, 'source_commit_mismatch_before_dispatch')
        summary['sourceCommit'] = source
        selected = shutil.which('go')
        require(selected is not None, 'selected_go_unavailable')
        go = Path(selected).resolve()
        # Reuse setup-go's ordinary caches, but never inherit secret/native inputs.
        home = Path.home()
        environment = {
            'GOCACHE': os.environ.get('GOCACHE', str(Path(os.environ.get('XDG_CACHE_HOME', str(home / '.cache'))) / 'go-build')),
            'GOMODCACHE': os.environ.get('GOMODCACHE', str(Path(os.environ.get('GOPATH', str(home / 'go')).split(os.pathsep)[0]) / 'pkg' / 'mod')),
            'GOROOT': str(go.parent.parent), 'GOTOOLCHAIN': 'local',
        }
        if 'GOPATH' in os.environ:
            environment['GOPATH'] = os.environ['GOPATH']
        plan = {'version': 1, 'gate': 'pg', 'go': str(go), 'goEnvironment': environment,
                'postgresDSNFile': str(dsn)}
        write_json(private / 'plan.json', plan)
        # Record attempted invocation before spawning: loss of a reply is never a
        # claim of no effects, and no exception path invokes the CLI again.
        write_json(private / 'dispatch.json', {'version': 1, 'state': 'invocation_attempted', 'sourceCommit': source})
        summary['invocation'] = 'attempted_no_replay'
        summary['qualification'] = 'unverified'
        with os.fdopen(open_private(private / 'cli.stdout.private'), 'wb') as out, \
                os.fdopen(open_private(private / 'cli.stderr.private'), 'wb') as err:
            # The CLI owns finite child/PID custody; an outer timeout must not
            # abandon it or invent independent cleanup/signal authority.
            child = subprocess.run([sys.executable, '-B', str(ROOT / 'validation/qualification/run.py'),
                                    '--family', 'pg', '--plan', str(private / 'plan.json'), '--run-dir', str(run)],
                                   cwd=ROOT, env={'PATH': '/usr/bin:/bin', 'HOME': str(private),
                                                  'LANG': 'C', 'PYTHONDONTWRITEBYTECODE': '1'},
                                   stdout=out, stderr=err, check=False)
        summary['cliExitCode'] = child.returncode
        if child.returncode != 0:
            cli_check = cli_failure_check(private)
            if cli_check is not None:
                summary['cliCheck'] = cli_check
                if cli_check == 'child_failed_private_evidence_retained':
                    summary['failureObservation'] = observe_child_failure(private)
        counts = accepted_result(private, source, child.returncode)
        summary.update(qualification='verified_pass', **counts)
        export_events(private, public)
        write_private(public / 'source-sha.txt', source + '\n')
        summary.update(ok=True, check='candidate_pg_pass', requiredCases=list(gate.PG_TESTS),
                       physicalCleanup='not_established_by_gate')
    except (Exception, KeyboardInterrupt) as error:
        # Never place exception text, command arguments or raw child output in CI.
        summary['check'] = str(error) if isinstance(error, Rejected) else 'helper_failed_private_diagnostics_retained'
        if private is not None and (private / 'plan.json.accepted.json').exists():
            if summary['qualification'] != 'verified_pass':
                summary['qualification'] = 'accepted_failed_or_unknown'
        if private is not None:
            try:
                write_private(private / 'failure.private', traceback.format_exc())
            except OSError:
                pass
    if public is not None:
        try:
            write_json(public / 'summary.json', summary)
        except OSError:
            summary.update(ok=False, check='summary_publication_failed')
            if private is not None:
                try:
                    write_private(private / 'publication-failure.private', traceback.format_exc())
                except OSError:
                    pass
    print(json.dumps(summary, sort_keys=True, separators=(',', ':')))
    return 0 if summary['ok'] else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence-dir', required=True, type=Path)
    parser.add_argument('--source-commit', required=True)
    options = parser.parse_args(argv)
    return execute(options.evidence_dir, options.source_commit)


if __name__ == '__main__':
    sys.exit(main())

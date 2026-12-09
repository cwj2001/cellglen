#!/usr/bin/env python3
"""Finite official-SDK acceptance observer; stdout is a redacted fixed-code report."""
import argparse
import asyncio
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
import subprocess
import sys
import traceback
from urllib.parse import urlsplit

CASES = ('python-sync', 'python-async', 'javascript-create', 'original-expiry')
REQUEST_SECONDS = 10
WATCH_ENVD_SHA256 = 'cb1eca7e2dfc77983d571e2fc1a1a12087d743ee9b5fb5fc4ffb856b0234072b'


class Failure(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def require(value, code):
    if not value:
        raise Failure(code)


def private_directory(path):
    info = os.lstat(path)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700, 'private_directory_required')


def private_json(path):
    path = Path(path).absolute()
    private_directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
                and info.st_size <= 1048576, 'private_json_required')
        with os.fdopen(fd, 'r', closefd=False) as stream:
            return json.load(stream)
    finally:
        os.close(fd)


def publish(path, value, exclusive=False):
    path = Path(path)
    private_directory(path.parent)
    data = (json.dumps(value, sort_keys=True) + '\n').encode()
    target = path if exclusive else path.with_name(path.name + '.' + secrets.token_hex(12))
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)
    if not exclusive:
        os.replace(target, path)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def fixture_input(path):
    value = private_json(path)
    for name in ('apiUrl', 'sandboxUrl'):
        url = urlsplit(value.get(name, ''))
        local = url.scheme == 'http' and url.hostname in ('127.0.0.1', '::1', 'localhost')
        require((url.scheme == 'https' or local) and url.hostname and not url.username
                and not url.password and url.path in ('', '/') and not url.query
                and not url.fragment, 'fixture_origin_required')
        value[name] = value[name].rstrip('/')
    require(isinstance(value.get('apiKey'), str) and value['apiKey'], 'deployment_key_required')
    require(isinstance(value.get('timeoutMs'), int) and 120000 <= value['timeoutMs'] <= 600000 and value['timeoutMs'] % 1000 == 0,
            'bounded_original_lifetime_required')
    value.setdefault('expiryTimeoutMs', 30000)
    require(isinstance(value['expiryTimeoutMs'], int) and 15000 <= value['expiryTimeoutMs'] <= 60000 and value['expiryTimeoutMs'] % 1000 == 0,
            'bounded_short_original_lifetime_required')
    require(isinstance(value.get('templateID'), str) and value['templateID'], 'template_required')
    require(isinstance(value.get('nodePath'), str) and Path(value['nodePath']).is_absolute(),
            'pinned_node_path_required')
    return value


def watch_observer_fixture(value, *, required=False):
    observer = value.get('watchObserver')
    if observer is None:
        require(not required, 'watch_observer_required')
        return
    require(isinstance(observer, dict) and 'envdSHA256' in observer
            and set(observer) <= {'envdSHA256', 'envdPath'}, 'watch_observer_fixture_invalid')
    digest = observer['envdSHA256']
    require(isinstance(digest, str) and re.fullmatch(r'[0-9a-f]{64}', digest) is not None
            and observer.get('envdPath', '/usr/local/bin/envd') == '/usr/local/bin/envd',
            'watch_observer_profile_invalid')


class Ledger:
    def __init__(self, directory, fixture, fresh):
        self.fixture = fixture
        self.directory = Path(directory).absolute()
        if fresh:
            private_directory(self.directory.parent)
            try:
                os.mkdir(self.directory, 0o700)
            except FileExistsError:
                raise Failure('run_state_reuse_forbidden') from None
        private_directory(self.directory)
        self.lock = os.open(self.directory / 'lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(self.lock)
            raise Failure('state_in_use') from None
        self.path = self.directory / 'state.json'
        self.bridge_directory = self.directory / 'bridge-secrets'
        try:
            if fresh:
                os.mkdir(self.bridge_directory, 0o700)
                source = Path(__file__).parent
                self.state = {'version': 1, 'runID': secrets.token_hex(16),
                              'apiUrl': fixture['apiUrl'], 'sandboxUrl': fixture['sandboxUrl'],
                              'status': 'running', 'cases': {}, 'physicalZero': 'not_established',
                              'birthLimit': 4, 'maxAlive': 1, 'fullStorage': 0,
                              'pythonVersion': sys.version.split()[0], 'sdkVersion': '2.55.0',
                              'watchObserver': fixture.get('watchObserver'),
                              'sourceSHA256': {name: hashlib.sha256((source / name).read_bytes()).hexdigest()
                                               for name in ('run.py', 'official.py', 'bridge.mjs', 'guest-state.mjs',
                                                            'watch.py', 'watch.mjs', 'watch_resources.py')}}
                publish(self.path, self.state, exclusive=True)
            else:
                self.state = private_json(self.path)
                require(self.state.get('version') == 1 and self.state.get('apiUrl') == fixture['apiUrl']
                        and self.state.get('sandboxUrl') == fixture['sandboxUrl'], 'state_origin_mismatch')
                require(isinstance(self.state.get('cases'), dict) and set(self.state['cases']) <= set(CASES)
                        and all(isinstance(row, dict) for row in self.state['cases'].values()), 'state_case_set_invalid')
        except Exception:
            os.close(self.lock)
            raise

    def save(self):
        publish(self.path, self.state)

    def close(self):
        os.close(self.lock)

    def intent(self, case):
        require(case not in self.state['cases'], 'create_replay_forbidden')
        require(all(row.get('cleanup') == 'api_absent' for row in self.state['cases'].values()),
                'prior_custody_unresolved')
        require(len(self.state['cases']) < 4, 'birth_bound_exceeded')
        row = {'operationID': secrets.token_hex(16), 'create': 'dispatched_unknown',
               'cleanup': 'owned_unresolved', 'result': 'not_completed',
               'templateID': self.fixture['templateID'],
               'originalTimeoutMs': self.fixture['expiryTimeoutMs'] if case == 'original-expiry' else self.fixture['timeoutMs']}
        self.state['cases'][case] = row
        row['metadata'] = metadata(self, case)
        self.save()
        return row

    def accepted(self, case, sid):
        require(isinstance(sid, str) and sid, 'accepted_sid_required')
        row = self.state['cases'][case]
        require(not row.get('sandboxID') or row['sandboxID'] == sid, 'accepted_sid_changed')
        row.update(sandboxID=sid, create='accepted')
        self.save()

    def absorb_bridge(self, case):
        row = self.state['cases'][case]
        path = self.directory / (case + '-bridge-custody.json')
        if path.exists():
            custody = private_json(path)
            require(custody.get('operationID') == row['operationID'], 'bridge_custody_mismatch')
            if custody.get('sandboxID'):
                self.accepted(case, custody['sandboxID'])


def metadata(ledger, case):
    return {'sdkPythonRun': ledger.state['runID'],
            'sdkPythonOperation': ledger.state['cases'][case]['operationID'], 'sdkPythonCase': case}


def cleanup_case(backend, ledger, case):
    row = ledger.state['cases'][case]
    if case == 'javascript-create':
        ledger.absorb_bridge(case)
    require(row.get('sandboxID'), 'unknown_create_requires_outer_reconciliation')
    sid = row['sandboxID']
    info = backend.info(sid)
    if info is not None:
        require(info['sandboxID'] == sid and info['metadata'] == metadata(ledger, case),
                'cleanup_ownership_mismatch')
        row['cleanup'] = 'delete_dispatched'
        ledger.save()
        backend.kill(sid)
        require(backend.info(sid) is None, 'delete_not_api_absent')
    row['cleanup'] = 'api_absent'
    ledger.save()


def assert_complete(state):
    require(set(state['cases']) == set(CASES)
            and all(row.get('result') == 'passed' and row.get('cleanup') == 'api_absent'
                    for row in state['cases'].values()), 'required_cases_incomplete')


def must_deny(operation, denied):
    try:
        operation()
    except Exception as error:
        require(denied(error), 'negative_operation_wrong_failure')
        return
    raise Failure('negative_operation_succeeded')


def expiry_denial(operation, raw_statuses, typed_types, opaque_type):
    """Opaque SDK rejection is meaningful only alongside exact original-token proof."""
    require(len(raw_statuses) == 2 and all(code in (401, 410) for code in raw_statuses),
            'original_token_expiry_proof_required')
    try:
        operation()
    except Exception as error:
        if isinstance(error, typed_types):
            return 'typed'
        if type(error) is opaque_type:
            return 'opaque'
        raise Failure('negative_operation_wrong_failure') from None
    raise Failure('negative_operation_succeeded')


def filesystem_expiry_denial(operation, raw_status, *, instance_absent, preexpiry_positive,
                             typed_types, opaque_type, not_found_type):
    """A gateway 404 needs this RPC's positive proof and authoritative absence."""
    require(preexpiry_positive and instance_absent and raw_status in (401, 404, 410),
            'original_filesystem_expiry_proof_required')
    try:
        operation()
    except Exception as error:
        if isinstance(error, typed_types):
            return 'typed'
        if isinstance(error, not_found_type) or type(error) is opaque_type:
            # Public filesystem gateway-404 mappings are not auth proof alone.
            return 'opaque'
        raise Failure('negative_operation_wrong_failure') from None
    raise Failure('negative_operation_succeeded')


def guest_command(source):
    return 'exec /bin/bash --noprofile --norc -c ' + shlex.quote(source)


def file_stat_command(path):
    """Observe real guest metadata, including empty files and permission mode 0."""
    return guest_command("LC_ALL=C stat -c " +
                         shlex.quote('%n\t%F\t%s\t%a\t%A\t%U\t%G\t%Y') +
                         ' -- ' + shlex.quote(path))


def file_stat_observation(stdout):
    line = stdout.removesuffix('\n')
    fields = line.split('\t')
    require(len(fields) == 8 and '\n' not in line and '\r' not in line, 'guest_stat_invalid')
    path, kind, size, mode, permissions, owner, group, modified = fields
    types = {'regular file': 'file', 'regular empty file': 'file', 'directory': 'dir'}
    require(kind in types, 'guest_stat_type_invalid')
    require(size.isdecimal() and 1 <= len(mode) <= 3 and all(c in '01234567' for c in mode)
            and modified.removeprefix('-').isdecimal(), 'guest_stat_invalid')
    try:
        size, mode, modified = int(size), int(mode, 8), int(modified)
    except ValueError:
        raise Failure('guest_stat_invalid') from None
    require(size >= 0 and 0 <= mode <= 0o777 and len(permissions) == 10
            and owner and group, 'guest_stat_invalid')
    return {'name': path.rsplit('/', 1)[-1], 'path': path, 'type': types[kind],
            'size': size, 'mode': mode, 'permissions': permissions,
            'owner': owner, 'group': group, 'modifiedSeconds': modified}


def file_stat_fixture(root):
    """One owned fixture shared by the existing Python and JavaScript visits."""
    regular = root + "/stat file's π.bin"
    empty = root + "/stat empty's π.bin"
    directory = root + "/stat directory's π"
    qfile, qempty, qdir = map(shlex.quote, (regular, empty, directory))
    setup = ('set -euo pipefail\nmkdir -p -- ' + qdir +
             '\nchmod 700 -- ' + shlex.quote(root) +
             '\nif [ -e ' + qempty + ' ]; then chmod 600 -- ' + qempty + '; fi' +
             '\n: > ' + qempty + "\nprintf 'initial' > " + qfile +
             '\nchmod 640 -- ' + qfile + '\nchmod 0 -- ' + qempty +
             '\nchmod 750 -- ' + qdir +
             '\nTZ=UTC0 touch -m -t 202311142213.20 -- ' +
             ' '.join((qfile, qempty, qdir)))
    change = ("set -euo pipefail\nprintf 'changed metadata bytes' > " + qfile +
              '\nchmod 604 -- ' + qfile +
              '\nTZ=UTC0 touch -m -t 202311142214.20 -- ' + qfile)
    return {'setupCommand': guest_command(setup), 'changeCommand': guest_command(change),
            'entries': [{'path': path, 'statCommand': file_stat_command(path)}
                        for path in (regular, empty, directory)],
            'missingPath': root + '/stat-missing'}


def file_lifecycle_snapshot_command(root):
    """Read-only fingerprint of the small ordinary owned fixture, never symlinks."""
    return guest_command('set -euo pipefail\nexport LC_ALL=C\nroot=' + shlex.quote(root) + r'''
if [ ! -e "$root" ] && [ ! -L "$root" ]; then printf 'missing\n'; exit 0; fi
shopt -s dotglob nullglob
count=0
total=0
walk() {
    local path=$1 relative=$2 depth=$3 mode size digest child name
    (( depth <= 4 && ++count <= 64 )) || exit 81
    [[ ! -L "$path" && "$relative" != *$'\t'* && "$relative" != *$'\n'* ]] || exit 81
    mode=$(stat -c '%a' -- "$path")
    if [ -d "$path" ]; then
        printf 'D\t%s\t%s\n' "$relative" "$mode"
        for child in "$path"/*; do
            name=${child##*/}
            if [ "$relative" != . ]; then name=$relative/$name; fi
            walk "$child" "$name" "$((depth + 1))"
        done
    elif [ -f "$path" ]; then
        size=$(stat -c '%s' -- "$path")
        (( size <= 65536 && (total += size) <= 262144 )) || exit 81
        digest=$(sha256sum < "$path")
        printf 'F\t%s\t%s\t%s\t%s\n' "$relative" "$size" "$mode" "${digest%% *}"
    else
        exit 81
    fi
}
[[ -d "$root" && ! -L "$root" ]] || exit 81
walk "$root" . 0
''')


def file_lifecycle_fixture(root):
    base = root + "/lifecycle's π"
    directory = base + '/items'
    paths = {'root': base, 'directory': directory, 'sentinel': base + '/sentinel',
             'collision': base + '/collision', 'binary': directory + '/z.bin',
             'empty': directory + '/a.empty', 'child': directory + '/child',
             'grandchild': directory + '/child/hidden', 'moved': directory + '/renamed.bin',
             'movedDirectory': directory + '/renamed-child',
             'missing': directory + '/missing', 'missingDestination': directory + '/absent'}
    q = {key: shlex.quote(value) for key, value in paths.items()}
    setup = ('set -euo pipefail\nmkdir -p -- ' + q['root'] +
             "\nprintf 'sentinel' > " + q['sentinel'] +
             "\nprintf 'collision' > " + q['collision'])
    # Whole-second fixture times avoid Python's ns-to-us rounding carrying into
    # the next second while JavaScript truncates to milliseconds.
    populate = ('set -euo pipefail\nmkdir -- ' + q['child'] +
                "\nprintf '\\000a\\377' > " + q['binary'] +
                '\n: > ' + q['empty'] + "\nprintf 'tiny' > " + q['grandchild'] +
                '\nTZ=UTC0 touch -m -t 202311142213.20 -- ' +
                ' '.join(q[key] for key in ('binary', 'empty', 'child', 'grandchild')))
    return {**paths, 'setupCommand': guest_command(setup),
            'populateCommand': guest_command(populate),
            'snapshotCommand': file_lifecycle_snapshot_command(base),
            'directorySnapshotCommand': file_lifecycle_snapshot_command(directory),
            'entries': [{'path': paths[key], 'statCommand': file_stat_command(paths[key])}
                        for key in ('binary', 'empty', 'child')],
            'movedStatCommand': file_stat_command(paths['moved']),
            'movedDirectoryStatCommand': file_stat_command(paths['movedDirectory'])}



def setup_command(root, lifetime):
    # Generate state inside the guest using the qualified Bash/BusyBox runtime.
    binary_tail = ''.join('\\%03o' % value for value in range(256))
    source = ('set -euo pipefail\nroot=' + shlex.quote(root) +
              '\nlimit=$((SECONDS + ' + str(lifetime) + '))\n' +
              'mkdir -m 700 -- "$root"\n' +
              'dd if=/dev/urandom of="$root/bytes" bs=512 count=1 2>/dev/null\n' +
              "printf '%b' " + shlex.quote(binary_tail) + ' >> "$root/bytes"\n' + r'''
nonce=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
ticks=$(cut -d ' ' -f 22 /proc/$$/stat)
printf '%s\n' "$$" > "$root/pid"
printf '%s\n' "$ticks" > "$root/start"
printf '%s\n' "$nonce" > "$root/nonce"
printf '[]' > "$root/command-state"
printf '{"pid":%s,"nonce":"%s","startTicks":"%s"}' "$$" "$nonce" "$ticks" > "$root/identity-ready"
mv "$root/identity-ready" "$root/identity"
history='['
separator=''
while (( SECONDS < limit )); do
    if ! IFS= read -r -t "$((limit - SECONDS))" line; then break; fi
    case "$line" in "$nonce":*) ;; *) exit 83 ;; esac
    escaped=${line//\\/\\\\}
    escaped=${escaped//\"/\\\"}
    escaped=${escaped//$'\t'/\\t}
    escaped=${escaped//$'\r'/\\r}
    history="${history}${separator}\"${escaped}\""
    separator=','
    printf '%s]' "$history" > "$root/command-state-next"
    mv "$root/command-state-next" "$root/command-state"
    printf '%s\n' "$line"
done
''')
    return guest_command(source)


def identity_command(root):
    source = 'set -euo pipefail\nroot=' + shlex.quote(root) + r'''
for attempt in {1..100}; do
    if [ -f "$root/identity" ]; then break; fi
    sleep 0.02
done
pid=$(cat "$root/pid")
ticks=$(cat "$root/start")
nonce=$(cat "$root/nonce")
kill -0 "$pid"
[ "$(cut -d ' ' -f 22 "/proc/$pid/stat")" = "$ticks" ]
expected=$(printf '{"pid":%s,"nonce":"%s","startTicks":"%s"}' "$pid" "$nonce" "$ticks")
[ "$(cat "$root/identity")" = "$expected" ]
printf '%s' "$expected"
'''
    return guest_command(source)


def command_state_command(root, expected):
    source = ('set -euo pipefail\nroot=' + shlex.quote(root) +
              '\nexpected=' + shlex.quote(json.dumps(expected, ensure_ascii=False, separators=(',', ':'))) + r'''
for attempt in {1..100}; do
    if [ "$(cat "$root/command-state" 2>/dev/null)" = "$expected" ]; then
        printf '%s' "$expected"
        exit 0
    fi
    sleep 0.02
done
exit 84
''')
    return guest_command(source)


def output_command():
    return "printf 'stdout-exact\\n'; printf 'stderr-exact\\n' >&2; exit 23"


def bridge(fixture, ledger, case, action, payload, dispatch=subprocess.run):
    """Private bridge seam; subprocess outcomes never replace durable create custody."""
    tag = case + '-' + action + '-' + secrets.token_hex(6)
    request = ledger.bridge_directory / (tag + '-request.json')
    result = ledger.bridge_directory / (tag + '-result.json')
    if fixture.get('watchObserver') is not None:
        watch_observer_fixture(fixture, required=True)
        from watch import workload
        payload = {**payload, 'watchFixture': workload(payload['root'], fixture['watchObserver']['envdSHA256'])}
    publish(request, {'fixture': fixture, 'action': action, 'payload': payload,
                      'operationID': ledger.state['cases'][case]['operationID'],
                      'custody': str(ledger.directory / (case + '-bridge-custody.json')),
                      'result': str(result)}, exclusive=True)
    error = None
    try:
        completed = dispatch([fixture['nodePath'], str(Path(__file__).with_name('bridge.mjs')),
                                    '--input', str(request)], stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   timeout=REQUEST_SECONDS * 10, check=False)
        require(completed.returncode == 0 and completed.stdout == b'' and completed.stderr == b'',
                'bridge_process_failed')
    except Exception as caught:
        error = caught
    finally:
        if action == 'create':
            ledger.absorb_bridge(case)
        failure = Path(str(result) + '.failure.private.json')
        if failure.exists():
            ledger.state['cases'][case]['bridgeFailureEvidence'] = failure.name
            ledger.save()
    if error:
        raise error
    answer = private_json(result)
    require(answer.get('ok') is True, 'bridge_operation_failed')
    return answer


def execute(fixture, ledger, backend):
    for case in CASES:
        row = ledger.intent(case)
        grant = fixture['expiryTimeoutMs'] if case == 'original-expiry' else fixture['timeoutMs']
        root = '/tmp/sdk-python-' + ledger.state['runID'] + '-' + case
        try:
            backend.case(case, row, grant, root, ledger)
            row['result'] = 'passed'
            ledger.save()
        finally:
            # A failure never advances to another birth. Unknown creates remain owned.
            cleanup_case(backend, ledger, case)
    assert_complete(ledger.state)


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument('--mode', choices=('preflight', 'run', 'cleanup'), required=True)
    result.add_argument('--input', required=True)
    result.add_argument('--state')
    return result


def main(argv=None, backend_factory=None):
    """Public observer seam; an injected backend exercises custody without an SDK install."""
    ledger = None
    backend = None
    failure = None
    close_failure = None
    official_backend = backend_factory is None
    report = {'version': 1, 'ok': False, 'code': 'observer_failed', 'cases': {},
              'physicalZero': 'not_established', 'productQualification': 'unqualified',
              'watchProof': 'not_established'}
    try:
        args = parser().parse_args(argv)
        fixture = fixture_input(args.input)
        watch_observer_fixture(fixture)
        if backend_factory is None and args.mode == 'run':
            watch_observer_fixture(fixture, required=True)
        if backend_factory is None:
            from official import Official
            backend_factory = Official
        backend = backend_factory(fixture)
        backend.preflight()
        if args.mode == 'preflight':
            report.update(ok=True, code='preflight_passed')
        else:
            require(args.state, 'state_required')
            ledger = Ledger(args.state, fixture, fresh=args.mode == 'run')
            if args.mode == 'run':
                execute(fixture, ledger, backend)
                ledger.state['status'] = 'passed'
            else:
                for case in ledger.state['cases']:
                    cleanup_case(backend, ledger, case)
            ledger.save()
            report.update(ok=True, code='run_passed' if args.mode == 'run' else 'cleanup_api_absent')
            if official_backend and args.mode == 'run':
                report['watchProof'] = 'guest_kernel_and_own_public_raw_id_observed_sdk_command_transport'
    except (Exception, asyncio.CancelledError) as error:
        # Only our fixed codes are public; SDK exception strings can contain credentials.
        failure = error
        report['code'] = error.code if type(error) is Failure else 'observer_failed'
    finally:
        if backend:
            try:
                backend.close()
            except (Exception, asyncio.CancelledError) as close_error:
                if failure is None:
                    report.update(ok=False, code='transport_close_failed')
                else:
                    # Keep the operation failure primary; secondary close details stay private.
                    close_failure = close_error
        if failure is not None and ledger:
            ledger.state['status'] = 'failed'
            ledger.state['failureCode'] = report['code']
            try:
                chain = []
                seen = set()
                traces = []
                for error in (failure, close_failure):
                    if error is None:
                        continue
                    traces.append(''.join(traceback.format_exception(type(error), error, error.__traceback__)))
                    current = error
                    while current is not None and id(current) not in seen:
                        seen.add(id(current))
                        chain.append(type(current).__name__)
                        current = current.__cause__ or current.__context__
                name = args.mode + '-' + secrets.token_hex(6) + '-failure.private.json'
                publish(ledger.bridge_directory / name, {
                    'exceptionTypes': chain,
                    'traceback': '\nDuring transport close:\n'.join(traces),
                }, exclusive=True)
                ledger.state['failureEvidence'] = name
                ledger.save()
            except Exception:
                report['code'] = 'state_publication_failed'
        if ledger:
            report['cases'] = {case: {
                'result': 'passed' if row.get('result') == 'passed' else 'not_completed',
                'create': 'accepted' if row.get('create') == 'accepted' else 'dispatched_unknown',
                'cleanup': row.get('cleanup') if row.get('cleanup') in ('api_absent', 'delete_dispatched') else 'owned_unresolved',
                **({'sdkErrorClassification': row['sdkErrorClassification']}
                   if row.get('sdkErrorClassification') in ('typed', 'opaque') else {})}
                for case, row in ledger.state['cases'].items() if case in CASES}
            ledger.close()
    print(json.dumps(report, sort_keys=True))
    return 0 if report['ok'] else 1


if __name__ == '__main__':
    sys.modules['run'] = sys.modules[__name__]
    sys.exit(main())

"""Guest-kernel watch evidence carried by the caller's retained SDK handle.

Only generates a fixed read-only guest command and parses its bounded output.
The caller runs it as guest root with a finite timeout on its ALREADY RETAINED
live sandbox handle, checks exit status/stderr, and retains the raw observations.
There is no sandbox lookup/connect/start/resume, Native CLI, or subprocess here.
This is independent kernel state, not an independent SDK/Native transport and
not evidence about envd's private Go registry, goroutines, heap, or watcher TTL.
"""
import json
import os
import re
import shlex
import asyncio
import time


MAX_OUTPUT = 1 << 20
INCOMPLETE_REASONS = ('fd_disappeared', 'snapshot_changed')


def _incomplete(result):
    if (getattr(result, 'exit_code', None) == 75
            and getattr(result, 'stdout', None) == ''):
        for reason in INCOMPLETE_REASONS:
            if getattr(result, 'stderr', None) == 'WATCH_READ_INCOMPLETE:' + reason + '\n':
                return reason
    return None


def _acquired(result, incomplete):
    reason = _incomplete(result)
    if reason is not None:
        incomplete.append({'attempt': len(incomplete) + 1, 'reason': reason})
        if len(incomplete) == 3:
            error = WatchResourceError('watch_acquisition_unavailable')
            error.add_note(json.dumps({'sampling': {'attempts': 3, 'incomplete': incomplete}}))
            raise error
        return None
    try:
        _need(result.exit_code == 0 and result.stderr == '', 'watch_guest_observation_failed')
        value = parse_guest_observation(result.stdout)
    except Exception as error:
        if incomplete:
            error.add_note(json.dumps({'sampling': {
                'attempts': len(incomplete) + 1, 'incomplete': incomplete}}))
        raise
    value['sampling'] = {'attempts': len(incomplete) + 1, 'incomplete': incomplete}
    return _validate(value)


def acquire_watch_observation(read):
    """Bound only typed READ acquisition failures; never replay watch operations."""
    incomplete = []
    while True:
        try:
            result = read()
        except BaseException as error:
            if _incomplete(error) is None:
                if incomplete:
                    error.add_note(json.dumps({'sampling': {
                        'attempts': len(incomplete) + 1, 'incomplete': incomplete}}))
                raise
            result = error
        value = _acquired(result, incomplete)
        if value is not None:
            return value
        try:
            time.sleep(0.025)
        except BaseException as error:
            error.add_note(json.dumps({'sampling': {
                'attempts': len(incomplete), 'incomplete': incomplete}}))
            raise


async def acquire_watch_observation_async(read):
    """Async equivalent; cancellation and arbitrary SDK failures propagate."""
    incomplete = []
    while True:
        try:
            result = await read()
        except BaseException as error:
            if _incomplete(error) is None:
                if incomplete:
                    error.add_note(json.dumps({'sampling': {
                        'attempts': len(incomplete) + 1, 'incomplete': incomplete}}))
                raise
            result = error
        value = _acquired(result, incomplete)
        if value is not None:
            return value
        try:
            await asyncio.sleep(0.025)
        except BaseException as error:
            error.add_note(json.dumps({'sampling': {
                'attempts': len(incomplete), 'incomplete': incomplete}}))
            raise


class WatchResourceError(Exception):
    """A fixed, nonsecret refusal code; never embeds command output or paths."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _need(condition, code):
    if not condition:
        raise WatchResourceError(code)


def _integer(value, minimum=0):
    return type(value) is int and minimum <= value <= (1 << 64) - 1


def _directory_path(value):
    return (isinstance(value, str) and 1 < len(value) <= 4096
            and value.startswith('/') and os.path.normpath(value) == value
            and not value.startswith('//')
            and all(ord(c) >= 32 and ord(c) != 127 and not 0xd800 <= ord(c) <= 0xdfff for c in value))


def _validate(observation):
    code = 'watch_observation_invalid'
    _need(isinstance(observation, dict) and set(observation) == {
        'version', 'complete', 'sampling', 'process', 'directory', 'inotify'}, code)
    _need(type(observation['version']) is int and observation['version'] == 2
          and observation['complete'] is True, 'watch_observation_incomplete')
    sampling = observation['sampling']
    _need(isinstance(sampling, dict) and set(sampling) == {'attempts', 'incomplete'}
          and type(sampling['attempts']) is int and 1 <= sampling['attempts'] <= 3
          and isinstance(sampling['incomplete'], list)
          and len(sampling['incomplete']) == sampling['attempts'] - 1, code)
    for attempt, item in enumerate(sampling['incomplete'], 1):
        _need(isinstance(item, dict) and set(item) == {'attempt', 'reason'}
              and type(item['attempt']) is int and item['attempt'] == attempt
              and item['reason'] in INCOMPLETE_REASONS, code)
    process, directory = observation['process'], observation['directory']
    _need(isinstance(process, dict) and set(process) == {
        'pid', 'startTicks', 'uid', 'exePath', 'exeSHA256', 'exeDevice', 'exeInode'}, code)
    _need(_integer(process['pid'], 1) and _integer(process['uid'])
          and isinstance(process['startTicks'], str)
          and re.fullmatch(r'[1-9][0-9]{0,19}', process['startTicks']) is not None
          and process['exePath'] == '/usr/local/bin/envd'
          and isinstance(process['exeSHA256'], str)
          and re.fullmatch(r'[0-9a-f]{64}', process['exeSHA256']) is not None
          and _integer(process['exeDevice']) and _integer(process['exeInode'], 1), code)
    _need(isinstance(directory, dict) and set(directory) == {
        'path', 'deviceMajor', 'deviceMinor', 'inode'}, code)
    _need(_directory_path(directory['path']) and _integer(directory['deviceMajor'])
          and _integer(directory['deviceMinor']) and _integer(directory['inode'], 1), code)
    inventory = observation['inotify']
    _need(isinstance(inventory, list) and len(inventory) <= 256, code)
    previous = -1
    for instance in inventory:
        _need(isinstance(instance, dict) and set(instance) == {'fd', 'marks'}, code)
        _need(_integer(instance['fd']) and previous < instance['fd'], code)
        previous = instance['fd']
        _need(isinstance(instance['marks'], list) and len(instance['marks']) <= 4096, code)
        last_wd, targets = -1, set()
        for mark in instance['marks']:
            _need(isinstance(mark, dict) and set(mark) == {
                'watchDescriptor', 'deviceMajor', 'deviceMinor', 'inode', 'mask'}, code)
            _need(all(_integer(mark[key], 1 if key == 'inode' else 0) for key in mark), code)
            _need(last_wd < mark['watchDescriptor'], code)
            last_wd = mark['watchDescriptor']
            target = (mark['deviceMajor'], mark['deviceMinor'], mark['inode'])
            _need(target not in targets, code)
            targets.add(target)
    return observation


def _same_subject(before, other):
    _validate(before)
    _validate(other)
    _need(before['process'] == other['process'], 'watch_process_identity_changed')
    _need(before['directory'] == other['directory'], 'watch_directory_identity_changed')


def check_started(before, active):
    """Require one new dedicated instance containing just the selected root mark."""
    _same_subject(before, active)
    baseline = {item['fd']: item for item in before['inotify']}
    current = {item['fd']: item for item in active['inotify']}
    _need(all(current.get(fd) == item for fd, item in baseline.items()),
          'watch_baseline_inventory_changed')
    extra = [item for fd, item in current.items() if fd not in baseline]
    _need(len(extra) == 1 and len(extra[0]['marks']) == 1, 'watch_start_delta_unattributable')
    mark, root = extra[0]['marks'][0], before['directory']
    _need(all(mark[key] == root[key] for key in ('deviceMajor', 'deviceMinor', 'inode'))
          and mark['mask'] != 0, 'watch_start_delta_unattributable')
    # A pre-existing mark on this root would defeat isolation of the new cycle.
    _need(not any(all(mark[key] == root[key] for key in ('deviceMajor', 'deviceMinor', 'inode'))
                  for item in before['inotify'] for mark in item['marks']),
          'watch_directory_already_watched')
    return json.loads(json.dumps(extra[0]))


def check_reclaimed(before, active, after):
    """Require the actual baseline inventory, not merely mark/count/FD loss."""
    check_started(before, active)
    _same_subject(before, after)
    _need(after['inotify'] == before['inotify'], 'watch_kernel_resources_not_reclaimed')


def decode_inotify_device(encoded):
    """Decode fdinfo's hex sdev: Linux internal dev_t (major<<20 | minor).

    fs/notify/fdinfo.c prints inode->i_sb->s_dev directly as %x. This is NOT
    userspace stat's new_encode_dev()/glibc dev_t layout; os.major(sdev) is wrong.
    include/linux/kdev_t.h defines MINORBITS=20, MAJOR(dev)=dev>>20.
    """
    _need(type(encoded) is int and 0 <= encoded <= 0xffffffff,
          'watch_fdinfo_format_unknown')
    return encoded >> 20, encoded & ((1 << 20) - 1)


def parse_inotify_fdinfo(text):
    """Parse a complete proc fdinfo file, rejecting unknown or truncated formats."""
    _need(isinstance(text, str) and len(text) <= 16384 and text.endswith('\n'),
          'watch_fdinfo_format_unknown')
    headers, marks = {}, []
    for line in text.splitlines():
        if line.startswith('inotify '):
            match = re.fullmatch(
                r'inotify wd:([0-9a-f]+) ino:([0-9a-f]+) sdev:([0-9a-f]+) '
                r'mask:([0-9a-f]+) ignored_mask:([0-9a-f]+)'
                r'(?: fhandle-bytes:([0-9a-f]+) fhandle-type:([0-9a-f]+) f_handle:([0-9a-f]+))?\s*', line)
            _need(match is not None, 'watch_fdinfo_format_unknown')
            wd, inode, device, mask, ignored = (int(value, 16) for value in match.groups()[:5])
            _need(0 < wd <= 0x7fffffff and 0 < inode <= 0xffffffffffffffff
                  and 0 <= mask <= 0xffffffff and ignored == 0, 'watch_fdinfo_format_unknown')
            if match[6] is not None:
                _need(len(match[8]) == 2 * int(match[6], 16), 'watch_fdinfo_format_unknown')
            major, minor = decode_inotify_device(device)
            marks.append({'watchDescriptor': wd, 'deviceMajor': major,
                          'deviceMinor': minor, 'inode': inode, 'mask': mask})
        else:
            match = re.fullmatch(r'(pos|flags|mnt_id|ino):\s+([0-9]+)', line)
            _need(match is not None and match[1] not in headers, 'watch_fdinfo_format_unknown')
            _need(match[1] != 'flags' or re.fullmatch(r'[0-7]+', match[2]) is not None,
                  'watch_fdinfo_format_unknown')
            headers[match[1]] = match[2]
    _need({'pos', 'flags', 'mnt_id'} <= set(headers), 'watch_fdinfo_format_unknown')
    _need(len({mark['watchDescriptor'] for mark in marks}) == len(marks),
          'watch_fdinfo_format_unknown')
    return sorted(marks, key=lambda mark: mark['watchDescriptor'])


def guest_watch_command(directory, expected_envd_sha256):
    """Return bounded read-only Bash for commands.run(user='root', timeout=10).

    Directory/hash are data, never executable input. Target custody stays with
    the retained handle and credential/owner/expiry/pending/ready checks; the
    direct data transport invokes no Native lifecycle operation.
    The command neither deletes the directory nor opens/duplicates inotify FDs.
    Firecracker templates built by cmd/fc-template (scripts/fc-template/Dockerfile)
    install the pinned envd binary at /usr/local/bin/envd and launch it via /init.sh.
    """
    _need(_directory_path(directory), 'watch_directory_invalid')
    _need(isinstance(expected_envd_sha256, str)
          and re.fullmatch(r'[0-9a-f]{64}', expected_envd_sha256) is not None,
          'watch_envd_sha256_invalid')
    header = 'WATCH1 ' + directory.encode('utf-8').hex() + ' ' + expected_envd_sha256
    script = ('set -euo pipefail\nshopt -s inherit_errexit\n'
              + 'root=' + shlex.quote(directory) + '\n'
              + 'expected_sha=' + expected_envd_sha256 + '\n'
              + 'observation_header=' + shlex.quote(header) + '\n' + _GUEST_SCRIPT)
    return '/bin/bash -c ' + shlex.quote(script)


# Never open /proc/PID/fd/N: that consumes events or retains an instance.
# Two complete inventories and identity rechecks reject torn samples.
_GUEST_SCRIPT = r'''
test "$(id -u)" = 0
export LC_ALL=C
test -d "$root"
test ! -L "$root"
find_envd() {
    found=; n=0
    for p in /proc/[0-9]*; do
        n=$((n+1)); test "$n" -le 4096
        if ! link=$(readlink "$p/exe" 2>/dev/null); then
            # Kernel threads and zombies legitimately have no executable.
            # Any other unreadable live process makes discovery uncertain.
            test -d "$p" || continue
            raw=$(cat "$p/stat"); raw=${raw##*) }; set -- $raw
            case "$1" in Z|X|x) continue ;; esac
            shift 6; test "$(($1 & 2097152))" -ne 0
            continue
        fi
        if test "$link" = /usr/local/bin/envd; then
            test -z "$found"; found=${p##*/}
        fi
    done
    test -n "$found"; printf '%s\n' "$found"
}
pid=$(find_envd)
identity() {
    test "$(readlink /proc/$pid/exe)" = /usr/local/bin/envd
    raw=$(cat /proc/$pid/stat); raw=${raw##*) }; set -- $raw
    test "$1" != Z
    test "$1" != X
    test "$1" != x
    shift 19; start=$1
    ids=$(stat -L -c '%d %i' /proc/$pid/exe)
    uid=
    while IFS= read -r line; do
        case "$line" in
            Uid:*)
                test -z "$uid"; set -- $line; test "$#" = 5
                [[ "$2" =~ ^[0-9]+$ ]]
                test "$2" = "$3"
                test "$3" = "$4"
                test "$4" = "$5"
                uid=$3
                ;;
        esac
    done < /proc/$pid/status
    test -n "$uid"
    digest=$(sha256sum /proc/$pid/exe); digest=${digest%% *}
    test "$digest" = "$expected_sha"
    printf 'P %s %s %s %s %s\n' "$pid" "$start" "$uid" "$digest" "$ids"
}
root_identity() { stat -L -c 'D %d %i' "$root"; }
incomplete() {
    current_pid=$(find_envd)
    current_process=$(identity)
    current_directory=$(root_identity)
    test "$pid" = "$current_pid"
    test "$p1" = "$current_process"
    test "$d1" = "$current_directory"
    test -d "$root"
    test ! -L "$root"
    printf 'WATCH_READ_INCOMPLETE:%s\n' "$1" >&2
    exit 75
}
fd_link() {
    test -r /proc/$pid/fd
    test -x /proc/$pid/fd
    if ! test -L "$1"; then
        test ! -e "$1" || exit 1
        incomplete fd_disappeared
    fi
    if ! link=$(readlink "$1" 2>/dev/null); then
        if test -L "$1" || test -e "$1"; then exit 1; fi
        incomplete fd_disappeared
    fi
    printf '%s\n' "$link"
}
fds() {
    n=0
    for f in /proc/$pid/fd/*; do
        link=$(fd_link "$f"); n=$((n+1)); test "$n" -le 256
        printf 'L %s %s\n' "${f##*/}" "$link"
    done
}
infos() {
    n=0
    for f in /proc/$pid/fd/*; do
        link=$(fd_link "$f")
        if test "$link" = 'anon_inode:inotify' || test "$link" = 'anon_inode:[inotify]'; then
            n=$((n+1)); test "$n" -le 16
            printf 'F %s\n' "${f##*/}"
            if ! dd if=/proc/$pid/fdinfo/${f##*/} bs=16385 count=1 2>/dev/null; then
                if test -L "$f" || test -e /proc/$pid/fdinfo/${f##*/}; then exit 1; fi
                incomplete fd_disappeared
            fi
            printf 'E\n'
        fi
    done
}
p1=$(identity); d1=$(root_identity); l1=$(fds); i1=$(infos)
i2=$(infos); l2=$(fds); d2=$(root_identity); p2=$(identity)
test "$pid" = "$(find_envd)"
test "$p1" = "$p2"
test "$d1" = "$d2"
if test "$l1" != "$l2" || test "$i1" != "$i2"; then incomplete snapshot_changed; fi
test -d "$root"
test ! -L "$root"
printf '%s\n%s\n%s\n%s\n%s\nDONE\n' "$observation_header" "$p1" "$d1" "$l1" "$i1"
'''


def parse_guest_observation(stdout):
    """Parse only complete successful sampler stdout; uncertainty never means zero."""
    _need(isinstance(stdout, (str, bytes)) and len(stdout) <= MAX_OUTPUT,
          'watch_guest_output_invalid')
    try:
        text = stdout.decode('ascii') if isinstance(stdout, bytes) else stdout
        text.encode('ascii')
    except UnicodeError:
        raise WatchResourceError('watch_guest_output_invalid') from None
    lines = text.splitlines()
    _need(len(lines) >= 5 and text.endswith('\n') and lines[-1] == 'DONE',
          'watch_guest_output_invalid')
    header = re.fullmatch(r'WATCH1 ([0-9a-f]{2,32768}) ([0-9a-f]{64})', lines[0])
    _need(header is not None and len(header[1]) % 2 == 0, 'watch_guest_output_invalid')
    try:
        directory = bytes.fromhex(header[1]).decode('utf-8')
    except (ValueError, UnicodeError):
        raise WatchResourceError('watch_guest_output_invalid') from None
    _need(_directory_path(directory), 'watch_guest_directory_invalid')
    match = re.fullmatch(r'P ([0-9]{1,20}) ([0-9]{1,20}) ([0-9]{1,20}) ([0-9a-f]{64}) ([0-9]{1,20}) ([0-9]{1,20})', lines[1])
    _need(match is not None, 'watch_guest_identity_invalid')
    pid, start, uid, digest, device, inode = match.groups()
    _need(digest == header[2], 'watch_guest_identity_invalid')
    root = re.fullmatch(r'D ([0-9]{1,20}) ([0-9]{1,20})', lines[2])
    _need(root is not None, 'watch_guest_directory_invalid')
    root_dev, root_inode = map(int, root.groups())
    _need(_integer(root_dev) and _integer(root_inode, 1), 'watch_guest_directory_invalid')
    descriptors, inventory, index = {}, [], 3
    while index < len(lines) - 1 and lines[index].startswith('L '):
        link = re.fullmatch(r'L ([0-9]{1,10}) (.+)', lines[index])
        _need(link is not None and int(link[1]) not in descriptors, 'watch_guest_output_invalid')
        _need(not (link[2].startswith('anon_inode:') and 'inotify' in link[2])
              or link[2] in ('anon_inode:inotify', 'anon_inode:[inotify]'),
              'watch_fdinfo_format_unknown')
        descriptors[int(link[1])] = link[2]
        index += 1
    _need(0 < len(descriptors) <= 256, 'watch_guest_output_invalid')
    while index < len(lines) - 1:
        if lines[index] == '':
            index += 1
            continue
        fd = re.fullmatch(r'F ([0-9]{1,10})', lines[index])
        _need(fd is not None, 'watch_guest_output_invalid')
        number = int(fd[1])
        index += 1
        begin = index
        while index < len(lines) - 1 and lines[index] != 'E':
            index += 1
        _need(index < len(lines) - 1, 'watch_guest_output_invalid')
        inventory.append({'fd': number, 'marks': parse_inotify_fdinfo('\n'.join(lines[begin:index]) + '\n')})
        index += 1
    _need(len({item['fd'] for item in inventory}) == len(inventory)
          and {item['fd'] for item in inventory} == {
              fd for fd, link in descriptors.items()
              if link in ('anon_inode:inotify', 'anon_inode:[inotify]')}, 'watch_guest_inventory_incomplete')
    result = {'version': 2, 'complete': True,
              'sampling': {'attempts': 1, 'incomplete': []},
              'process': {'pid': int(pid), 'startTicks': start, 'uid': int(uid),
                          'exePath': '/usr/local/bin/envd', 'exeSHA256': digest,
                          'exeDevice': int(device), 'exeInode': int(inode)},
              'directory': {'path': directory, 'deviceMajor': os.major(root_dev),
                            'deviceMinor': os.minor(root_dev), 'inode': root_inode},
              'inotify': sorted(inventory, key=lambda item: item['fd'])}
    return _validate(result)



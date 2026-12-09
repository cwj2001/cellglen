"""Bounded public watch consumers; polling and streaming deliberately stay distinct."""
import asyncio
import json
import shlex
import time
import urllib.error
import urllib.request
import traceback

from run import Failure, REQUEST_SECONDS, WATCH_ENVD_SHA256, guest_command, require
from watch_resources import (guest_watch_command, check_started, check_reclaimed,
                             WatchResourceError, acquire_watch_observation,
                             acquire_watch_observation_async)


EVENT_SECONDS = 3
CLOSE_SECONDS = 4


def command(directory, action):
    """Real local mutations and byte/mode witnesses, usable without guest Python."""
    prefix = 'set -euo pipefail\nd=' + shlex.quote(directory) + '\n'
    actions = {
        'setup': 'mkdir -- "$d"',
        'create': 'printf first > "$d/old"; test "$(cat -- "$d/old")" = first',
        'write': 'printf second >> "$d/old"; test "$(cat -- "$d/old")" = firstsecond',
        'chmod': 'chmod 640 -- "$d/old"; test "$(stat -c %a -- "$d/old")" = 640',
        'rename': 'mv -- "$d/old" "$d/new"; test ! -e "$d/old"; test "$(cat -- "$d/new")" = firstsecond; test "$(stat -c %a -- "$d/new")" = 640',
        'remove': 'rm -- "$d/new"; test ! -e "$d/new"',
        'cleanup': 'rmdir -- "$d"',
    }
    for stage in ('create', 'write', 'chmod', 'rename', 'remove'):
        actions['barrier-' + stage] = 'printf barrier > "$d/barrier-' + stage + '"'
        actions['clear-' + stage] = 'rm -- "$d/barrier-' + stage + '"'
    require(action in actions, 'watch_action_invalid')
    return guest_command(prefix + actions[action])


ACTIONS = (('create', (('create', 'old'),)),
           ('write', (('write', 'old'),)),
           ('chmod', (('chmod', 'old'),)),
           ('rename', (('rename', 'old'), ('create', 'new'))),
           ('remove', (('remove', 'new'),)))


def workload(root, envd_sha256=WATCH_ENVD_SHA256):
    directory = root + '/watch'
    return {'directory': directory,
            'observerCommand': guest_watch_command(directory, envd_sha256),
            'commands': {action: command(directory, action)
                         for action in (('setup', 'create', 'write', 'chmod', 'rename', 'remove', 'cleanup')
                                        + tuple(prefix + stage for stage, _ in ACTIONS
                                                for prefix in ('barrier-', 'clear-')))},
            'actions': ACTIONS}


def event_value(event):
    kind = event.type.value if hasattr(event.type, 'value') else event.type
    require(isinstance(kind, str) and isinstance(event.name, str), 'watch_event_invalid')
    return {'type': kind, 'name': event.name}


def present(events, expected, *, raw=False):
    for kind, name in expected:
        selected = 'EVENT_TYPE_' + kind.upper() if raw else kind
        if not any(event.get('type') == selected and event.get('name') == name for event in events):
            return False
    return True


def observation(result, directory, envd_sha256):
    value = result
    require(value['directory']['path'] == directory
            and value['process']['exeSHA256'] == envd_sha256, 'watch_observation_subject_changed')
    return value


def same_resources(left, right):
    # Acquisition history is evidence, not kernel identity or inventory.
    return ({key: value for key, value in left.items() if key != 'sampling'}
            == {key: value for key, value in right.items() if key != 'sampling'})


def observe(owner, sandbox, directory, acquisitions=None):
    """Kernel-state witness over the SAME retained public SDK command transport."""
    digest = owner.fixture['watchObserver']['envdSHA256']
    value = acquire_watch_observation(
        lambda: owner.command(sandbox, guest_watch_command(directory, digest), user='root'))
    if acquisitions is not None and value['sampling']['incomplete']:
        acquisitions.append(value)
    return observation(value, directory, digest)


async def aobserve(owner, sandbox, directory, acquisitions=None):
    digest = owner.fixture['watchObserver']['envdSHA256']
    value = await acquire_watch_observation_async(
        lambda: owner.acommand(sandbox, guest_watch_command(directory, digest), user='root'))
    if acquisitions is not None and value['sampling']['incomplete']:
        acquisitions.append(value)
    return observation(value, directory, digest)


def reclaimed(owner, sandbox, directory, before, active, acquisitions=None):
    deadline = time.monotonic() + CLOSE_SECONDS
    while True:
        after = observe(owner, sandbox, directory, acquisitions)
        try:
            check_reclaimed(before, active, after)
            return after
        except Exception as error:
            # Only a complete coherent observation can ever pass. Retain the
            # last original error as private evidence if close does not settle.
            if (not isinstance(error, WatchResourceError)
                    or error.code != 'watch_kernel_resources_not_reclaimed'
                    or time.monotonic() >= deadline):
                raise
            time.sleep(0.1)


async def areclaimed(owner, sandbox, directory, before, active, acquisitions=None):
    deadline = time.monotonic() + CLOSE_SECONDS
    while True:
        after = await aobserve(owner, sandbox, directory, acquisitions)
        try:
            check_reclaimed(before, active, after)
            return after
        except WatchResourceError as error:
            if (error.code != 'watch_kernel_resources_not_reclaimed'
                    or time.monotonic() >= deadline):
                raise
            await asyncio.sleep(0.1)


def checked_command(owner, sandbox, directory, action):
    result = owner.command(sandbox, command(directory, action), user='user')
    require(result.exit_code == 0 and result.stderr == '', 'watch_guest_action_failed')


async def achecked_command(owner, sandbox, directory, action):
    result = await owner.acommand(sandbox, command(directory, action), user='user')
    require(result.exit_code == 0 and result.stderr == '', 'watch_guest_action_failed')


def sync_cycle(owner, sandbox, root):
    directory = root + '/watch'
    checked_command(owner, sandbox, directory, 'setup')
    acquisitions = []
    custody = None
    primary = None
    events = []
    batches = []
    try:
        before = observe(owner, sandbox, directory, acquisitions)
        # If Create loses its reply there is no public ID. Do not retry or
        # invent one: the enclosing case retains exact VM cleanup custody.
        handle = sandbox.files.watch_dir(directory, user='user', request_timeout=REQUEST_SECONDS)
        custody = retain_polling(owner, sandbox.sandbox_id, directory, handle)
        active = observe(owner, sandbox, directory, acquisitions)
        check_started(before, active)
        initial = [event_value(event) for event in handle.get_new_events(request_timeout=REQUEST_SECONDS)]
        batches.append(initial)
        require(initial == [], 'watch_initial_events_not_empty')
        for action, expected in ACTIONS:
            first = len(events)
            expected = (*expected, ('create', 'barrier-' + action))
            checked_command(owner, sandbox, directory, action)
            checked_command(owner, sandbox, directory, 'barrier-' + action)
            deadline = time.monotonic() + EVENT_SECONDS
            while not present(events[first:], expected):
                # Each Get drains exactly once; a lost response is not replayed.
                batch = [event_value(event) for event in handle.get_new_events(request_timeout=REQUEST_SECONDS)]
                batches.append(batch)
                events.extend(batch)
                require(time.monotonic() < deadline, 'watch_event_barrier_timeout')
                if not present(events[first:], expected):
                    time.sleep(0.03)
            checked_command(owner, sandbox, directory, 'clear-' + action)
        stop_polling(custody)
        after = reclaimed(owner, sandbox, directory, before, active, acquisitions)
        checked_command(owner, sandbox, directory, 'cleanup')
        return {'interface': 'python_sync_polling', 'events': events, 'batches': batches,
                'before': before, 'active': active, 'after': after,
                'acquisitions': acquisitions,
                'observationTransport': 'same_retained_sdk_command_handle',
                'scope': 'kernel_instance_and_mark_not_private_registry'}
    except BaseException as error:
        if acquisitions:
            error.add_note('Private watch acquisitions: ' +
                           json.dumps([point['sampling'] for point in acquisitions]))
        primary = error
        raise
    finally:
        if custody is not None and custody['stop'] == 'not_dispatched':
            try:
                stop_polling(custody)
            except Exception as error:
                if primary is None:
                    raise
                primary.add_note('Private polling cleanup failure:\n' +
                                 ''.join(traceback.format_exception(type(error), error, error.__traceback__)))


async def async_cycles(owner, sandbox, root):
    proofs = []
    for ending in ('stop', 'deadline'):
        directory = root + '/watch'
        acquisitions = []
        events = []
        terminal = asyncio.Event()
        exits = []

        def on_event(event):
            events.append(event_value(event))

        def on_exit(error):
            exits.append(None if error is None else type(error).__name__)
            terminal.set()

        handle = None
        primary = None
        try:
            await achecked_command(owner, sandbox, directory, 'setup')
            before = await aobserve(owner, sandbox, directory, acquisitions)
            # SDK2.55 opens Connect's timeout scope in this Task, then moves
            # iteration to its background Task. A completed dedicated opener
            # keeps that timer from cancelling this caller or a later cycle.
            # The finite public timeout still reaches the server; deadline
            # proof requires its terminal and kernel closure, not cleanup.stop.
            handle = await asyncio.create_task(sandbox.files.watch_dir(
                directory, on_event, on_exit=on_exit, user='user',
                request_timeout=REQUEST_SECONDS, timeout=30 if ending == 'stop' else 12))
            active = await aobserve(owner, sandbox, directory, acquisitions)
            check_started(before, active)
            for action, expected in ACTIONS:
                first = len(events)
                expected = (*expected, ('create', 'barrier-' + action))
                await achecked_command(owner, sandbox, directory, action)
                await achecked_command(owner, sandbox, directory, 'barrier-' + action)
                deadline = time.monotonic() + EVENT_SECONDS
                while not present(events[first:], expected):
                    require(not terminal.is_set(), 'watch_stream_ended_before_events')
                    require(time.monotonic() < deadline, 'watch_event_barrier_timeout')
                    await asyncio.sleep(0.03)
                await achecked_command(owner, sandbox, directory, 'clear-' + action)
            if ending == 'stop':
                await asyncio.wait_for(handle.stop(), REQUEST_SECONDS)
            await asyncio.wait_for(terminal.wait(), 14 if ending == 'deadline' else REQUEST_SECONDS)
            require(len(exits) == 1 and (exits[0] is None if ending == 'stop'
                                       else exits[0] == 'TimeoutException'), 'watch_terminal_mismatch')
            # on_exit alone is not a guest-close acknowledgement.
            after = await areclaimed(owner, sandbox, directory, before, active, acquisitions)
            handle = None
            await achecked_command(owner, sandbox, directory, 'cleanup')
            proofs.append({'interface': 'python_async_stream', 'ending': ending,
                           'events': events, 'exits': exits,
                           'observationTransport': 'same_retained_sdk_command_handle',
                           'acquisitions': acquisitions,
                           'before': before, 'active': active, 'after': after})
        except BaseException as error:
            primary = error
            retained = [item for proof in proofs for item in proof['acquisitions']] + acquisitions
            if retained:
                error.add_note('Private watch acquisitions: ' +
                               json.dumps([point['sampling'] for point in retained]))
            raise
        finally:
            if handle is not None:
                try:
                    await asyncio.wait_for(handle.stop(), REQUEST_SECONDS)
                except BaseException:
                    if primary is None:
                        raise
                    primary.add_note('watch_stream_cleanup_failed')
    return proofs


def read_exact(response, size):
    chunks = bytearray()
    while len(chunks) < size:
        chunk = response.read(size - len(chunks))
        require(bool(chunk), 'raw_watch_stream_truncated')
        chunks.extend(chunk)
    return bytes(chunks)


def open_stream(owner, sid, token, directory):
    """Read only the framed Start; caller owns explicit response close."""
    body = json.dumps({'path': directory}).encode()
    framed = b'\x00' + len(body).to_bytes(4, 'big') + body
    headers = owner.filesystem_headers(sid, token)
    headers['Content-Type'] = 'application/connect+json'
    request = urllib.request.Request(owner.fixture['sandboxUrl'] + '/filesystem.Filesystem/WatchDir',
                                     data=framed, headers=headers, method='POST')
    try:
        response = owner.opener.open(request, timeout=REQUEST_SECONDS)
    except urllib.error.HTTPError as error:
        try:
            body = error.read(65537)
            require(len(body) <= 65536, 'http_response_bound_exceeded')
            owner.filesystem_denial(error.code, body, (directory,))
            return error.code, None
        finally:
            error.close()
    try:
        require(response.status == 200, 'raw_watch_stream_status_invalid')
        header = read_exact(response, 5)
        length = int.from_bytes(header[1:], 'big')
        require(header[0] == 0 and 0 < length <= 65536, 'raw_watch_stream_frame_invalid')
        try:
            value = json.loads(read_exact(response, length))
        except (ValueError, UnicodeError) as error:
            raise Failure('raw_watch_stream_start_required') from error
        require(value == {'start': {}}, 'raw_watch_stream_start_required')
        return 200, response
    except BaseException:
        response.close()
        raise


def retain_polling(owner, sid, directory, handle):
    record = {'kind': 'sync', 'sandboxID': sid, 'directory': directory,
              'handle': handle, 'stop': 'not_dispatched'}
    owner.watch_custody.append(record)
    return record


def stop_polling(record):
    # Pinned Sync SDK stop always sends Remove, even after an earlier attempt.
    require(record['stop'] == 'not_dispatched', 'watch_final_stop_unresolved')
    record['stop'] = 'dispatched_unknown'
    record['handle'].stop(request_timeout=REQUEST_SECONDS)
    record['stop'] = 'acknowledged'


def retain_raw(owner, sid, token, watcher_id, directory):
    record = {'kind': 'raw', 'sandboxID': sid, 'token': token,
              'watcherID': watcher_id, 'directory': directory, 'remove': 'not_dispatched'}
    owner.watch_custody.append(record)
    return record


def remove_raw(owner, record, *, allow_absent=False):
    # A lost/malformed reply is UNKNOWN, never permission to retry Remove.
    require(record['remove'] == 'not_dispatched', 'raw_watch_remove_outcome_unknown')
    record['remove'] = 'dispatched_unknown'
    status, body = owner.raw_filesystem(record['sandboxID'], record['token'], 'RemoveWatcher',
                                         {'watcherId': record['watcherID']},
                                         protected_paths=(record['directory'], record['watcherID']))
    if status == 200:
        try:
            acknowledgement = json.loads(body)
        except (ValueError, UnicodeError) as error:
            raise Failure('raw_watch_remove_acknowledgement_invalid') from error
        require(acknowledgement == {}, 'raw_watch_remove_acknowledgement_invalid')
        record['remove'] = 'acknowledged'
    elif allow_absent and status in (401, 404, 410) and owner.info(record['sandboxID']) is None:
        record['remove'] = 'original_vm_absent'
    else:
        raise Failure('raw_watch_final_remove_failed')


def reject_polling(owner, sid, token, wrong, directory, watcher_id, observe_current, expected, batches=None):
    """Refusal requires unchanged resources AND the original destructive batch."""
    names = tuple(name for _, name in expected)
    protected = (directory, watcher_id, *names, *(directory + '/' + name for name in names))
    for method, request in (('CreateWatcher', {'path': directory}),
                            ('GetWatcherEvents', {'watcherId': watcher_id}),
                            ('RemoveWatcher', {'watcherId': watcher_id})):
        prior = observe_current()
        status, body = owner.raw_filesystem(sid, wrong, method, request,
                                         protected_paths=protected)
        if method == 'CreateWatcher' and status == 200:
            # Even an unauthorized success remains our VM's responsibility.
            # Retain every ID the public response actually disclosed; never
            # retry a Create whose reply/ID is unavailable.
            value = json.loads(body)
            candidate = value.get('watcherId') if isinstance(value, dict) else None
            if isinstance(candidate, str) and 0 < len(candidate) <= 256:
                retain_raw(owner, sid, token, candidate, directory)
        require(status == 401, 'raw_watch_denial_required')
        require(same_resources(observe_current(), prior), 'denied_watch_resources_changed')
    deadline = time.monotonic() + EVENT_SECONDS
    batch = []
    while not present(batch, expected, raw=True):
        status, body = owner.raw_filesystem(sid, token, 'GetWatcherEvents', {'watcherId': watcher_id})
        require(status == 200, 'raw_watch_positive_required')
        value = json.loads(body)
        events = value.get('events', [])
        require(isinstance(events, list) and all(isinstance(event, dict) for event in events),
                'raw_watch_payload_invalid')
        if batches is not None:
            batches.append(events)
        batch.extend(events)
        require(time.monotonic() < deadline, 'denied_watch_drained_original_events')
        if not present(batch, expected, raw=True):
            time.sleep(0.03)
    return batch


def raw_positive(owner, sandbox, sid, token, root, denied_tokens=()):
    acquisitions = []
    try:
        return _raw_positive(owner, sandbox, sid, token, root, denied_tokens, acquisitions)
    except BaseException as error:
        if acquisitions:
            error.add_note('Private watch acquisitions: ' +
                           json.dumps([point['sampling'] for point in acquisitions]))
        raise


def _raw_positive(owner, sandbox, sid, token, root, denied_tokens, acquisitions):
    """Own public-ID proof; the enclosing case finally owns retained cleanup."""
    directory = root + '/watch'
    checked_command(owner, sandbox, directory, 'setup')
    before = observe(owner, sandbox, directory, acquisitions)
    proofs = {'observationTransport': 'same_retained_sdk_command_handle',
              'acquisitions': acquisitions}
    batches = []

    def rpc(method, request, credential=token):
        status, body = owner.raw_filesystem(sid, credential, method, request,
                                             protected_paths=(directory,))
        require(status == 200, 'raw_watch_positive_required')
        value = json.loads(body)
        require(isinstance(value, dict), 'raw_watch_payload_invalid')
        return value

    def get():
        value = rpc('GetWatcherEvents', {'watcherId': watcher_id})
        events = value.get('events', [])
        require(isinstance(events, list) and all(isinstance(event, dict) for event in events),
                'raw_watch_payload_invalid')
        batches.append(events)
        return events

    value = rpc('CreateWatcher', {'path': directory})
    watcher_id = value.get('watcherId')
    require(isinstance(watcher_id, str) and 0 < len(watcher_id) <= 256, 'raw_watch_create_unknown_id')
    custody = retain_raw(owner, sid, token, watcher_id, directory)
    active = observe(owner, sandbox, directory, acquisitions)
    check_started(before, active)
    require(get() == [], 'watch_initial_events_not_empty')
    events = []
    for index, wrong in enumerate(denied_tokens):
        require(isinstance(wrong, str) and wrong and wrong != token, 'foreign_prior_token_required')
        name = 'queued-' + str(index)
        result = owner.command(sandbox, guest_command('printf queued > ' + shlex.quote(directory + '/' + name)), user='user')
        require(result.exit_code == 0 and result.stderr == '', 'watch_guest_action_failed')
        time.sleep(0.1)
        events.extend(reject_polling(owner, sid, token, wrong, directory, watcher_id,
                                      lambda: observe(owner, sandbox, directory, acquisitions),
                                      (('create', name),), batches))
        result = owner.command(sandbox, guest_command('rm -- ' + shlex.quote(directory + '/' + name)), user='user')
        require(result.exit_code == 0 and result.stderr == '', 'watch_guest_action_failed')
    for action, expected in ACTIONS:
        first = len(events)
        expected = (*expected, ('create', 'barrier-' + action))
        checked_command(owner, sandbox, directory, action)
        checked_command(owner, sandbox, directory, 'barrier-' + action)
        deadline = time.monotonic() + EVENT_SECONDS
        while not present(events[first:], expected, raw=True):
            events.extend(get())
            require(time.monotonic() < deadline, 'watch_event_barrier_timeout')
            if not present(events[first:], expected, raw=True):
                time.sleep(0.03)
        checked_command(owner, sandbox, directory, 'clear-' + action)
    remove_raw(owner, custody)
    status, body = owner.raw_filesystem(sid, token, 'GetWatcherEvents', {'watcherId': watcher_id})
    require(status == 404 and json.loads(body) == {
        'code': 'not_found', 'message': 'watcher with id ' + watcher_id + ' not found'},
        'raw_removed_watcher_not_found_required')
    after = reclaimed(owner, sandbox, directory, before, active, acquisitions)
    proofs['polling'] = {'watcherId': watcher_id, 'events': events, 'batches': batches,
                         'before': before, 'active': active, 'after': after,
                         'logicalRemoval': 'own_public_id_not_found'}
    # Streaming remains sequential and uses the retained SDK command transport.
    stream_before = observe(owner, sandbox, directory, acquisitions)
    status, response = open_stream(owner, sid, token, directory)
    require(status == 200 and response is not None, 'raw_watch_positive_required')
    try:
        stream_active = observe(owner, sandbox, directory, acquisitions)
        check_started(stream_before, stream_active)
    finally:
        response.close()
    stream_after = reclaimed(owner, sandbox, directory, stream_before, stream_active, acquisitions)
    proofs['stream'] = {'before': stream_before, 'active': stream_active, 'after': stream_after}
    for wrong in denied_tokens:
        prior = observe(owner, sandbox, directory, acquisitions)
        status, response = open_stream(owner, sid, wrong, directory)
        if response is not None:
            response.close()
        require(status == 401, 'raw_watch_denial_required')
        require(same_resources(observe(owner, sandbox, directory, acquisitions), prior),
                'denied_watch_resources_changed')
    checked_command(owner, sandbox, directory, 'cleanup')
    return proofs



def prepare_expiry(owner, sandbox, sid, token, root, denied_tokens):
    proof = raw_positive(owner, sandbox, sid, token, root, denied_tokens)
    return _prepare_expiry(owner, sandbox, sid, token, root, proof)


def _prepare_expiry(owner, sandbox, sid, token, root, proof):
    """Retain prior proof acquisition history through expiry-watch preparation."""
    acquisitions = proof['acquisitions']
    directory = root + '/watch'
    try:
        checked_command(owner, sandbox, directory, 'setup')
        before = observe(owner, sandbox, directory, acquisitions)
        status, body = owner.raw_filesystem(sid, token, 'CreateWatcher', {'path': directory})
        require(status == 200, 'raw_watch_positive_required')
        candidate = json.loads(body).get('watcherId')
        require(isinstance(candidate, str) and 0 < len(candidate) <= 256, 'raw_watch_create_unknown_id')
        retain_raw(owner, sid, token, candidate, directory)
        active = observe(owner, sandbox, directory, acquisitions)
        check_started(before, active)
        # Raw is nonrecursive: its parent-directory mark is not this new target.
        sync_directory = directory + '/sdk-sync'
        checked_command(owner, sandbox, sync_directory, 'setup')
        sync_before = observe(owner, sandbox, sync_directory, acquisitions)
        polling = sandbox.files.watch_dir(sync_directory, user='user', request_timeout=REQUEST_SECONDS)
        polling_custody = retain_polling(owner, sid, sync_directory, polling)
        sync_active = observe(owner, sandbox, sync_directory, acquisitions)
        check_started(sync_before, sync_active)
        require(polling.get_new_events(request_timeout=REQUEST_SECONDS) == [], 'watch_initial_events_not_empty')
        proof['retainedUntilOriginalExpiry'] = {'watcherId': candidate, 'before': before,
                                              'rawDirectory': directory, 'rawActive': active,
                                              'syncDirectory': sync_directory, 'syncBefore': sync_before,
                                              'syncActive': sync_active, 'scope': 'expiry_not_midlife_stop'}
        return proof, directory, sync_directory, candidate, polling_custody
    except BaseException as error:
        if acquisitions:
            error.add_note('Private watch acquisitions: ' +
                           json.dumps([point['sampling'] for point in acquisitions]))
        raise



def cleanup_custody(owner, *, primary=None):
    # One attempt per known operation; UNKNOWN entries never disappear or retry.
    errors = []
    for record in reversed(owner.watch_custody):
        try:
            if record['kind'] == 'raw':
                if record['remove'] == 'dispatched_unknown':
                    raise Failure('raw_watch_remove_outcome_unknown')
                if record['remove'] == 'not_dispatched':
                    remove_raw(owner, record, allow_absent=True)
            elif record['stop'] == 'not_dispatched':
                try:
                    stop_polling(record)
                except Exception:
                    require(owner.info(record['sandboxID']) is None, 'watch_final_stop_unresolved')
                    record['stop'] = 'original_vm_absent'
            elif record['stop'] == 'dispatched_unknown':
                raise Failure('watch_final_stop_unresolved')
        except Exception as error:
            errors.append(error)
    if primary is not None or errors:
        target = primary if primary is not None else errors[0]
        summary = [{'kind': record['kind'], 'sandboxID': record['sandboxID'],
                    **({'watcherID': record['watcherID'], 'directory': record['directory'], 'remove': record['remove']}
                       if record['kind'] == 'raw' else {'directory': record['directory'], 'stop': record['stop']})}
                   for record in owner.watch_custody]
        target.add_note('Private watcher custody: ' + json.dumps(summary, sort_keys=True))
        for error in errors:
            if error is not target:
                target.add_note('Private watcher cleanup failure:\n' +
                                ''.join(traceback.format_exception(type(error), error, error.__traceback__)))
        if primary is None:
            raise target

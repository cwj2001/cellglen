"""Behavioral rejection tests for incomplete guest watcher reclamation proof."""
import copy
import ctypes
import errno
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
import asyncio
import json

from watch_resources import (
    WatchResourceError, check_reclaimed, check_started, decode_inotify_device,
    guest_watch_command, parse_guest_observation, parse_inotify_fdinfo,
)


class WatchResourceClosureTests(unittest.TestCase):
    def test_empty_mark_list_is_not_closed_inotify_instance(self):
        before = {
            'version': 2, 'complete': True,
            'sampling': {'attempts': 1, 'incomplete': []},
            'process': {'pid': 48, 'startTicks': '120', 'uid': 0,
                        'exePath': '/usr/local/bin/envd', 'exeSHA256': 'a' * 64,
                        'exeDevice': 1, 'exeInode': 27},
            'directory': {'path': '/tmp/owned-watch', 'deviceMajor': 0,
                          'deviceMinor': 42, 'inode': 99},
            'inotify': [],
        }
        active = copy.deepcopy(before)
        active['inotify'] = [{'fd': 9, 'marks': [{'watchDescriptor': 1,
            'deviceMajor': 0, 'deviceMinor': 42, 'inode': 99, 'mask': 0xFC6}]}]
        retained = copy.deepcopy(active)
        retained['inotify'][0]['marks'] = []
        with self.assertRaises(WatchResourceError):
            check_reclaimed(before, active, retained)


def baseline():
    return {
        'version': 2, 'complete': True,
        'sampling': {'attempts': 1, 'incomplete': []},
        'process': {'pid': 48, 'startTicks': '120', 'uid': 0,
                    'exePath': '/usr/local/bin/envd', 'exeSHA256': 'a' * 64,
                    'exeDevice': 1, 'exeInode': 27},
        'directory': {'path': '/tmp/owned-watch', 'deviceMajor': 0,
                      'deviceMinor': 42, 'inode': 99},
        'inotify': [],
    }


def watching(before):
    active = copy.deepcopy(before)
    root = before['directory']
    active['inotify'].append({'fd': 9, 'marks': [{
        'watchDescriptor': 1, 'deviceMajor': root['deviceMajor'],
        'deviceMinor': root['deviceMinor'], 'inode': root['inode'], 'mask': 0xFC6,
    }]})
    return active


class WatchResourceAttributionTests(unittest.TestCase):
    def test_dedicated_instance_and_original_inventory_prove_closure(self):
        before = baseline()
        before['inotify'] = [{'fd': 4, 'marks': []}]
        active = watching(before)
        self.assertEqual(check_started(before, active), active['inotify'][-1])
        self.assertIsNone(check_reclaimed(before, active, copy.deepcopy(before)))

    def test_acquisition_history_is_not_a_kernel_resource_delta(self):
        from watch import same_resources
        before = baseline()
        active = watching(before)
        after = copy.deepcopy(before)
        after['sampling'] = {'attempts': 2, 'incomplete': [
            {'attempt': 1, 'reason': 'snapshot_changed'}]}
        self.assertIsNone(check_reclaimed(before, active, after))
        self.assertTrue(same_resources(before, after))
        changed = copy.deepcopy(after)
        changed['directory']['inode'] += 1
        self.assertFalse(same_resources(before, changed))

    def test_incomplete_or_malformed_inventory_is_not_zero(self):
        before = baseline()
        active = watching(before)
        variants = []
        for field, value in (('complete', False), ('version', True),
                             ('version', 1), ('inotify', None)):
            observation = copy.deepcopy(before)
            observation[field] = value
            variants.append(observation)
        missing = copy.deepcopy(before)
        del missing['inotify']
        variants.append(missing)
        missing_sampling = copy.deepcopy(before)
        del missing_sampling['sampling']
        variants.append(missing_sampling)
        variants.extend((None, [], {}))
        for observation in variants:
            with self.subTest(observation=observation):
                with self.assertRaises(WatchResourceError):
                    check_reclaimed(before, active, observation)

    def test_restart_exec_or_root_replacement_cannot_explain_closure(self):
        before = baseline()
        active = watching(before)
        changes = (
            ('process', 'pid', 49), ('process', 'startTicks', '121'),
            ('process', 'uid', 1000), ('process', 'exeSHA256', 'b' * 64),
            ('process', 'exeDevice', 2), ('process', 'exeInode', 28),
            ('directory', 'path', '/tmp/replaced-watch'),
            ('directory', 'deviceMajor', 1), ('directory', 'deviceMinor', 43),
            ('directory', 'inode', 100),
        )
        for section, key, value in changes:
            with self.subTest(section=section, key=key):
                changed = copy.deepcopy(before)
                changed[section][key] = value
                with self.assertRaises(WatchResourceError):
                    check_reclaimed(before, active, changed)
                changed_active = copy.deepcopy(active)
                changed_active[section][key] = value
                with self.assertRaises(WatchResourceError):
                    check_started(before, changed_active)

    def test_numeric_fd_disappearance_with_replacement_instance_fails(self):
        before = baseline()
        active = watching(before)
        after = copy.deepcopy(active)
        after['inotify'][0]['fd'] = 10
        with self.assertRaises(WatchResourceError):
            check_reclaimed(before, active, after)

    def test_reused_active_fd_with_unrelated_mark_fails(self):
        before = baseline()
        active = watching(before)
        after = copy.deepcopy(active)
        after['inotify'][0]['marks'][0]['inode'] = 123
        with self.assertRaises(WatchResourceError):
            check_reclaimed(before, active, after)

    def test_equal_instance_counts_do_not_prove_baseline_returned(self):
        before = baseline()
        before['inotify'] = [{'fd': 4, 'marks': []}]
        active = watching(before)
        after = copy.deepcopy(active)
        del after['inotify'][0]
        self.assertEqual(len(before['inotify']), len(after['inotify']))
        with self.assertRaises(WatchResourceError):
            check_reclaimed(before, active, after)

    def test_nonrecursive_start_requires_exactly_one_target_mark(self):
        before = baseline()
        active = watching(before)
        variants = []
        empty = copy.deepcopy(active)
        empty['inotify'][0]['marks'] = []
        variants.append(empty)
        unrelated = copy.deepcopy(active)
        unrelated['inotify'][0]['marks'][0]['inode'] = 100
        variants.append(unrelated)
        recursive = copy.deepcopy(active)
        mark = copy.deepcopy(recursive['inotify'][0]['marks'][0])
        mark.update(watchDescriptor=2, inode=100)
        recursive['inotify'][0]['marks'].append(mark)
        variants.append(recursive)
        extra = copy.deepcopy(active)
        extra['inotify'].append({'fd': 10, 'marks': []})
        variants.append(extra)
        for observation in variants:
            with self.subTest(observation=observation):
                with self.assertRaises(WatchResourceError):
                    check_started(before, observation)

    def test_existing_baseline_marks_must_remain_unchanged(self):
        before = baseline()
        before['inotify'] = [{'fd': 4, 'marks': [{
            'watchDescriptor': 1, 'deviceMajor': 0, 'deviceMinor': 42,
            'inode': 77, 'mask': 0xFC6}]}]
        active = watching(before)
        active['inotify'][0]['marks'][0]['mask'] = 0x100
        with self.assertRaises(WatchResourceError):
            check_started(before, active)

    def test_duplicate_or_noncanonical_inventory_is_uncertainty(self):
        before = baseline()
        active = watching(before)
        duplicate = copy.deepcopy(active)
        duplicate['inotify'].append(copy.deepcopy(duplicate['inotify'][0]))
        noncanonical = copy.deepcopy(active)
        noncanonical['inotify'].append({'fd': 4, 'marks': []})
        for observation in (duplicate, noncanonical):
            with self.assertRaises(WatchResourceError):
                check_started(before, observation)

    def test_preexisting_target_watch_is_not_an_isolated_cycle(self):
        before = watching(baseline())
        active = copy.deepcopy(before)
        active['inotify'].append(copy.deepcopy(active['inotify'][0]))
        active['inotify'][-1]['fd'] = 10
        with self.assertRaises(WatchResourceError):
            check_started(before, active)


class WatchGuestCommandTests(unittest.TestCase):
    def test_directory_metacharacters_cannot_execute_commands(self):
        with tempfile.TemporaryDirectory(prefix='watch-shell-') as owned:
            marker = Path(owned) / 'injected'
            directory = owned + "/'$(touch " + str(marker) + "); watch"
            result = subprocess.run(
                ['/bin/bash', '-c', guest_watch_command(directory, 'a' * 64)],
                capture_output=True, text=True, timeout=10,
            )
            # This host is not the pinned guest. Refusal must not execute the
            # directory's command substitution while constructing the probe.
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, '')
            self.assertFalse(marker.exists())

    def test_invalid_directory_and_hash_refuse_without_executing_anything(self):
        for directory in ('/', 'relative', '/tmp/../other', '/tmp/a\nsecret',
                          '//tmp/a', '/tmp/a/', '/tmp/\udcff'):
            with self.assertRaises(WatchResourceError) as caught:
                guest_watch_command(directory, 'a' * 64)
            self.assertEqual(caught.exception.code, 'watch_directory_invalid')
        for digest in ('', '0' * 63, 'A' * 64, 'a' * 64 + '; true', None):
            with self.assertRaises(WatchResourceError) as caught:
                guest_watch_command('/tmp/owned-watch', digest)
            self.assertEqual(caught.exception.code, 'watch_envd_sha256_invalid')


class WatchGuestObservationTests(unittest.TestCase):
    def wire(self, *, watching=False, empty=False):
        result = ('WATCH1 ' + '/tmp/owned-watch'.encode().hex() + ' ' + 'a' * 64
                  + '\nP 48 120 0 ' + 'a' * 64 + ' 1 27\nD 42 99\nL 0 /dev/null\n')
        if watching:
            result += ('L 9 anon_inode:inotify\nF 9\n'
                       'pos:\t0\nflags:\t02004000\nmnt_id:\t15\nino:\t123\n')
            if not empty:
                result += 'inotify wd:1 ino:63 sdev:2a mask:fc6 ignored_mask:0\n'
            result += 'E\n'
        return result + '\nDONE\n'

    def test_complete_wire_yields_canonical_attributable_inventory(self):
        before = parse_guest_observation(self.wire())
        self.assertEqual(before, baseline())
        active = parse_guest_observation(self.wire(watching=True))
        self.assertEqual(active, watching(before))
        self.assertEqual(check_started(before, active), active['inotify'][0])
        self.assertIsNone(check_reclaimed(before, active, parse_guest_observation(self.wire().encode())))

    def test_complete_empty_extra_fd_is_preserved_and_not_called_closed(self):
        before = parse_guest_observation(self.wire())
        active = parse_guest_observation(self.wire(watching=True))
        retained = parse_guest_observation(self.wire(watching=True, empty=True))
        self.assertEqual(retained['inotify'], [{'fd': 9, 'marks': []}])
        with self.assertRaises(WatchResourceError):
            check_reclaimed(before, active, retained)

    def test_missing_fdinfo_or_unknown_inotify_link_cannot_become_zero(self):
        text = self.wire(watching=True)
        variants = (
            self.wire().replace('L 0 /dev/null', 'L 9 anon_inode:inotify'),
            text.replace('L 9 anon_inode:inotify\n', ''),
            text.replace('anon_inode:inotify', 'anon_inode:inotify-v2'),
            text.replace('F 9\n', 'F 10\n'),
            text.replace('E\n', ''),
            text.replace('L 0 /dev/null\n', 'L 0 /dev/null\nL 0 /dev/null\n'),
        )
        for observation in variants:
            with self.subTest(observation=observation):
                with self.assertRaises(WatchResourceError):
                    parse_guest_observation(observation)

    def test_truncation_wrong_executable_hash_and_unknown_formats_refuse(self):
        valid = self.wire()
        variants = ('', valid.rstrip(), valid[:-6], valid + 'extra\n',
                    valid.replace('WATCH1', 'WATCH2'),
                    valid.replace('P 48 120 0 ' + 'a' * 64, 'P 48 120 0 ' + 'b' * 64),
                    valid.replace('D 42 99', 'D 99999999999999999999 99'),
                    valid.replace('/tmp/owned-watch'.encode().hex(), '2f00'),
                    valid.replace('P 48', 'P -1'), None)
        for observation in variants:
            with self.subTest(observation=observation):
                with self.assertRaises(WatchResourceError):
                    parse_guest_observation(observation)


class WatchFdinfoParserTests(unittest.TestCase):
    def test_internal_linux_device_encoding_is_not_userspace_dev_t(self):
        # Worked examples from MINORBITS=20 in Linux include/linux/kdev_t.h.
        self.assertEqual(decode_inotify_device(0x00800123), (8, 291))
        self.assertEqual(decode_inotify_device(0x00001234), (0, 4660))

    def test_unknown_truncated_and_duplicate_fdinfo_are_not_empty(self):
        header = 'pos:\t0\nflags:\t02004000\nmnt_id:\t15\nino:\t123\n'
        mark = 'inotify wd:1 ino:63 sdev:2a mask:fc6 ignored_mask:0\n'
        for text in ('', header.rstrip(), header + 'unknown: 1\n',
                     header + 'inotify wd:1\n', header + mark + mark,
                     header + 'inotify wd:1 ino:63 sdev:2a mask:fc6 ignored_mask:1\n',
                     header + 'inotify wd:1 ino:63 sdev:2a mask:fc6 ignored_mask:0 fhandle-bytes:2 fhandle-type:1 f_handle:ab\n'):
            with self.subTest(text=text):
                with self.assertRaises(WatchResourceError):
                    parse_inotify_fdinfo(text)

class WatchAcquisitionPolicyTests(unittest.TestCase):
    def acquire(self, read, asynchronous):
        from watch_resources import acquire_watch_observation, acquire_watch_observation_async
        if asynchronous:
            async def aread():
                return read()
            return asyncio.run(acquire_watch_observation_async(aread))
        return acquire_watch_observation(read)

    def test_persistent_changed_reads_are_bounded_and_keep_every_private_reason(self):
        for asynchronous in (False, True):
            calls = []
            def read():
                calls.append(1)
                return SimpleNamespace(exit_code=75, stdout='',
                                       stderr='WATCH_READ_INCOMPLETE:snapshot_changed\n')
            with self.subTest(asynchronous=asynchronous):
                with self.assertRaises(WatchResourceError) as caught:
                    self.acquire(read, asynchronous)
                self.assertEqual(caught.exception.code, 'watch_acquisition_unavailable')
                self.assertEqual(len(calls), 3)
                self.assertEqual(json.loads(caught.exception.__notes__[0]), {
                    'sampling': {'attempts': 3, 'incomplete': [
                        {'attempt': i, 'reason': 'snapshot_changed'} for i in (1, 2, 3)]}})

    def test_only_exact_typed_empty_stdout_failure_retries(self):
        for asynchronous in (False, True):
            for code, stdout, stderr in (
                    (1, '', 'WATCH_READ_INCOMPLETE:fd_disappeared\n'),
                    (75, 'partial', 'WATCH_READ_INCOMPLETE:fd_disappeared\n'),
                    (75, '', 'WATCH_READ_INCOMPLETE:unknown\n'),
                    (75, '', 'WATCH_READ_INCOMPLETE:fd_disappeared\nsecret'),
                    (0, '', '')):
                calls = []
                def read():
                    calls.append(1)
                    return SimpleNamespace(exit_code=code, stdout=stdout, stderr=stderr)
                with self.subTest(asynchronous=asynchronous, code=code, stdout=stdout, stderr=stderr):
                    with self.assertRaises(WatchResourceError):
                        self.acquire(read, asynchronous)
                    self.assertEqual(len(calls), 1)

    def test_unknown_sdk_failure_is_not_retried_even_after_a_changed_read(self):
        for asynchronous in (False, True):
            calls = []
            failure = RuntimeError('fixed_test_failure')
            def read():
                calls.append(1)
                if len(calls) == 1:
                    return SimpleNamespace(exit_code=75, stdout='',
                                           stderr='WATCH_READ_INCOMPLETE:fd_disappeared\n')
                raise failure
            with self.subTest(asynchronous=asynchronous):
                with self.assertRaises(RuntimeError) as caught:
                    self.acquire(read, asynchronous)
                self.assertIs(caught.exception, failure)
                self.assertEqual(len(calls), 2)
                self.assertEqual(json.loads(failure.__notes__[0])['sampling'], {
                    'attempts': 2, 'incomplete': [{'attempt': 1, 'reason': 'fd_disappeared'}]})

    def test_canonical_sampling_history_is_required_and_contiguous(self):
        for sampling in (None, {}, {'attempts': 0, 'incomplete': []},
                         {'attempts': 4, 'incomplete': []},
                         {'attempts': 2, 'incomplete': []},
                         {'attempts': 2, 'incomplete': [{'attempt': 2, 'reason': 'fd_disappeared'}]},
                         {'attempts': 2, 'incomplete': [{'attempt': 1, 'reason': 'unknown'}]}):
            before = baseline()
            before['sampling'] = sampling
            with self.subTest(sampling=sampling):
                with self.assertRaises(WatchResourceError):
                    check_started(before, watching(before))


@unittest.skipUnless(sys.platform == 'linux', 'Linux /proc inotify behavior only')
class WatchOwnKernelTests(unittest.TestCase):
    """Own unprivileged kernel objects only; NOT a guest/SDK runtime receipt."""

    def setUp(self):
        self.libc = ctypes.CDLL(None, use_errno=True)
        for name in ('inotify_init1', 'inotify_add_watch', 'inotify_rm_watch'):
            if not hasattr(self.libc, name):
                self.skipTest('libc has no inotify interface')
        self.libc.inotify_init1.argtypes = [ctypes.c_int]
        self.libc.inotify_init1.restype = ctypes.c_int
        self.libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self.libc.inotify_add_watch.restype = ctypes.c_int
        self.libc.inotify_rm_watch.argtypes = [ctypes.c_int, ctypes.c_int]
        self.libc.inotify_rm_watch.restype = ctypes.c_int
        self.directory = tempfile.TemporaryDirectory(prefix='own-inotify-')
        self.addCleanup(self.directory.cleanup)
        self.fd = self.libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0:
            error = ctypes.get_errno()
            if error in (errno.ENOSYS, errno.EPERM, errno.EACCES):
                self.skipTest('host disallows own inotify allocation')
            self.fail('own inotify allocation failed: errno=' + str(error))
        self.addCleanup(self.close_fd)

    def close_fd(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def inventory(self):
        # Reading fdinfo never duplicates or consumes the actual inotify fd.
        self.assertIn(os.readlink('/proc/self/fd/' + str(self.fd)),
                      ('anon_inode:inotify', 'anon_inode:[inotify]'))
        return parse_inotify_fdinfo(Path('/proc/self/fdinfo/' + str(self.fd)).read_text())

    def add_mark(self):
        wd = self.libc.inotify_add_watch(self.fd, os.fsencode(self.directory.name), 0xFC6)
        self.assertGreaterEqual(wd, 0, 'own inotify_add_watch failed')
        return wd

    def test_changed_read_resamples_without_losing_live_kernel_watch_or_history(self):
        # Synthetic process identity isolates acquisition, not envd qualification;
        # the accepted mark and retained FD below are actual host kernel state.
        import watch_resources
        wd = self.add_mark()
        identity = os.stat(self.directory.name)
        reads = []

        def read_command():
            reads.append(len(reads) + 1)
            if len(reads) == 1:
                return SimpleNamespace(exit_code=75, stdout='',
                                       stderr='WATCH_READ_INCOMPLETE:fd_disappeared\n')
            fdinfo = Path('/proc/self/fdinfo/' + str(self.fd)).read_text()
            wire = ('WATCH1 ' + self.directory.name.encode().hex() + ' ' + 'a' * 64
                    + '\nP 48 120 0 ' + 'a' * 64 + ' 1 27\nD '
                    + str(identity.st_dev) + ' ' + str(identity.st_ino)
                    + '\nL ' + str(self.fd) + ' anon_inode:inotify\nF '
                    + str(self.fd) + '\n' + fdinfo + 'E\n\nDONE\n')
            return SimpleNamespace(exit_code=0, stdout=wire, stderr='')

        accepted = watch_resources.acquire_watch_observation(read_command)
        before = baseline()
        before['version'] = 2
        before['sampling'] = {'attempts': 1, 'incomplete': []}
        before['directory'] = {'path': self.directory.name,
                               'deviceMajor': os.major(identity.st_dev),
                               'deviceMinor': os.minor(identity.st_dev), 'inode': identity.st_ino}
        self.assertEqual(check_started(before, accepted), {
            'fd': self.fd, 'marks': [{
                'watchDescriptor': wd, 'deviceMajor': os.major(identity.st_dev),
                'deviceMinor': os.minor(identity.st_dev), 'inode': identity.st_ino,
                'mask': 0xFC6}]})
        self.assertEqual(accepted['sampling'], {
            'attempts': 2, 'incomplete': [{'attempt': 1, 'reason': 'fd_disappeared'}]})
        self.assertEqual(reads, [1, 2])
        self.assertEqual(self.inventory(), accepted['inotify'][0]['marks'])
        with self.assertRaises(WatchResourceError):
            check_reclaimed(before, accepted, accepted)
        # Exercise both production adapters, including SDK-style raised command
        # failures. This owner exposes no watch mutation interface to replay.
        import watch
        sandbox = object()
        def command(handle, source, *, user):
            self.assertIs(handle, sandbox)
            self.assertEqual(user, 'root')
            result = read_command()
            if result.exit_code:
                error = RuntimeError('synthetic_command_exit')
                error.exit_code, error.stdout, error.stderr = (
                    result.exit_code, result.stdout, result.stderr)
                raise error
            return result
        async def acommand(handle, source, *, user):
            return command(handle, source, user=user)
        owner = SimpleNamespace(command=command, acommand=acommand,
                                fixture={'watchObserver': {'envdSHA256': 'a' * 64}})
        for asynchronous in (False, True):
            reads.clear()
            acquisitions = []
            value = (asyncio.run(watch.aobserve(owner, sandbox, self.directory.name, acquisitions))
                     if asynchronous else watch.observe(owner, sandbox, self.directory.name, acquisitions))
            self.assertEqual(acquisitions, [value])
            self.assertEqual(value, accepted)
            self.assertEqual(reads, [1, 2])
            self.assertEqual(self.inventory(), value['inotify'][0]['marks'])
            self.assertEqual(check_started(before, value), accepted['inotify'][0])
            for section, key, changed in (
                    ('process', 'pid', 49), ('process', 'exeInode', 28),
                    ('directory', 'inode', identity.st_ino + 1)):
                replacement = copy.deepcopy(value)
                replacement[section][key] = changed
                with self.assertRaises(WatchResourceError):
                    check_started(before, replacement)

    def exercise_closure_history(self, asynchronous):
        import watch
        self.add_mark()
        identity = os.stat(self.directory.name)
        header = ('WATCH1 ' + self.directory.name.encode().hex() + ' ' + 'a' * 64
                  + '\nP 48 120 0 ' + 'a' * 64 + ' 1 27\nD '
                  + str(identity.st_dev) + ' ' + str(identity.st_ino) + '\nL 0 /dev/null\n')
        baseline_wire = header + 'DONE\n'
        active_wire = (header + 'L ' + str(self.fd) + ' anon_inode:inotify\nF '
                       + str(self.fd) + '\n'
                       + Path('/proc/self/fdinfo/' + str(self.fd)).read_text() + 'E\nDONE\n')
        before = parse_guest_observation(baseline_wire)
        active = parse_guest_observation(active_wire)
        reads, acquisitions = [], []
        old_fd = self.fd

        def command(*args, **kwargs):
            reads.append(1)
            if len(reads) == 1:
                return SimpleNamespace(exit_code=75, stdout='',
                                       stderr='WATCH_READ_INCOMPLETE:snapshot_changed\n')
            if len(reads) == 2:
                self.assertEqual(self.inventory(), active['inotify'][0]['marks'])
                return SimpleNamespace(exit_code=0, stderr='', stdout=active_wire)
            self.close_fd()
            return SimpleNamespace(exit_code=0, stderr='', stdout=baseline_wire)

        async def acommand(*args, **kwargs):
            return command(*args, **kwargs)
        owner = SimpleNamespace(command=command, acommand=acommand,
                                fixture={'watchObserver': {'envdSHA256': 'a' * 64}})
        after = (asyncio.run(watch.areclaimed(owner, object(), self.directory.name,
                                             before, active, acquisitions)) if asynchronous
                 else watch.reclaimed(owner, object(), self.directory.name,
                                      before, active, acquisitions))
        self.assertEqual(after['inotify'], [])
        self.assertEqual(len(reads), 3)
        self.assertEqual(len(acquisitions), 1)
        self.assertEqual(acquisitions[0]['inotify'], active['inotify'])
        self.assertEqual(acquisitions[0]['sampling'], {
            'attempts': 2, 'incomplete': [{'attempt': 1, 'reason': 'snapshot_changed'}]})
        with self.assertRaises(FileNotFoundError):
            os.readlink('/proc/self/fd/' + str(old_fd))

    def test_sync_closure_retains_changed_acquisition_before_actual_fd_close(self):
        self.exercise_closure_history(False)

    def test_async_closure_retains_changed_acquisition_before_actual_fd_close(self):
        self.exercise_closure_history(True)

    def test_real_mark_device_and_inode_match_independent_stat(self):
        self.assertEqual(self.inventory(), [])
        wd = self.add_mark()
        marks = self.inventory()
        identity = os.stat(self.directory.name)
        self.assertEqual(marks, [{
            'watchDescriptor': wd, 'deviceMajor': os.major(identity.st_dev),
            'deviceMinor': os.minor(identity.st_dev), 'inode': identity.st_ino,
            'mask': 0xFC6,
        }])

    def test_real_empty_retained_instance_fails_then_actual_close_returns_baseline(self):
        before = baseline()
        identity = os.stat(self.directory.name)
        before['directory'] = {'path': self.directory.name,
                               'deviceMajor': os.major(identity.st_dev),
                               'deviceMinor': os.minor(identity.st_dev), 'inode': identity.st_ino}
        wd = self.add_mark()
        active = copy.deepcopy(before)
        active['inotify'] = [{'fd': self.fd, 'marks': self.inventory()}]
        self.assertEqual(check_started(before, active), active['inotify'][0])
        self.assertEqual(self.libc.inotify_rm_watch(self.fd, wd), 0)
        retained = copy.deepcopy(before)
        retained['inotify'] = [{'fd': self.fd, 'marks': self.inventory()}]
        self.assertEqual(retained['inotify'][0]['marks'], [])
        with self.assertRaises(WatchResourceError):
            check_reclaimed(before, active, retained)
        old_fd = self.fd
        self.close_fd()
        with self.assertRaises(FileNotFoundError):
            os.readlink('/proc/self/fd/' + str(old_fd))
        self.assertTrue(Path(self.directory.name).is_dir())
        self.assertIsNone(check_reclaimed(before, active, before))


if __name__ == '__main__':
    unittest.main()

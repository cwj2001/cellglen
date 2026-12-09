"""Opt-in real e2b2.55/HTTP task-lifetime regression, NOT Native or guest E2E.

Normal discovery is stdlib-only. Explicitly select the existing interpreter:

    CELLGLEN_WATCH_ASYNC_PYTHON=/absolute/sdk-venv/bin/python \
      python -m unittest discover -s validation/sdk-python -p test_watch_async.py -v

The public create descriptor, executable path/digest and process identity in the
observer protocol are SYNTHETIC. Directory stat, file mutations, inotify events,
/proc FD inventories and HTTP closure are actual owned local resources. These
fixtures qualify consumer task lifetime, not envd identity or guest execution.
The unmodified official SDK runs in a bounded child because its shared transport
pools expose no public close API. No private SDK state is read or constructed.
"""
import ctypes
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


ROOT = Path(__file__).resolve().parent
SYNTHETIC_DIGEST = 'a' * 64
CHILD = r'''
import asyncio
import importlib.metadata
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import urllib.request

assert importlib.metadata.version('e2b') == '2.55.0', 'requires official e2b==2.55.0'
from e2b import E2B
sys.path.insert(0, sys.argv[1])
from watch import async_cycles
origin, root = sys.argv[2:4]
client = E2B(api_key='synthetic-watch-key', api_url=origin, sandbox_url=origin,
             debug=False, retries=0, request_timeout=3, http_version='1.1')

class Owner:
    fixture = {'watchObserver': {'envdSHA256': 'a' * 64}}

    async def acommand(self, sandbox, command, *, user):
        # An explicit HTTP command boundary, not an SDK stand-in: only watch
        # task lifetime is under test. The fixture executes real local commands.
        def request():
            call = urllib.request.Request(origin + '/fixture-command', method='POST',
                data=json.dumps({'command': command, 'user': user}).encode(),
                headers={'Content-Type': 'application/json'})
            with urllib.request.urlopen(call, timeout=3) as response:
                return SimpleNamespace(**json.load(response))
        return await asyncio.to_thread(request)

async def main():
    sandbox = await client.AsyncSandbox.create(template='synthetic-watch-only', timeout=60,
                                               retries=0)
    if sys.argv[4:] == ['cancel-early']:
        caller = asyncio.current_task()
        cancel_dispatched = False

        async def cancel_after_real_mutation():
            nonlocal cancel_dispatched
            async with asyncio.timeout(3):
                while not (Path(root) / 'watch' / 'barrier-create').exists():
                    await asyncio.sleep(0.005)
            cancel_dispatched = True
            caller.cancel()

        canceller = asyncio.create_task(cancel_after_real_mutation())
        try:
            try:
                await async_cycles(Owner(), sandbox, root)
            except asyncio.CancelledError:
                assert cancel_dispatched, 'unexpected cancellation is not the test signal'
            else:
                raise AssertionError('external cancellation must propagate, never return proofs')
        finally:
            await canceller
        await asyncio.sleep(0.2)
        print(json.dumps({'outcome': 'cancelled', 'cancelDispatched': cancel_dispatched}))
        return
    proofs = await async_cycles(Owner(), sandbox, root)
    # A pending SDK timer/cancellation must not poison the original caller.
    await asyncio.sleep(0.2)
    assert [proof['ending'] for proof in proofs] == ['stop', 'deadline']
    assert [proof['exits'] for proof in proofs] == [[None], ['TimeoutException']]
    assert all(proof['events'] and proof['after']['inotify'] == proof['before']['inotify']
               for proof in proofs)
    expected_sampling = {'attempts': 2, 'incomplete': [
        {'attempt': 1, 'reason': 'fd_disappeared'}]}
    assert all(proof[point]['version'] == 2
               and proof[point]['sampling'] == expected_sampling
               for proof in proofs for point in ('before', 'active', 'after'))
    assert all(len(proof['acquisitions']) >= 3
               and all(point['sampling'] == expected_sampling for point in proof['acquisitions'])
               for proof in proofs)
    print(json.dumps({'callerUsable': True,
                      'proofs': [{'ending': proof['ending'], 'exits': proof['exits'],
                                  'events': proof['events']} for proof in proofs]}))

with asyncio.Runner() as runner:
    runner.run(main())
'''


def child_environment():
    blocked = {'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY',
               'PYTHONPATH', 'PYTHONHOME'}
    result = {key: value for key, value in os.environ.items()
              if not key.startswith('E2B_') and key.upper() not in blocked}
    result.update(E2B_CONNECTION_RETRIES='0', NO_PROXY='127.0.0.1,localhost')
    return result


class WatchProtocolFixture:
    """Synthetic descriptors + actual local inotify, never an envd substitute."""

    def __init__(self, root):
        self.directory = root / 'watch'
        self.lock = threading.Lock()
        self.streams = []
        self.errors = []
        self.fds = set()
        self.root_reads = 0
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.inotify_init1.argtypes = [ctypes.c_int]
        self.libc.inotify_init1.restype = ctypes.c_int
        self.libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self.libc.inotify_add_watch.restype = ctypes.c_int
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def setup(self):
                super().setup()
                self.connection.settimeout(4)

            def log_message(self, *_args):
                pass

            def read_body(self):
                if self.headers.get('Transfer-Encoding', '').lower() == 'chunked':
                    result = bytearray()
                    for _ in range(64):
                        line = self.rfile.readline(129)
                        if len(line) > 128:
                            raise ValueError('fixture chunk header bound')
                        size = int(line.split(b';', 1)[0], 16)
                        if size == 0:
                            if self.rfile.readline(128) != b'\r\n':
                                raise ValueError('unexpected fixture trailers')
                            return bytes(result)
                        if len(result) + size > 65536:
                            raise ValueError('fixture request bound')
                        chunk = self.rfile.read(size)
                        if len(chunk) != size or self.rfile.read(2) != b'\r\n':
                            raise ValueError('incomplete fixture chunk')
                        result.extend(chunk)
                    raise ValueError('fixture chunk count bound')
                size = int(self.headers['Content-Length'])
                if not 0 <= size <= 65536:
                    raise ValueError('fixture request bound')
                body = self.rfile.read(size)
                if len(body) != size:
                    raise ValueError('incomplete fixture body')
                return body

            def reply(self, status, value):
                body = json.dumps(value).encode()
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True

            def do_POST(self):
                try:
                    body = self.read_body()
                    if self.path == '/v2/sandboxes':
                        if json.loads(body)['templateID'] != 'synthetic-watch-only':
                            raise ValueError('unexpected create fixture')
                        self.reply(201, {'clientID': 'synthetic-watch-client',
                            'sandboxID': 'synthetic-not-a-guest', 'templateID': 'synthetic-watch-only',
                            'envdVersion': '0.10.0', 'envdAccessToken': 'synthetic-not-a-token'})
                    elif self.path == '/fixture-command':
                        request = json.loads(body)
                        if request['user'] == 'root':
                            # Typed acquisition failure is protocol data, not a
                            # fabricated kernel result. Only the next complete
                            # point reads the actual owned inotify inventory.
                            fixture.root_reads += 1
                            result = ({'exit_code': 75, 'stdout': '',
                                       'stderr': 'WATCH_READ_INCOMPLETE:fd_disappeared\n'}
                                      if fixture.root_reads % 2 else
                                      {'exit_code': 0, 'stderr': '', 'stdout': fixture.snapshot()})
                        elif request['user'] == 'user':
                            process = subprocess.run(request['command'], shell=True,
                                capture_output=True, text=True, timeout=3, check=False)
                            result = {'exit_code': process.returncode, 'stdout': process.stdout,
                                      'stderr': process.stderr}
                        else:
                            raise ValueError('unexpected command fixture user')
                        self.reply(200, result)
                    elif self.path == '/filesystem.Filesystem/WatchDir':
                        self.watch(body)
                    else:
                        raise ValueError('unexpected fixture route')
                except Exception as error:
                    with fixture.lock:
                        fixture.errors.append(type(error).__name__ + ': ' + str(error))
                    self.close_connection = True

            def send_event(self, value, flag=0):
                body = json.dumps(value).encode()
                frame = bytes([flag]) + len(body).to_bytes(4, 'big') + body
                self.wfile.write(('%x\r\n' % len(frame)).encode() + frame + b'\r\n')
                self.wfile.flush()

            def watch(self, body):
                if (body[:1] != b'\x00' or int.from_bytes(body[1:5], 'big') != len(body[5:])
                        or json.loads(body[5:])['path'] != str(fixture.directory)):
                    raise ValueError('unexpected watch fixture request')
                timeout = int(self.headers['Connect-Timeout-Ms']) / 1000
                record = {'timeout': timeout, 'deadline': False, 'closed': False, 'events': []}
                fd = fixture.libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
                if fd < 0:
                    raise OSError(ctypes.get_errno(), 'inotify_init1')
                try:
                    if fixture.libc.inotify_add_watch(fd, os.fsencode(fixture.directory),
                                                     0x2 | 0x4 | 0x40 | 0x80 | 0x100 | 0x200) < 0:
                        raise OSError(ctypes.get_errno(), 'inotify_add_watch')
                    with fixture.lock:
                        fixture.fds.add(fd)
                        fixture.streams.append(record)
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/connect+json')
                    self.send_header('Transfer-Encoding', 'chunked')
                    self.end_headers()
                    self.send_event({'start': {}})
                    # Server scheduling may lag the SDK timer. A real consumer
                    # must not let that timer cancel its unrelated caller Task.
                    deadline = time.monotonic() + timeout + 0.1
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            record['deadline'] = True
                            break
                        ready, _, _ = select.select([fd, self.connection], [], [], remaining)
                        if self.connection in ready:
                            if self.connection.recv(1, socket.MSG_PEEK) == b'':
                                record['closed'] = True
                                break
                            raise ValueError('unexpected bytes on watch response')
                        if fd in ready:
                            data = os.read(fd, 65536)
                            offset = 0
                            while offset < len(data):
                                _, mask, _, length = struct.unpack_from('iIII', data, offset)
                                name = os.fsdecode(data[offset + 16:offset + 16 + length].split(b'\x00', 1)[0])
                                offset += 16 + length
                                for bit, kind in ((0x100, 'CREATE'), (0x2, 'WRITE'), (0x4, 'CHMOD'),
                                                  (0x40, 'RENAME'), (0x80, 'CREATE'), (0x200, 'REMOVE')):
                                    if mask & bit:
                                        event = {'name': name, 'type': 'EVENT_TYPE_' + kind}
                                        record['events'].append(event)
                                        self.send_event({'filesystem': event})
                except (BrokenPipeError, ConnectionResetError):
                    record['closed'] = True
                finally:
                    # This is actual FD closure, not a synthetic observer zero.
                    with fixture.lock:
                        fixture.fds.discard(fd)
                        os.close(fd)
                if record['deadline']:
                    self.send_event({'error': {'code': 'deadline_exceeded',
                                             'message': 'synthetic finite watch deadline'}}, 2)
                    self.wfile.write(b'0\r\n\r\n')
                    self.wfile.flush()
                    record['closed'] = True
                self.close_connection = True

        class Server(ThreadingHTTPServer):
            daemon_threads = False
            block_on_close = True

        self.server = Server(('127.0.0.1', 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       name='actual-inotify-synthetic-watch-protocol')
        self.origin = 'http://127.0.0.1:' + str(self.server.server_port)

    def snapshot(self):
        # Only the P line's subject/executable identity and the fixed protocol
        # executable label are synthetic. D/L/F inventory comes from the real
        # fixture process and real directory; no claim about envd is made.
        with self.lock:
            stat = self.directory.stat()
            lines = ['WATCH1 ' + str(self.directory).encode().hex() + ' ' + SYNTHETIC_DIGEST,
                     'P 1 1 0 ' + SYNTHETIC_DIGEST + ' 1 1',
                     'D ' + str(stat.st_dev) + ' ' + str(stat.st_ino)]
            descriptors = {}
            for item in Path('/proc/self/fd').iterdir():
                try:
                    target = os.readlink(item)
                except FileNotFoundError:
                    continue
                descriptors[int(item.name)] = target
            lines.extend('L ' + str(fd) + ' ' + target for fd, target in sorted(descriptors.items()))
            for fd, target in sorted(descriptors.items()):
                if target in ('anon_inode:inotify', 'anon_inode:[inotify]'):
                    lines.extend(['F ' + str(fd), Path('/proc/self/fdinfo/' + str(fd)).read_text().rstrip(), 'E'])
            return '\n'.join(lines + ['DONE', ''])

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


@unittest.skipUnless(sys.platform == 'linux', 'Requires Linux inotify and /proc')
class AsyncWatchSDKLifetimeRegression(unittest.TestCase):
    def test_stop_then_finite_deadline_preserve_caller_and_close_actual_streams(self):
        selected = os.environ.get('CELLGLEN_WATCH_ASYNC_PYTHON')
        if selected is None:
            self.skipTest('explicit real-SDK prerequisite: set CELLGLEN_WATCH_ASYNC_PYTHON '
                          'to an interpreter with official e2b==2.55.0; no SDK substitute')
        self.assertTrue(selected, 'CELLGLEN_WATCH_ASYNC_PYTHON requires an explicit interpreter')
        with tempfile.TemporaryDirectory(prefix='async-watch-sdk-') as temporary:
            root = Path(temporary)
            with WatchProtocolFixture(root) as fixture:
                result = subprocess.run([selected, '-c', CHILD, str(ROOT), fixture.origin, str(root)],
                    capture_output=True, text=True, stdin=subprocess.DEVNULL,
                    timeout=35, env=child_environment(), cwd=ROOT, check=False)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            report = json.loads(result.stdout)
            self.assertTrue(report['callerUsable'])
            self.assertEqual([proof['ending'] for proof in report['proofs']], ['stop', 'deadline'])
            self.assertEqual(fixture.errors, [])
            self.assertEqual(len(fixture.streams), 2)
            stop, deadline = fixture.streams
            self.assertTrue(stop['closed'])
            self.assertFalse(stop['deadline'])
            self.assertTrue(deadline['closed'])
            self.assertTrue(deadline['deadline'], 'manual stop is not deadline closure')
            self.assertTrue(all(stream['events'] for stream in fixture.streams))
            self.assertEqual(fixture.fds, set())
            self.assertFalse((root / 'watch').exists())

    def test_early_external_cancellation_propagates_and_closes_owned_stream(self):
        selected = os.environ.get('CELLGLEN_WATCH_ASYNC_PYTHON')
        if selected is None:
            self.skipTest('explicit real-SDK prerequisite: set CELLGLEN_WATCH_ASYNC_PYTHON '
                          'to an interpreter with official e2b==2.55.0; no SDK substitute')
        self.assertTrue(selected, 'CELLGLEN_WATCH_ASYNC_PYTHON requires an explicit interpreter')
        with tempfile.TemporaryDirectory(prefix='async-watch-sdk-cancel-') as temporary:
            root = Path(temporary)
            with WatchProtocolFixture(root) as fixture:
                result = subprocess.run(
                    [selected, '-c', CHILD, str(ROOT), fixture.origin, str(root), 'cancel-early'],
                    capture_output=True, text=True, stdin=subprocess.DEVNULL,
                    timeout=15, env=child_environment(), cwd=ROOT, check=False)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(json.loads(result.stdout),
                             {'outcome': 'cancelled', 'cancelDispatched': True})
            self.assertEqual(fixture.errors, [])
            self.assertEqual(len(fixture.streams), 1)
            self.assertTrue(fixture.streams[0]['events'])
            self.assertTrue(fixture.streams[0]['closed'])
            self.assertFalse(fixture.streams[0]['deadline'])
            self.assertEqual(fixture.fds, set())
            self.assertTrue((root / 'watch').is_dir(),
                            'failure cleanup must not fabricate a completed cycle proof')


if __name__ == '__main__':
    unittest.main()

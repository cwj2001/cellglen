"""Offline syntax and behavioral tests for docs/examples/first-sandbox*.py."""
import contextlib
import importlib.util
import io
from pathlib import Path
import py_compile
import tempfile
import types
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
SYNC_EXAMPLE = REPO_ROOT / 'docs' / 'examples' / 'first-sandbox.py'
ASYNC_EXAMPLE = REPO_ROOT / 'docs' / 'examples' / 'first-sandbox-async.py'


def _load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _FakeBackend:
    def __init__(self, *, fail_on_command=False):
        self.live = set()
        self.files = {}
        self.creates = []
        self.kills = []
        self.init_kwargs = None
        self.fail_on_command = fail_on_command
        self.counter = 0

    def make_sdk_module(self, *, asynchronous=False):
        backend = self

        class FakeCommands:
            def _run(self, cmd, timeout=None):
                if backend.fail_on_command:
                    raise RuntimeError('guest command failed')
                assert 'CellGlen command OK' in cmd
                return types.SimpleNamespace(
                    exit_code=0, stdout='CellGlen command OK\n1000\n', stderr=''
                )

            if asynchronous:
                async def run(self, cmd, timeout=None):
                    return self._run(cmd, timeout=timeout)
            else:
                def run(self, cmd, timeout=None):
                    return self._run(cmd, timeout=timeout)

        class FakeFiles:
            def __init__(self, sid):
                self.sid = sid

            if asynchronous:
                async def write(self, path, data):
                    backend.files[(self.sid, path)] = bytes(data)

                async def read(self, path, format='bytes'):
                    assert format == 'bytes'
                    return bytearray(backend.files[(self.sid, path)])
            else:
                def write(self, path, data):
                    backend.files[(self.sid, path)] = bytes(data)

                def read(self, path, format='bytes'):
                    assert format == 'bytes'
                    return bytearray(backend.files[(self.sid, path)])

        class FakeSandbox:
            def __init__(self, sid):
                self.sandbox_id = sid
                self.commands = FakeCommands()
                self.files = FakeFiles(sid)

            @staticmethod
            def _create(template, timeout=None, retries=None):
                assert retries == 0
                backend.counter += 1
                sid = f'sdemo001-{backend.counter:06d}'
                backend.live.add(sid)
                backend.creates.append((template, timeout))
                return FakeSandbox(sid)

            @staticmethod
            def _kill(sid):
                backend.kills.append(sid)
                backend.live.discard(sid)
                return True

            if asynchronous:
                @classmethod
                async def create(cls, template, timeout=None, retries=None):
                    return cls._create(template, timeout=timeout, retries=retries)

                @classmethod
                async def kill(cls, sid):
                    return cls._kill(sid)
            else:
                create = staticmethod(_create)
                kill = staticmethod(_kill)

        class FakeE2B:
            def __init__(self, **kwargs):
                assert kwargs['debug'] is False and kwargs['retries'] == 0
                backend.init_kwargs = kwargs
                self.Sandbox = FakeSandbox
                self.AsyncSandbox = FakeSandbox

        return types.SimpleNamespace(E2B=FakeE2B)


class PythonDocsExamplesTests(unittest.TestCase):
    def test_examples_compile_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            for src in (SYNC_EXAMPLE, ASYNC_EXAMPLE):
                cfile = Path(tmp) / (src.stem + '.pyc')
                py_compile.compile(str(src), cfile=str(cfile), doraise=True)

    def test_sync_and_async_happy_path_and_cleanup_on_error(self):
        for path, name, asynchronous in (
            (SYNC_EXAMPLE, 'first_sandbox_sync', False),
            (ASYNC_EXAMPLE, 'first_sandbox_async', True),
        ):
            mod = _load_module(path, name)
            with self.subTest(example=name, case='missing-env'):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    code = mod.main(env={}, sdk_module=_FakeBackend().make_sdk_module(asynchronous=asynchronous))
                self.assertEqual(code, 2)
                self.assertIn('CELLGLEN_API_URL', err.getvalue())

            with self.subTest(example=name, case='blank-env-rejected'):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    code = mod.main(
                        env={'CELLGLEN_API_URL': '   ', 'CELLGLEN_API_KEY': '   '},
                        sdk_module=_FakeBackend().make_sdk_module(asynchronous=asynchronous),
                    )
                self.assertEqual(code, 2)

            with self.subTest(example=name, case='invalid-origin-rejected'):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    code = mod.main(
                        env={
                            'CELLGLEN_API_URL': 'http://127.0.0.1:8443',
                            'CELLGLEN_API_KEY': 'test-key',
                        },
                        sdk_module=_FakeBackend().make_sdk_module(asynchronous=asynchronous),
                    )
                self.assertEqual(code, 2)

            with self.subTest(example=name, case='empty-sandbox-url-falls-back-to-api-url'):
                backend = _FakeBackend()
                env = {
                    'CELLGLEN_API_URL': 'https://127.0.0.1:8443/',
                    'CELLGLEN_SANDBOX_URL': '   ',
                    'CELLGLEN_API_KEY': 'test-key',
                }
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = mod.main(env=env, sdk_module=backend.make_sdk_module(asynchronous=asynchronous))
                self.assertEqual(code, 0)
                self.assertEqual(backend.init_kwargs['api_url'], 'https://127.0.0.1:8443')
                self.assertEqual(backend.init_kwargs['sandbox_url'], 'https://127.0.0.1:8443')

            with self.subTest(example=name, case='happy-path'):
                backend = _FakeBackend()
                env = {
                    'CELLGLEN_API_URL': 'https://127.0.0.1:8443/',
                    'CELLGLEN_API_KEY': 'test-key',
                    'CELLGLEN_TEMPLATE_ID': 'python-312',
                }
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = mod.main(env=env, sdk_module=backend.make_sdk_module(asynchronous=asynchronous))
                self.assertEqual(code, 0)
                self.assertEqual(backend.init_kwargs['api_url'], 'https://127.0.0.1:8443')
                self.assertEqual(backend.init_kwargs['sandbox_url'], 'https://127.0.0.1:8443')
                self.assertEqual(backend.creates, [('python-312', 300)])
                self.assertEqual(backend.live, set())
                self.assertEqual(len(backend.kills), 1)
                self.assertIn('CellGlen command OK', out.getvalue())
                self.assertIn('File round-trip OK (20 bytes)', out.getvalue())

            with self.subTest(example=name, case='cleanup-on-failure'):
                backend = _FakeBackend(fail_on_command=True)
                env = {'CELLGLEN_API_URL': 'https://127.0.0.1:8443', 'CELLGLEN_API_KEY': 'test-key'}
                with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
                    mod.main(env=env, sdk_module=backend.make_sdk_module(asynchronous=asynchronous))
                self.assertEqual(backend.live, set())
                self.assertEqual(len(backend.kills), 1)


if __name__ == '__main__':
    unittest.main()

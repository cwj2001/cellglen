"""Explicit built-artifact/input + official-SDK parser qualification, NOT guest E2E.

Offline discovery skips unless CELLGLEN_ENVD_PROFILE_MANIFEST explicitly selects a
manifest with its sibling envd. No implicit cache, real sandbox, or product
endpoint is used. After exact SHA validation, -version exits before guest
initialization; a separate owned loopback descriptor fixture checks the SDKs.
Neither step qualifies an image, guest, or execution-bound version observation.

Prerequisites: the external selected build; real go on PATH; Python e2b==2.55.0
and its locked dependencies in the invoking interpreter; Node22.23.3 on PATH;
and the existing validation/sdk install of e2b@2.55.0. From the repository root:

    CELLGLEN_ENVD_PROFILE_MANIFEST=/absolute/new-build/manifest.json \
      /absolute/sdk-venv/bin/python -m unittest discover \
      -s validation/sdk-python -p test_version_profile.py -v

The exact artifact/source/schema pins below are the actual new build receipt.
Go1.26.8 omits -ldflags from build information with -trimpath: the mandatory real
`go version -m` inspection checks toolchain/target/module/settings, while the
SHA-gated, env-clean -version mode checks the built executable's own value.
Neither supplies an execution-owner/lifecycle-bound guest observation. If
buildinfo contains linker flags, they must agree too; absence is not proof.
SDK-global pools have no public close API. Each unmodified SDK runs in a bounded
owned child; process exit releases its transports without private-state access.
"""
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


ROOT = Path(__file__).resolve().parents[2]
BUILD_VERSION = '0.10.0+cellglen.native1'
ENVD_PACKAGE = 'github.com/cwj2001/cellglen/cmd/cellglen-envd'
ENVD_MODULE = 'github.com/cwj2001/cellglen'
OLD_ARTIFACT_SHA256 = '8fc414541c76435d41aed47a594ff87109dbb304e527f81a66fefa409d7914fd'

# These are consumers of real installed packages, not substitute SDKs/parsers.
# Import only inside the explicit-profile children, keeping normal discovery
# stdlib-only and not creating shared SDK transport pools in the unittest host.
PYTHON_PROBE = r'''
import asyncio
import importlib.metadata
import json
import sys

assert importlib.metadata.version('e2b') == '2.55.0', 'requires official Python e2b==2.55.0'
from e2b import E2B
from packaging.version import Version

origin, label = sys.argv[1:]
client = E2B(api_key='synthetic-profile-parser-key', api_url=origin,
             sandbox_url=origin, debug=False, retries=0, request_timeout=4)
# These exact public creates run both released SDK parsing/construction paths.
client.Sandbox.create(template='profile-parser-only', timeout=30,
                      metadata={'consumer': 'python-sync'}, retries=0)
async def create_async():
    await client.AsyncSandbox.create(template='profile-parser-only', timeout=30,
                                     metadata={'consumer': 'python-async'}, retries=0)
with asyncio.Runner() as runner:
    runner.run(create_async())
# packaging.version.Version is the library imported by both selected SDK paths.
version = Version(label)
comparisons = [(version > Version(floor)) - (version < Version(floor))
               for floor in ('0.1.0', '0.5.7', '0.10.0')]
print(json.dumps({'accepted': ['python-sync', 'python-async'],
                  'comparisons': comparisons}))
'''

JAVASCRIPT_PROBE = r'''
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const [packagePath, origin, label] = process.argv.slice(1);
try {
  assert.equal(process.versions.node, '22.23.3', 'requires selected Node22.23.3');
  const require = createRequire(packagePath);
  assert.equal(require('e2b/package.json').version, '2.55.0', 'requires official JS e2b@2.55.0');
  const { E2B } = require('e2b');
  // Resolve from the SDK entry, not a potentially different top-level parser.
  const sdkRequire = createRequire(require.resolve('e2b'));
  const { compareVersions } = sdkRequire('compare-versions');
  const client = new E2B({apiKey: 'synthetic-profile-parser-key', apiUrl: origin,
    sandboxUrl: origin, debug: false, retries: 0, requestTimeoutMs: 4000});
  await client.Sandbox.create('profile-parser-only', {timeoutMs: 30000,
    metadata: {consumer: 'javascript'}, retries: 0});
  const comparisons = ['0.1.0', '0.5.7', '0.10.0'].map(floor => compareVersions(label, floor));
  // The SDK exposes no public pool close; explicitly terminate this owned
  // process only after stdout flush, releasing all of its SDK transports.
  process.stdout.write(JSON.stringify({accepted: ['javascript'], comparisons}), () => process.exit(0));
} catch (error) {
  console.error(error);
  process.exit(1);
}
'''


def sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def probe_environment():
    # No inherited SDK credentials, endpoints, proxies, preload hooks or config
    # may redirect this explicit loopback-only qualification to another service.
    blocked = {'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY',
               'NODE_OPTIONS', 'NODE_PATH', 'PYTHONPATH', 'PYTHONHOME'}
    env = {key: value for key, value in os.environ.items()
           if not key.startswith('E2B_') and key.upper() not in blocked}
    env.update(E2B_CONNECTION_RETRIES='0', NO_PROXY='127.0.0.1,localhost')
    return env


class DescriptorFixture:
    """Owned HTTP201 descriptor data only; no guest or native implementation."""

    def __init__(self, build_version):
        self.consumers = []
        self.errors = []
        self.lock = threading.Lock()
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def setup(self):
                super().setup()
                self.connection.settimeout(5)

            def log_message(self, *_args):
                pass

            def read_body(self):
                limit = 65536
                encoding = self.headers.get('Transfer-Encoding')
                if encoding is None:
                    size = int(self.headers['Content-Length'])
                    if not 0 <= size <= limit:
                        raise ValueError('fixture request exceeds bound')
                    body = self.rfile.read(size)
                    if len(body) != size:
                        raise ValueError('incomplete fixture request')
                    return body
                if encoding.lower() != 'chunked' or 'Content-Length' in self.headers:
                    raise ValueError('unsupported fixture request framing')
                body = bytearray()
                # JS undici sends a chunked body; consume terminal trailers too.
                # Bound chunk count, bytes and line sizes so malformed clients
                # cannot leave a fixture handler running indefinitely.
                for _ in range(128):
                    line = self.rfile.readline(4097)
                    if len(line) > 4096 or not line.endswith(b'\r\n'):
                        raise ValueError('invalid fixture chunk header')
                    size = int(line.split(b';', 1)[0].strip(), 16)
                    if size < 0 or len(body) + size > limit:
                        raise ValueError('fixture chunk exceeds bound')
                    if size == 0:
                        for _ in range(32):
                            trailer = self.rfile.readline(4097)
                            if trailer == b'\r\n':
                                return bytes(body)
                            if len(trailer) > 4096 or not trailer.endswith(b'\r\n'):
                                raise ValueError('invalid fixture trailer')
                        raise ValueError('too many fixture trailers')
                    chunk = self.rfile.read(size)
                    if len(chunk) != size or self.rfile.read(2) != b'\r\n':
                        raise ValueError('incomplete fixture chunk')
                    body.extend(chunk)
                raise ValueError('too many fixture chunks')

            def respond(self, status, value):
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
                    request = json.loads(self.read_body())
                    consumer = request['metadata']['consumer']
                    if (self.path != '/v2/sandboxes'
                            or request['templateID'] != 'profile-parser-only'
                            or consumer not in ('python-sync', 'python-async', 'javascript')
                            or self.headers.get('X-API-KEY') != 'synthetic-profile-parser-key'):
                        raise ValueError('unexpected descriptor fixture request')
                    with fixture.lock:
                        fixture.consumers.append(consumer)
                    self.respond(201, {
                        'clientID': 'synthetic-parser-client',
                        'sandboxID': 'synthetic-descriptor-not-a-guest',
                        'templateID': 'profile-parser-only',
                        'envdVersion': build_version,
                        'envdAccessToken': 'synthetic-not-a-product-token',
                    })
                except Exception as error:
                    with fixture.lock:
                        fixture.errors.append(type(error).__name__ + ': ' + str(error))
                    self.respond(400, {'message': 'descriptor fixture rejected request'})

        class Server(ThreadingHTTPServer):
            daemon_threads = False
            block_on_close = True

        self.server = Server(('127.0.0.1', 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       name='built-profile-descriptor-fixture')
        self.origin = 'http://127.0.0.1:' + str(self.server.server_port)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_args):
        self.server.shutdown()
        self.server.server_close()  # Joins owned request threads, each bounded.
        self.thread.join()



class BuiltProfileParserQualification(unittest.TestCase):
    def run_child(self, command, env):
        try:
            result = subprocess.run(command, stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=25,
                                    env=env, cwd=ROOT, check=False)
        except (OSError, subprocess.TimeoutExpired) as error:
            self.fail('explicit built-profile prerequisite/consumer failed: ' + str(error))
        self.assertEqual(result.returncode, 0,
                         'explicit built-profile command failed:\n' + result.stderr)
        return result.stdout

    def test_actual_build_receipt_and_official_create_parsers_not_guest_e2e(self):
        """Artifact/build-input + sync/async/JS parser floors, NOT runtime qualification."""
        selected_bin = os.environ.get('CELLGLEN_ENVD_BIN')
        selected_manifest = os.environ.get('CELLGLEN_ENVD_PROFILE_MANIFEST')
        if selected_bin is None and selected_manifest is None:
            self.skipTest('external built-profile prerequisite: explicitly set '
                          'CELLGLEN_ENVD_BIN or CELLGLEN_ENVD_PROFILE_MANIFEST; '
                          'no implicit historical cache or guest E2E qualification')
        if selected_bin is not None:
            self.assertTrue(selected_bin, 'CELLGLEN_ENVD_BIN requires an explicit file path')
            binary = Path(selected_bin).expanduser().absolute()
            expected_version = BUILD_VERSION
            manifest = None
        else:
            self.assertTrue(selected_manifest, 'CELLGLEN_ENVD_PROFILE_MANIFEST requires an explicit file path')
            manifest_path = Path(selected_manifest).expanduser().absolute()
            binary = manifest_path.parent / 'envd'
            try:
                manifest = json.loads(manifest_path.read_text())
            except (OSError, ValueError) as error:
                self.fail('explicit built-profile manifest prerequisite failed: ' + str(error))
            self.assertIsInstance(manifest, dict, 'build manifest must be a JSON object')
            expected_version = manifest.get('envd_version', BUILD_VERSION)
            self.assertIsInstance(expected_version, str)

        try:
            artifact_sha = sha256(binary)
        except OSError as error:
            self.fail('explicit built-profile binary prerequisite failed: ' + str(error))
        self.assertNotEqual(artifact_sha, OLD_ARTIFACT_SHA256,
                            'historical 8fc is not the native cellglen-envd profile')
        if manifest is not None and 'artifact_sha256' in manifest:
            self.assertEqual(artifact_sha, manifest['artifact_sha256'],
                             'actual envd bytes must match the selected build receipt')

        env = probe_environment()
        # Inspect the actual compiler/buildinfo output.
        buildinfo = self.run_child(['go', 'version', '-m', str(binary)], env)
        lines = buildinfo.splitlines()
        self.assertTrue(lines, 'real go version -m returned no build information')
        settings = {}
        paths = []
        modules = []
        for line in lines[1:]:
            if line.startswith('\tpath\t'):
                paths.append(line.removeprefix('\tpath\t'))
            elif line.startswith('\tmod\t'):
                modules.append(line.removeprefix('\tmod\t').split('\t')[:2])
            elif line.startswith('\tbuild\t'):
                tokens = shlex.split(line.removeprefix('\tbuild\t'), posix=True)
                self.assertEqual(len(tokens), 1, 'malformed Go-quoted build setting')
                key, separator, value = tokens[0].partition('=')
                self.assertEqual(separator, '=', 'missing build setting delimiter')
                self.assertNotIn(key, settings, 'duplicate Go build setting')
                settings[key] = value
        self.assertEqual(paths, [ENVD_PACKAGE])
        self.assertEqual(modules, [[ENVD_MODULE, '(devel)']])
        for key, value in {'GOOS': 'linux', 'GOARCH': 'amd64', 'CGO_ENABLED': '0',
                           '-compiler': 'gc', '-buildmode': 'exe', '-trimpath': 'true'}.items():
            self.assertEqual(settings.get(key), value, 'actual Go build setting: ' + key)
        cli_env = {'PATH': env.get('PATH', '/usr/bin:/bin'), 'LC_ALL': 'C'}
        emitted_version = self.run_child([str(binary), '-version'], cli_env)
        self.assertEqual(emitted_version, expected_version + '\n',
                         'actual native executable and expected version must agree')

        with DescriptorFixture(expected_version) as fixture:
            python = json.loads(self.run_child(
                [sys.executable, '-I', '-c', PYTHON_PROBE, fixture.origin,
                 expected_version], env))
            javascript = json.loads(self.run_child(
                ['node', '--input-type=module', '-e', JAVASCRIPT_PROBE,
                 str(ROOT / 'validation' / 'sdk' / 'package.json'), fixture.origin,
                 expected_version], env))
        self.assertEqual(fixture.errors, [], 'local descriptor fixture protocol errors')
        self.assertEqual(fixture.consumers, ['python-sync', 'python-async', 'javascript'],
                         'fixture must serve each public create exactly once, with retries disabled')
        self.assertEqual(python, {'accepted': ['python-sync', 'python-async'],
                                  'comparisons': [1, 1, 1]})
        self.assertEqual(javascript, {'accepted': ['javascript'],
                                      'comparisons': [1, 1, 0]})


if __name__ == '__main__':
    unittest.main()

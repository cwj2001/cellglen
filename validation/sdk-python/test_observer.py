"""Real loopback HTTP observer regressions: NOT product or official-SDK E2E."""
import asyncio
import contextlib
import ctypes
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import shutil
import subprocess
import struct
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Discovery does not install the SDK and does not import official.py.
ROOT = Path(__file__).parent
SPEC = importlib.util.spec_from_file_location('sdk_python_observer', ROOT / 'run.py')
observer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(observer)


class OpaqueSDKError(Exception):
    """Test-only SDK exception shape, never product evidence."""


class TypedSDKError(OpaqueSDKError):
    pass


class MissingSDKError(OpaqueSDKError):
    """Models the public Python gateway-404 classification, not authentication."""


class Protocol:
    def __init__(self):
        self.births = 0
        self.deletes = 0
        self.instances = {}
        self.fault = 'accepted_failure'
        self.secret = 'private-deployment-key-token-response-body'
        self.filesystem_status = 401
        self.filesystem_body = b''
        self.filesystem_effect = None
        protocol = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def send(self, status, value):
                body = value if isinstance(value, bytes) else json.dumps(value).encode()
                self.send_response(status)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                size = int(self.headers.get('Content-Length', '0'))
                body = json.loads(self.rfile.read(size))
                if self.path in tuple('/filesystem.Filesystem/' + rpc for rpc in
                                      ('Stat', 'MakeDir', 'ListDir', 'Move', 'Remove',
                                       'CreateWatcher', 'GetWatcherEvents', 'RemoveWatcher')):
                    if protocol.filesystem_effect:
                        protocol.filesystem_effect(self.path.rsplit('/', 1)[-1], body)
                    self.send(protocol.filesystem_status, protocol.filesystem_body)
                    return
                protocol.births += 1
                sid = 'instance-' + str(protocol.births)
                protocol.instances[sid] = {'sandboxID': sid, 'metadata': body['metadata']}
                if protocol.fault == 'lost_reply':
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.connection.close()
                    return
                self.send(200, {'sandboxID': sid})

            def do_GET(self):
                if self.path == '/negative':
                    self.send(200, {'unexpected': 'success'})
                    return
                if protocol.fault in ('info_unavailable', 'case_and_cleanup_fail'):
                    self.send(503, {'error': protocol.secret})
                    return
                row = protocol.instances.get(self.path.removeprefix('/'))
                self.send(200 if row else 404, row)

            def do_DELETE(self):
                protocol.deletes += 1
                protocol.instances.pop(self.path.removeprefix('/'), None)
                self.send(200, {})

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.origin = 'http://127.0.0.1:' + str(self.server.server_port)

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


class HTTPObserver:
    """Test-only real protocol adapter exercising the public observer seam."""
    def __init__(self, fixture, protocol):
        self.fixture = fixture
        self.protocol = protocol

    def preflight(self):
        pass

    def request(self, method, path, value=None):
        request = urllib.request.Request(self.protocol.origin + path,
                                         data=json.dumps(value).encode() if value is not None else None,
                                         method=method)
        try:
            with urllib.request.urlopen(request, timeout=2) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            if error.code == 404:
                error.close()
                return 404, None
            body = error.read().decode()
            error.close()
            raise RuntimeError(body)

    def case(self, case, row, grant, root, ledger):
        _, response = self.request('POST', '/create', {'metadata': observer.metadata(ledger, case)})
        ledger.accepted(case, response['sandboxID'])
        if self.protocol.fault in ('accepted_cancel', 'accepted_cancel_close_failure'):
            raise asyncio.CancelledError(self.protocol.secret + ':' + response['sandboxID'])
        if self.protocol.fault == 'case_and_cleanup_fail':
            raise ValueError(self.protocol.secret)
        if self.protocol.fault == 'negative_success':
            observer.must_deny(lambda: self.request('GET', '/negative'),
                               lambda error: isinstance(error, PermissionError))
        if self.protocol.fault == 'opaque_with_raw_success':
            statuses = tuple(self.request('GET', '/negative')[0] for _ in range(2))
            def opaque_rejection():
                raise OpaqueSDKError(self.protocol.secret)
            observer.expiry_denial(opaque_rejection, statuses, (TypedSDKError,), OpaqueSDKError)
        if self.protocol.fault == 'ownership_changed':
            self.protocol.instances[response['sandboxID']]['metadata'] = {'foreign': 'owner'}
        raise RuntimeError(self.protocol.secret)

    def info(self, sid):
        return self.request('GET', '/' + sid)[1]

    def kill(self, sid):
        self.request('DELETE', '/' + sid)

    def close(self):
        if self.protocol.fault == 'accepted_cancel_close_failure':
            raise RuntimeError('private-transport-close:' + self.protocol.secret)


class ObserverCLIRegression(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        os.chmod(self.directory, 0o700)
        self.protocol = Protocol()
        self.input = self.directory / 'input.json'
        observer.publish(self.input, {'apiUrl': self.protocol.origin, 'sandboxUrl': self.protocol.origin,
                                     'apiKey': self.protocol.secret, 'timeoutMs': 120000,
                                     'templateID': 'base', 'nodePath': '/unused/node'}, exclusive=True)
        self.state = self.directory / 'run'

    def tearDown(self):
        self.protocol.close()
        self.temp.cleanup()

    def cli(self, mode='run'):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = observer.main(['--mode', mode, '--input', str(self.input), '--state', str(self.state)],
                                   backend_factory=lambda fixture: HTTPObserver(fixture, self.protocol))
        public = output.getvalue()
        self.assertNotIn(self.protocol.secret, public)
        self.assertNotIn(self.protocol.origin, public)
        self.assertNotIn('instance-', public)
        return status, json.loads(public)

    def ledger(self):
        return observer.private_json(self.state / 'state.json')

    def test_actual_run_without_guest_kernel_observer_refuses_before_sdk_or_birth(self):
        result = subprocess.run([sys.executable, str(ROOT / 'run.py'), '--mode', 'run',
                                 '--input', str(self.input), '--state', str(self.state)],
                                capture_output=True, text=True, timeout=3)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stderr, '')
        public = json.loads(result.stdout)
        self.assertEqual(public['code'], 'watch_observer_required')
        self.assertEqual(public['watchProof'], 'not_established')
        self.assertEqual(self.protocol.births, 0)
        self.assertFalse(self.state.exists())

    def test_private_binding_backed_fixture_preflights_without_creating_state(self):
        fixture = observer.private_json(self.input)
        fixture['defaultStorageBindingID'] = 'fixture-storage'
        fixture['storageBindings'] = [{'id': 'fixture-storage', 'payload': {'path': '/data/proof'}}]
        observer.publish(self.input, fixture)
        status, public = self.cli('preflight')
        self.assertEqual((status, public['code']), (0, 'preflight_passed'))
        self.assertEqual(self.protocol.births, 0)
        self.assertFalse(self.state.exists())
        status, public = self.cli()
        self.assertEqual((status, public['code']), (1, 'observer_failed'))
        self.assertEqual(self.protocol.births, 1)
        self.assertEqual(self.protocol.deletes, 1)

    def test_accepted_create_failure_never_replays_and_cleanup_can_resume(self):
        self.protocol.fault = 'info_unavailable'
        status, public = self.cli()
        self.assertEqual(status, 1)
        self.assertEqual(public['code'], 'observer_failed')
        row = self.ledger()['cases']['python-sync']
        self.assertEqual(row['create'], 'accepted')
        self.assertEqual(row['sandboxID'], 'instance-1')
        self.assertEqual(self.protocol.births, 1)
        self.cli()
        self.assertEqual(self.protocol.births, 1)
        self.protocol.fault = 'accepted_failure'
        status, public = self.cli('cleanup')
        self.assertEqual((status, public['code']), (0, 'cleanup_api_absent'))
        self.assertEqual(self.protocol.births, 1)
        self.assertEqual(self.protocol.deletes, 1)
        self.assertEqual(self.ledger()['cases']['python-sync']['result'], 'not_completed')
        self.assertEqual(public['productQualification'], 'unqualified')

    def test_cancelled_cli_reports_failure_cleans_original_and_never_replays(self):
        source = '''
import sys
from types import SimpleNamespace
sys.path.insert(0, sys.argv[1])
from test_observer import HTTPObserver
from run import main
protocol = SimpleNamespace(origin=sys.argv[2], secret=sys.argv[3], fault=sys.argv[4])
sys.exit(main(sys.argv[5:], backend_factory=lambda fixture: HTTPObserver(fixture, protocol)))
'''
        for fault in ('accepted_cancel', 'accepted_cancel_close_failure'):
            with self.subTest(fault=fault):
                state = self.directory / fault
                before = self.protocol.births
                command = [sys.executable, '-c', source, str(ROOT), self.protocol.origin,
                           self.protocol.secret, fault, '--mode', 'run', '--input', str(self.input),
                           '--state', str(state)]
                result = subprocess.run(command, capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr, '')
                public = json.loads(result.stdout)
                self.assertFalse(public['ok'])
                self.assertEqual(public['code'], 'observer_failed')
                self.assertEqual(public['cases'], {'python-sync': {
                    'create': 'accepted', 'result': 'not_completed', 'cleanup': 'api_absent'}})
                for private in (self.protocol.secret, self.protocol.origin, 'instance-', 'CancelledError'):
                    self.assertNotIn(private, result.stdout + result.stderr)
                ledger = observer.private_json(state / 'state.json')
                self.assertEqual(ledger['status'], 'failed')
                self.assertEqual(ledger['failureCode'], 'observer_failed')
                self.assertEqual(set(ledger['cases']), {'python-sync'})
                row = ledger['cases']['python-sync']
                sid = 'instance-' + str(before + 1)
                self.assertEqual(row['sandboxID'], sid)
                self.assertEqual(row['cleanup'], 'api_absent')
                self.assertEqual(self.protocol.births, before + 1)
                self.assertEqual(self.protocol.instances, {})
                self.assertIsNone(HTTPObserver({}, self.protocol).info(sid))
                evidence = state / 'bridge-secrets' / ledger['failureEvidence']
                diagnostic = observer.private_json(evidence)
                self.assertEqual(evidence.stat().st_mode & 0o777, 0o600)
                self.assertEqual(diagnostic['exceptionTypes'][0], 'CancelledError')
                self.assertIn(self.protocol.secret + ':' + sid, diagnostic['traceback'])
                if fault == 'accepted_cancel_close_failure':
                    self.assertIn('RuntimeError', diagnostic['exceptionTypes'])
                    self.assertIn('private-transport-close:', diagnostic['traceback'])
                original = evidence.read_bytes()
                replay = subprocess.run(command, capture_output=True, text=True, timeout=5)
                self.assertEqual(replay.returncode, 1)
                self.assertEqual(replay.stderr, '')
                self.assertFalse(json.loads(replay.stdout)['ok'])
                self.assertEqual(self.protocol.births, before + 1)
                self.assertEqual(self.protocol.instances, {})
                self.assertEqual(evidence.read_bytes(), original)

    def test_cleanup_failure_keeps_original_error_chain_only_in_private_evidence(self):
        self.protocol.fault = 'case_and_cleanup_fail'
        status, public = self.cli()
        self.assertEqual(status, 1)
        self.assertEqual(self.protocol.births, 1)
        self.assertEqual(self.protocol.deletes, 0)
        evidence = self.state / 'bridge-secrets' / self.ledger()['failureEvidence']
        diagnostic = observer.private_json(evidence)
        self.assertEqual(evidence.stat().st_mode & 0o777, 0o600)
        self.assertIn('ValueError', diagnostic['exceptionTypes'])
        self.assertIn('RuntimeError', diagnostic['exceptionTypes'])
        self.assertIn(self.protocol.secret, diagnostic['traceback'])
        original = evidence.read_bytes()
        self.protocol.fault = 'accepted_failure'
        status, public = self.cli('cleanup')
        self.assertEqual((status, public['code']), (0, 'cleanup_api_absent'))
        self.assertEqual(self.protocol.births, 1)
        self.assertEqual(self.protocol.deletes, 1)
        self.assertEqual(evidence.read_bytes(), original)

    def test_unknown_accepted_create_remains_owned_without_sid_or_replay(self):
        self.protocol.fault = 'lost_reply'
        status, public = self.cli()
        self.assertEqual((status, public['code']), (1, 'unknown_create_requires_outer_reconciliation'))
        self.assertEqual(self.protocol.births, 1)
        self.assertEqual(len(self.protocol.instances), 1)
        self.assertNotIn('sandboxID', self.ledger()['cases']['python-sync'])
        self.cli()
        status, public = self.cli('cleanup')
        self.assertEqual(public['code'], 'unknown_create_requires_outer_reconciliation')
        self.assertEqual(self.protocol.births, 1)
        self.assertEqual(self.protocol.deletes, 0)

    def test_cleanup_refuses_exact_sid_with_foreign_metadata(self):
        self.protocol.fault = 'ownership_changed'
        status, public = self.cli()
        self.assertEqual((status, public['code']), (1, 'cleanup_ownership_mismatch'))
        self.assertEqual(self.protocol.deletes, 0)
        status, public = self.cli('cleanup')
        self.assertEqual(public['code'], 'cleanup_ownership_mismatch')
        self.assertEqual(self.protocol.births, 1)
        self.assertEqual(self.protocol.deletes, 0)

    def test_unexpected_success_of_required_negative_operation_fails(self):
        self.protocol.fault = 'negative_success'
        status, public = self.cli()
        self.assertEqual((status, public['code']), (1, 'negative_operation_succeeded'))
        self.assertEqual(public['cases']['python-sync']['result'], 'not_completed')
        self.assertEqual(self.protocol.births, 1)
        self.assertEqual(self.protocol.deletes, 1)

    def test_required_case_set_is_not_satisfied_by_partial_observation(self):
        status, public = self.cli()
        self.assertEqual(status, 1)
        self.assertEqual(set(public['cases']), {'python-sync'})
        self.assertEqual(public['cases']['python-sync']['cleanup'], 'api_absent')
        with self.assertRaises(observer.Failure) as caught:
            observer.assert_complete(self.ledger())
        self.assertEqual(caught.exception.code, 'required_cases_incomplete')

    def test_opaque_sdk_rejection_with_successful_raw_operation_is_not_expiry(self):
        self.protocol.fault = 'opaque_with_raw_success'
        status, public = self.cli()
        self.assertEqual((status, public['code']), (1, 'original_token_expiry_proof_required'))
        self.assertEqual(self.protocol.births, 1)
        self.assertEqual(self.protocol.deletes, 1)

    def test_opaque_denial_is_distinct_from_typed_and_arbitrary_failures(self):
        def opaque():
            raise OpaqueSDKError('private')
        def typed():
            raise TypedSDKError('private')
        def arbitrary():
            raise TimeoutError('private')
        self.assertEqual(observer.expiry_denial(opaque, (410, 410), (TypedSDKError,), OpaqueSDKError), 'opaque')
        self.assertEqual(observer.expiry_denial(typed, (410, 410), (TypedSDKError,), OpaqueSDKError), 'typed')
        for operation, code in ((arbitrary, 'negative_operation_wrong_failure'),
                                (lambda: None, 'negative_operation_succeeded')):
            with self.assertRaises(observer.Failure) as caught:
                observer.expiry_denial(operation, (410, 410), (TypedSDKError,), OpaqueSDKError)
            self.assertEqual(caught.exception.code, code)

    def test_filesystem_missing_error_alone_cannot_prove_expiry(self):
        def missing():
            raise MissingSDKError('private')
        evidence = {'instance_absent': True, 'preexpiry_positive': True,
                    'typed_types': (TypedSDKError,), 'opaque_type': OpaqueSDKError,
                    'not_found_type': MissingSDKError}
        for status, change in ((404, {'instance_absent': False}),
                               (404, {'preexpiry_positive': False}), (200, {})):
            with self.subTest(status=status, change=change), self.assertRaises(observer.Failure) as caught:
                observer.filesystem_expiry_denial(missing, status, **{**evidence, **change})
            self.assertEqual(caught.exception.code, 'original_filesystem_expiry_proof_required')
        self.assertEqual(observer.filesystem_expiry_denial(missing, 404, **evidence), 'opaque')

    def test_filesystem_expiry_evidence_does_not_accept_success_or_unrelated_errors(self):
        def unrelated():
            raise TimeoutError('private')
        evidence = {'instance_absent': True, 'preexpiry_positive': True,
                    'typed_types': (TypedSDKError,), 'opaque_type': OpaqueSDKError,
                    'not_found_type': MissingSDKError}
        for operation, code in ((lambda: None, 'negative_operation_succeeded'),
                                (unrelated, 'negative_operation_wrong_failure')):
            with self.assertRaises(observer.Failure) as caught:
                observer.filesystem_expiry_denial(operation, 401, **evidence)
            self.assertEqual(caught.exception.code, code)

    def raw_filesystem_probe(self):
        # Real loopback HTTP, no SDK installation or fake SDK positive path.
        source = '''
import json,sys
sys.path.insert(0,sys.argv[1])
from official import Official
from run import Failure
consumer=Official({'sandboxUrl':sys.argv[2]})
results=[]
path="/tmp/private fixture's π"
requests={'Stat':{'path':path},'MakeDir':{'path':path},
          'ListDir':{'path':path,'depth':1},
          'Move':{'source':path,'destination':'/tmp/private destination π'},
          'Remove':{'path':path},'CreateWatcher':{'path':path},
          'GetWatcherEvents':{'watcherId':'private-owned-watcher'},
          'RemoveWatcher':{'watcherId':'private-owned-watcher'}}
try:
    for rpc,request in requests.items():
        try:
            status,body=consumer.raw_filesystem(
                'owned-instance','wrong-token',rpc,request,
                protected_paths=(path,'/tmp/unrelated-sentinel','/tmp/child/hidden-grandchild',
                                 '/tmp/private destination π', 'private-owned-watcher'))
            results.append({'status':status,'bodyBytes':len(body)})
        except Failure as error:
            results.append({'code':error.code,'error':str(error)})
finally:
    consumer.close()
print(json.dumps(results))
'''
        result = subprocess.run([sys.executable, '-c', source, str(ROOT), self.protocol.origin],
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, '')
        self.assertNotIn(self.protocol.secret, result.stdout)
        self.assertNotIn('private fixture', result.stdout)
        results = json.loads(result.stdout)
        self.assertEqual(len(results), 8)
        for actual in results[1:]:
            self.assertEqual(actual, results[0])
        return results[0]

    def test_raw_filesystem_rejects_metadata_bearing_denials(self):
        entry = {'name': "private fixture's π", 'path': "/tmp/private fixture's π",
                 'size': 22, 'mode': 0o604, 'owner': self.protocol.secret}
        for status in (401, 404, 410):
            for payload in ({'code': status, 'message': 'denied', 'entry': entry},
                            {'code': status, 'message': 'denied', **entry},
                            {'code': status, 'message': {'entry': entry}},
                            {'code': status, 'message': 'denied', 'details': [entry]},
                            {'code': status, 'message': 'denied', 'entries': [entry]},
                            {'code': status, 'message': entry['path']},
                            {'code': status, 'message': entry['name']},
                            {'code': status, 'message': 'unrelated-sentinel'},
                            {'code': status, 'message': 'hidden-grandchild'},
                            {'code': status, 'message': 'private destination π'},
                            {'code': json.dumps({'entry': entry}), 'message': 'denied'},
                            {'code': 'arbitrary-denial', 'message': 'denied'},
                            {'code': status + 1, 'message': 'denied'}):
                with self.subTest(status=status, payload=payload):
                    self.protocol.filesystem_status = status
                    self.protocol.filesystem_body = json.dumps(payload).encode()
                    self.assertEqual(self.raw_filesystem_probe(),
                                     {'code': 'raw_filesystem_denial_payload_invalid',
                                      'error': 'raw_filesystem_denial_payload_invalid'})

    def test_raw_filesystem_preserves_valid_bounded_denials(self):
        for status in (401, 404, 410):
            for length in (0, None, 65536):
                with self.subTest(status=status, length=length):
                    body = json.dumps({'code': status, 'message': self.protocol.secret}).encode()
                    self.protocol.filesystem_status = status
                    self.protocol.filesystem_body = body if length is None else body.ljust(length, b' ')[:length]
                    self.assertEqual(self.raw_filesystem_probe(),
                                     {'status': status, 'bodyBytes': len(self.protocol.filesystem_body)})
        for status, code in ((401, 'unauthenticated'), (404, 'not_found')):
            with self.subTest(status=status, connectCode=code):
                self.protocol.filesystem_status = status
                self.protocol.filesystem_body = json.dumps({'code': code, 'message': 'denied'}).encode()
                self.assertEqual(self.raw_filesystem_probe(),
                                 {'status': status, 'bodyBytes': len(self.protocol.filesystem_body)})
        # Node relay http.Error responses are a separate wire format from the
        # gateway's JSON envelope; only these non-disclosing bodies are allowed.
        for status, body in ((401, b'invalid sandbox credentials\n'),
                             (410, b'sandbox expired\n')):
            with self.subTest(status=status, relayBody=body):
                self.protocol.filesystem_status = status
                self.protocol.filesystem_body = body
                self.assertEqual(self.raw_filesystem_probe(),
                                 {'status': status, 'bodyBytes': len(body)})
                for leaked in (body + b'{"entry":{"size":22}}',
                               body + self.protocol.secret.encode()):
                    self.protocol.filesystem_body = leaked
                    self.assertEqual(self.raw_filesystem_probe(),
                                     {'code': 'raw_filesystem_denial_payload_invalid',
                                      'error': 'raw_filesystem_denial_payload_invalid'})

    def test_raw_filesystem_rejects_oversized_and_malformed_errors_without_disclosure(self):
        for status in (401, 404, 410):
            for body, code in ((self.protocol.secret.encode().ljust(65537, b'x'),
                                'http_response_bound_exceeded'),
                               (self.protocol.secret.encode(), 'raw_filesystem_denial_payload_invalid')):
                with self.subTest(status=status, code=code):
                    self.protocol.filesystem_status = status
                    self.protocol.filesystem_body = body
                    self.assertEqual(self.raw_filesystem_probe(), {'code': code, 'error': code})

    def test_raw_denial_requires_unchanged_actual_tree_not_just_status(self):
        source = '''
import json,subprocess,sys
sys.path.insert(0,sys.argv[1])
from official import Official
from run import Failure,file_lifecycle_snapshot_command
consumer=Official({'sandboxUrl':sys.argv[2]})
root=sys.argv[3]
def observe():
    result=subprocess.run(['/bin/bash','-c',file_lifecycle_snapshot_command(root)],
                          capture_output=True,text=True,timeout=3,check=True)
    return result.stdout
try:
    try:
        consumer.reject_filesystem_mutations(
            'owned-instance','wrong-token',json.loads(sys.argv[4]),observe,
            (root+'/sentinel',root+'/child/hidden'))
        result={'code':'denied_unchanged'}
    except Failure as error:
        result={'code':error.code}
finally:
    consumer.close()
print(json.dumps(result))
'''
        cases = (('MakeDir', 401, 'none', 'denied_unchanged'),
                 ('MakeDir', 401, 'mkdir', 'denied_filesystem_changed_tree'),
                 ('Move', 401, 'move', 'denied_filesystem_changed_tree'),
                 ('Remove', 401, 'remove', 'denied_filesystem_changed_tree'),
                 ('ListDir', 401, 'content', 'denied_filesystem_changed_tree'),
                 ('ListDir', 401, 'membership', 'denied_filesystem_changed_tree'),
                 ('ListDir', 401, 'mode', 'denied_filesystem_changed_tree'),
                 ('Remove', 401, 'none', 'denied_unchanged'),
                 ('Remove', 200, 'none', 'negative_filesystem_operation_succeeded_or_wrong_status'))
        for index, (rpc, status, effect, code) in enumerate(cases):
            with self.subTest(rpc=rpc, status=status, effect=effect):
                root = self.directory / ("actual tree's π-" + str(index))
                root.mkdir(mode=0o700)
                (root / 'source').write_bytes(b'\x00a\xff')
                (root / 'sentinel').write_bytes(b'sentinel')
                (root / 'sentinel').chmod(0o600)
                (root / 'child').mkdir()
                (root / 'child' / 'hidden').write_bytes(b'tiny')
                requests = {'MakeDir': {'path': str(root / 'new-directory')},
                            'ListDir': {'path': str(root), 'depth': 1},
                            'Move': {'source': str(root / 'source'), 'destination': str(root / 'destination')},
                            'Remove': {'path': str(root / 'child')}}

                def mutate(_rpc, body):
                    if effect == 'mkdir':
                        Path(body['path']).mkdir()
                    elif effect == 'move':
                        Path(body['source']).rename(body['destination'])
                    elif effect == 'remove':
                        (Path(body['path']) / 'hidden').unlink()
                        Path(body['path']).rmdir()
                    elif effect == 'content':
                        (root / 'sentinel').write_bytes(b'SENTINEL')
                    elif effect == 'membership':
                        (root / 'child' / 'unexpected').write_bytes(b'extra')
                    elif effect == 'mode':
                        (root / 'sentinel').chmod(0o640)

                self.protocol.filesystem_status = status
                self.protocol.filesystem_body = b''
                self.protocol.filesystem_effect = mutate
                result = subprocess.run(
                    [sys.executable, '-c', source, str(ROOT), self.protocol.origin, str(root),
                     json.dumps({rpc: requests[rpc]})],
                    capture_output=True, text=True, timeout=8)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, '')
                self.assertEqual(json.loads(result.stdout), {'code': code})
                self.assertNotIn(str(root), result.stdout)

    def bridge_failure(self, exit_code):
        fixture = observer.fixture_input(self.input)
        ledger = observer.Ledger(self.state, fixture, fresh=True)
        # A real child talks HTTP, durably retains acceptance, then fails publication.
        # It is a test protocol consumer, deliberately not a fake installed SDK.
        source = '''
import sys,json,urllib.request
sys.path.insert(0,sys.argv[1])
from run import private_json,publish
request=private_json(sys.argv[2])
publish(request['custody'],{'operationID':request['operationID'],'create':'dispatched_unknown'},exclusive=True)
call=urllib.request.Request(request['fixture']['apiUrl']+'/create',data=json.dumps({'metadata':request['payload']['metadata']}).encode(),method='POST')
with urllib.request.urlopen(call,timeout=2) as response:
    accepted=json.load(response)
publish(request['custody'],{'operationID':request['operationID'],'create':'accepted','sandboxID':accepted['sandboxID']})
sys.exit(int(sys.argv[3]))
'''
        def dispatch(argv, **kwargs):
            return subprocess.run([sys.executable, '-c', source, str(ROOT), argv[-1], str(exit_code)], **kwargs)
        try:
            row = ledger.intent('javascript-create')
            with self.assertRaises((observer.Failure, FileNotFoundError)):
                observer.bridge(fixture, ledger, 'javascript-create', 'create',
                                {'metadata': observer.metadata(ledger, 'javascript-create')}, dispatch=dispatch)
            self.assertEqual(row['sandboxID'], 'instance-1')
            self.assertEqual(row['create'], 'accepted')
            self.assertEqual(self.protocol.births, 1)
            self.assertEqual(len(self.protocol.instances), 1)
        finally:
            ledger.close()
        status, public = self.cli('cleanup')
        self.assertEqual((status, public['code']), (0, 'cleanup_api_absent'))
        self.assertEqual(self.protocol.births, 1)
        self.assertEqual(self.protocol.deletes, 1)
        self.assertEqual(self.ledger()['cases']['javascript-create']['sandboxID'], 'instance-1')

    def test_bridge_accepted_custody_survives_subprocess_failure(self):
        self.bridge_failure(1)

    def test_bridge_accepted_custody_survives_missing_result_publication(self):
        self.bridge_failure(0)

    def test_public_failure_report_never_contains_exception_body(self):
        status, public = self.cli()
        self.assertEqual((status, public['code']), (1, 'observer_failed'))
        self.assertEqual(self.ledger()['failureCode'], 'observer_failed')
        self.assertEqual(public['physicalZero'], 'not_established')


@unittest.skipUnless(sys.platform == 'linux', 'Requires Linux inotify')
class RawWatchHTTPRegression(unittest.TestCase):
    """Actual local kernel/HTTP regressions, never SDK/Native qualification."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='watch-http-')
        self.directory = Path(self.temporary.name)
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.inotify_init1.argtypes = [ctypes.c_int]
        self.libc.inotify_init1.restype = ctypes.c_int
        self.libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self.libc.inotify_add_watch.restype = ctypes.c_int
        self.watchers = {}
        self.extra = []
        self.effect = 'none'
        self.calls = []
        self.stream_status = 200
        self.stream_body = {'start': {}}
        self.stream_closed = threading.Event()
        self.stream_request_valid = False
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *_):
                pass

            def reply(self, status, value):
                body = json.dumps(value).encode()
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                inventory = []
                # Read-only complete inventory of this test process's actual
                # inotify instances. Never dup/read the observed target FDs.
                for name in os.listdir('/proc/self/fd'):
                    try:
                        if os.readlink('/proc/self/fd/' + name) == 'anon_inode:inotify':
                            inventory.append((int(name), Path('/proc/self/fdinfo/' + name).read_text()))
                    except FileNotFoundError:
                        continue  # unrelated HTTP FD disappeared, not inotify
                # Resource-comparison seam only, not canonical envd identity
                # qualification: retain every actual FD and its full fdinfo.
                self.reply(200, {'inotify': sorted(inventory)})

            def do_POST(self):
                raw = self.rfile.read(int(self.headers['Content-Length']))
                rpc = self.path.rsplit('/', 1)[-1]
                owner.calls.append(rpc)
                wrong = self.headers.get('X-Access-Token') != 'original-token'
                if rpc == 'WatchDir':
                    owner.stream_request_valid = (self.headers.get('Content-Type') == 'application/connect+json'
                        and raw[:1] == b'\x00' and int.from_bytes(raw[1:5], 'big') == len(raw[5:])
                        and json.loads(raw[5:]) == {'path': str(owner.directory)})
                    if owner.stream_status != 200:
                        self.reply(owner.stream_status, owner.stream_body)
                        return
                    value = json.dumps(owner.stream_body).encode()
                    frame = b'\x00' + len(value).to_bytes(4, 'big') + value
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/connect+json')
                    self.send_header('Transfer-Encoding', 'chunked')
                    self.end_headers()
                    self.wfile.write(('%x\r\n' % len(frame)).encode() + frame + b'\r\n')
                    self.wfile.flush()
                    self.connection.settimeout(3)
                    try:
                        if self.connection.recv(1) == b'':
                            owner.stream_closed.set()
                    except (ConnectionResetError, BrokenPipeError):
                        owner.stream_closed.set()
                    except TimeoutError:
                        pass
                    self.close_connection = True
                    return
                request = json.loads(raw)
                if wrong:
                    if owner.effect == 'create' and rpc == 'CreateWatcher':
                        owner.extra.append(owner.new_watch())
                    if owner.effect == 'remove' and rpc == 'RemoveWatcher':
                        fd = owner.watchers.pop(request['watcherId'])
                        os.close(fd)
                    if owner.effect == 'event_name_leak' and rpc == 'GetWatcherEvents':
                        self.reply(401, {'code': 'unauthenticated', 'message': 'queued-0'})
                        return
                    if owner.effect == 'drain' and rpc == 'GetWatcherEvents':
                        owner.events(request['watcherId'])
                    self.reply(401, {'code': 'unauthenticated', 'message': 'denied'})
                elif rpc == 'CreateWatcher':
                    owner.watchers['public-owned'] = owner.new_watch()
                    if owner.effect == 'lost_create':
                        self.connection.shutdown(socket.SHUT_RDWR)
                        self.connection.close()
                        self.close_connection = True
                        return
                    self.reply(200, {'watcherId': 'public-owned'})
                elif request.get('watcherId') not in owner.watchers:
                    self.reply(404, {'code': 'not_found', 'message': 'watcher not found'})
                elif rpc == 'GetWatcherEvents':
                    events = owner.events(request['watcherId'])
                    if owner.effect == 'lost_get':
                        owner.effect = 'none'
                        self.connection.shutdown(socket.SHUT_RDWR)
                        self.connection.close()
                        self.close_connection = True
                        return
                    self.reply(200, {'events': events})
                elif rpc == 'RemoveWatcher':
                    if owner.effect == 'remove_refused':
                        self.reply(503, {'code': 'unavailable', 'message': 'refused'})
                        return
                    os.close(owner.watchers.pop(request['watcherId']))
                    if owner.effect == 'lost_remove':
                        self.connection.shutdown(socket.SHUT_RDWR)
                        self.connection.close()
                        self.close_connection = True
                        return
                    self.reply(200, {'unexpected': True} if owner.effect == 'bad_remove_ack' else {})
                else:
                    self.reply(400, {'code': 'invalid_argument'})

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.origin = 'http://127.0.0.1:' + str(self.server.server_port)

    def new_watch(self, directory=None):
        fd = self.libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        self.assertGreaterEqual(fd, 0)
        wd = self.libc.inotify_add_watch(fd, os.fsencode(self.directory if directory is None else directory),
                                         0x100 | 0x2)
        if wd < 0:
            os.close(fd)
        self.assertGreaterEqual(wd, 0)
        return fd

    def events(self, watcher_id):
        try:
            data = os.read(self.watchers[watcher_id], 65536)
        except BlockingIOError:
            return []
        events = []
        offset = 0
        while offset < len(data):
            _, mask, _, length = struct.unpack_from('iIII', data, offset)
            offset += 16
            name = os.fsdecode(data[offset:offset + length].split(b'\x00', 1)[0])
            offset += length
            for bit, kind in ((0x100, 'CREATE'), (0x2, 'WRITE')):
                if mask & bit:
                    events.append({'name': name, 'type': 'EVENT_TYPE_' + kind})
        return events

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        for fd in [*self.watchers.values(), *self.extra]:
            os.close(fd)
        self.temporary.cleanup()

    def child(self, source):
        result = subprocess.run([sys.executable, '-c', source, str(ROOT), self.origin, str(self.directory)],
                                capture_output=True, text=True, timeout=12)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, '')
        return json.loads(result.stdout)

    def test_denials_preserve_actual_kernel_instances_and_original_queued_batch(self):
        source = '''
import json,subprocess,sys,urllib.request
sys.path.insert(0,sys.argv[1])
from official import Official
from run import Failure
from watch import reject_polling
owner=Official({'sandboxUrl':sys.argv[2]})
root=sys.argv[3]
def observe():
    with urllib.request.urlopen(sys.argv[2]+'/observe',timeout=2) as reply:
        return json.load(reply)
watcher=None
try:
    status,body=owner.raw_filesystem('owned','original-token','CreateWatcher',{'path':root})
    watcher=json.loads(body)['watcherId']
    subprocess.run(['/bin/bash','-eu','-c','printf original > \"$1/queued\"','watch',root],check=True,timeout=2)
    try:
        batch=reject_polling(owner,'owned','original-token','wrong-token',root,watcher,observe,(('create','queued'),))
        status,_=owner.raw_filesystem('owned','original-token','RemoveWatcher',{'watcherId':watcher})
        status,body=owner.raw_filesystem('owned','original-token','GetWatcherEvents',{'watcherId':watcher})
        assert status==404 and json.loads(body)['code']=='not_found'
        answer={'code':'original_batch_and_own_id_lifecycle'}
    except Failure as error:
        answer={'code':error.code}
finally:
    owner.close()
print(json.dumps(answer))
'''
        for effect, expected in (('none', 'original_batch_and_own_id_lifecycle'),
                                 ('create', 'denied_watch_resources_changed'),
                                 ('remove', 'denied_watch_resources_changed'),
                                 ('drain', 'denied_watch_drained_original_events')):
            with self.subTest(effect=effect):
                for fd in [*self.watchers.values(), *self.extra]:
                    os.close(fd)
                self.watchers.clear()
                self.extra.clear()
                (self.directory / 'queued').unlink(missing_ok=True)
                self.effect = effect
                self.assertEqual(self.child(source), {'code': expected})

    def test_failed_expiry_preparation_retains_prior_and_new_acquisition_history_without_replaying_create(self):
        # Isolate the prior-proof -> expiry-preparation seam, not raw_positive's
        # event workload. Both prior and preparation points read actual child
        # inotify state; the failed Create is an actual lost HTTP response.
        self.effect = 'lost_create'
        source = '''
import ctypes,json,os,subprocess,sys
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0,sys.argv[1])
from official import Official
from watch import _prepare_expiry
from watch_resources import acquire_watch_observation,parse_guest_observation
root=sys.argv[3]
libc=ctypes.CDLL(None,use_errno=True)
libc.inotify_init1.argtypes=[ctypes.c_int]
libc.inotify_add_watch.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_uint32]
fd=libc.inotify_init1(os.O_NONBLOCK|os.O_CLOEXEC)
assert fd>=0
assert libc.inotify_add_watch(fd,os.fsencode(root),0xFC6)>0
digest='a'*64
def wire(directory):
    stat=os.stat(directory)
    return ('WATCH1 '+directory.encode().hex()+' '+digest
      +'\\nP 48 120 0 '+digest+' 1 27\\nD '+str(stat.st_dev)+' '+str(stat.st_ino)
      +'\\nL '+str(fd)+' anon_inode:inotify\\nF '+str(fd)+'\\n'
      +Path('/proc/self/fdinfo/'+str(fd)).read_text()+'E\\nDONE\\n')
prior_reads=0
def prior_read():
    global prior_reads
    prior_reads+=1
    if prior_reads==1:
        return SimpleNamespace(exit_code=75,stdout='',stderr='WATCH_READ_INCOMPLETE:snapshot_changed\\n')
    return SimpleNamespace(exit_code=0,stdout=wire(root),stderr='')
prior=acquire_watch_observation(prior_read)
proof={'acquisitions':[prior]}
backend=Official({'sandboxUrl':sys.argv[2]})
class Owner:
    fixture={'watchObserver':{'envdSHA256':digest}}
    root_reads=0
    failure=None
    def command(self,sandbox,source,*,user):
        if user=='user':
            result=subprocess.run(source,shell=True,capture_output=True,text=True,timeout=3)
            return SimpleNamespace(exit_code=result.returncode,stdout=result.stdout,stderr=result.stderr)
        self.root_reads+=1
        if self.root_reads==1:
            return SimpleNamespace(exit_code=75,stdout='',stderr='WATCH_READ_INCOMPLETE:fd_disappeared\\n')
        return SimpleNamespace(exit_code=0,stdout=wire(root+'/watch'),stderr='')
    def raw_filesystem(self,*args,**kwargs):
        try:
            return backend.raw_filesystem(*args,**kwargs)
        except BaseException as error:
            self.failure=error
            raise
owner=Owner()
try:
    try:
        _prepare_expiry(owner,object(),'owned','original-token',root,proof)
    except BaseException as error:
        assert error is owner.failure, 'preparation must preserve original primary'
        notes=[note for note in error.__notes__ if note.startswith('Private watch acquisitions: ')]
        assert len(notes)==1
        histories=json.loads(notes[0].split(': ',1)[1])
        assert histories==[
          {'attempts':2,'incomplete':[{'attempt':1,'reason':'snapshot_changed'}]},
          {'attempts':2,'incomplete':[{'attempt':1,'reason':'fd_disappeared'}]}]
        assert root not in notes[0] and 'original-token' not in notes[0]
        assert len(proof['acquisitions'])==2
        assert proof['acquisitions'][1]['inotify']==prior['inotify']
        assert os.readlink('/proc/self/fd/'+str(fd))=='anon_inode:inotify'
        assert parse_guest_observation(wire(root))['inotify']==prior['inotify']
        answer={'originalPrimary':True,'rootReads':owner.root_reads,'histories':histories}
    else:
        raise AssertionError('lost Create response must fail preparation')
finally:
    os.close(fd)
    backend.close()
print(json.dumps(answer))
'''
        report = self.child(source)
        self.assertTrue(report['originalPrimary'])
        self.assertEqual(report['rootReads'], 2)
        self.assertEqual(self.calls, ['CreateWatcher'])
        fd = self.watchers['public-owned']
        self.assertEqual(os.readlink('/proc/self/fd/' + str(fd)), 'anon_inode:inotify')
        (self.directory / 'queued-after-failed-preparation').write_text('owned')
        self.assertTrue(any(event['name'] == 'queued-after-failed-preparation'
                            for event in self.events('public-owned')))

    def kernel_protocol(self, directory=None):
        """Actual host inventory in the sampler wire format, NOT an envd attestation."""
        directory = self.directory if directory is None else directory
        executable = Path('/proc/self/exe')
        executable_stat = executable.stat()
        digest = hashlib.sha256(executable.read_bytes()).hexdigest()
        start = Path('/proc/self/stat').read_text().rsplit(')', 1)[1].split()[19]
        root = directory.stat()
        lines = ['WATCH1 ' + str(directory).encode().hex() + ' ' + digest,
                 'P %d %s %d %s %d %d' % (os.getpid(), start, os.getuid(), digest,
                                          executable_stat.st_dev, executable_stat.st_ino),
                 'D %d %d' % (root.st_dev, root.st_ino)]
        inotify = []
        for name in sorted(os.listdir('/proc/self/fd'), key=int):
            try:
                target = os.readlink('/proc/self/fd/' + name)
            except FileNotFoundError:
                continue  # listdir's own already-closed ordinary directory FD
            lines.append('L ' + name + ' ' + target)
            if target in ('anon_inode:inotify', 'anon_inode:[inotify]'):
                inotify.append((name, Path('/proc/self/fdinfo/' + name).read_text()))
        for name, info in inotify:
            lines.extend(['F ' + name, info.rstrip('\n'), 'E'])
        return '\n'.join([*lines, 'DONE', ''])

    def javascript_kernel_check(self, samples):
        source = '''
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
const {parseGuestObservation,acquireWatchObservation,checkWatchStarted,checkWatchReclaimed}
  =await import(pathToFileURL(process.argv[1]).href);
const samples=JSON.parse(readFileSync(0,'utf8'));
let reads=0;
const after=await acquireWatchObservation(async()=> ++reads===1
  ? {exitCode:75,stdout:'',stderr:'WATCH_READ_INCOMPLETE:snapshot_changed\\n'}
  : {exitCode:0,stdout:samples[2],stderr:''});
const values=[...samples.slice(0,2).map(parseGuestObservation),after];
let code='reclaimed';
try { checkWatchStarted(values[0],values[1]); checkWatchReclaimed(...values); }
catch(error) { code=error.message; }
console.log(JSON.stringify({values,code}));
'''
        result = subprocess.run([shutil.which('node'), '--input-type=module', '-e', source,
                                 str(ROOT / 'watch.mjs')], input=json.dumps(samples),
                                capture_output=True, text=True, timeout=4)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, '')
        return json.loads(result.stdout)
    @unittest.skipUnless(shutil.which('node'), 'Node is required for acquisition parity')
    def test_javascript_bounded_acquisition_keeps_actual_watch_and_all_failure_history(self):
        before = self.kernel_protocol()
        fd = self.new_watch()
        self.watchers['acquisition-parity'] = fd
        active = self.kernel_protocol()
        source = '''
import {readFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
const {acquireWatchObservation,parseGuestObservation,checkWatchStarted,checkWatchReclaimed}
  = await import(pathToFileURL(process.argv[1]).href);
const [before,active]=JSON.parse(readFileSync(0,'utf8'));
let calls=0;
const changed={exitCode:75,stdout:'',stderr:'WATCH_READ_INCOMPLETE:fd_disappeared\\n'};
const value=await acquireWatchObservation(async()=>{
  if (++calls===1) throw Object.assign(new Error('command exited'),changed);
  return {exitCode:0,stderr:'',stdout:active};
});
checkWatchStarted(parseGuestObservation(before),value);
let retained=false;
try {checkWatchReclaimed(parseGuestObservation(before),value,value);}
catch {retained=true;}
let persistentCalls=0,persistent;
try {await acquireWatchObservation(async()=>{persistentCalls++;return changed;});}
catch(error) {persistent={code:error.message,sampling:error.watchSampling,stack:error.stack};}
const hard=[];
for (const result of [{...changed,stdout:'partial'}, {...changed,exitCode:1},
                     {...changed,stderr:'WATCH_READ_INCOMPLETE:unknown\\n'}]) {
  let count=0;
  try {await acquireWatchObservation(async()=>{count++;throw Object.assign(new Error('hard'),result);});}
  catch(error) {hard.push({count,code:error.message});}
}
console.log(JSON.stringify({calls,value,retained,persistentCalls,persistent,hard}));
'''
        result = subprocess.run([shutil.which('node'), '--input-type=module', '-e', source,
                                 str(ROOT / 'watch.mjs')], input=json.dumps([before, active]),
                                capture_output=True, text=True, timeout=4)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report['calls'], 2)
        self.assertTrue(report['retained'])
        self.assertEqual(report['value']['sampling'], {
            'attempts': 2, 'incomplete': [{'attempt': 1, 'reason': 'fd_disappeared'}]})
        self.assertEqual(report['persistentCalls'], 3)
        expected = {'attempts': 3, 'incomplete': [
            {'attempt': i, 'reason': 'fd_disappeared'} for i in (1, 2, 3)]}
        self.assertEqual(report['persistent']['sampling'], expected)
        self.assertEqual(report['persistent']['code'], 'watch_acquisition_unavailable')
        self.assertIn('sampling', report['persistent']['stack'])
        self.assertEqual(report['hard'], [{'count': 1, 'code': 'hard'}] * 3)
        self.assertIn(os.readlink('/proc/self/fd/' + str(fd)),
                      ('anon_inode:inotify', 'anon_inode:[inotify]'))


    @unittest.skipUnless(shutil.which('node'), 'Node is required for the actual kernel parser regression')
    def test_javascript_observer_accepts_actual_instance_close_and_device_encoding(self):
        before = self.kernel_protocol()
        fd = self.new_watch()
        self.watchers['host-parser'] = fd
        active = self.kernel_protocol()
        os.close(self.watchers.pop('host-parser'))
        after = self.kernel_protocol()
        result = self.javascript_kernel_check([before, active, after])
        self.assertEqual(result['code'], 'reclaimed')
        directory = result['values'][1]['directory']
        root = self.directory.stat()
        self.assertEqual((directory['deviceMajor'], directory['deviceMinor'], directory['inode']),
                         (os.major(root.st_dev), os.minor(root.st_dev), root.st_ino))
        target_marks = [mark for instance in result['values'][1]['inotify'] for mark in instance['marks']
                        if mark['inode'] == root.st_ino]
        self.assertEqual(len(target_marks), 1)
        self.assertEqual((target_marks[0]['deviceMajor'], target_marks[0]['deviceMinor']),
                         (os.major(root.st_dev), os.minor(root.st_dev)))

    @unittest.skipUnless(shutil.which('node'), 'Node is required for the actual kernel closure regression')
    def test_javascript_observer_rejects_markless_but_still_open_actual_instance(self):
        before = self.kernel_protocol()
        fd = self.new_watch()
        self.watchers['host-parser'] = fd
        active = self.kernel_protocol()
        info = Path('/proc/self/fdinfo/' + str(fd)).read_text()
        wd = int(info.split('inotify wd:', 1)[1].split(' ', 1)[0], 16)
        self.libc.inotify_rm_watch.argtypes = [ctypes.c_int, ctypes.c_int]
        self.libc.inotify_rm_watch.restype = ctypes.c_int
        self.assertEqual(self.libc.inotify_rm_watch(fd, wd), 0)
        markless = self.kernel_protocol()
        result = self.javascript_kernel_check([before, active, markless])
        self.assertEqual(result['code'], 'watch_kernel_resources_not_reclaimed')
        remaining = [instance for instance in result['values'][2]['inotify'] if instance['fd'] == fd]
        self.assertEqual(remaining, [{'fd': fd, 'marks': []}])

    @unittest.skipUnless(shutil.which('node'), 'Node is required for the actual kernel attribution regression')
    def test_javascript_observer_rejects_preexisting_watch_on_same_actual_directory(self):
        first = self.new_watch()
        self.watchers['first-root'] = first
        before = self.kernel_protocol()
        second = self.new_watch()
        self.watchers['second-root'] = second
        active = self.kernel_protocol()
        os.close(self.watchers.pop('second-root'))
        after = self.kernel_protocol()
        self.assertEqual(self.javascript_kernel_check([before, active, after])['code'],
                         'watch_directory_already_watched')

    @unittest.skipUnless(shutil.which('node'), 'Node is required for the actual kernel attribution regression')
    def test_javascript_observer_accepts_distinct_child_target_while_parent_watch_remains(self):
        parent = self.new_watch()
        self.watchers['retained-parent'] = parent
        child = self.directory / 'sdk-sync'
        child.mkdir()
        before = self.kernel_protocol(child)
        nested = self.new_watch(child)
        self.watchers['child-target'] = nested
        active = self.kernel_protocol(child)
        os.close(self.watchers.pop('child-target'))
        after = self.kernel_protocol(child)
        self.assertEqual(self.javascript_kernel_check([before, active, after])['code'], 'reclaimed')
        self.assertIn('inotify wd:', Path('/proc/self/fdinfo/' + str(parent)).read_text())

    @unittest.skipUnless(shutil.which('node'), 'Node is required for the bounded wire rejection regression')
    def test_javascript_observer_refuses_zero_interest_mask_in_otherwise_actual_inventory(self):
        before = self.kernel_protocol()
        fd = self.new_watch()
        self.watchers['zero-mask-input'] = fd
        lines = self.kernel_protocol().splitlines()
        begin = lines.index('F ' + str(fd)) + 1
        end = lines.index('E', begin)
        for index in range(begin, end):
            if lines[index].startswith('inotify '):
                lines[index] = ' '.join('mask:0' if field.startswith('mask:') else field
                                        for field in lines[index].split())
        zero_mask = '\n'.join([*lines, ''])
        os.close(self.watchers.pop('zero-mask-input'))
        after = self.kernel_protocol()
        self.assertEqual(self.javascript_kernel_check([before, zero_mask, after])['code'],
                         'watch_attributable_mark_required')

    def test_raw_remove_acknowledgement_unknown_custody_and_primary_failure_survive_cleanup(self):
        source = '''
import json,sys
sys.path.insert(0,sys.argv[1])
from official import Official
from run import Failure
from watch import retain_raw,cleanup_custody
owner=Official({'sandboxUrl':sys.argv[2]})
try:
    status,body=owner.raw_filesystem('owned','original-token','CreateWatcher',{'path':sys.argv[3]})
    watcher=json.loads(body)['watcherId']
    record=retain_raw(owner,'owned','original-token',watcher,sys.argv[3])
    cause=RuntimeError('private-original-cause')
    try:
        raise Failure('original_case_failure') from cause
    except Failure as primary:
        cleanup_custody(owner,primary=primary)
        # Re-entering cleanup must not repeat an UNKNOWN Remove.
        cleanup_custody(owner,primary=primary)
        answer={'primaryCode':primary.code,'causeRetained':primary.__cause__ is cause,
                'knownIDRetained':record in owner.watch_custody and record['watcherID']==watcher,
                'state':record['remove'],'privateEvidence':bool(primary.__notes__)}
finally:
    owner.close()
print(json.dumps(answer))
'''
        for effect, state in (('none', 'acknowledged'), ('bad_remove_ack', 'dispatched_unknown'),
                              ('lost_remove', 'dispatched_unknown'), ('remove_refused', 'dispatched_unknown')):
            with self.subTest(effect=effect):
                self.effect = effect
                self.calls.clear()
                self.assertEqual(self.child(source), {'primaryCode': 'original_case_failure',
                    'causeRetained': True, 'knownIDRetained': True, 'state': state, 'privateEvidence': True})
                self.assertEqual(self.calls, ['CreateWatcher', 'RemoveWatcher'])
                if effect == 'remove_refused':
                    self.assertEqual(len(self.watchers), 1)
                else:
                    self.assertEqual(self.watchers, {})

    def test_polling_stop_lost_http_reply_is_not_reissued_by_final_cleanup(self):
        self.effect = 'lost_remove'
        source = '''
import json,sys
sys.path.insert(0,sys.argv[1])
from official import Official
from run import require
from watch import retain_polling,stop_polling,cleanup_custody
owner=Official({'sandboxUrl':sys.argv[2]})
try:
    status,body=owner.raw_filesystem('owned','original-token','CreateWatcher',{'path':sys.argv[3]})
    watcher=json.loads(body)['watcherId']
    class HTTPPolling:
        # Test transport adapter, not an installed-SDK qualification. Like the
        # pinned public polling method, EVERY stop invocation sends Remove.
        def stop(self,request_timeout):
            status,_=owner.raw_filesystem('owned','original-token','RemoveWatcher',{'watcherId':watcher})
            require(status==200,'polling_remove_not_acknowledged')
    handle=HTTPPolling()
    record=retain_polling(owner,'owned',sys.argv[3],handle)
    try:
        stop_polling(record)
        answer={'code':'unexpected_reply'}
    except Exception as primary:
        cleanup_custody(owner,primary=primary)
        cleanup_custody(owner,primary=primary)
        answer={'stopState':record['stop'],'knownHandleRetained':record in owner.watch_custody,
                'privateEvidence':bool(primary.__notes__)}
finally:
    owner.close()
print(json.dumps(answer))
'''
        self.assertEqual(self.child(source), {'stopState': 'dispatched_unknown',
            'knownHandleRetained': True, 'privateEvidence': True})
        self.assertEqual(self.calls, ['CreateWatcher', 'RemoveWatcher'])
        self.assertEqual(self.watchers, {})

    def test_wrong_get_queued_event_name_disclosure_fails_without_draining_original_batch(self):
        self.effect = 'event_name_leak'
        source = '''
import json,subprocess,sys,urllib.request
sys.path.insert(0,sys.argv[1])
from official import Official
from run import Failure
from watch import reject_polling,present
owner=Official({'sandboxUrl':sys.argv[2]})
def observe():
    with urllib.request.urlopen(sys.argv[2]+'/observe',timeout=2) as response:
        return json.load(response)
try:
    status,body=owner.raw_filesystem('owned','original-token','CreateWatcher',{'path':sys.argv[3]})
    watcher=json.loads(body)['watcherId']
    subprocess.run(['/bin/bash','-eu','-c','printf original > \"$1/queued-0\"','watch',sys.argv[3]],check=True,timeout=2)
    try:
        reject_polling(owner,'owned','original-token','wrong-token',sys.argv[3],watcher,
                       observe,(('create','queued-0'),))
        answer={'code':'privacy_false_pass'}
    except Failure as error:
        # A separate authorized drain is a control for preserved ownership,
        # not replay/recovery of a lost Get response.
        status,body=owner.raw_filesystem('owned','original-token','GetWatcherEvents',{'watcherId':watcher})
        events=json.loads(body).get('events',[])
        answer={'code':error.code,'originalBatchPreserved':
                status==200 and present(events,(('create','queued-0'),),raw=True)}
finally:
    owner.close()
print(json.dumps(answer))
'''
        self.assertEqual(self.child(source), {'code': 'raw_filesystem_denial_payload_invalid',
                                              'originalBatchPreserved': True})
        self.assertEqual(self.calls, ['CreateWatcher', 'CreateWatcher', 'GetWatcherEvents', 'GetWatcherEvents'])
        self.assertEqual(len(self.watchers), 1)

    def test_lost_create_reply_does_not_blindly_create_again_or_hide_owned_kernel_resource(self):
        self.effect = 'lost_create'
        source = '''
import json,sys
sys.path.insert(0,sys.argv[1])
from official import Official
owner=Official({'sandboxUrl':sys.argv[2]})
try:
    try:
        owner.raw_filesystem('owned','original-token','CreateWatcher',{'path':sys.argv[3]})
        answer={'code':'unexpected_reply'}
    except Exception:
        answer={'code':'unknown_create_no_public_id'}
finally:
    owner.close()
print(json.dumps(answer))
'''
        self.assertEqual(self.child(source), {'code': 'unknown_create_no_public_id'})
        self.assertEqual(self.calls, ['CreateWatcher'])
        self.assertEqual(len(self.watchers), 1)
        fd = next(iter(self.watchers.values()))
        self.assertIn('inotify wd:', Path('/proc/self/fdinfo/' + str(fd)).read_text())

    def test_lost_get_reply_destructively_drains_and_is_not_replayed(self):
        self.effect = 'lost_get'
        source = '''
import json,subprocess,sys
sys.path.insert(0,sys.argv[1])
from official import Official
owner=Official({'sandboxUrl':sys.argv[2]})
try:
    status,body=owner.raw_filesystem('owned','original-token','CreateWatcher',{'path':sys.argv[3]})
    watcher=json.loads(body)['watcherId']
    subprocess.run(['/bin/bash','-eu','-c','printf original > \"$1/queued\"','watch',sys.argv[3]],check=True,timeout=2)
    lost=False
    try:
        owner.raw_filesystem('owned','original-token','GetWatcherEvents',{'watcherId':watcher})
    except Exception:
        lost=True
    # This is a NEW destructive drain solely to demonstrate absence of replay,
    # not a production retry or a claim to recover the unavailable batch.
    status,body=owner.raw_filesystem('owned','original-token','GetWatcherEvents',{'watcherId':watcher})
    answer={'lostReply':lost,'newDrainEmpty':status==200 and json.loads(body).get('events',[])==[]}
    owner.raw_filesystem('owned','original-token','RemoveWatcher',{'watcherId':watcher})
finally:
    owner.close()
print(json.dumps(answer))
'''
        self.assertEqual(self.child(source), {'lostReply': True, 'newDrainEmpty': True})
        self.assertEqual(self.calls, ['CreateWatcher', 'GetWatcherEvents', 'GetWatcherEvents', 'RemoveWatcher'])
        self.assertEqual(self.watchers, {})

    def test_stream_reads_framed_start_and_closes_without_waiting_for_whole_body(self):
        source = '''
import json,sys
sys.path.insert(0,sys.argv[1])
from official import Official
from watch import open_stream
owner=Official({'sandboxUrl':sys.argv[2]})
try:
    status,response=open_stream(owner,'owned','original-token',sys.argv[3])
    response.close()
    print(json.dumps({'status':status}))
finally:
    owner.close()
'''
        self.assertEqual(self.child(source), {'status': 200})
        self.assertTrue(self.stream_request_valid)
        self.assertTrue(self.stream_closed.wait(2))

    def test_stream_refuses_event_metadata_in_place_of_start_or_in_denial(self):
        source = '''
import json,sys
sys.path.insert(0,sys.argv[1])
from official import Official
from run import Failure
from watch import open_stream
owner=Official({'sandboxUrl':sys.argv[2]})
try:
    try:
        status,response=open_stream(owner,'owned','wrong-token',sys.argv[3])
        if response: response.close()
        answer={'status':status}
    except Failure as error:
        answer={'code':error.code}
    print(json.dumps(answer))
finally:
    owner.close()
'''
        for status, body, expected in (
                (200, {'filesystem': {'type': 'EVENT_TYPE_CREATE', 'name': 'private'}},
                 {'code': 'raw_watch_stream_start_required'}),
                (401, {'code': 'unauthenticated', 'message': 'denied', 'watcherId': 'private'},
                 {'code': 'raw_filesystem_denial_payload_invalid'}),
                (410, {'code': 410, 'message': 'expired', 'events': []},
                 {'code': 'raw_filesystem_denial_payload_invalid'}),
                (401, {'code': 'unauthenticated', 'message': 'denied'}, {'status': 401})):
            with self.subTest(status=status, body=body):
                self.stream_status, self.stream_body = status, body
                self.assertEqual(self.child(source), expected)


if __name__ == '__main__':
    unittest.main()

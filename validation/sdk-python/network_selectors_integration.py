import asyncio
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import network_selectors as lane
from test_network_selectors import DOMAIN_POLICY, POLICY


class OfficialSelectorWireTests(unittest.TestCase):
    def test_sync_and_async_official_create_wire_without_network(self):
        with patch.dict(os.environ, {'E2B_CONNECTION_RETRIES': '0'}), \
                patch.object(socket.socket, 'connect', side_effect=AssertionError('network forbidden')), \
                patch.object(socket, 'create_connection', side_effect=AssertionError('network forbidden')):
            rows = lane.offline()
        self.assertEqual(len(rows), 10)
        for kind in ('sync', 'async'):
            selected = {row['case']: row['network'] for row in rows if row['lane'] == kind}
            self.assertEqual(selected, {
                'false': {'allowPublicTraffic': False, 'allowOut': ['198.18.47.2']},
                'true': {'allowPublicTraffic': True, 'allowOut': ['198.18.47.2']},
                'overlap': {'allowPublicTraffic': False, 'allowOut': ['198.18.47.2'],
                            'denyOut': ['198.18.47.0/24']},
                'domain': {'allowPublicTraffic': False,
                           'allowOut': ['api.example.com', '*.cdn.example.com'],
                           'denyOut': ['blocked.cdn.example.com']},
                'invalid_domain': {'allowPublicTraffic': False, 'allowOut': ['*.com']},
            })


@contextmanager
def public_fixture(policy=POLICY, domain_policy=DOMAIN_POLICY, tls_context=None):
    """Local HTTP protocol peer, not an SDK/checker substitute or request echo."""
    state = {'live': {'foreign-owned': {'metadata': {}}}, 'created': [], 'deleted': [],
             'creates': [], 'denials': [], 'errors': [], 'lookups': []}
    tokens = {'foreign-owned': 'foreign-selector-token'}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, status, body=None):
            data = b'' if body is None else json.dumps(body).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            state['creates'].append(body)
            if self.path != '/v2/sandboxes' or self.headers.get('X-API-Key') != 'fixture-key':
                state['errors'].append('invalid create route/auth')
                return self.reply(403)
            network = body.get('network', {})
            allow_out = network.get('allowOut')
            deny_out = network.get('denyOut', [])
            if network.get('allowPublicTraffic') is True or allow_out == ['*.com']:
                return self.reply(400, {'code': 400, 'message': 'invalid creation request'})
            if network.get('allowPublicTraffic') is not False:
                state['errors'].append('invalid allowPublicTraffic')
                return self.reply(400, {'code': 400, 'message': 'invalid creation request'})
            if allow_out == ['198.18.47.2'] and deny_out in ([], ['198.18.47.0/24']):
                selected_policy = policy
            elif allow_out == ['api.example.com', '*.cdn.example.com'] and deny_out == ['blocked.cdn.example.com']:
                selected_policy = domain_policy
            else:
                state['errors'].append('invalid supported selectors')
                return self.reply(400, {'code': 400, 'message': 'invalid creation request'})
            sid = 'owned-selector-' + str(len(state['created']) + 1)
            state['created'].append(sid)
            state['live'][sid] = {'sandboxID': sid, 'metadata': body['metadata'], 'egress': selected_policy}
            tokens[sid] = 'owned-token-' + sid
            self.reply(201, {'templateID': 'fixture-template', 'sandboxID': sid, 'clientID': 'fixture-client',
                             'envdVersion': '0.10.0+rotation.transaction41.health1.startup1',
                             'envdAccessToken': tokens[sid]})

        def do_GET(self):
            if self.path.startswith('/files?'):
                sid = self.headers.get('E2b-Sandbox-Id')
                token = self.headers.get('X-Access-Token')
                if sid in state['live'] and token is not None and token == tokens.get(sid):
                    return self.reply(200, {'content': 'authenticated fixture file'})
                state['denials'].append((sid, token))
                # The fixed foreign token belongs to foreign-owned, never this SID.
                if sid not in state['created'] or token not in (None, 'foreign-selector-token'):
                    state['errors'].append('invalid negative authorization probe')
                return self.reply(401, {'code': 401, 'message': 'unauthorized'})
            sid = self.path.removeprefix('/sandboxes/')
            state['lookups'].append(sid)
            if self.headers.get('X-API-Key') != 'fixture-key':
                state['errors'].append('invalid management auth')
                return self.reply(403)
            value = state['live'].get(sid)
            self.reply(200, value) if value is not None else self.reply(404, {'code': 404, 'message': 'not found'})

        def do_DELETE(self):
            sid = self.path.removeprefix('/sandboxes/')
            if self.headers.get('X-API-Key') != 'fixture-key' or sid not in state['created']:
                state['errors'].append('unowned cleanup')
                return self.reply(403)
            state['deleted'].append(sid)
            state['live'].pop(sid, None)
            self.reply(204)

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    if tls_context is not None:
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield ('https' if tls_context is not None else 'http') + '://127.0.0.1:' + str(server.server_port), state
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


class RealConsumerProtocolTests(unittest.TestCase):
    def test_real_loop_uses_public_egress_numeric_and_domain_and_preserves_foreign_custody(self):
        with tempfile.TemporaryDirectory() as directory, public_fixture() as (origin, state), \
                patch.dict(os.environ, {'E2B_CONNECTION_RETRIES': '0'}):
            os.chmod(directory, 0o700)
            receipt = Path(directory) / 'receipt.json'
            fixture = {
                'apiUrl': origin, 'sandboxUrl': origin, 'apiKey': 'fixture-key',
                'templateID': 'fixture-template', 'timeoutSeconds': 30,
                'domainSelector': {
                    'allowOut': ['api.example.com', '*.cdn.example.com'],
                    'denyOut': ['blocked.cdn.example.com'],
                },
            }
            result = asyncio.run(lane.real(fixture, receipt))
            saved = json.loads(receipt.read_text())
            self.assertTrue(result['ok'])
            self.assertEqual(len(state['creates']), 10)
            self.assertEqual(len(state['created']), 6)
            self.assertEqual(state['deleted'], state['created'])
            self.assertEqual(set(state['live']), {'foreign-owned'})
            self.assertEqual(state['errors'], [])
            self.assertEqual(len(state['lookups']), 12)
            self.assertEqual(len(state['denials']), 12)
            self.assertEqual({token for _, token in state['denials']}, {None, 'foreign-selector-token'})
            for row in saved['cases']:
                if row['case'] in ('true', 'invalid_domain'):
                    self.assertEqual(row['status'], 'rejected_400')
                    self.assertEqual(row['cleanup'], 'no_execution')
                    self.assertNotIn('sandboxID', row)
                else:
                    self.assertEqual(row['status'], 'passed')
                    self.assertEqual(row['cleanup'], 'public_absent')
                    self.assertEqual(row['egress'], DOMAIN_POLICY if row['case'] == 'domain' else POLICY)
                    self.assertNotIn('effectiveEgress', row)
            # Receipt reuse refuses before any further SDK create or cleanup.
            with self.assertRaises(FileExistsError):
                asyncio.run(lane.real(fixture, receipt))
            self.assertEqual(len(state['creates']), 10)
            self.assertEqual(state['deleted'], state['created'])


def tls_material(directory):
    """Create an owned CA and IP-SAN leaf; OpenSSL is integration-only."""
    directory = Path(directory)

    def openssl(*args):
        subprocess.run(['openssl', *args], cwd=directory, check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)

    for name in ('ca', 'wrong-ca'):
        openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                '-keyout', name + '.key', '-out', name + '.pem',
                '-subj', '/CN=Selector Test ' + name,
                '-addext', 'basicConstraints=critical,CA:TRUE',
                '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
    openssl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'leaf.key',
            '-out', 'leaf.csr', '-subj', '/CN=127.0.0.1')
    extensions = directory / 'leaf.ext'
    extensions.write_text('subjectAltName=IP:127.0.0.1\n'
                          'basicConstraints=critical,CA:FALSE\n'
                          'extendedKeyUsage=serverAuth\n'
                          'keyUsage=digitalSignature,keyEncipherment\n')
    openssl('x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
            '-CAcreateserial', '-days', '1', '-extfile', 'leaf.ext', '-out', 'leaf.pem')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(directory / 'leaf.pem', directory / 'leaf.key')
    return context


class RealConsumerTLSProtocolTests(unittest.TestCase):
    def test_fresh_process_uses_approved_ca_and_wrong_ca_refuses(self):
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            root = Path(directory)
            context = tls_material(root)
            with public_fixture(tls_context=context) as (origin, state):
                profile = root / 'profile.json'
                profile.write_text(json.dumps({'apiUrl': origin, 'sandboxUrl': origin,
                                               'apiKey': 'fixture-key', 'templateID': 'fixture-template',
                                               'timeoutSeconds': 30}))
                profile.chmod(0o600)
                code = ('import asyncio,json,sys; import network_selectors as lane; '
                        'from run import private_json; '
                        'print(json.dumps(asyncio.run(lane.real(private_json(sys.argv[1]),sys.argv[2]))))')

                def child(ca, receipt):
                    environment = dict(os.environ, SSL_CERT_FILE=str(root / ca), SSL_CERT_DIR='',
                                       E2B_CONNECTION_RETRIES='0', NO_PROXY='127.0.0.1', no_proxy='127.0.0.1')
                    for key in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'):
                        environment.pop(key, None)
                    return subprocess.run([sys.executable, '-B', '-c', code, str(profile), str(receipt)],
                                          cwd=Path(__file__).parent, env=environment, text=True,
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)

                receipt = root / 'approved-receipt.json'
                approved = child('ca.pem', receipt)
                if approved.returncode != 0:
                    self.assertIn('CERTIFICATE_VERIFY_FAILED', approved.stderr)
                    self.assertEqual(len(state['created']), 1)
                self.assertEqual(approved.returncode, 0, approved.stderr)
                self.assertTrue(json.loads(approved.stdout)['ok'])
                self.assertEqual(len(state['creates']), 8)
                self.assertEqual(len(state['created']), 4)
                self.assertEqual(state['deleted'], state['created'])
                self.assertEqual(set(state['live']), {'foreign-owned'})
                self.assertEqual(state['errors'], [])
                self.assertEqual(len(state['denials']), 8)
                self.assertEqual({token for _, token in state['denials']}, {None, 'foreign-selector-token'})
                rows = json.loads(receipt.read_text())['cases']
                self.assertEqual([row['status'] for row in rows],
                                 ['passed', 'rejected_400', 'passed', 'rejected_400'] * 2)
                for row in rows:
                    if row['case'] not in ('true', 'invalid_domain'):
                        self.assertEqual(row['egress'], POLICY)
                        self.assertEqual(row['cleanup'], 'public_absent')

                wrong_receipt = root / 'wrong-receipt.json'
                wrong = child('wrong-ca.pem', wrong_receipt)
                self.assertNotEqual(wrong.returncode, 0)
                self.assertRegex(wrong.stderr.lower(), r'certificate|unknownissuer|unknown issuer')
                self.assertEqual(len(state['creates']), 8)
                self.assertEqual(state['deleted'], state['created'])
                self.assertEqual(set(state['live']), {'foreign-owned'})
                wrong_rows = json.loads(wrong_receipt.read_text())['cases']
                self.assertEqual(len(wrong_rows), 1)
                self.assertEqual(wrong_rows[0]['status'], 'UNKNOWN')
                self.assertNotIn('sandboxID', wrong_rows[0])


if __name__ == '__main__':
    unittest.main()

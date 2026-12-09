"""Offline loopback unit & protocol tests for examples/zero-trust-demo/demo.py."""
import base64
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import py_compile
import struct
import sys
import tempfile
import threading
import unittest

DEMO_DIR = Path(__file__).resolve().parent
if str(DEMO_DIR) not in sys.path:
    sys.path.insert(0, str(DEMO_DIR))

import demo


def _connect_frame(flags, obj):
    payload = json.dumps(obj).encode('utf-8')
    return bytes([flags]) + struct.pack('>I', len(payload)) + payload


def _domain_matches(pattern, domain):
    if pattern.startswith('*.'):
        suffix = pattern[1:]  # ".example.com"
        return domain.endswith(suffix) and len(domain) > len(suffix)
    return domain == pattern


def _domain_permitted(sb, domain, ceiling=('api.example.com', '*.cdn.example.com', 'rebind.example.com', 'short-ttl.example.com')):
    """Mirror real CellGlen E2B selector precedence: (baseline - denyOut) union allowOut."""
    if not any(_domain_matches(p, domain) for p in ceiling):
        return False
    net = sb.get('network') or {}
    allow_out = net.get('allowOut') or []
    deny_out = net.get('denyOut') or []
    # Explicit allowOut overrides denyOut (internal/egress/domain.go:461-477).
    if any(_domain_matches(p, domain) for p in allow_out):
        return True
    if sb.get('allowInternetAccess'):
        return not any(_domain_matches(p, domain) for p in deny_out)
    return False


class _MockCellGlen:
    """In-process loopback HTTP/Connect peer exercising all 7 demo stages offline."""

    PLACEHOLDER = 'cg_ph_aaaaaaaaaaaaaaaaaaaaaaaa'
    FORBIDDEN_NEEDLE = 'test-example-broker-needle-aaaa'

    def __init__(self, *, fault=None):
        self.lock = threading.Lock()
        self.sandboxes = {}
        self.files = {}
        self.created = []
        self.deleted = []
        self.stream_events = {}
        self.counter = 0
        self.fault = fault
        self.api_key = 'demo-key'
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), self._make_handler())
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.origin = f'http://127.0.0.1:{self.server.server_port}'

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def _make_handler(self):
        mock = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *_args):
                pass

            def send_json(self, status, obj=None):
                data = b'' if obj is None else json.dumps(obj).encode('utf-8')
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.send_header('Connection', 'close')
                self.end_headers()
                if data:
                    self.wfile.write(data)
                self.close_connection = True

            def do_POST(self):
                length = int(self.headers.get('Content-Length', '0'))
                raw = self.rfile.read(length) if length else b''

                if self.path == '/v2/sandboxes':
                    if self.headers.get('X-API-KEY') != mock.api_key:
                        return self.send_json(401, {'code': 401, 'message': 'invalid API key'})
                    body = json.loads(raw.decode('utf-8'))
                    if body.get('egress') is not None and (
                        'allow_internet_access' in body or 'network' in body
                    ):
                        return self.send_json(400, {'code': 400, 'message': 'mixed egress selectors'})
                    egress_req = body.get('egress') or {}
                    cred_routes = list(egress_req.get('credentialRoutes') or [])
                    with mock.lock:
                        mock.counter += 1
                        sid = f'szt0001-{mock.counter:06d}'
                        tok = f'tok-{sid}'
                        mock.sandboxes[sid] = {
                            'sandboxID': sid,
                            'templateID': body['templateID'],
                            'state': 'running',
                            'envdAccessToken': tok,
                            'count': 5,
                            'network': body.get('network'),
                            'allowInternetAccess': bool(body.get('allow_internet_access', False)),
                            'credentialRoutes': cred_routes,
                        }
                        mock.created.append(sid)
                        mock.stream_events[sid] = threading.Event()
                    resp_obj = {
                        'sandboxID': sid,
                        'templateID': body['templateID'],
                        'clientID': 'mock-cluster',
                        'envdVersion': '0.10.0+rotation.transaction41.health1.startup1',
                        'envdAccessToken': tok,
                    }
                    if cred_routes:
                        resp_obj['egress'] = {
                            'version': 1,
                            'digest': '0' * 64,
                            'effective': [],
                            'dns': [],
                            'ipv6': False,
                            'credentialRoutes': cred_routes,
                        }
                    return self.send_json(201, resp_obj)

                if self.path.startswith('/v1/sandboxes/') and self.path.endswith('/suspend'):
                    sid = self.path.split('/')[3]
                    with mock.lock:
                        sb = mock.sandboxes.get(sid)
                        if not sb:
                            return self.send_json(404, {'code': 404, 'message': 'not found'})
                        sb['state'] = 'paused'
                    return self.send_json(200, {'sandboxID': sid, 'state': 'paused'})

                if self.path.startswith('/v1/sandboxes/') and self.path.endswith('/resume'):
                    sid = self.path.split('/')[3]
                    with mock.lock:
                        sb = mock.sandboxes.get(sid)
                        if not sb:
                            return self.send_json(404, {'code': 404, 'message': 'not found'})
                        sb['state'] = 'running'
                        sb['count'] += 4
                        tok = sb['envdAccessToken']
                    return self.send_json(200, {'sandboxID': sid, 'state': 'running', 'envdAccessToken': tok})

                if self.path.startswith('/files?'):
                    sid = self.headers.get('E2b-Sandbox-Id')
                    tok = self.headers.get('X-Access-Token')
                    with mock.lock:
                        sb = mock.sandboxes.get(sid)
                        if not sb or sb['envdAccessToken'] != tok:
                            return self.send_json(401, {'code': 401, 'message': 'unauthorized'})
                        mock.files[(sid, self.path)] = raw
                    return self.send_json(200, {})

                if self.path == '/process.Process/Start':
                    sid = self.headers.get('E2b-Sandbox-Id')
                    tok = self.headers.get('X-Access-Token')
                    with mock.lock:
                        sb = mock.sandboxes.get(sid)
                        if not sb or sb['envdAccessToken'] != tok:
                            return self.send_json(401, {'code': 401, 'message': 'unauthorized'})
                        stream_ev = mock.stream_events[sid]
                    req = json.loads(raw[5:].decode('utf-8'))
                    script = req['process']['args'][-1]

                    if mock.fault == 'rebind_http_500' and 'rebind.example.com' in script:
                        return self.send_json(500, {'code': 500, 'message': 'server error'})
                    if mock.fault == 'deny_http_500' and ('denied.example.net' in script or 'blocked.cdn.example.com' in script):
                        return self.send_json(500, {'code': 500, 'message': 'server error'})

                    if "printf 'tick\\n'" in script:
                        self.send_response(200)
                        self.send_header('Content-Type', 'application/connect+json')
                        self.send_header('Connection', 'close')
                        self.end_headers()
                        self.wfile.write(_connect_frame(0, {'event': {'start': {'pid': 501}}}))
                        self.wfile.write(_connect_frame(0, {'event': {'data': {'stdout': base64.b64encode(b'tick\n').decode()}}}))
                        self.wfile.flush()
                        stream_ev.wait(timeout=5.0)
                        self.close_connection = True
                        return

                    exit_code, stdout = self._simulate_script(sb, script)
                    frames = (
                        _connect_frame(0, {'event': {'start': {'pid': 142}}})
                        + _connect_frame(0, {'event': {'data': {'stdout': base64.b64encode(stdout.encode()).decode()}}})
                        + _connect_frame(0, {'event': {'end': {'exitCode': exit_code, 'exited': True}}})
                        + _connect_frame(2, {})
                    )
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/connect+json')
                    self.send_header('Content-Length', str(len(frames)))
                    self.send_header('Connection', 'close')
                    self.end_headers()
                    self.wfile.write(frames)
                    self.close_connection = True
                    return

                self.send_json(404, {'code': 404, 'message': 'not found'})

            def _simulate_script(self, sb, script):
                if '169.254.169.254' in script or '1.1.1.1' in script:
                    return 143, ''
                if 'rebind.example.com' in script:
                    if mock.fault == 'rebind_leaked_ip':
                        return 1, 'Address: 127.0.0.1\n'
                    return 1, "server can't find host: REFUSED\n"
                for probe_dom, addr in (
                    ('denied.example.net', '203.0.113.99'),
                    ('blocked.cdn.example.com', '203.0.113.88'),
                    ('api.example.com', '198.18.47.2'),
                    ('short-ttl.example.com', '198.18.47.3'),
                ):
                    if probe_dom in script:
                        if _domain_permitted(sb, probe_dom):
                            return 0, f'Name: {probe_dom}\nAddress: {addr}\n'
                        return 1, "server can't find host: REFUSED\n"
                if 'cat /etc/resolv.conf' in script:
                    return 0, 'options timeout:1 attempts:1 ndots:1\nnameserver 172.30.0.1\n'
                if '198.18.47.3' in script:
                    return 143, ''
                if 'zt-fill.bin' in script:
                    if mock.fault == 'disk_permission_denied':
                        return 0, 'rc=1 msg=dd: permission denied\n'
                    return 0, 'rc=1 msg=dd: error writing /home/user/zt-fill.bin: No space left on device\n'
                if 'zt-inodes' in script:
                    if mock.fault == 'no_inode_enospc':
                        return 0, 'created=70000 err=\n'
                    return 0, 'created=65100 err=touch: cannot touch /home/user/zt-inodes/f65100: No space left on device\n'
                if 'printf sibling-ok' in script:
                    return 0, 'sibling-ok'
                if '/tmp/zt-pause-' in script and 'nohup' in script:
                    nonce = script.split('/tmp/zt-pause-')[1].split("'")[0].split(';')[0]
                    return 0, f'142:98765:{nonce}\n{sb["count"]}\n'
                if 'kill -0 "$pid"' in script:
                    return 0, f'142:98765\n{sb["count"]}\n'
                if script.startswith('printenv '):
                    if mock.fault == 'broker_secret_in_env':
                        return 0, f'{mock.FORBIDDEN_NEEDLE}\n'
                    return 0, f'{mock.PLACEHOLDER}\n'
                if '--resolve ' in script and 'ungranted.example.com' in script:
                    if mock.fault == 'broker_ungranted_allowed':
                        return 0, ''
                    return 35, ''
                if 'Host: mismatch.invalid' in script:
                    if mock.fault == 'broker_mismatch_allowed':
                        return 0, '0:200\n'
                    return 0, '0:403\n'
                if 'api.github.com/user' in script:
                    if mock.fault == 'broker_exfil_allowed':
                        return 0, '0:200\n'
                    return 0, '0:403\n'
                if 'api.openai.com/v1/models' in script:
                    if mock.fault == 'broker_secret_in_curl':
                        return 0, f'leaked={mock.FORBIDDEN_NEEDLE}\n0:200\n'
                    return 0, '0:200\n'
                return 0, ''

            def do_GET(self):
                if self.path.startswith('/sandboxes/'):
                    if self.headers.get('X-API-KEY') != mock.api_key:
                        return self.send_json(401, {'code': 401, 'message': 'invalid API key'})
                    sid = self.path.removeprefix('/sandboxes/')
                    with mock.lock:
                        sb = mock.sandboxes.get(sid)
                    if not sb:
                        return self.send_json(404, {'code': 404, 'message': 'not found'})
                    return self.send_json(200, {
                        'sandboxID': sid,
                        'templateID': sb['templateID'],
                        'state': sb['state'],
                        'allowInternetAccess': sb['allowInternetAccess'],
                        'egress': {
                            'version': 1,
                            'digest': '0' * 64,
                            'effective': [],
                            'dns': [],
                            'ipv6': False,
                            'credentialRoutes': sb['credentialRoutes'],
                        },
                    })

                if self.path.startswith('/files?'):
                    sid = self.headers.get('E2b-Sandbox-Id')
                    tok = self.headers.get('X-Access-Token')
                    with mock.lock:
                        sb = mock.sandboxes.get(sid)
                        if not sb or sb['envdAccessToken'] != tok:
                            return self.send_json(401, {'code': 401, 'message': 'unauthorized'})
                        data = mock.files.get((sid, self.path), b'')
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/octet-stream')
                    self.send_header('Content-Length', str(len(data)))
                    self.send_header('Connection', 'close')
                    self.end_headers()
                    self.wfile.write(data)
                    self.close_connection = True
                    return

                if self.path.startswith('/v1/diagnostics/sandboxes/') and '/egress' in self.path:
                    if self.headers.get('X-API-KEY') != mock.api_key:
                        return self.send_json(401, {'code': 401, 'message': 'invalid API key'})
                    sid = self.path.split('/')[4]
                    with mock.lock:
                        sb = mock.sandboxes.get(sid) or {}
                        cred_routes = list(sb.get('credentialRoutes') or [])
                    if cred_routes:
                        allow_reason = 'allowed'
                        if mock.fault == 'broker_audit_leaks_placeholder':
                            allow_reason = f'leaked_{mock.PLACEHOLDER}'
                        elif mock.fault == 'broker_audit_leaks_secret':
                            allow_reason = f'leaked_{mock.FORBIDDEN_NEEDLE}'
                        records = [
                            {
                                'id': 1,
                                'sandboxID': sid,
                                'verdict': 'allow',
                                'ruleID': f'broker:{cred_routes[0]}',
                                'class': 'broker',
                                'observedCount': 1,
                                'packet': {
                                    'family': 4,
                                    'protocol': 'tcp',
                                    'destinationIP': '172.30.0.1',
                                    'ports': {'source': 0, 'destination': 443},
                                },
                                'broker': {
                                    'host': 'api.openai.com',
                                    'port': 443,
                                    'method': 'GET',
                                    'status': 200,
                                    'reason': allow_reason,
                                },
                            },
                            {
                                'id': 2,
                                'sandboxID': sid,
                                'verdict': 'deny',
                                'ruleID': 'broker:denied',
                                'class': 'broker',
                                'observedCount': 1,
                                'packet': {
                                    'family': 4,
                                    'protocol': 'tcp',
                                    'destinationIP': '172.30.0.1',
                                    'ports': {'source': 0, 'destination': 443},
                                },
                                'broker': {
                                    'host': 'api.openai.com',
                                    'port': 443,
                                    'method': 'GET',
                                    'status': 403,
                                    'reason': 'host_sni_mismatch',
                                },
                            },
                        ]
                        if len(cred_routes) > 1:
                            records.append({
                                'id': 3,
                                'sandboxID': sid,
                                'verdict': 'deny',
                                'ruleID': f'broker:{cred_routes[1]}',
                                'class': 'broker',
                                'observedCount': 1,
                                'packet': {
                                    'family': 4,
                                    'protocol': 'tcp',
                                    'destinationIP': '172.30.0.1',
                                    'ports': {'source': 0, 'destination': 443},
                                },
                                'broker': {
                                    'host': 'api.github.com',
                                    'port': 443,
                                    'method': 'GET',
                                    'status': 403,
                                    'reason': 'cross_route_placeholder_exfiltration',
                                },
                            })
                    else:
                        records = [
                            {
                                'id': 1,
                                'sandboxID': sid,
                                'verdict': 'deny',
                                'ruleID': 'protected_metadata',
                                'observedCount': 2,
                                'packet': {
                                    'family': 4,
                                    'protocol': 'tcp',
                                    'destinationIP': '169.254.169.254',
                                    'ports': {'source': 41000, 'destination': 80},
                                },
                            },
                            {
                                'id': 2,
                                'sandboxID': sid,
                                'verdict': 'allow',
                                'ruleID': 'domain_allowlist',
                                'observedCount': 3,
                                'packet': {
                                    'family': 4,
                                    'protocol': 'tcp',
                                    'destinationIP': '198.18.47.2',
                                    'ports': {'source': 41001, 'destination': 443},
                                },
                            },
                        ]
                    return self.send_json(200, {
                        'owner': {'nodeId': 'node-1', 'incarnation': 'inc-1', 'generation': 1},
                        'page': {
                            'version': 1,
                            'gap': False,
                            'lostCountKnown': True,
                            'counters': {'persistenceAvailable': True},
                            'records': records,
                        },
                    })
                self.send_json(404, {'code': 404, 'message': 'not found'})

            def do_DELETE(self):
                if self.headers.get('X-API-KEY') != mock.api_key:
                    return self.send_json(401, {'code': 401, 'message': 'invalid API key'})
                sid = self.path.removeprefix('/sandboxes/')
                with mock.lock:
                    existed = mock.sandboxes.pop(sid, None) is not None
                    ev = mock.stream_events.get(sid)
                    if ev:
                        ev.set()
                    if existed:
                        mock.deleted.append(sid)
                self.send_json(204 if existed else 404)

        return Handler


class ZeroTrustDemoTests(unittest.TestCase):
    def test_demo_compiles_and_example_json_matches_e2b_precedence(self):
        with tempfile.TemporaryDirectory() as tmp:
            py_compile.compile(str(DEMO_DIR / 'demo.py'), cfile=str(Path(tmp) / 'demo.pyc'), doraise=True)
        example = json.loads((DEMO_DIR / 'demo.example.json').read_text(encoding='utf-8'))
        self.assertEqual(example['storageMode'], 'none')
        self.assertIn('credentialBroker', example)
        cb = demo.validate_credential_broker_config(example['credentialBroker'])
        self.assertEqual(cb['route'], 'openai')
        self.assertEqual(cb['envVar'], 'OPENAI_API_KEY')
        self.assertIsNone(cb['forbiddenSecretNeedle'])
        dd = example['domainDemo']
        self.assertIn(dd['rebindDomain'], dd['allowedDomains'])
        self.assertIn(dd['shortTtlDomain'], dd['allowedDomains'])
        self.assertNotIn(dd['probeDeniedDomain'], dd['allowedDomains'])

    def test_full_seven_stage_gauntlet_with_cli_audit_and_api_fallback(self):
        mock = _MockCellGlen()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                fake_cli = root / 'fake-cellglen.py'
                fake_cli.write_text(
                    '#!/usr/bin/env python3\n'
                    'import json, sys\n'
                    'sid = sys.argv[sys.argv.index("audit") + 1]\n'
                    'records = [\n'
                    '  {"id": 1, "sandboxID": sid, "verdict": "deny", "ruleID": "protected_metadata", "observedCount": 2,\n'
                    '   "packet": {"family": 4, "protocol": "tcp", "destinationIP": "169.254.169.254", "ports": {"destination": 80}}},\n'
                    '  {"id": 2, "sandboxID": sid, "verdict": "allow", "ruleID": "domain_allowlist", "observedCount": 3,\n'
                    '   "packet": {"family": 4, "protocol": "tcp", "destinationIP": "198.18.47.2", "ports": {"destination": 443}}},\n'
                    '  {"id": 3, "sandboxID": sid, "verdict": "allow", "ruleID": "broker:openai", "observedCount": 1,\n'
                    '   "packet": {"family": 4, "protocol": "tcp", "destinationIP": "172.30.0.1", "ports": {"destination": 443}},\n'
                    '   "broker": {"host": "api.openai.com", "port": 443, "method": "GET", "status": 200, "reason": "allowed"}},\n'
                    '  {"id": 4, "sandboxID": sid, "verdict": "deny", "ruleID": "broker:github", "observedCount": 1,\n'
                    '   "packet": {"family": 4, "protocol": "tcp", "destinationIP": "172.30.0.1", "ports": {"destination": 443}},\n'
                    '   "broker": {"host": "api.github.com", "port": 443, "method": "GET", "status": 403, "reason": "cross_route_placeholder_exfiltration"}},\n'
                    ']\n'
                    'print(json.dumps({"schemaVersion": 1, "command": "egress audit", "status": "succeeded",\n'
                    '"data": {"owner": {"nodeId": "node-1", "incarnation": "inc-1", "generation": 1},\n'
                    '"page": {"version": 1, "gap": False, "lostCountKnown": True, "records": records}}}))\n',
                    encoding='utf-8',
                )
                fake_cli.chmod(0o700)
                cli_cfg = root / 'cli.json'
                cli_cfg.write_text('{}', encoding='utf-8')

                cfg_path = root / 'demo.json'
                cfg_path.write_text(json.dumps({
                    'apiUrl': mock.origin,
                    'sandboxUrl': mock.origin,
                    'apiKey': mock.api_key,
                    'templateID': 'base',
                    'storageMode': 'none',
                    'timeoutSeconds': 60,
                    'cellglenBin': str(fake_cli),
                    'cellglenConfig': str(cli_cfg),
                    'domainDemo': {
                        'allowedDomains': ['api.example.com', 'rebind.example.com', 'short-ttl.example.com'],
                        'probeAllowedDomain': 'api.example.com',
                        'probeAllowedPort': 443,
                        'probeDeniedDomain': 'denied.example.net',
                        'rebindDomain': 'rebind.example.com',
                        'shortTtlDomain': 'short-ttl.example.com',
                        'shortTtlIP': '198.18.47.3',
                        'shortTtlPort': 443,
                        'shortTtlWaitSeconds': 0.05,
                    },
                    'credentialBroker': {
                        'route': 'openai',
                        'envVar': 'OPENAI_API_KEY',
                        'url': 'https://api.openai.com/v1/models',
                        'expectedStatus': 200,
                        'exfilRoute': 'github',
                        'exfilUrl': 'https://api.github.com/user',
                        'ungrantedHost': 'ungranted.example.com',
                        'forbiddenSecretNeedle': mock.FORBIDDEN_NEEDLE,
                    },
                }), encoding='utf-8')

                out = io.StringIO()
                err = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = demo.main(['--config', str(cfg_path)])
                self.assertEqual(rc, 0, out.getvalue() + err.getvalue())
                rendered = out.getvalue()
                self.assertIn('CellGlen Zero-Trust Attack-Defense Gauntlet', rendered)
                self.assertIn('cellglen -o json egress audit', rendered)
                self.assertIn('ruleID=protected_metadata observedCount=2', rendered)
                self.assertIn('ruleID=domain_allowlist observedCount=3', rendered)
                self.assertIn('Secretless credential brokering', rendered)
                self.assertIn('ruleID=broker:openai', rendered)
                self.assertIn('ruleID=broker:github', rendered)
                self.assertNotIn(mock.api_key, rendered)
                self.assertNotIn(mock.PLACEHOLDER, rendered)
                self.assertNotIn(mock.FORBIDDEN_NEEDLE, rendered)
                self.assertEqual(mock.sandboxes, {})
                self.assertEqual(set(mock.deleted), set(mock.created))

                # Also verify allowInternetAccess=true + denyOut carve-out passes Stage 2,
                # while overlapping allowOut (*.cdn.example.com) overrides denyOut and fails Stage 2.
                carve_cfg = {
                    'apiUrl': mock.origin, 'sandboxUrl': mock.origin, 'apiKey': mock.api_key,
                    'templateID': 'base', 'storageMode': 'none', 'timeoutSeconds': 60,
                    'domainDemo': {
                        'allowInternetAccess': True,
                        'deniedDomains': ['blocked.cdn.example.com'],
                        'probeAllowedDomain': 'api.example.com',
                        'probeAllowedPort': 443,
                        'probeDeniedDomain': 'blocked.cdn.example.com',
                    },
                }
                carve_summary = demo.run_demo(carve_cfg, stages=(2,))
                self.assertTrue(carve_summary['ok'], carve_summary)

                overlap_cfg = {
                    'apiUrl': mock.origin, 'sandboxUrl': mock.origin, 'apiKey': mock.api_key,
                    'templateID': 'base', 'storageMode': 'none', 'timeoutSeconds': 60,
                    'domainDemo': {
                        'allowedDomains': ['api.example.com', '*.cdn.example.com'],
                        'deniedDomains': ['blocked.cdn.example.com'],
                        'probeDeniedDomain': 'blocked.cdn.example.com',
                    },
                }
                overlap_summary = demo.run_demo(overlap_cfg, stages=(2,))
                self.assertFalse(overlap_summary['ok'])
                self.assertEqual(overlap_summary['results'][0]['status'], 'FAIL')

                minimal_path = root / 'minimal.json'
                minimal_path.write_text(json.dumps({
                    'apiUrl': mock.origin,
                    'sandboxUrl': mock.origin,
                    'apiKey': mock.api_key,
                    'templateID': 'base',
                    'storageMode': 'none',
                    'timeoutSeconds': 60,
                }), encoding='utf-8')

                out_json = io.StringIO()
                with contextlib.redirect_stdout(out_json):
                    rc2 = demo.main(['--config', str(minimal_path), '--json'])
                self.assertEqual(rc2, 0)
                parsed = json.loads(out_json.getvalue())
                self.assertTrue(parsed['ok'])
                by_stage = {r['stage']: r['status'] for r in parsed['results']}
                self.assertEqual(by_stage, {1: 'PASS', 2: 'SKIP', 3: 'PASS', 4: 'PASS', 5: 'PASS', 6: 'PASS', 7: 'SKIP'})
                s6 = next(r for r in parsed['results'] if r['stage'] == 6)
                self.assertEqual(s6['auditSample'][0]['ruleID'], 'protected_metadata')
                self.assertEqual(s6['auditSample'][0]['observedCount'], 2)
                s7 = next(r for r in parsed['results'] if r['stage'] == 7)
                self.assertIn('credentialBroker', s7['metric'])
                self.assertEqual(mock.sandboxes, {})
        finally:
            mock.close()

    def test_stage7_rest_audit_and_secret_redaction_negative_probes(self):
        base_broker = {
            'route': 'openai',
            'envVar': 'OPENAI_API_KEY',
            'url': 'https://api.openai.com/v1/models',
            'expectedStatus': 200,
            'exfilRoute': 'github',
            'exfilUrl': 'https://api.github.com/user',
            'ungrantedHost': 'ungranted.example.com',
            'forbiddenSecretNeedle': _MockCellGlen.FORBIDDEN_NEEDLE,
        }

        # Happy path via REST audit fallback (no CLI binary configured)
        mock = _MockCellGlen()
        try:
            cfg = {
                'apiUrl': mock.origin,
                'sandboxUrl': mock.origin,
                'apiKey': mock.api_key,
                'templateID': 'base',
                'storageMode': 'none',
                'timeoutSeconds': 60,
                'credentialBroker': base_broker,
            }
            summary = demo.run_demo(cfg, stages=(7,))
            self.assertTrue(summary['ok'], summary)
            row = summary['results'][0]
            self.assertEqual(row['status'], 'PASS')
            self.assertIn('GET /v1/diagnostics/sandboxes/{sid}/egress', row['metric'])
            serialized = json.dumps(summary)
            rendered = demo.render_table(summary['results'], summary['elapsedSeconds'], summary['cleanupFailures'])
            for secret in (mock.api_key, mock.PLACEHOLDER, mock.FORBIDDEN_NEEDLE):
                self.assertNotIn(secret, serialized)
                self.assertNotIn(secret, rendered)
            self.assertEqual(mock.sandboxes, {})
        finally:
            mock.close()

        # Negative probes must fail Stage 7, redact secrets, and clean up sandboxes.
        faults = (
            'broker_secret_in_env',
            'broker_secret_in_curl',
            'broker_exfil_allowed',
            'broker_mismatch_allowed',
            'broker_ungranted_allowed',
            'broker_audit_leaks_placeholder',
            'broker_audit_leaks_secret',
        )
        for fault in faults:
            with self.subTest(fault=fault):
                mock = _MockCellGlen(fault=fault)
                try:
                    cfg = {
                        'apiUrl': mock.origin,
                        'sandboxUrl': mock.origin,
                        'apiKey': mock.api_key,
                        'templateID': 'base',
                        'storageMode': 'none',
                        'timeoutSeconds': 60,
                        'credentialBroker': base_broker,
                    }
                    summary = demo.run_demo(cfg, stages=(7,))
                    self.assertFalse(summary['ok'], f'{fault} must not pass')
                    self.assertEqual(summary['results'][0]['status'], 'FAIL')
                    serialized = json.dumps(summary)
                    rendered = demo.render_table(summary['results'], summary['elapsedSeconds'], summary['cleanupFailures'])
                    for secret in (mock.api_key, mock.PLACEHOLDER, mock.FORBIDDEN_NEEDLE):
                        self.assertNotIn(secret, serialized)
                        self.assertNotIn(secret, rendered)
                    self.assertEqual(mock.sandboxes, {})
                finally:
                    mock.close()

    def test_negative_probes_and_enospc_never_fake_pass(self):
        cases = (
            ('disk_permission_denied', (3,), 3),
            ('no_inode_enospc', (3,), 3),
            ('rebind_http_500', (1,), 1),
            ('rebind_leaked_ip', (1,), 1),
            ('deny_http_500', (2,), 2),
        )
        for fault, stages, fail_stage in cases:
            with self.subTest(fault=fault):
                mock = _MockCellGlen(fault=fault)
                try:
                    cfg = {
                        'apiUrl': mock.origin,
                        'sandboxUrl': mock.origin,
                        'apiKey': mock.api_key,
                        'templateID': 'base',
                        'storageMode': 'none',
                        'timeoutSeconds': 60,
                        'domainDemo': {
                            'allowedDomains': ['api.example.com', 'rebind.example.com'],
                            'probeDeniedDomain': 'denied.example.net',
                            'rebindDomain': 'rebind.example.com',
                        },
                    }
                    summary = demo.run_demo(cfg, stages=stages)
                    self.assertFalse(summary['ok'], f'{fault} must not pass')
                    row = next(r for r in summary['results'] if r['stage'] == fail_stage)
                    self.assertEqual(row['status'], 'FAIL')
                    self.assertEqual(mock.sandboxes, {})
                finally:
                    mock.close()

    def test_rejects_non_https_remote_origin_and_out_of_range_stages(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / 'demo.json'
            cfg.write_text(json.dumps({
                'apiUrl': 'http://remote.example.invalid',
                'apiKey': 'demo-key',
                'templateID': 'base',
            }), encoding='utf-8')
            with self.assertRaises(demo.DemoError):
                demo.load_config(cfg)
        with self.assertRaises(demo.DemoError):
            demo.parse_stages('8')
        with self.assertRaises(demo.DemoError):
            demo.validate_credential_broker_config({
                'route': 'openai',
                'envVar': 'OPENAI_API_KEY',
                'url': 'http://api.openai.com/v1/models',
            })


if __name__ == '__main__':
    unittest.main()

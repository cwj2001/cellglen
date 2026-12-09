"""Stdlib-only offline tests for Firecracker watchObserver pins and official.py helpers."""
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import threading
import types
import unittest
from unittest.mock import patch

import official as official_mod
import run as runner


class WatchObserverFirecrackerPinTests(unittest.TestCase):
    def test_accepts_any_canonical_firecracker_envd_sha256(self):
        fc_digest = '1' * 64
        runner.watch_observer_fixture({'watchObserver': {'envdSHA256': fc_digest}}, required=True)
        runner.watch_observer_fixture(
            {'watchObserver': {'envdSHA256': fc_digest, 'envdPath': '/usr/local/bin/envd'}},
            required=True,
        )

    def test_rejects_malformed_envd_sha256_or_unexpected_path(self):
        for bad in (
            {},
            {'watchObserver': {}},
            {'watchObserver': {'envdSHA256': 'A' * 64}},
            {'watchObserver': {'envdSHA256': 'short'}},
            {'watchObserver': {'envdSHA256': '1' * 64, 'envdPath': '/tmp/envd'}},
            {'watchObserver': {'envdSHA256': '1' * 64, 'extra': True}},
        ):
            with self.subTest(bad=bad), self.assertRaises(runner.Failure):
                runner.watch_observer_fixture(bad, required=True)


class OfficialHarnessHelperTests(unittest.TestCase):
    def test_view_and_file_stat_assertions(self):
        when = datetime(2026, 12, 6, 0, 0, 0, tzinfo=timezone.utc)
        info = types.SimpleNamespace(
            sandbox_id='sabcdefg-123456',
            metadata={'k': 'v'},
            end_at=when,
            template_id='python-312',
            envd_version='0.10.0+rotation.transaction41.health1.startup1',
        )
        self.assertEqual(
            official_mod.Official.view(info),
            {
                'sandboxID': 'sabcdefg-123456',
                'metadata': {'k': 'v'},
                'endAt': '2026-12-06T00:00:00+00:00',
                'templateID': 'python-312',
                'envdVersion': '0.10.0+rotation.transaction41.health1.startup1',
            },
        )
        entry_type = types.SimpleNamespace(value='file')
        stat_info = types.SimpleNamespace(
            name='demo.txt', path='/tmp/demo.txt', type=entry_type,
            size=12, mode=0o640, permissions='-rw-r-----',
            owner='user', group='user', modified_time=when,
        )
        expected = {
            'name': 'demo.txt', 'path': '/tmp/demo.txt', 'type': 'file',
            'size': 12, 'mode': 0o640, 'permissions': '-rw-r-----',
            'owner': 'user', 'group': 'user', 'modifiedSeconds': when.timestamp(),
        }
        official_mod.Official.assert_file_stat(stat_info, expected)
        official_mod.Official.assert_lifecycle_entry(stat_info, {**expected, 'modifiedSeconds': int(when.timestamp())})
        with self.assertRaises(runner.Failure):
            official_mod.Official.assert_file_stat(stat_info, {**expected, 'size': 99})

    def test_http_no_redirect_and_token_descriptor_and_raw_filesystem_denial(self):
        seen_paths = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def send_payload(self, status, data, content_type='application/json', extra_headers=None):
                self.send_response(status)
                self.send_header('Content-Type', content_type)
                self.send_header('Content-Length', str(len(data)))
                for k, v in (extra_headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                seen_paths.append(self.path)
                if self.path == '/redirect':
                    return self.send_payload(302, b'', extra_headers={'Location': '/other'})
                if self.path.startswith('/files?'):
                    if self.headers.get('X-Access-Token') == 'valid-tok':
                        return self.send_payload(200, b'ok', content_type='application/octet-stream')
                    return self.send_payload(401, b'invalid sandbox credentials\n', content_type='text/plain')
                self.send_payload(404, b'{"code":404,"message":"not found"}')

            def do_POST(self):
                seen_paths.append(self.path)
                length = int(self.headers.get('Content-Length', '0'))
                if length:
                    self.rfile.read(length)
                if self.path == '/v2/sandboxes/sid-1/connect':
                    return self.send_payload(200, json.dumps({
                        'sandboxID': 'sid-1',
                        'templateID': 'base',
                        'envdVersion': '0.10.0+rotation.transaction41.health1.startup1',
                        'envdAccessToken': 'valid-tok',
                    }).encode())
                if self.path == '/process.Process/Start':
                    if self.headers.get('X-Access-Token') == 'valid-tok':
                        return self.send_payload(200, b'{}')
                    return self.send_payload(410, b'sandbox expired\n', content_type='text/plain')
                if self.path == '/filesystem.Filesystem/Stat':
                    if self.headers.get('X-Access-Token') == 'valid-tok':
                        return self.send_payload(200, b'{"entry":{"path":"/tmp/x"}}')
                    return self.send_payload(401, b'invalid sandbox credentials\n', content_type='text/plain')
                self.send_payload(404, b'{"code":404,"message":"not found"}')

        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        origin = f'http://127.0.0.1:{server.server_port}'
        consumer = official_mod.Official({
            'apiUrl': origin,
            'sandboxUrl': origin,
            'apiKey': 'test-key',
        })
        try:
            # NoRedirect preserves 302 rather than following redirects.
            status, _ = consumer.http(origin, '/redirect', {})
            self.assertEqual(status, 302)
            self.assertEqual(seen_paths, ['/redirect'])

            # token() checks original metadata before and after connect.
            original = {
                'sandboxID': 'sid-1',
                'metadata': {'run': '1'},
                'endAt': '2026-12-06T01:00:00+00:00',
                'templateID': 'base',
                'envdVersion': '0.10.0+rotation.transaction41.health1.startup1',
            }
            with patch.object(consumer, 'info', return_value=original):
                self.assertEqual(consumer.token(original), 'valid-tok')

            # reject_raw accepts exact expected statuses on file and process routes.
            self.assertEqual(consumer.reject_raw('sid-1', 'valid-tok', (200,)), (200, 200))
            self.assertEqual(consumer.reject_raw('sid-1', 'wrong-tok', (401, 410)), (401, 410))

            # raw_filesystem enforces exact schema and validates denial payloads.
            status, _ = consumer.raw_filesystem('sid-1', 'wrong-tok', 'Stat', {'path': '/tmp/secret-dir/file'},
                                                protected_paths=('/tmp/secret-dir/file',))
            self.assertEqual(status, 401)
            with self.assertRaises(runner.Failure):
                consumer.raw_filesystem('sid-1', 'valid-tok', 'Stat', {'path': 'relative/path'})
            with self.assertRaises(runner.Failure):
                official_mod.Official.filesystem_denial(
                    401,
                    json.dumps({'code': 401, 'message': 'leaked secret-dir'}).encode(),
                    ('/tmp/secret-dir/file',),
                )
        finally:
            consumer.close()
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == '__main__':
    unittest.main()

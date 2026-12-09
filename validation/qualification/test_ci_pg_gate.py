"""Offline evidence/privacy boundaries, not substitutes for hosted PG execution."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

import ci_pg_gate as ci


class CIPGPrivacyTests(unittest.TestCase):
    def setUp(self):
        scope = tempfile.TemporaryDirectory()
        self.addCleanup(scope.cleanup)
        self.root = Path(scope.name)
        self.root.chmod(0o700)
        self.source = 'a' * 40

    def test_unsafe_caller_dsn_is_not_dispatched_disclosed_or_removed(self):
        dsn = self.root / 'caller.dsn'
        secret = 'postgres://fixture:DO_NOT_DISCLOSE@localhost/example'
        dsn.write_text(secret)
        dsn.chmod(0o644)
        evidence = self.root / 'evidence'
        printed = io.StringIO()
        with patch.dict(os.environ, {'CELLGLEN_TEST_POSTGRES_DSN_FILE': str(dsn)}), contextlib.redirect_stdout(printed):
            status = ci.main(['--evidence-dir', str(evidence), '--source-commit', self.source])
        self.assertEqual(status, 1)
        summary = json.loads(printed.getvalue())
        self.assertEqual(summary['invocation'], 'not_dispatched')
        self.assertEqual(summary['effects'], 'not_assessed')
        self.assertFalse(summary['ok'])
        self.assertEqual(dsn.read_text(), secret)
        self.assertNotIn(secret, printed.getvalue())
        self.assertNotIn(str(dsn), printed.getvalue())
        self.assertFalse((evidence / 'private/dispatch.json').exists())
        self.assertTrue((evidence / 'private/failure.private').is_file())
        for directory in (evidence, evidence / 'private', evidence / 'private/run', evidence / 'public'):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
        for path in (evidence / 'private/failure.private', evidence / 'public/summary.json'):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertNotIn(secret, (evidence / 'public/summary.json').read_text())

    def test_restrictive_caller_umask_keeps_owned_failure_evidence_private_and_writable(self):
        for mask in (0o277, 0o400, 0o777):
            with self.subTest(mask=oct(mask)):
                dsn = self.root / ('caller-unsafe-' + oct(mask) + '.dsn')
                dsn.write_text('postgres://fixture:DO_NOT_DISCLOSE@localhost/example')
                dsn.chmod(0o644)
                evidence = self.root / ('masked-evidence-' + oct(mask))
                printed = io.StringIO()
                previous = os.umask(mask)
                try:
                    with patch.dict(os.environ, {'CELLGLEN_TEST_POSTGRES_DSN_FILE': str(dsn)}), contextlib.redirect_stdout(printed):
                        status = ci.execute(evidence, self.source)
                    observed_mask = os.umask(mask)
                finally:
                    os.umask(previous)
                self.assertEqual(status, 1)
                self.assertEqual(observed_mask, mask)
                self.assertEqual(json.loads(printed.getvalue())['invocation'], 'not_dispatched')
                self.assertEqual(stat.S_IMODE(dsn.stat().st_mode), 0o644)
                for directory in (evidence, evidence / 'private', evidence / 'private/run', evidence / 'public'):
                    self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
                for path in (evidence / 'private/failure.private', evidence / 'public/summary.json'):
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertFalse((evidence / 'private/dispatch.json').exists())

    def test_publication_sync_failure_cannot_leave_uploadable_overall_success(self):
        real_sync = os.fsync
        for boundary in ('file', 'directory'):
            with self.subTest(boundary=boundary):
                public = self.root / ('public-' + boundary)
                public.mkdir(mode=0o700)
                receipt = public / 'summary.json'
                confirmed = {'version': 1, 'ok': True, 'qualification': 'verified_pass'}
                observed = []

                def fail_at_boundary(descriptor):
                    kind = 'directory' if stat.S_ISDIR(os.fstat(descriptor).st_mode) else 'file'
                    observed.append(kind)
                    if kind == boundary:
                        raise OSError('controlled publication sync failure')
                    return real_sync(descriptor)

                with patch.object(ci.os, 'fsync', side_effect=fail_at_boundary):
                    with self.assertRaises(OSError):
                        ci.write_json(receipt, confirmed)
                self.assertIn(boundary, observed)
                self.assertFalse(receipt.exists())
                self.assertEqual(confirmed['qualification'], 'verified_pass')

    def test_existing_evidence_is_never_adopted_or_replayed(self):
        evidence = self.root / 'old-epoch'
        evidence.mkdir(mode=0o700)
        sentinel = evidence / 'accepted.private'
        sentinel.write_text('unknown epoch remains owned')
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            status = ci.execute(evidence, self.source)
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(printed.getvalue())['invocation'], 'not_dispatched')
        self.assertEqual(sentinel.read_text(), 'unknown epoch remains owned')
        self.assertEqual(set(evidence.iterdir()), {sentinel})

    def test_event_projection_discards_output_extra_fields_and_private_subtest_names(self):
        private, public = self.root / 'private', self.root / 'public'
        (private / 'run').mkdir(parents=True)
        public.mkdir()
        name = next(iter(ci.gate.PG_TESTS))
        package = ci.gate.PG_TESTS[name]
        secret = 'postgres://fixture:DO_NOT_DISCLOSE@localhost/example'
        events = [
            {'Action': 'output', 'Package': package, 'Output': secret},
            {'Action': 'pass', 'Package': package, 'Test': name, 'Output': secret, 'Private': secret},
            {'Action': 'pass', 'Package': package, 'Test': 'TestPrivate/' + secret},
            {'Action': 'pass', 'Package': secret},
            {'Action': 'pass', 'Package': package},
        ]
        (private / 'run/stdout.private').write_text(''.join(json.dumps(event) + '\n' for event in events))
        ci.export_events(private, public)
        text = (public / 'go-events.jsonl').read_text()
        self.assertNotIn(secret, text)
        self.assertEqual([json.loads(line) for line in text.splitlines()], [
            {'Action': 'pass', 'Package': package, 'Test': name},
            {'Action': 'pass', 'Package': package},
        ])

    def test_event_projection_retains_only_current_required_package_test_pairs(self):
        private, public = self.root / 'private', self.root / 'public'
        (private / 'run').mkdir(parents=True)
        public.mkdir()
        events, expected = [], []
        for name, package in ci.gate.PG_TESTS.items():
            passed = {'Action': 'pass', 'Package': package, 'Test': name}
            expected.append(passed)
            events.extend([passed, {'Action': 'pass', 'Test': name,
                                   'Package': next(p for p in ci.PACKAGES if p != package)}])
        (private / 'run/stdout.private').write_text(''.join(json.dumps(event) + '\n' for event in events))
        ci.export_events(private, public)
        projected = [json.loads(line) for line in (public / 'go-events.jsonl').read_text().splitlines()]
        self.assertEqual(projected, expected)

    def receipts(self, skipped=False, missing=False):
        private = self.root / 'receipts'
        private.mkdir(mode=0o700)
        (private / 'run').mkdir(mode=0o700)
        ci.write_json(private / 'plan.json', {'version': 1, 'gate': 'pg'})
        identity = hashlib.sha256((private / 'plan.json').read_bytes()).hexdigest()
        ci.write_json(private / 'plan.json.accepted.json', {
            'version': 1, 'planSHA256': identity, 'runDirectory': str(private / 'run'), 'sourceCommit': self.source})
        names = tuple(ci.gate.PG_TESTS)
        if missing:
            names = names[:-1]
        packages = {ci.gate.PG_TESTS[name] for name in names}
        events = [{'Action': 'start', 'Package': package} for package in sorted(packages)]
        for name in names:
            events.extend({'Action': action, 'Package': ci.gate.PG_TESTS[name], 'Test': name}
                          for action in ('run', 'pass'))
        if skipped:
            events.extend({'Action': action, 'Package': next(iter(packages)), 'Test': 'TestOther'}
                          for action in ('run', 'skip'))
        events.extend({'Action': 'pass', 'Package': package} for package in sorted(packages))
        ci.write_private(private / 'run/stdout.private', ''.join(json.dumps(event) + '\n' for event in events))
        result = {'version': 1, 'ok': True, 'gate': 'pg', 'sourceCommit': self.source,
                  'passedTests': len(names), 'skippedTests': 0, 'passedPackages': len(packages),
                  'nativeFaultProof': False, 'physicalCleanup': 'not_established_by_gate'}
        ci.write_json(private / 'cli.stdout.private', result)
        ci.write_json(private / 'run/outcome.json', {
            'version': 1, 'gate': 'pg', 'state': 'done', 'phase': 'complete',
            'planSHA256': identity, 'sourceCommit': self.source, 'result': result})
        return private

    def test_success_receipt_cannot_hide_a_skipped_case(self):
        private = self.receipts(skipped=True)
        with self.assertRaises(ci.gate.Failure):
            ci.accepted_result(private, self.source, 0)

    def test_success_receipt_cannot_hide_a_missing_required_case(self):
        private = self.receipts(missing=True)
        with self.assertRaises(ci.gate.Failure):
            ci.accepted_result(private, self.source, 0)

    def test_success_result_has_no_failure_hint(self):
        private = self.receipts()
        self.assertEqual(ci.accepted_result(private, self.source, 0),
                         {'passedTests': len(ci.gate.PG_TESTS), 'skippedTests': 0,
                          'passedPackages': len(set(ci.gate.PG_TESTS.values()))})
        self.assertIsNone(ci.cli_failure_check(private))

    def test_failure_observer_rejects_nonregular_and_shared_files(self):
        private = self.root / 'private'
        private.mkdir(mode=0o700)
        output = private / 'cli.stdout.private'
        ci.write_json(output, {'version': 1, 'ok': False,
                               'check': 'child_failed_private_evidence_retained'})
        os.link(output, private / 'shared')
        self.assertIsNone(ci.cli_failure_check(private))
        output.unlink()
        os.mkfifo(output, 0o600)
        self.assertIsNone(ci.cli_failure_check(private))
        output.unlink()
        output.mkdir(mode=0o700)
        self.assertIsNone(ci.cli_failure_check(private))


    def observation_stream(self, data):
        private = self.root / 'observation'
        if not private.exists():
            private.mkdir(mode=0o700)
            (private / 'run').mkdir(mode=0o700)
        output = private / 'run/stdout.private'
        ci.write_private(output, data)
        return private, output

    def test_failed_stream_fixed_projection_and_deduplication(self):
        name, package = next(iter(ci.gate.PG_TESTS.items()))
        secret = 'postgres://PRIVATE_SENTINEL/secret'
        events = [
            {'Action': 'output', 'Package': package, 'Output': secret},
            {'Action': 'fail', 'Package': package, 'Test': name, 'Output': secret},
            {'Action': 'fail', 'Package': package, 'Test': name},
            {'Action': 'pass', 'Package': package, 'Test': secret},
            {'Action': 'pass', 'Package': secret, 'Test': name},
            {'Action': 'pass', 'Package': next(p for p in ci.PACKAGES if p != package), 'Test': name},
            {'Action': 'fail', 'Package': package},
            {'Action': 'fail', 'Package': package},
        ]
        private, _ = self.observation_stream(''.join(json.dumps(e) + '\n' for e in events))
        result = ci.failure_observation(private)
        self.assertEqual(result['state'], 'observed')
        self.assertEqual(result['tests'][name], 'fail')
        self.assertEqual(result['packages'][package], 'fail')
        self.assertEqual(len(result['tests']), 4)
        self.assertEqual(len(result['packages']), 2)
        self.assertNotIn(secret, json.dumps(result))
        self.assertEqual(set(result['tests'].values()), {'fail', 'not_observed'})

    def test_invalid_and_bounded_streams_disclose_nothing(self):
        cases = [
            ('{"Action":"fail","Action":"pass"}\n', 'invalid_stream'),
            ('{secret}\n', 'invalid_stream'),
            ('{"Action":"fail","Package":"secret"}', 'invalid_stream'),
            ('x' * (ci.FAILURE_MAX_LINE + 1), 'limit_exceeded'),
            ('x' * (ci.FAILURE_MAX_BYTES + 1), 'limit_exceeded'),
            ('{"Action":"output","Package":"secret"}\n' * (ci.FAILURE_MAX_EVENTS + 1), 'limit_exceeded'),
        ]
        for data, state in cases:
            with self.subTest(state=state, size=len(data)):
                private, output = self.observation_stream(data)
                result = ci.failure_observation(private)
                self.assertEqual(result['state'], state)
                self.assertEqual(set(result['tests'].values()), {'not_observed'})
                self.assertNotIn('secret', json.dumps(result))
                output.unlink()

    def test_unsafe_streams_and_replacement_are_unavailable(self):
        private, output = self.observation_stream('')
        output.chmod(0o644)
        self.assertEqual(ci.failure_observation(private)['state'], 'unavailable')
        output.unlink()
        os.mkfifo(output, 0o600)
        self.assertEqual(ci.failure_observation(private)['state'], 'unavailable')
        output.unlink()
        target = private / 'target'
        ci.write_private(target, '')
        output.symlink_to(target)
        self.assertEqual(ci.failure_observation(private)['state'], 'unavailable')
        output.unlink()
        os.link(target, output)
        self.assertEqual(ci.failure_observation(private)['state'], 'unavailable')
        output.unlink()
        ci.write_private(output, '')
        real_identity = ci.gate.private_identity
        calls = 0

        def replace(descriptor, directory=False):
            nonlocal calls
            result = real_identity(descriptor, directory)
            if not directory:
                calls += 1
                if calls == 2:
                    output.unlink()
                    ci.write_private(output, '')
            return result

        with patch.object(ci.gate, 'private_identity', side_effect=replace):
            self.assertEqual(ci.failure_observation(private)['state'], 'unavailable')

    def test_unfinished_is_not_timeout_and_terminal_statuses_are_bounded(self):
        events = []
        for (name, package), action in zip(ci.gate.PG_TESTS.items(), ('pass', 'fail', 'skip', 'run')):
            events.append({'Action': action, 'Package': package, 'Test': name})
        private, _ = self.observation_stream(''.join(json.dumps(e) + '\n' for e in events))
        result = ci.failure_observation(private)
        self.assertEqual(set(result['tests'].values()), {'pass', 'fail', 'skip', 'unfinished'})
        self.assertNotIn('timeout', json.dumps(result))

    def test_observer_exception_preserves_single_failed_dispatch(self):
        payload = b'{"version":1,"ok":false,"check":"child_failed_private_evidence_retained"}\n'
        with patch.object(ci, 'failure_observation', side_effect=RuntimeError('PRIVATE_SENTINEL')):
            summary, text = self.failed_dispatch(payload)
        self.assertEqual(summary['failureObservation']['state'], 'unavailable')
        self.assertNotIn('PRIVATE_SENTINEL', text)

    def test_real_go_failed_child_stream_smoke_without_pg_or_network(self):
        # Real test2json events, not an echo/mock of the event protocol.
        module = self.root / 'module'
        module.mkdir(mode=0o700)
        (module / 'go.mod').write_text('module github.com/cwj2001/cellglen\n\ngo 1.23\n')
        package_dir = module / 'internal/server'
        package_dir.mkdir(parents=True)
        name = next(name for name, package in ci.gate.PG_TESTS.items()
                    if package == 'github.com/cwj2001/cellglen/internal/server')
        (package_dir / 'failure_test.go').write_text(
            'package server\nimport "testing"\nfunc ' + name +
            '(t *testing.T) { t.Fatal("PRIVATE_SENTINEL postgres://secret") }\n'
            'func TestArbitraryPrivateName(t *testing.T) { t.Skip("PRIVATE_SENTINEL") }\n')
        private, output = self.observation_stream('')
        environment = dict(os.environ, GOPROXY='off', GOSUMDB='off', GOTOOLCHAIN='local')
        for key in tuple(environment):
            if 'POSTGRES' in key or 'DSN' in key:
                environment.pop(key)
        with output.open('wb') as stream:
            child = ci.subprocess.run(['go', 'test', '-json', './internal/server'],
                                      cwd=module, env=environment, stdout=stream,
                                      stderr=ci.subprocess.PIPE, check=False)
        self.assertNotEqual(child.returncode, 0)
        self.assertIn(b'PRIVATE_SENTINEL', output.read_bytes())
        result = ci.failure_observation(private)
        self.assertEqual(result['state'], 'observed')
        self.assertEqual(result['tests'][name], 'fail')
        self.assertEqual(result['packages']['github.com/cwj2001/cellglen/internal/server'], 'fail')
        public = json.dumps(result)
        for secret in ('PRIVATE_SENTINEL', 'postgres://secret', 'TestArbitraryPrivateName'):
            self.assertNotIn(secret, public)
        self.assertEqual(set(result['tests']), set(ci.gate.PG_TESTS))
        self.assertEqual(set(result['packages']), ci.PACKAGES)
        summary, text = self.failed_dispatch(
            b'{"version":1,"ok":false,"check":"child_failed_private_evidence_retained"}\n',
            stream=output.read_text())
        self.assertEqual(summary['failureObservation'], result)
        self.assertNotIn('PRIVATE_SENTINEL', text)

    def failed_dispatch(self, payload, *, mode=0o600, link=False, accepted=True, stream=None):
        dsn = self.root / 'caller.dsn'
        ci.write_private(dsn, 'postgres://fixture:DO_NOT_DISCLOSE@localhost/example')
        evidence = self.root / 'evidence'

        def child(*args, **kwargs):
            kwargs['stdout'].write(payload)
            kwargs['stdout'].flush()
            output = evidence / 'private/cli.stdout.private'
            if stream is not None:
                ci.write_private(evidence / 'private/run/stdout.private', stream)
            output.chmod(mode)
            if link:
                output.rename(output.with_suffix('.target'))
                output.symlink_to(output.with_suffix('.target'))
            if accepted:
                ci.write_json(evidence / 'private/plan.json.accepted.json', {})
            return ci.subprocess.CompletedProcess(args[0], 1)

        printed = io.StringIO()
        with patch.dict(os.environ, {'CELLGLEN_TEST_POSTGRES_DSN_FILE': str(dsn)}), \
                patch.object(ci.gate, 'source_commit', return_value=self.source), \
                patch.object(ci.shutil, 'which', return_value='/usr/bin/go'), \
                patch.object(ci.subprocess, 'run', side_effect=child) as dispatch, \
                contextlib.redirect_stdout(printed):
            status = ci.execute(evidence, self.source)
        self.assertEqual(dispatch.call_count, 1)
        self.assertEqual(status, 1)
        summary = json.loads(printed.getvalue())
        self.assertEqual(summary, json.loads((evidence / 'public/summary.json').read_bytes()))
        self.assertEqual(summary['check'], 'candidate_cli_failed')
        self.assertEqual(summary['cliExitCode'], 1)
        self.assertEqual(summary['qualification'], 'accepted_failed_or_unknown' if accepted else 'unverified')
        self.assertEqual(summary['invocation'], 'attempted_no_replay')
        self.assertEqual(summary['effects'], 'not_assessed')
        self.assertFalse(summary['ok'])
        self.assertEqual(set((evidence / 'public').iterdir()), {evidence / 'public/summary.json'})
        return summary, printed.getvalue()

    def test_failed_dispatch_projects_only_fixed_cli_failure_code(self):
        payload = b'{"version":1,"ok":false,"check":"child_failed_private_evidence_retained"}\n'
        summary, _ = self.failed_dispatch(payload)
        self.assertEqual(summary['cliCheck'], 'child_failed_private_evidence_retained')

    def test_failed_dispatch_unsafe_observations_cannot_replace_original_failure(self):
        safe = b'{"version":1,"ok":false,"check":"child_failed_private_evidence_retained"}'
        cases = [
            (safe, 0o644, False), (safe, 0o600, True),
            (safe + b' ' * 4096, 0o600, False),
            (b'{"version":1,"ok":false,"check":"TOKEN1234567890"}', 0o600, False),
            (b'{"version":1,"ok":false,"check":"postgres://secret@host/db"}', 0o600, False),
            (safe.replace(b'"check":', b'"ok":false,"check":'), 0o600, False),
            (b'[["version",1],["ok",false],["check","child_failed_private_evidence_retained"]]', 0o600, False),
            (safe[:-1] + b',"path":"/private/secret"}', 0o600, False),
            (safe[:-1] + b',"check":"TOKEN1234567890"}', 0o600, False),
            (safe.replace(b'1', b'true'), 0o600, False),
            (safe.replace(b'false', b'0'), 0o600, False),
            (b'{"version":1,"ok":false}', 0o600, False),
            (b'[]', 0o600, False), (b'null', 0o600, False),
            (safe + b'\n{}', 0o600, False), (b'\xff', 0o600, False),
        ]
        for payload, mode, link in cases:
            with self.subTest(payload=payload[:80], mode=mode, link=link):
                with tempfile.TemporaryDirectory(dir=self.root) as scope:
                    previous = self.root
                    self.root = Path(scope)
                    try:
                        summary, public = self.failed_dispatch(payload, mode=mode, link=link, accepted=False)
                    finally:
                        self.root = previous
                self.assertNotIn('cliCheck', summary)
                for secret in ('TOKEN1234567890', 'postgres://secret@host/db', '/private/secret'):
                    self.assertNotIn(secret, public)

    def test_failed_cli_retains_accepted_epoch_without_claiming_success(self):
        private = self.receipts()
        original = (private / 'plan.json.accepted.json').read_bytes()
        with self.assertRaisesRegex(ci.Rejected, 'candidate_cli_failed'):
            ci.accepted_result(private, self.source, 1)
        self.assertEqual((private / 'plan.json.accepted.json').read_bytes(), original)
        self.assertFalse((private / 'run/prerequisite.json').exists())


if __name__ == '__main__':
    unittest.main()

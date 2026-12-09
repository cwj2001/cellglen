"""Offline gate assertions and isolated real-CLI Git/Go source regressions."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import run as gate


class QualificationGateTests(unittest.TestCase):
    def setUp(self):
        self.scope = tempfile.TemporaryDirectory()
        self.addCleanup(self.scope.cleanup)
        self.root = Path(self.scope.name)
        self.root.chmod(0o700)

    def put(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value))
        path.chmod(0o600)
        return path

    def events(self, values):
        path = self.root / 'events'
        path.write_text(''.join(json.dumps(value) + '\n' for value in values))
        return path

    def pg_protocol(self):
        packages = sorted(set(gate.PG_TESTS.values()))
        events = [{'Action': 'start', 'Package': package} for package in packages]
        for name, package in gate.PG_TESTS.items():
            events.extend([{'Action': 'run', 'Package': package, 'Test': name},
                           {'Action': 'pass', 'Package': package, 'Test': name}])
        events.extend({'Action': 'pass', 'Package': package} for package in packages)
        return events

    def test_pg_required_cases_exist_in_the_registered_go_package(self):
        for name, package in gate.PG_TESTS.items():
            with self.subTest(name=name, package=package):
                self.assertTrue(package.startswith('github.com/cwj2001/cellglen/'))
                directory = gate.ROOT / package.removeprefix('github.com/cwj2001/cellglen/')
                declaration = re.compile(r'^func ' + re.escape(name) + r'\(t \*testing\.T\) \{', re.MULTILINE)
                self.assertTrue(any(declaration.search(path.read_text())
                                    for path in directory.glob('*_test.go')),
                                f'{package}.{name} has no top-level Go test declaration')

    def test_required_gate_consumes_real_go_results_not_package_exit_alone(self):
        events = [{'Action': 'start', 'Package': 'qualification.invalid/fixture'},
                  {'Action': 'run', 'Package': 'qualification.invalid/fixture', 'Test': 'TestPositive'},
                  {'Action': 'pass', 'Package': 'qualification.invalid/fixture', 'Test': 'TestPositive'},
                  {'Action': 'pass', 'Package': 'qualification.invalid/fixture'}]
        path = self.events(events)
        self.assertEqual(gate.go_events(path, {'TestPositive': 'qualification.invalid/fixture'}, True)['passedTests'], 1)
        with self.assertRaisesRegex(gate.Failure, 'required_test_not_exercised'):
            gate.go_events(path, {'TestMissing': 'qualification.invalid/fixture'}, True)
        path = self.events(events[:-1] + [
            {'Action': 'run', 'Package': 'qualification.invalid/fixture', 'Test': 'TestRequired'},
            {'Action': 'skip', 'Package': 'qualification.invalid/fixture', 'Test': 'TestRequired'},
            events[-1]])
        self.assertEqual(gate.go_events(path)['skippedTests'], 1)
        with self.assertRaisesRegex(gate.Failure, 'required_gate_skipped'):
            gate.go_events(path, None, True)

    def test_required_gate_fails_for_failed_test_even_with_package_pass(self):
        path = self.events([{'Action': 'start', 'Package': 'p'},
                            {'Action': 'run', 'Package': 'p', 'Test': 'TestInvariant'},
                            {'Action': 'fail', 'Package': 'p', 'Test': 'TestInvariant'},
                            {'Action': 'pass', 'Package': 'p'}])
        with self.assertRaisesRegex(gate.Failure, 'go_gate_failed'):
            gate.go_events(path)
        path.write_text('private malformed output\n')
        with self.assertRaisesRegex(gate.Failure, 'invalid_go_event_stream'):
            gate.go_events(path)
        for event in (42, {'Action': 'pass'}, {'Action': 'pass', 'Package': '', 'Test': 'TestInvariant'}):
            with self.subTest(event=event):
                with self.assertRaisesRegex(gate.Failure, 'invalid_go_event_stream'):
                    gate.go_events(self.events([event]))

    def test_build_warnings_never_replace_package_completion_or_hide_build_failure(self):
        warning = {'Action': 'build-output', 'ImportPath': 'qualification.invalid/build',
                   'Output': 'owned compiler warning\n'}
        with self.assertRaisesRegex(gate.Failure, 'go_gate_failed_or_no_package_result'):
            gate.go_events(self.events([warning]))
        with self.assertRaisesRegex(gate.Failure, 'incomplete_go_event_stream'):
            gate.go_events(self.events([warning, {'Action': 'start', 'Package': 'qualification.invalid/build'}]))
        with self.assertRaisesRegex(gate.Failure, 'go_gate_failed'):
            gate.go_events(self.events([{'Action': 'build-fail', 'ImportPath': 'qualification.invalid/build'}]
                                       + self.pg_protocol()), gate.PG_TESTS, True)
        malformed = [
            {'Action': 'build-output', 'Output': 'owned warning'},
            {**warning, 'ImportPath': ''},
            {**warning, 'ImportPath': 42},
            {**warning, 'Output': 42},
            {**warning, 'Package': 'qualification.invalid/build', 'Test': 'TestPretended'},
            {**warning, 'Action': 'build-unknown'},
        ]
        for event in malformed:
            with self.subTest(event=event):
                with self.assertRaisesRegex(gate.Failure, 'invalid_go_event_stream'):
                    gate.go_events(self.events([event] + self.pg_protocol()), gate.PG_TESTS, True)

    def test_go_event_protocol_rejects_unfinished_and_reopened_work(self):
        package = 'qualification.invalid/protocol'
        start = {'Action': 'start', 'Package': package}
        run = {'Action': 'run', 'Package': package, 'Test': 'TestOwned'}
        passed = {'Action': 'pass', 'Package': package, 'Test': 'TestOwned'}
        complete = {'Action': 'pass', 'Package': package}
        settled = [start, run, passed, complete]
        invalid = {
            'pass_only_stream': [passed, complete],
            'terminal_without_test_run': [start, passed, complete],
            'unfinished_package': settled + [{'Action': 'start', 'Package': 'qualification.invalid/unfinished'}],
            'unfinished_test': [start, run, complete],
            'test_after_package_completion': settled + [{'Action': 'run', 'Package': package, 'Test': 'TestLate'}],
            'reopened_test': [start, run, passed, run, passed, complete],
            'reopened_package': settled + [start],
            'duplicate_test_terminal': [start, run, passed, passed, complete],
            'continue_without_pause': [start, run, {'Action': 'cont', 'Package': package, 'Test': 'TestOwned'},
                                       passed, complete],
        }
        for boundary, events in invalid.items():
            with self.subTest(boundary=boundary):
                with self.assertRaisesRegex(gate.Failure, 'incomplete_go_event_stream|invalid_go_event_sequence'):
                    gate.go_events(self.events(events))

    def test_unit_go_protocol_accepts_parallel_subtests_skips_and_no_tests(self):
        package = 'qualification.invalid/protocol'
        events = [
            {'Action': 'start', 'Package': package},
            {'Action': 'run', 'Package': package, 'Test': 'TestParent'},
            {'Action': 'run', 'Package': package, 'Test': 'TestParent/parallel'},
            {'Action': 'pause', 'Package': package, 'Test': 'TestParent/parallel'},
            {'Action': 'cont', 'Package': package, 'Test': 'TestParent/parallel'},
            {'Action': 'pass', 'Package': package, 'Test': 'TestParent/parallel'},
            {'Action': 'pass', 'Package': package, 'Test': 'TestParent'},
            {'Action': 'run', 'Package': package, 'Test': 'TestExternal'},
            {'Action': 'skip', 'Package': package, 'Test': 'TestExternal'},
            {'Action': 'pass', 'Package': package},
            {'Action': 'start', 'Package': 'qualification.invalid/no-tests'},
            {'Action': 'output', 'Package': 'qualification.invalid/no-tests', 'Output': '? no test files\n'},
            {'Action': 'pass', 'Package': 'qualification.invalid/no-tests'},
            {'Action': 'start', 'Package': 'qualification.invalid/skipped'},
            {'Action': 'skip', 'Package': 'qualification.invalid/skipped'},
        ]
        self.assertEqual(gate.go_events(self.events(events)),
                         {'passedTests': 2, 'skippedTests': 1, 'passedPackages': 2})

    def test_pg_rejects_skipped_package_even_with_all_required_named_passes(self):
        events = []
        for package in set(gate.PG_TESTS.values()):
            events.append({'Action': 'start', 'Package': package})
            for name, expected in gate.PG_TESTS.items():
                if expected == package:
                    events.extend([{'Action': 'run', 'Package': package, 'Test': name},
                                   {'Action': 'pass', 'Package': package, 'Test': name}])
            events.append({'Action': 'pass', 'Package': package})
        events.extend([{'Action': 'start', 'Package': 'qualification.invalid/skipped'},
                       {'Action': 'skip', 'Package': 'qualification.invalid/skipped'}])
        with self.assertRaisesRegex(gate.Failure, 'required_gate_skipped'):
            gate.go_events(self.events(events), gate.PG_TESTS, True)

    def test_legacy_completed_plan_rejects_without_touching_original_evidence(self):
        plan = self.put('plan.json', {'version': 1, 'gate': 'pg', 'go': '/does/not/exist',
                                     'postgresDSNFile': '/does/not/exist'})
        result = {'ok': True, 'gate': 'pg', 'passedTests': 4, 'nativeFaultProof': False}
        path = self.root / 'outcome.json'
        gate.save(path, {'planSHA256': hashlib.sha256(plan.read_bytes()).hexdigest(), 'state': 'done', 'result': result})
        original = path.read_bytes()
        with self.assertRaisesRegex(gate.Failure, 'source_identity_unrecorded'):
            gate.run(plan, self.root)
        self.assertEqual(path.read_bytes(), original)
        self.assertFalse((self.root / 'stdout.private').exists())

    def test_unknown_failed_and_accepted_epochs_never_dispatch_again(self):
        plan = self.put('plan.json', {'version': 1, 'gate': 'pg', 'go': '/does/not/exist',
                                     'postgresDSNFile': '/does/not/exist'})
        for state in ('accepted', 'unknown', 'failed'):
            with self.subTest(state=state):
                gate.save(self.root / 'outcome.json', {'planSHA256': hashlib.sha256(plan.read_bytes()).hexdigest(), 'state': state})
                with self.assertRaisesRegex(gate.Failure, 'no_replay'):
                    gate.run(plan, self.root)
                self.assertFalse((self.root / 'stdout.private').exists())

    def test_changed_plan_cannot_replace_an_unknown_epoch(self):
        plan = self.put('plan.json', {'version': 1, 'gate': 'unit', 'go': '/does/not/exist'})
        gate.save(self.root / 'outcome.json', {'planSHA256': '0' * 64, 'state': 'unknown'})
        with self.assertRaisesRegex(gate.Failure, 'stable_plan_identity_conflict'):
            gate.run(plan, self.root)

    def test_invalid_continuation_cursor_is_rejected_before_prerequisite_access(self):
        with self.assertRaisesRegex(gate.Failure, 'invalid_cursor'):
            gate.command({'version': 1, 'gate': 'pg', 'cursor': 'after_unknown',
                          'go': '/does/not/exist', 'postgresDSNFile': '/does/not/exist'}, self.root)

    def test_private_input_rejects_public_mode_symlink_and_hardlink(self):
        original = self.put('private.json', {'owned': True})
        self.assertEqual(gate.document(original), {'owned': True})
        original.chmod(0o644)
        with self.assertRaises(gate.Failure):
            gate.document(original)
        original.chmod(0o600)
        link = self.root / 'link.json'
        link.symlink_to(original)
        with self.assertRaises(OSError):
            gate.document(link)
        link.unlink()
        os.link(original, link)
        with self.assertRaises(gate.Failure):
            gate.document(original)

    def test_package_exit_without_required_test_acceptance_cannot_pass(self):
        path = self.events([{'Action': 'start', 'Package': 'qualification.invalid/fixture'},
                            {'Action': 'pass', 'Package': 'qualification.invalid/fixture'}])
        with self.assertRaisesRegex(gate.Failure, 'required_gate_no_tests_exercised'):
            gate.go_events(path, gate.PG_TESTS, True)
        with self.assertRaisesRegex(gate.Failure, 'go_gate_failed_or_no_package_result'):
            gate.go_events(self.events([]))

    def test_pg_requires_every_named_pass_and_rejects_any_skip(self):
        events = self.pg_protocol()
        self.assertEqual(gate.go_events(self.events(events), gate.PG_TESTS, True)['passedTests'], 4)
        for missing in gate.PG_TESTS:
            with self.subTest(missing=missing):
                with self.assertRaisesRegex(gate.Failure, 'required_test_not_exercised'):
                    gate.go_events(self.events([event for event in events if event.get('Test') != missing]),
                                   gate.PG_TESTS, True)
        events.extend([{'Action': 'start', 'Package': 'qualification.invalid/fixture'},
                       {'Action': 'run', 'Package': 'qualification.invalid/fixture', 'Test': 'TestExternal'},
                       {'Action': 'skip', 'Package': 'qualification.invalid/fixture', 'Test': 'TestExternal'},
                       {'Action': 'pass', 'Package': 'qualification.invalid/fixture'}])
        with self.assertRaisesRegex(gate.Failure, 'required_gate_skipped'):
            gate.go_events(self.events(events), gate.PG_TESTS, True)

    def test_pg_rejects_required_names_passed_in_the_wrong_package(self):
        events = [{'Action': 'start', 'Package': package} for package in set(gate.PG_TESTS.values())]
        events.append({'Action': 'start', 'Package': 'qualification.invalid/fixture'})
        for name in gate.PG_TESTS:
            events.extend([{'Action': 'run', 'Package': 'qualification.invalid/fixture', 'Test': name},
                           {'Action': 'pass', 'Package': 'qualification.invalid/fixture', 'Test': name}])
        events.extend({'Action': 'pass', 'Package': package} for package in set(gate.PG_TESTS.values()))
        events.append({'Action': 'pass', 'Package': 'qualification.invalid/fixture'})
        with self.assertRaisesRegex(gate.Failure, 'required_test_not_exercised'):
            gate.go_events(self.events(events), gate.PG_TESTS, True)

    def test_pg_rejects_missing_completion_of_either_required_package(self):
        events = self.pg_protocol()
        for missing in set(gate.PG_TESTS.values()):
            with self.subTest(package=missing):
                incomplete = [event for event in events
                              if not (event['Package'] == missing and event['Action'] == 'pass'
                                      and 'Test' not in event)]
                incomplete.extend([{'Action': 'start', 'Package': 'qualification.invalid/unrelated'},
                                   {'Action': 'pass', 'Package': 'qualification.invalid/unrelated'}])
                with self.assertRaisesRegex(gate.Failure, 'required_package_not_completed|incomplete_go_event_stream'):
                    gate.go_events(self.events(incomplete), gate.PG_TESTS, True)

    def test_new_run_directory_cannot_replay_already_accepted_plan(self):
        plan = self.put('plan.json', {'version': 1, 'gate': 'unit', 'go': '/does/not/exist'})
        self.put('plan.json.accepted.json', {'version': 1, 'runDirectory': '/previous-owned-epoch'})
        with self.assertRaisesRegex(gate.Failure, 'plan_already_accepted'):
            gate.run(plan, self.root)

    def test_required_family_cannot_be_satisfied_by_ordinary_unit_plan(self):
        plan = self.put('plan.json', {'version': 1, 'gate': 'unit', 'go': '/does/not/exist'})
        with self.assertRaisesRegex(gate.Failure, 'required_gate_family_mismatch'):
            gate.run(plan, self.root, 'pg')

    def test_unsupported_modes_reject_before_prerequisite_access(self):
        for name in ('native-guards', 'sdk-gateway', 'sdk-recovery',
                     'sdk-shared', 'paired-empty', 'paired-full', 'unknown'):
            with self.subTest(gate=name):
                plan = self.put('plan.json', {'version': 1, 'gate': name})
                with self.assertRaisesRegex(gate.Failure, 'unsupported_plan_version_or_gate'):
                    gate.run(plan, self.root)
                self.assertFalse(plan.with_name(plan.name + '.accepted.json').exists())
                self.assertFalse((self.root / 'outcome.json').exists())
                self.assertFalse((self.root / 'stdout.private').exists())

    def test_plan_schema_and_environment_reject_unrecognized_inputs(self):
        base = {'version': 1, 'gate': 'unit', 'go': '/does/not/exist'}
        for extra in ({'unexpected': True}, {'postgresDSNFile': '/does/not/exist'}):
            with self.subTest(extra=extra):
                with self.assertRaisesRegex(gate.Failure, 'invalid_plan_schema'):
                    gate.command({**base, **extra}, self.root)
        for environment in ([], {'PATH': '/does/not/exist'}, {'GOCACHE': 1}, {'GOCACHE': 'bad\0path'}):
            with self.subTest(environment=environment):
                with self.assertRaisesRegex(gate.Failure, 'invalid_go_environment'):
                    gate.command({**base, 'goEnvironment': environment}, self.root)
        with self.assertRaisesRegex(gate.Failure, 'invalid_plan_schema'):
            gate.command({**base, 'gate': 'pg'}, self.root)

    def test_unit_and_pg_construct_only_real_go_test_commands(self):
        executable = str(Path(sys.executable).resolve())
        dsn = self.put('dsn', 'private fixture reference')
        for family, packages in (('unit', ['./...']), ('pg', ['./internal/store', './internal/server'])):
            with self.subTest(family=family):
                plan = {'version': 1, 'gate': family, 'go': executable,
                        'goEnvironment': {'GOTOOLCHAIN': 'local', 'GOCACHE': str(self.root / 'cache')}}
                if family == 'pg':
                    plan['postgresDSNFile'] = str(dsn)
                args, environment, timeout = gate.command(plan, self.root)
                self.assertEqual(args, [executable, 'test', '-json', '-count=1', '-timeout=10m', *packages])
                self.assertEqual(environment['GOTOOLCHAIN'], 'local')
                self.assertEqual(environment['GOCACHE'], str(self.root / 'cache'))
                self.assertEqual(environment.get('CELLGLEN_TEST_POSTGRES_DSN_FILE'),
                                 str(dsn) if family == 'pg' else None)
                self.assertGreater(timeout, 600)

    def test_pg_rejects_public_dsn_parent_before_dispatch(self):
        dsn = self.put('dsn', 'private fixture reference')
        self.root.chmod(0o755)
        try:
            with self.assertRaisesRegex(gate.Failure, 'private_custody_required'):
                gate.command({'version': 1, 'gate': 'pg', 'go': str(Path(sys.executable).resolve()),
                              'postgresDSNFile': str(dsn)}, self.root)
        finally:
            self.root.chmod(0o700)

    def test_unsupported_cli_family_rejects_without_creating_run_state(self):
        run_root = self.root / 'uncreated-run'
        rejected = subprocess.run(
            [sys.executable, '-B', str(Path(gate.__file__).resolve()), '--family', 'unsupported',
             '--plan', str(self.root / 'missing-plan'), '--run-dir', str(run_root)],
            capture_output=True, text=True, timeout=15)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn('invalid choice', rejected.stderr)
        self.assertFalse(run_root.exists())

    def test_success_temp_cleanup_removes_only_same_owned_empty_directory(self):
        path = self.root / 'go-temp'
        path.mkdir(mode=0o700)
        info = path.lstat()
        custody = {'path': str(path), 'device': info.st_dev, 'inode': info.st_ino, 'uid': info.st_uid}
        leaf = path / 'owned'
        leaf.write_bytes(b'retained')
        self.assertEqual(gate.settle_go_temp(custody), 'retained_nonempty_after_success')
        self.assertEqual(leaf.read_bytes(), b'retained')
        leaf.unlink()
        path.chmod(0o755)
        self.assertEqual(gate.settle_go_temp(custody), 'retained_identity_unproven')
        path.chmod(0o700)
        original = self.root / 'original-temp'
        path.rename(original)
        path.mkdir(mode=0o700)
        self.assertEqual(gate.settle_go_temp(custody), 'retained_identity_unproven')
        path.rmdir()
        path.symlink_to(original, target_is_directory=True)
        self.assertEqual(gate.settle_go_temp(custody), 'retained_identity_unproven')
        self.assertTrue(original.is_dir())
        path.unlink()
        original.rename(path)
        self.assertEqual(gate.settle_go_temp(custody), 'removed_empty_after_success')
        self.assertFalse(path.exists())


class QualificationSourceCLITests(unittest.TestCase):
    def setUp(self):
        self.scope = tempfile.TemporaryDirectory()
        self.addCleanup(self.scope.cleanup)
        self.root = Path(self.scope.name)
        self.root.chmod(0o700)
        self.repo = self.root / 'source'
        self.repo.mkdir(mode=0o700)
        self.env = {
            'PATH': '/usr/bin:/bin', 'HOME': str(self.root), 'LANG': 'C',
            'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
            'GIT_AUTHOR_NAME': 'Qualification fixture', 'GIT_AUTHOR_EMAIL': 'fixture@example.invalid',
            'GIT_COMMITTER_NAME': 'Qualification fixture', 'GIT_COMMITTER_EMAIL': 'fixture@example.invalid',
            'GOTOOLCHAIN': 'local', 'GOCACHE': str(self.root / 'go-cache'),
            'GOMODCACHE': str(self.root / 'go-modules'), 'GOPATH': str(self.root / 'go-path'),
        }
        candidate = os.environ.get('QUALIFICATION_TEST_GO') or shutil.which('go')
        self.assertTrue(candidate, 'A real Go 1.26.8 executable is required (QUALIFICATION_TEST_GO).')
        self.go = str(Path(candidate).resolve())
        version = self.invoke([self.go, 'env', 'GOVERSION'])
        self.assertEqual(version.returncode, 0, 'Real Go version probe failed.')
        self.assertEqual(version.stdout.strip(), 'go1.26.8', 'The regression requires real pinned Go 1.26.8.')
        runner = self.repo / 'validation/qualification/run.py'
        runner.parent.mkdir(parents=True)
        shutil.copyfile(Path(gate.__file__), runner)
        self.runner = runner
        (self.repo / '.gitignore').write_text(
            '.invocations\n.mutate-source\n.retain-temp\n.fail-test\n.temp-root\n.child-mode\n')
        (self.repo / 'go.mod').write_text('module qualification.invalid/sourcefixture\n\ngo 1.26.8\n')
        (self.repo / 'value.go').write_text('package sourcefixture\n\nfunc Value() int { return 1 }\n')
        (self.repo / 'value_test.go').write_text(
            'package sourcefixture\n\n'
            'import ("encoding/json"; "net"; "os"; "path/filepath"; "strconv"; "syscall"; "testing")\n\n'
            'func TestSourceValue(t *testing.T) {\n'
            ' f, err := os.OpenFile(".invocations", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)\n'
            ' if err != nil { t.Fatal("fixture marker unavailable") }\n'
            ' if _, err = f.WriteString("dispatch\\n"); err != nil { t.Fatal("fixture marker write failed") }\n'
            ' if err = f.Close(); err != nil { t.Fatal("fixture marker close failed") }\n'
            ' if Value() != 1 { t.Fatal("changed source fails the real test") }\n'
            ' if err := os.WriteFile(".temp-root", []byte(os.TempDir()), 0600); err != nil { t.Fatal(err) }\n'
            ' info, err := os.Stat(os.TempDir())\n'
            ' if err != nil || info.Mode().Perm() != 0700 { t.Fatal("temporary root is not private") }\n'
            ' stateBytes, err := os.ReadFile(filepath.Join(os.Getenv("HOME"), "outcome.json"))\n'
            ' if err != nil { t.Fatal("custody state missing before dispatch") }\n'
            ' var state struct { GoTemp struct { Path string; Device uint64; Inode uint64; UID uint32 } }\n'
            ' if err := json.Unmarshal(stateBytes, &state); err != nil { t.Fatal(err) }\n'
            ' identity := info.Sys().(*syscall.Stat_t)\n'
            ' if state.GoTemp.Path != os.TempDir() || state.GoTemp.Device != uint64(identity.Dev) || state.GoTemp.Inode != identity.Ino || state.GoTemp.UID != identity.Uid { t.Fatal("temporary custody not bound before dispatch") }\n'
            ' app, err := os.MkdirTemp(t.TempDir(), "app-")\n'
            ' if err != nil { t.Fatal(err) }\n'
            ' build := filepath.Join(app, "build")\n'
            ' if err := os.Mkdir(build, 0700); err != nil { t.Fatal(err) }\n'
            ' listener, err := net.Listen("unix", filepath.Join(build, "worker.sock"))\n'
            ' if err != nil { t.Fatal("real Unix socket could not bind") }\n'
            ' if err := listener.Close(); err != nil { t.Fatal(err) }\n'
            ' probe := filepath.Join(build, "private-file")\n'
            ' if err := os.WriteFile(probe, []byte("owned"), 0600); err != nil { t.Fatal(err) }\n'
            ' info, err = os.Stat(probe)\n'
            ' if err != nil || info.Mode().Perm() != 0600 { t.Fatal("explicit private fixture mode changed") }\n'
            ' normal := filepath.Join(build, "caller-umask")\n'
            ' if err := os.WriteFile(normal, []byte("owned"), 0644); err != nil { t.Fatal(err) }\n'
            ' info, err = os.Stat(normal)\n'
            ' if err != nil { t.Fatal(err) }\n'
            ' if err := os.WriteFile(".child-mode", []byte(strconv.FormatUint(uint64(info.Mode().Perm()), 8)), 0600); err != nil { t.Fatal(err) }\n'
            ' if _, err := os.Stat(".retain-temp"); err == nil {\n'
            '  if err := os.WriteFile(filepath.Join(os.TempDir(), "retained-fixture"), []byte("owned"), 0600); err != nil { t.Fatal(err) }\n'
            ' }\n'
            ' if _, err := os.Stat(".fail-test"); err == nil { t.Fatal("owned intentional child failure") }\n'
            ' if _, err := os.Stat(".mutate-source"); err == nil {\n'
            '  src, err := os.OpenFile("value.go", os.O_APPEND|os.O_WRONLY, 0)\n'
            '  if err != nil { t.Fatal("fixture source unavailable") }\n'
            '  if _, err = src.WriteString("\\n"); err != nil { t.Fatal("fixture source change failed") }\n'
            '  if err = src.Close(); err != nil { t.Fatal("fixture source close failed") }\n'
            ' }\n'
            '}\n')
        self.git('init', '--quiet')
        self.git('add', '.')
        self.git('commit', '--quiet', '-m', 'Owned passing qualification fixture')
        self.plan = self.root / 'plan.json'
        self.plan.write_text(json.dumps({
            'version': 1, 'gate': 'unit', 'go': self.go,
            'goEnvironment': {name: self.env[name] for name in ('GOTOOLCHAIN', 'GOCACHE', 'GOMODCACHE', 'GOPATH')},
        }))
        self.plan.chmod(0o600)
        self.run_root = self.root / 'run'
        self.run_root.mkdir(mode=0o700)

    def invoke(self, args, *, umask=-1):
        return subprocess.run(args, cwd=self.repo, env=self.env, capture_output=True, text=True,
                              timeout=240, umask=umask)

    def git(self, *args):
        result = self.invoke(['/usr/bin/git', *args])
        self.assertEqual(result.returncode, 0, 'Owned fixture Git operation failed.')
        return result.stdout.strip()

    def qualify(self, *, umask=-1):
        result = self.invoke([sys.executable, '-B', str(self.runner), '--plan', str(self.plan),
                              '--run-dir', str(self.run_root)], umask=umask)
        # Test teardown owns only this fixture's explicit leaf, never recursive
        # deletion of a runner temp namespace or unknown descendants.
        state_path = self.run_root / 'outcome.json'
        if state_path.exists():
            custody = json.loads(state_path.read_bytes()).get('goTemp')
            if custody:
                self.addCleanup(self.remove_fixture_temp, custody)
        return result

    def remove_fixture_temp(self, custody):
        path = Path(custody['path'])
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        if (info.st_dev, info.st_ino, info.st_uid) != (custody['device'], custody['inode'], custody['uid']):
            return
        leaf = path / 'retained-fixture'
        if leaf.is_file() and not leaf.is_symlink() and leaf.read_bytes() == b'owned':
            leaf.unlink()
        try:
            path.rmdir()
        except OSError:
            pass  # Retain anything not explicitly owned by this tiny fixture.

    def evidence(self):
        paths = [self.plan.with_name(self.plan.name + '.accepted.json')]
        paths += [self.run_root / name for name in ('outcome.json', 'stdout.private', 'stderr.private')]
        return {path: path.read_bytes() for path in paths}

    def test_actual_cgo_compiler_warning_preserves_cli_test_and_package_passes(self):
        warning = 'qualification_owned_cgo_warning'
        (self.repo / 'warning.go').write_text(
            'package sourcefixture\n\n/*\n#warning ' + warning + '\n*/\nimport "C"\n')
        self.git('add', 'warning.go')
        self.git('commit', '--quiet', '-m', 'Owned real cgo compiler-warning fixture')
        accepted = self.qualify()
        self.assertEqual(accepted.returncode, 0, 'A real successful Go build warning must not fail qualification.')
        result = json.loads(accepted.stdout)
        self.assertEqual(result['passedTests'], 1)
        self.assertEqual(result['passedPackages'], 1)
        events = [json.loads(line) for line in (self.run_root / 'stdout.private').read_bytes().splitlines()]
        build_output = [event for event in events if event.get('Action') == 'build-output']
        self.assertTrue(build_output, 'The actual pinned Go compiler must emit provider build-output evidence.')
        self.assertTrue(any(warning in event.get('Output', '') for event in build_output))
        self.assertTrue(all(isinstance(event.get('ImportPath'), str) and event['ImportPath']
                            for event in build_output))
        self.assertNotIn(warning, accepted.stdout + accepted.stderr)

    def test_acceptance_filesystem_conflict_cannot_orphan_undispatched_temp(self):
        # A dangling entry is a real exclusive-create conflict even though
        # Path.exists() is false. Do not replace or delete that foreign entry.
        claim = self.plan.with_name(self.plan.name + '.accepted.json')
        absent_target = self.root / 'unowned-acceptance-target'
        claim.symlink_to(absent_target)
        original_claim = claim.lstat()
        observed = self.root / 'allocated-temporaries.private'
        # Observe allocations in the actual CLI interpreter without replacing
        # allocation, source probes, exclusive creation, or any Go executable.
        observer = (
            'import json, os, runpy, sys\n'
            'audit_path = sys.argv.pop(1)\n'
            'runner = sys.argv.pop(1)\n'
            'def observe(event, args):\n'
            ' if event != "tempfile.mkdtemp": return\n'
            ' fd = os.open(audit_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)\n'
            ' try: os.write(fd, (json.dumps(args[0]) + "\\n").encode())\n'
            ' finally: os.close(fd)\n'
            'sys.addaudithook(observe)\n'
            'runpy.run_path(runner, run_name="__main__")\n'
        )
        rejected = self.invoke([sys.executable, '-B', '-c', observer, str(observed), str(self.runner),
                                '--plan', str(self.plan), '--run-dir', str(self.run_root)])
        allocations = [Path(json.loads(line)) for line in observed.read_text().splitlines()] if observed.exists() else []
        retained = []
        for path in allocations:
            if path.exists():
                info = path.lstat()
                custody = {'path': str(path), 'device': info.st_dev, 'inode': info.st_ino, 'uid': info.st_uid}
                self.addCleanup(self.remove_fixture_temp, custody)
                retained.append(custody)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertFalse(json.loads(rejected.stdout)['ok'])
        self.assertTrue(claim.is_symlink())
        self.assertEqual((claim.lstat().st_dev, claim.lstat().st_ino),
                         (original_claim.st_dev, original_claim.st_ino))
        self.assertEqual(claim.readlink(), absent_target)
        self.assertFalse(absent_target.exists())
        self.assertFalse((self.run_root / 'stdout.private').exists())
        self.assertFalse((self.repo / '.invocations').exists())
        state_path = self.run_root / 'outcome.json'
        state = json.loads(state_path.read_bytes()) if state_path.exists() else {}
        for custody in retained:
            self.assertEqual(
                {key: state.get('goTemp', {}).get(key) for key in custody}, custody,
                'Every remaining allocation must have durable pre-dispatch custody after acceptance failure.')
            self.assertNotEqual(state.get('state'), 'done')

    def test_restrictive_caller_umask_keeps_exact_private_modes_before_dispatch(self):
        observer = (
            'import json, os, pathlib, runpy, stat, sys\n'
            'audit_path = sys.argv.pop(1)\n'
            'runner = sys.argv.pop(1)\n'
            'run_root = pathlib.Path(sys.argv[sys.argv.index("--run-dir") + 1])\n'
            'plan = pathlib.Path(sys.argv[sys.argv.index("--plan") + 1])\n'
            'def record(value):\n'
            ' fd = os.open(audit_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)\n'
            ' try:\n'
            '  os.fchmod(fd, 0o600)\n'
            '  os.write(fd, (json.dumps(value) + "\\n").encode())\n'
            ' finally: os.close(fd)\n'
            'def observe(event, args):\n'
            ' if event == "tempfile.mkdtemp": record({"allocated": args[0]})\n'
            ' if event != "subprocess.Popen" or len(args[1]) < 2 or args[1][1] != "test": return\n'
            ' state = json.loads((run_root / "outcome.json").read_bytes())\n'
            ' temporary = pathlib.Path(state["goTemp"]["path"])\n'
            ' info = temporary.lstat()\n'
            ' files = [run_root / name for name in (".gate.lock", "outcome.json", "stdout.private", "stderr.private")]\n'
            ' files.append(plan.with_name(plan.name + ".accepted.json"))\n'
            ' record({"dispatch": True, "custody": state["goTemp"],\n'
            '         "actual": {"path": str(temporary), "device": info.st_dev, "inode": info.st_ino, "uid": info.st_uid},\n'
            '         "tempMode": stat.S_IMODE(info.st_mode), "rootMode": stat.S_IMODE(run_root.stat().st_mode),\n'
            '         "fileModes": [stat.S_IMODE(path.stat().st_mode) for path in files]})\n'
            ' raise OSError("owned pre-dispatch test interruption")\n'
            'sys.addaudithook(observe)\n'
            'runpy.run_path(runner, run_name="__main__")\n'
        )
        plan_bytes = self.plan.read_bytes()
        for mask in (0o277, 0o400, 0o777):
            with self.subTest(caller_umask=oct(mask)):
                plan = self.root / f'plan-{mask:o}.json'
                plan.write_bytes(plan_bytes)
                plan.chmod(0o600)
                run_root = self.root / f'run-{mask:o}'
                run_root.mkdir(mode=0o700)
                run_root.chmod(0o700)
                observed = self.root / f'pre-dispatch-{mask:o}.private'
                rejected = self.invoke([sys.executable, '-B', '-c', observer, str(observed), str(self.runner),
                                        '--plan', str(plan), '--run-dir', str(run_root)], umask=mask)
                records = [json.loads(line) for line in observed.read_text().splitlines()] if observed.exists() else []
                for record in records:
                    if 'allocated' in record:
                        path = Path(record['allocated'])
                        if path.exists():
                            info = path.lstat()
                            self.addCleanup(self.remove_fixture_temp,
                                            {'path': str(path), 'device': info.st_dev,
                                             'inode': info.st_ino, 'uid': info.st_uid})
                self.assertNotEqual(rejected.returncode, 0)
                self.assertFalse(json.loads(rejected.stdout)['ok'])
                dispatches = [record for record in records if record.get('dispatch')]
                self.assertEqual(len(dispatches), 1,
                                 'The real CLI must establish exact private custody before Go dispatch under the selected mask.')
                dispatch = dispatches[0]
                self.assertEqual(dispatch['rootMode'], 0o700)
                self.assertEqual(dispatch['tempMode'], 0o700)
                self.assertEqual(dispatch['fileModes'], [0o600] * 5)
                self.assertEqual({key: dispatch['custody'][key] for key in dispatch['actual']}, dispatch['actual'])
                self.assertFalse((self.repo / '.invocations').exists())

    def test_unsupported_plan_rejects_before_dirty_source_or_missing_prerequisites(self):
        (self.repo / 'value.go').write_text('package sourcefixture\n\nfunc Value() int { return 2 }\n')
        self.plan.write_text(json.dumps({'version': 1, 'gate': 'unsupported', 'go': '/does/not/exist'}))
        rejected = self.qualify()
        self.assertNotEqual(rejected.returncode, 0)
        self.assertEqual(json.loads(rejected.stdout)['check'], 'unsupported_plan_version_or_gate')
        self.assertFalse(self.plan.with_name(self.plan.name + '.accepted.json').exists())
        self.assertFalse((self.run_root / 'outcome.json').exists())
        self.assertFalse((self.run_root / 'stdout.private').exists())
        self.assertFalse((self.repo / '.invocations').exists())

    def test_cli_required_pg_family_rejects_unit_plan_before_source_access(self):
        (self.repo / 'value.go').write_text('package sourcefixture\n\nfunc Value() int { return 2 }\n')
        rejected = self.invoke([sys.executable, '-B', str(self.runner), '--family', 'pg',
                                '--plan', str(self.plan), '--run-dir', str(self.run_root)])
        self.assertNotEqual(rejected.returncode, 0)
        self.assertEqual(json.loads(rejected.stdout)['check'], 'required_gate_family_mismatch')
        self.assertFalse(self.plan.with_name(self.plan.name + '.accepted.json').exists())
        self.assertFalse((self.run_root / 'outcome.json').exists())
        self.assertFalse((self.run_root / 'stdout.private').exists())
        self.assertFalse((self.repo / '.invocations').exists())

    def test_long_evidence_root_binds_real_unix_socket_in_short_owned_temp(self):
        parent = self.root / ('private-evidence-' + 'x' * 100)
        parent.mkdir(mode=0o700)
        self.run_root = parent / 'run'
        self.run_root.mkdir(mode=0o700)
        self.assertGreater(len(os.fsencode(self.run_root / 'tmp')), 107,
                           'The old evidence-derived TMPDIR must be too long even before socket descendants.')
        accepted = self.qualify(umask=0o027)
        self.assertEqual(accepted.returncode, 0, 'A real local Unix socket must bind with long evidence paths.')
        result = json.loads(accepted.stdout)
        self.assertEqual(result['sourceCommit'], self.git('rev-parse', 'HEAD'))
        self.assertEqual(result['passedTests'], 1)
        self.assertEqual((self.repo / '.child-mode').read_text(), '640',
                         'The real Go child must preserve the CLI caller-selected umask.')
        state = json.loads((self.run_root / 'outcome.json').read_bytes())
        claim = json.loads(self.plan.with_name(self.plan.name + '.accepted.json').read_bytes())
        custody = state['goTemp']
        actual = Path((self.repo / '.temp-root').read_text())
        self.assertEqual(actual, Path(custody['path']))
        self.assertEqual(actual.parent, Path('/tmp'))
        self.assertLessEqual(len(os.fsencode(actual)), 20)
        self.assertEqual(custody['uid'], os.geteuid())
        self.assertEqual({key: custody[key] for key in ('path', 'device', 'inode', 'uid')},
                         {key: claim['goTemp'][key] for key in ('path', 'device', 'inode', 'uid')})
        self.assertEqual(custody['state'], 'removed_empty_after_success')
        self.assertFalse(actual.exists())
        self.assertFalse((self.run_root / 'tmp').exists())
        self.assertNotIn(str(actual), accepted.stdout + accepted.stderr)
        self.assertEqual(result['physicalCleanup'], 'not_established_by_gate')
        self.assertFalse(result['nativeFaultProof'])
        self.assertEqual(self.run_root.stat().st_mode & 0o777, 0o700)
        for evidence in self.evidence():
            self.assertEqual(evidence.stat().st_mode & 0o777, 0o600)

    def test_success_retains_nonempty_temp_without_claiming_physical_zero(self):
        (self.repo / '.retain-temp').write_text('owned retention trigger\n')
        accepted = self.qualify()
        self.assertEqual(accepted.returncode, 0)
        state = json.loads((self.run_root / 'outcome.json').read_bytes())
        custody = state['goTemp']
        self.assertEqual(custody['state'], 'retained_nonempty_after_success')
        info = Path(custody['path']).lstat()
        self.assertEqual((info.st_dev, info.st_ino, info.st_uid),
                         (custody['device'], custody['inode'], custody['uid']))
        self.assertEqual(info.st_mode & 0o777, 0o700)
        self.assertEqual((Path(custody['path']) / 'retained-fixture').read_bytes(), b'owned')
        self.assertEqual(json.loads(accepted.stdout)['physicalCleanup'], 'not_established_by_gate')

    def test_failed_child_retains_temp_and_cannot_replay_in_new_run_directory(self):
        (self.repo / '.retain-temp').write_text('owned retention trigger\n')
        (self.repo / '.fail-test').write_text('owned failure trigger\n')
        rejected = self.qualify()
        self.assertNotEqual(rejected.returncode, 0)
        self.assertEqual(json.loads(rejected.stdout)['check'], 'child_failed_private_evidence_retained')
        state = json.loads((self.run_root / 'outcome.json').read_bytes())
        self.assertEqual(state['state'], 'unknown')
        self.assertEqual(state['goTemp']['state'], 'retained_no_replay')
        leaf = Path(state['goTemp']['path']) / 'retained-fixture'
        self.assertEqual(leaf.read_bytes(), b'owned')
        original = self.evidence()
        again = self.qualify()
        self.assertNotEqual(again.returncode, 0)
        self.assertEqual(json.loads(again.stdout)['check'], 'accepted_unknown_or_failed_no_replay')
        self.assertEqual(self.evidence(), original)
        self.run_root = self.root / 'another-run'
        self.run_root.mkdir(mode=0o700)
        again = self.qualify()
        self.assertNotEqual(again.returncode, 0)
        self.assertEqual(json.loads(again.stdout)['check'], 'plan_already_accepted_no_new_run_identity')
        self.assertEqual(leaf.read_bytes(), b'owned')
        self.assertEqual((self.repo / '.invocations').read_text(), 'dispatch\n')

    def test_completed_cli_replay_rejects_dirty_and_changed_committed_real_source(self):
        first = self.qualify()
        self.assertEqual(first.returncode, 0, 'Initial real Go qualification must pass.')
        self.assertEqual(json.loads(first.stdout)['passedTests'], 1)
        revision = self.git('rev-parse', 'HEAD')
        self.assertEqual(json.loads(first.stdout)['sourceCommit'], revision)
        self.assertEqual(json.loads((self.run_root / 'outcome.json').read_bytes())['sourceCommit'], revision)
        self.assertEqual(json.loads(self.plan.with_name(self.plan.name + '.accepted.json').read_bytes())['sourceCommit'], revision)
        marker = self.repo / '.invocations'
        self.assertEqual(marker.read_text(), 'dispatch\n')
        evidence = self.evidence()
        replay = self.qualify()
        self.assertEqual(replay.returncode, 0)
        self.assertEqual(replay.stdout, first.stdout, 'Exact replay must return the original receipt.')
        self.assertEqual(marker.read_text(), 'dispatch\n')
        self.assertEqual(self.evidence(), evidence)

        (self.repo / 'value.go').write_text('package sourcefixture\n\nfunc Value() int { return 2 }\n')
        with self.subTest(source='uncommitted tracked change'):
            rejected = self.qualify()
            self.assertNotEqual(rejected.returncode, 0, 'Dirty source must not replay an old OK receipt.')
            self.assertFalse(json.loads(rejected.stdout)['ok'])
            self.assertEqual(json.loads(rejected.stdout)['check'], 'source_checkout_not_frozen')
            self.assertEqual(marker.read_text(), 'dispatch\n')
            self.assertEqual(self.evidence(), evidence, 'Rejection must preserve all original evidence.')

        self.git('add', 'value.go')
        self.git('commit', '--quiet', '-m', 'Owned fixture now fails its real Go assertion')
        with self.subTest(source='changed committed source'):
            rejected = self.qualify()
            self.assertNotEqual(rejected.returncode, 0, 'Changed HEAD must not replay an old OK receipt.')
            self.assertFalse(json.loads(rejected.stdout)['ok'])
            self.assertEqual(json.loads(rejected.stdout)['check'], 'source_commit_mismatch')
            self.assertEqual(marker.read_text(), 'dispatch\n')
            self.assertEqual(self.evidence(), evidence, 'Changed HEAD must not rewrite old evidence.')

        # Independently show that the changed source really fails, rather than faking Go output.
        changed = self.invoke([self.go, 'test', '-count=1', './...'])
        self.assertNotEqual(changed.returncode, 0, 'The new source must fail its actual Go assertion.')
        self.assertEqual(marker.read_text(), 'dispatch\ndispatch\n')

    def test_cli_cursor_rejects_before_dirty_source_and_missing_backend_prerequisites(self):
        (self.repo / 'value.go').write_text('package sourcefixture\n\nfunc Value() int { return 2 }\n')
        self.plan.write_text(json.dumps({
            'version': 1, 'gate': 'pg', 'cursor': 'after_unknown',
            'go': '/does/not/exist', 'postgresDSNFile': '/does/not/exist',
        }))
        rejected = self.qualify()
        self.assertNotEqual(rejected.returncode, 0)
        expected = {'version': 1, 'ok': False, 'check': 'invalid_cursor_no_implicit_continuation'}
        self.assertEqual(json.loads(rejected.stdout), expected)
        self.assertEqual(json.loads((self.run_root / 'prerequisite.json').read_bytes()), expected)
        self.assertFalse(self.plan.with_name(self.plan.name + '.accepted.json').exists())
        self.assertFalse((self.run_root / 'outcome.json').exists())
        self.assertFalse((self.run_root / 'stdout.private').exists())
        self.assertFalse((self.run_root / 'tmp').exists())
        self.assertFalse((self.repo / '.invocations').exists())

    def test_fresh_cli_rejects_tracked_staged_and_untracked_source_before_acceptance(self):
        source = self.repo / 'value.go'
        original = source.read_text()
        for kind in ('tracked', 'staged', 'untracked'):
            with self.subTest(source=kind):
                if kind == 'untracked':
                    # Local/global excludes are not permission to hide untracked source.
                    excludes = self.root / 'exclude'
                    excludes.write_text('private-untracked-name.go\n')
                    self.git('config', 'core.excludesFile', str(excludes))
                    (self.repo / 'private-untracked-name.go').write_text('package sourcefixture\n')
                else:
                    source.write_text(original + '\n')
                    if kind == 'staged':
                        self.git('add', 'value.go')
                rejected = self.qualify()
                self.assertNotEqual(rejected.returncode, 0)
                self.assertEqual(json.loads(rejected.stdout),
                                 {'version': 1, 'ok': False, 'check': 'source_checkout_not_frozen'})
                self.assertFalse(self.plan.with_name(self.plan.name + '.accepted.json').exists())
                self.assertFalse((self.run_root / 'outcome.json').exists())
                self.assertFalse((self.run_root / 'stdout.private').exists())
                self.assertFalse((self.repo / '.invocations').exists())
                source.write_text(original)
                self.git('add', 'value.go')

    def test_fresh_cli_rejects_hidden_index_source_without_dispatch(self):
        for flag in ('assume-unchanged', 'skip-worktree'):
            with self.subTest(index_flag=flag):
                self.git('update-index', '--' + flag, 'value.go')
                rejected = self.qualify()
                self.assertNotEqual(rejected.returncode, 0)
                self.assertEqual(json.loads(rejected.stdout)['check'], 'source_checkout_not_frozen')
                self.assertFalse(self.plan.with_name(self.plan.name + '.accepted.json').exists())
                self.assertFalse((self.run_root / 'outcome.json').exists())
                self.assertFalse((self.repo / '.invocations').exists())
                self.git('update-index', '--no-' + flag, 'value.go')

    def test_cli_ignores_inherited_git_routing_configuration_and_fsmonitor(self):
        first = self.qualify()
        self.assertEqual(first.returncode, 0)
        original = self.evidence()
        helper = self.root / 'monitor'
        helper.write_text('#!/bin/sh\nprintf invoked > "' + str(self.root / 'monitor-called') + '"\n')
        helper.chmod(0o700)
        self.git('config', 'core.fsmonitor', str(helper))
        self.env.update(GIT_DIR=str(self.root / 'not-a-repository'), GIT_WORK_TREE=str(self.root),
                        GIT_CONFIG_COUNT='1', GIT_CONFIG_KEY_0='core.fsmonitor', GIT_CONFIG_VALUE_0=str(helper))
        accepted = self.qualify()
        self.assertEqual(accepted.returncode, 0, 'Source detection must ignore inherited Git routing/configuration.')
        self.assertFalse((self.root / 'monitor-called').exists())
        self.assertEqual((self.repo / '.invocations').read_text(), 'dispatch\n')
        self.assertEqual(accepted.stdout, first.stdout)
        self.assertEqual(self.evidence(), original)

    def test_cli_rejects_legacy_completed_evidence_without_dispatch_or_rewrite(self):
        first = self.qualify()
        self.assertEqual(first.returncode, 0)
        state_path = self.run_root / 'outcome.json'
        state = json.loads(state_path.read_bytes())
        del state['sourceCommit']
        del state['result']['sourceCommit']
        state_path.write_text(json.dumps(state))
        original = self.evidence()
        rejected = self.qualify()
        self.assertNotEqual(rejected.returncode, 0)
        self.assertEqual(json.loads(rejected.stdout)['check'], 'source_identity_unrecorded')
        self.assertEqual(self.evidence(), original)
        self.assertEqual((self.repo / '.invocations').read_text(), 'dispatch\n')

    def test_source_changed_during_real_go_test_retains_unknown_and_cannot_replay(self):
        (self.repo / '.mutate-source').write_text('owned source-change trigger\n')
        revision = self.git('rev-parse', 'HEAD')
        rejected = self.qualify()
        self.assertNotEqual(rejected.returncode, 0)
        self.assertEqual(json.loads(rejected.stdout)['check'], 'source_checkout_not_frozen')
        self.assertEqual(gate.go_events(self.run_root / 'stdout.private')['passedTests'], 1,
                         'A real passing child alone must not establish success after a source change.')
        state = json.loads((self.run_root / 'outcome.json').read_bytes())
        self.assertEqual(state['state'], 'unknown')
        self.assertEqual(state['sourceCommit'], revision)
        self.assertNotIn('result', state)
        self.assertEqual(state['goTemp']['state'], 'retained_no_replay')
        self.assertTrue(Path(state['goTemp']['path']).is_dir(),
                        'Even an empty namespace remains owned after an UNKNOWN source fence.')
        original = self.evidence()
        # Even restoring the accepted source cannot grant permission to dispatch again.
        (self.repo / 'value.go').write_text('package sourcefixture\n\nfunc Value() int { return 1 }\n')
        again = self.qualify()
        self.assertNotEqual(again.returncode, 0)
        self.assertEqual(json.loads(again.stdout)['check'], 'accepted_unknown_or_failed_no_replay')
        self.assertEqual((self.repo / '.invocations').read_text(), 'dispatch\n')
        self.assertEqual(self.evidence(), original)



if __name__ == '__main__':
    unittest.main()

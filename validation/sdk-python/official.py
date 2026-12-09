"""Only released public SDK resource interfaces; no private handle reconstruction."""
import asyncio
import base64
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import secrets
import shlex
import subprocess
import time
import urllib.error
import urllib.request
from run import (Failure, REQUEST_SECONDS, bridge, command_state_command, expiry_denial,
                 file_stat_fixture, file_stat_observation, file_stat_command,
                 file_lifecycle_fixture, guest_command,
                 filesystem_expiry_denial, identity_command, metadata,
                 must_deny, output_command, require, setup_command)
from watch import (sync_cycle, async_cycles, prepare_expiry, open_stream,
                   cleanup_custody, stop_polling)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Official:
    def __init__(self, fixture):
        self.fixture = fixture
        self.loop = asyncio.Runner()
        self.sdk = None
        self.handles = []
        self.watch_custody = []
        self.previous_token = None
        self.opener = urllib.request.build_opener(NoRedirect)

    def await_(self, operation):
        return self.loop.run(operation)

    def preflight(self):
        require(os.environ.get('E2B_CONNECTION_RETRIES') == '0', 'connection_retries_zero_before_import_required')
        require(importlib.metadata.version('e2b') == '2.55.0', 'python_sdk_pin_required')
        import e2b
        self.sdk = e2b
        self.client = e2b.E2B(api_key=self.fixture['apiKey'], api_url=self.fixture['apiUrl'],
                              sandbox_url=self.fixture['sandboxUrl'], debug=False,
                              retries=0, request_timeout=REQUEST_SECONDS)
        check = subprocess.run([self.fixture['nodePath'], str(Path(__file__).with_name('bridge.mjs')),
                                '--preflight'], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=20, check=False)
        require(check.returncode == 0 and check.stdout == b'' and check.stderr == b'',
                'javascript_preflight_failed')

    @staticmethod
    def view(info):
        return {'sandboxID': info.sandbox_id, 'metadata': info.metadata,
                'endAt': info.end_at.isoformat(), 'templateID': info.template_id,
                'envdVersion': info.envd_version}

    def info(self, sid):
        try:
            return self.view(self.client.Sandbox.get_info(sid, request_timeout=REQUEST_SECONDS))
        except self.sdk.SandboxNotFoundException:
            return None

    def kill(self, sid):
        self.client.Sandbox.kill(sid, request_timeout=REQUEST_SECONDS)

    def command(self, sandbox, command, *, user=None):
        return sandbox.commands.run(command, user=user, timeout=REQUEST_SECONDS,
                                    request_timeout=REQUEST_SECONDS)

    async def acommand(self, sandbox, command, *, user=None):
        return await sandbox.commands.run(command, user=user, timeout=REQUEST_SECONDS,
                                          request_timeout=REQUEST_SECONDS)

    @staticmethod
    def assert_file_stat(info, expected):
        actual = {name: getattr(info, name) for name in
                  ('name', 'path', 'size', 'mode', 'permissions', 'owner', 'group')}
        actual['type'] = info.type.value if info.type is not None else None
        actual['modifiedSeconds'] = info.modified_time.timestamp()
        require(actual == expected, 'sdk_file_stat_mismatch')

    def file_stats(self, sandbox, fixture, *, initialize=False):
        if initialize:
            self.command(sandbox, fixture['setupCommand'], user='user')
        observations = []
        for entry in fixture['entries']:
            result = self.command(sandbox, entry['statCommand'], user='user')
            require(result.exit_code == 0 and result.stderr == '', 'guest_stat_command_failed')
            expected = file_stat_observation(result.stdout)
            info = sandbox.files.get_info(entry['path'], user='user', request_timeout=REQUEST_SECONDS)
            self.assert_file_stat(info, expected)
            observations.append(expected)
        return observations

    async def afile_stats(self, sandbox, fixture, *, initialize=False):
        if initialize:
            await self.acommand(sandbox, fixture['setupCommand'], user='user')
        observations = []
        for entry in fixture['entries']:
            result = await self.acommand(sandbox, entry['statCommand'], user='user')
            require(result.exit_code == 0 and result.stderr == '', 'guest_stat_command_failed')
            expected = file_stat_observation(result.stdout)
            info = await sandbox.files.get_info(entry['path'], user='user', request_timeout=REQUEST_SECONDS)
            self.assert_file_stat(info, expected)
            observations.append(expected)
        return observations

    def file_stat_cycle(self, sandbox, root, *, existing=False):
        fixture = file_stat_fixture(root)
        if existing:
            self.file_stats(sandbox, fixture)
        before = self.file_stats(sandbox, fixture, initialize=True)
        self.command(sandbox, fixture['changeCommand'], user='user')
        after = self.file_stats(sandbox, fixture)
        require(all(before[0][key] != after[0][key] for key in
                    ('size', 'mode', 'permissions', 'modifiedSeconds')), 'guest_stat_change_missing')
        must_deny(lambda: sandbox.files.get_info(fixture['missingPath'], user='user',
                                                 request_timeout=REQUEST_SECONDS),
                  lambda error: isinstance(error, self.sdk.FileNotFoundException))

    async def afile_stat_cycle(self, sandbox, root, *, existing=False):
        fixture = file_stat_fixture(root)
        if existing:
            await self.afile_stats(sandbox, fixture)
        before = await self.afile_stats(sandbox, fixture, initialize=True)
        await self.acommand(sandbox, fixture['changeCommand'], user='user')
        after = await self.afile_stats(sandbox, fixture)
        require(all(before[0][key] != after[0][key] for key in
                    ('size', 'mode', 'permissions', 'modifiedSeconds')), 'guest_stat_change_missing')
        try:
            await sandbox.files.get_info(fixture['missingPath'], user='user', request_timeout=REQUEST_SECONDS)
        except self.sdk.FileNotFoundException:
            pass
        else:
            raise Failure('negative_operation_succeeded')

    @staticmethod
    def assert_lifecycle_entry(info, expected):
        actual = {key: getattr(info, key) for key in
                  ('name', 'path', 'size', 'mode', 'permissions', 'owner', 'group')}
        actual['type'] = info.type.value if info.type is not None else None
        # Guest stat has whole-second precision; these entries have uncontrolled ns.
        actual['modifiedSeconds'] = int(info.modified_time.timestamp())
        require(actual == expected, 'sdk_lifecycle_entry_mismatch')

    async def file_lifecycle_cycle(self, sandbox, root, *, asynchronous=False):
        fixture = file_lifecycle_fixture(root)
        opts = {'user': 'user', 'request_timeout': REQUEST_SECONDS}

        async def call(method, *args, **kwargs):
            result = method(*args, **kwargs)
            return await result if asynchronous else result

        async def command(source):
            result = await call(sandbox.commands.run, source, user='user',
                                timeout=REQUEST_SECONDS, request_timeout=REQUEST_SECONDS)
            require(result.exit_code == 0 and result.stderr == '', 'guest_lifecycle_command_failed')
            return result.stdout

        async def snapshot():
            return await command(fixture['snapshotCommand'])

        def members(value):
            return {fixture['root'] + '/' + line.split('\t')[1]
                    for line in value.splitlines() if line.split('\t')[1] != '.'}

        def tree_change(before, after, source, destination=None):
            source = source.removeprefix(fixture['root'] + '/')
            destination = destination.removeprefix(fixture['root'] + '/') if destination else None
            expected = set()
            for line in before.splitlines():
                fields = line.split('\t')
                if fields[1] == source or fields[1].startswith(source + '/'):
                    if destination is None:
                        continue
                    fields[1] = destination + fields[1][len(source):]
                expected.add('\t'.join(fields))
            require(set(after.splitlines()) == expected, 'lifecycle_mutation_scope_mismatch')

        async def read(path):
            return bytes(await call(sandbox.files.read, path, format='bytes', **opts))

        async def preserved():
            require(await read(fixture['sentinel']) == b'sentinel'
                    and await read(fixture['collision']) == b'collision',
                    'lifecycle_sibling_bytes_changed')

        async def rejected(method, args, error_type):
            before = await snapshot()
            try:
                await call(method, *args, **opts)
            except error_type:
                pass
            else:
                raise Failure('negative_operation_succeeded')
            require(await snapshot() == before, 'lifecycle_rejection_changed_tree')
            await preserved()

        async def entry(info, stat_command):
            expected = file_stat_observation(await command(stat_command))
            self.assert_lifecycle_entry(info, expected)

        await command(fixture['setupCommand'])
        initial = await snapshot()
        require(await call(sandbox.files.make_dir, fixture['directory'], **opts) is True,
                'lifecycle_new_directory_not_true')
        created = await snapshot()
        tree_change(created, initial, fixture['directory'])
        require(await call(sandbox.files.make_dir, fixture['directory'], **opts) is False,
                'lifecycle_existing_directory_not_false')
        require(await snapshot() == created, 'lifecycle_existing_directory_changed_tree')
        require(await call(sandbox.files.list, fixture['directory'], **opts) == [],
                'lifecycle_empty_list_not_empty')
        empty = (await command(fixture['directorySnapshotCommand'])).splitlines()
        require(len(empty) == 1 and empty[0].startswith('D\t.\t'), 'lifecycle_empty_directory_missing')
        for method in (sandbox.files.make_dir, sandbox.files.list):
            await rejected(method, (fixture['collision'],), self.sdk.InvalidArgumentException)
        await command(fixture['populateCommand'])
        observed = {}
        for item in fixture['entries']:
            expected = file_stat_observation(await command(item['statCommand']))
            observed[item['path']] = expected
        tree = await snapshot()
        require(members(tree) == {fixture[key] for key in
                ('directory', 'sentinel', 'collision', 'binary', 'empty', 'child', 'grandchild')},
                'lifecycle_fixture_membership_mismatch')
        for depth in (None, 1):
            entries = await call(sandbox.files.list, fixture['directory'],
                                 **opts, **({} if depth is None else {'depth': depth}))
            require(len(entries) == len(observed)
                    and {item.path for item in entries} == set(observed),
                    'lifecycle_inventory_mismatch')
            for info in entries:
                self.assert_lifecycle_entry(info, observed[info.path])
        require(await read(fixture['binary']) == b'\x00a\xff'
                and await read(fixture['empty']) == b''
                and await read(fixture['grandchild']) == b'tiny', 'lifecycle_fixture_bytes_mismatch')
        before = await snapshot()
        require(before == tree, 'lifecycle_listing_changed_tree')
        moved = await call(sandbox.files.rename, fixture['binary'], fixture['moved'], **opts)
        await entry(moved, fixture['movedStatCommand'])
        after = await snapshot()
        tree_change(before, after, fixture['binary'], fixture['moved'])
        paths = members(after)
        require(fixture['binary'] not in paths and fixture['moved'] in paths
                and await read(fixture['moved']) == b'\x00a\xff', 'lifecycle_file_move_mismatch')
        await preserved()
        before = await snapshot()
        moved = await call(sandbox.files.rename, fixture['child'], fixture['movedDirectory'], **opts)
        await entry(moved, fixture['movedDirectoryStatCommand'])
        after = await snapshot()
        tree_change(before, after, fixture['child'], fixture['movedDirectory'])
        paths = members(after)
        require(fixture['child'] not in paths and fixture['grandchild'] not in paths
                and fixture['movedDirectory'] in paths
                and await read(fixture['movedDirectory'] + '/hidden') == b'tiny',
                'lifecycle_directory_move_mismatch')
        await preserved()
        await rejected(sandbox.files.rename, (fixture['missing'], fixture['missingDestination']),
                       self.sdk.FileNotFoundException)
        for key in ('moved', 'movedDirectory'):
            before = await snapshot()
            await call(sandbox.files.remove, fixture[key], **opts)
            after = await snapshot()
            tree_change(before, after, fixture[key])
            paths = members(after)
            require(fixture[key] not in paths and not any(
                    path.startswith(fixture[key] + '/') for path in paths),
                    'lifecycle_remove_left_target')
            await preserved()
        before = await snapshot()
        await call(sandbox.files.remove, fixture['movedDirectory'], **opts)
        require(await snapshot() == before, 'lifecycle_absent_remove_changed_tree')
        before = await snapshot()
        await call(sandbox.files.remove, fixture['directory'], **opts)
        tree_change(before, await snapshot(), fixture['directory'])
        require(members(await snapshot()) == {fixture['sentinel'], fixture['collision']},
                'lifecycle_remove_scope_mismatch')
        await preserved()

    def exact_exit(self, sandbox):
        try:
            self.command(sandbox, output_command())
        except self.sdk.CommandExitException as error:
            require(error.exit_code == 23 and error.stdout == 'stdout-exact\n'
                    and error.stderr == 'stderr-exact\n', 'sync_exact_exit_output_mismatch')
        else:
            raise Failure('sync_nonzero_exit_not_reported')

    async def aexact_exit(self, sandbox):
        try:
            await self.acommand(sandbox, output_command())
        except self.sdk.CommandExitException as error:
            require(error.exit_code == 23 and error.stdout == 'stdout-exact\n'
                    and error.stderr == 'stderr-exact\n', 'async_exact_exit_output_mismatch')
        else:
            raise Failure('async_nonzero_exit_not_reported')

    def list_identity(self, sid, expected):
        paginator = self.client.Sandbox.list(query=self.sdk.SandboxQuery(metadata=expected), limit=100,
                                             request_timeout=REQUEST_SECONDS)
        matches = []
        for _ in range(10):
            if not paginator.has_next:
                break
            matches.extend(item for item in paginator.next_items() if item.sandbox_id == sid)
        require(not paginator.has_next and len(matches) == 1 and matches[0].metadata == expected,
                'sync_list_identity_mismatch')

    async def alist_identity(self, sid, expected):
        paginator = self.client.AsyncSandbox.list(query=self.sdk.SandboxQuery(metadata=expected), limit=100,
                                                  request_timeout=REQUEST_SECONDS)
        matches = []
        for _ in range(10):
            if not paginator.has_next:
                break
            matches.extend(item for item in await paginator.next_items() if item.sandbox_id == sid)
        require(not paginator.has_next and len(matches) == 1 and matches[0].metadata == expected,
                'async_list_identity_mismatch')

    def original(self, ledger, case, sid):
        info = self.info(sid)
        require(info and info['sandboxID'] == sid and info['metadata'] == metadata(ledger, case),
                'original_identity_mismatch')
        ledger.state['cases'][case]['originalInfo'] = info
        ledger.save()
        return info

    def unchanged(self, original):
        require(self.info(original['sandboxID']) == original, 'original_identity_or_lifetime_changed')

    def send_state(self, sandbox, identity, label):
        handle = sandbox.commands.connect(identity['pid'], timeout=REQUEST_SECONDS,
                                           request_timeout=REQUEST_SECONDS)
        try:
            require(handle.pid == identity['pid'], 'sync_command_attach_pid_mismatch')
            sandbox.commands.send_stdin(identity['pid'], identity['nonce'] + ':' + label + '\n',
                                        request_timeout=REQUEST_SECONDS)
        finally:
            handle.disconnect()

    async def asend_state(self, sandbox, identity, label):
        handle = await sandbox.commands.connect(identity['pid'], timeout=REQUEST_SECONDS,
                                                 request_timeout=REQUEST_SECONDS)
        try:
            require(handle.pid == identity['pid'], 'async_command_attach_pid_mismatch')
            await sandbox.commands.send_stdin(identity['pid'], identity['nonce'] + ':' + label + '\n',
                                              request_timeout=REQUEST_SECONDS)
        finally:
            await handle.disconnect()

    def case(self, case, row, grant, root, ledger):
        try:
            result = self._case(case, row, grant, root, ledger)
        except BaseException as primary:
            cleanup_custody(self, primary=primary)
            raise
        cleanup_custody(self)
        return result

    def _case(self, case, row, grant, root, ledger):
        expected = metadata(ledger, case)
        require(grant % 1000 == 0, 'whole_second_original_lifetime_required')
        if case == 'javascript-create':
            created = bridge(self.fixture, ledger, case, 'create',
                             {'metadata': expected, 'timeoutMs': grant, 'root': root,
                              'setupCommand': setup_command(root, grant // 1000),
                              'identityCommand': identity_command(root), 'fileStat': file_stat_fixture(root),
                              'fileLifecycle': file_lifecycle_fixture(root)})
            sid = row['sandboxID']
            original = self.original(ledger, case, sid)
            from datetime import datetime
            js_original = {**original, 'endAt': datetime.fromisoformat(original['endAt']).isoformat(timespec='milliseconds').replace('+00:00', 'Z')}
            require(created['originalInfo'] == js_original, 'javascript_original_descriptor_changed')
            sandbox = self.client.Sandbox.connect(sid, request_timeout=REQUEST_SECONDS)
            self.handles.append(sandbox)
            require(sandbox.sandbox_id == sid, 'sync_connect_replaced_identity')
            identity = json.loads(self.command(sandbox, identity_command(root)).stdout)
            data = bytes(sandbox.files.read(root + '/bytes', format='bytes', request_timeout=REQUEST_SECONDS))
            require(identity == created['identity'] and base64.b64encode(data).decode() == created['bytes'],
                    'javascript_to_python_sync_state_mismatch')
            self.file_stat_cycle(sandbox, root, existing=True)
            row['watchProofs'] = {'javascript': created['watchProof'],
                                  'pythonSync': sync_cycle(self, sandbox, root)}
            ledger.save()
            self.await_(self.file_lifecycle_cycle(sandbox, root))
            self.exact_exit(sandbox)
            data += b'\x00python-sync\xff'
            sandbox.files.write(root + '/bytes', data, request_timeout=REQUEST_SECONDS)
            self.send_state(sandbox, identity, 'python-sync')
            data = self.await_(self.async_visit(sid, root, identity, data))
            row['watchProofs']['pythonAsync'] = self.last_async_watch
            ledger.save()
            self.unchanged(original)
            bridge(self.fixture, ledger, case, 'confirm',
                   {'sandboxID': sid, 'root': root, 'identity': identity,
                    'bytes': base64.b64encode(data).decode(), 'identityCommand': identity_command(root),
                    'stateCommand': command_state_command(root, [identity['nonce'] + ':' + name
                                                                 for name in ('javascript-origin', 'python-sync', 'python-async')]),
                    'originalInfo': original, 'fileStat': file_stat_fixture(root),
                    'fileLifecycle': file_lifecycle_fixture(root)})
            self.unchanged(original)
            return
        if case == 'python-async':
            self.await_(self.async_case(case, row, grant, root, ledger, expected))
            return
        sandbox = self.client.Sandbox.create(template=self.fixture['templateID'], timeout=grant // 1000,
                                              metadata=expected, retries=0)
        ledger.accepted(case, sandbox.sandbox_id)
        self.handles.append(sandbox)
        original = self.original(ledger, case, sandbox.sandbox_id)
        if case == 'original-expiry':
            self.expiry(sandbox, root, original, ledger, case, grant)
            return
        self.exact_exit(sandbox)
        self.list_identity(sandbox.sandbox_id, expected)
        process = sandbox.commands.run(setup_command(root, grant // 1000), background=True, stdin=True,
                                       user='user', timeout=grant // 1000, request_timeout=REQUEST_SECONDS)
        process.disconnect()
        identity = json.loads(self.command(sandbox, identity_command(root)).stdout)
        require(identity['pid'] == process.pid, 'sync_background_pid_mismatch')
        self.file_stat_cycle(sandbox, root)
        self.await_(self.file_lifecycle_cycle(sandbox, root))
        row['watchProofs'] = {'pythonSync': sync_cycle(self, sandbox, root)}
        ledger.save()
        self.send_state(sandbox, identity, 'python-origin')
        data = bytes(sandbox.files.read(root + '/bytes', format='bytes', request_timeout=REQUEST_SECONDS))
        require(len(data) == 768 and data[-256:] == bytes(range(256)), 'sync_binary_guest_bytes_mismatch')
        sandbox.files.write(root + '/bytes', data + b'\x00python-origin\xff', request_timeout=REQUEST_SECONDS)
        data += b'\x00python-origin\xff'
        returned = bridge(self.fixture, ledger, case, 'visit',
                          {'sandboxID': sandbox.sandbox_id, 'root': root, 'identity': identity,
                           'bytes': base64.b64encode(data).decode(), 'identityCommand': identity_command(root),
                           'stateCommand': command_state_command(root, [identity['nonce'] + ':python-origin',
                                                                       identity['nonce'] + ':javascript']),
                           'originalInfo': original, 'fileStat': file_stat_fixture(root),
                           'fileLifecycle': file_lifecycle_fixture(root)})
        row['watchProofs']['javascript'] = returned['watchProof']
        ledger.save()
        require(json.loads(self.command(sandbox, identity_command(root)).stdout) == identity,
                'sync_process_identity_changed')
        require(bytes(sandbox.files.read(root + '/bytes', format='bytes', request_timeout=REQUEST_SECONDS))
                == data + b'\x00javascript\xff', 'javascript_to_sync_binary_readback_mismatch')
        require(returned['identity'] == identity, 'javascript_process_identity_changed')
        self.command(sandbox, command_state_command(root, [identity['nonce'] + ':python-origin',
                                                          identity['nonce'] + ':javascript']))
        self.unchanged(original)
        self.previous_token = self.token(original)

    async def async_case(self, case, row, grant, root, ledger, expected):
        sandbox = await self.client.AsyncSandbox.create(template=self.fixture['templateID'],
                                                        timeout=grant // 1000, metadata=expected, retries=0)
        ledger.accepted(case, sandbox.sandbox_id)
        self.handles.append(sandbox)
        original = self.view(await sandbox.get_info(request_timeout=REQUEST_SECONDS))
        require(original['sandboxID'] == sandbox.sandbox_id and original['metadata'] == expected,
                'async_original_metadata_mismatch')
        row['originalInfo'] = original
        ledger.save()
        await self.aexact_exit(sandbox)
        await self.alist_identity(sandbox.sandbox_id, expected)
        process = await sandbox.commands.run(setup_command(root, grant // 1000), background=True, stdin=True,
                                             user='user', timeout=grant // 1000, request_timeout=REQUEST_SECONDS)
        await process.disconnect()
        identity = json.loads((await self.acommand(sandbox, identity_command(root))).stdout)
        require(identity['pid'] == process.pid, 'async_background_pid_mismatch')
        await self.afile_stat_cycle(sandbox, root)
        await self.file_lifecycle_cycle(sandbox, root, asynchronous=True)
        row['watchProofs'] = {'pythonAsync': await async_cycles(self, sandbox, root)}
        ledger.save()
        await self.asend_state(sandbox, identity, 'python-origin')
        data = bytes(await sandbox.files.read(root + '/bytes', format='bytes', request_timeout=REQUEST_SECONDS))
        require(len(data) == 768 and data[-256:] == bytes(range(256)), 'async_binary_guest_bytes_mismatch')
        data += b'\x00python-origin\xff'
        await sandbox.files.write(root + '/bytes', data, request_timeout=REQUEST_SECONDS)
        returned = bridge(self.fixture, ledger, case, 'visit',
               {'sandboxID': sandbox.sandbox_id, 'root': root, 'identity': identity,
                'bytes': base64.b64encode(data).decode(), 'identityCommand': identity_command(root),
                'stateCommand': command_state_command(root, [identity['nonce'] + ':python-origin',
                                                            identity['nonce'] + ':javascript']),
                'originalInfo': original, 'fileStat': file_stat_fixture(root),
                'fileLifecycle': file_lifecycle_fixture(root)})
        row['watchProofs']['javascript'] = returned['watchProof']
        ledger.save()
        require(json.loads((await self.acommand(sandbox, identity_command(root))).stdout) == identity,
                'async_process_identity_changed')
        require(bytes(await sandbox.files.read(root + '/bytes', format='bytes', request_timeout=REQUEST_SECONDS))
                == data + b'\x00javascript\xff', 'javascript_to_async_binary_readback_mismatch')
        await self.acommand(sandbox, command_state_command(root, [identity['nonce'] + ':python-origin',
                                                                identity['nonce'] + ':javascript']))
        require(self.view(await sandbox.get_info(request_timeout=REQUEST_SECONDS)) == original,
                'async_original_identity_or_lifetime_changed')

    async def async_visit(self, sid, root, identity, data):
        sandbox = await self.client.AsyncSandbox.connect(sid, request_timeout=REQUEST_SECONDS)
        self.handles.append(sandbox)
        require(sandbox.sandbox_id == sid, 'async_connect_replaced_identity')
        require(json.loads((await self.acommand(sandbox, identity_command(root))).stdout) == identity,
                'javascript_to_python_async_process_mismatch')
        require(bytes(await sandbox.files.read(root + '/bytes', format='bytes', request_timeout=REQUEST_SECONDS))
                == data, 'sync_to_async_binary_readback_mismatch')
        await self.aexact_exit(sandbox)
        await self.afile_stat_cycle(sandbox, root, existing=True)
        await self.file_lifecycle_cycle(sandbox, root, asynchronous=True)
        self.last_async_watch = await async_cycles(self, sandbox, root)
        data += b'\x00python-async\xff'
        await sandbox.files.write(root + '/bytes', data, request_timeout=REQUEST_SECONDS)
        await self.asend_state(sandbox, identity, 'python-async')
        await self.acommand(sandbox, command_state_command(root, [identity['nonce'] + ':' + name
                                                                 for name in ('javascript-origin', 'python-sync', 'python-async')]))
        return data

    def http(self, origin, path, headers, body=None):
        request = urllib.request.Request(origin + path, data=body, headers=headers,
                                         method='POST' if body is not None else 'GET')
        try:
            with self.opener.open(request, timeout=REQUEST_SECONDS) as response:
                data = response.read(65537)
                require(len(data) <= 65536, 'http_response_bound_exceeded')
                return response.status, data
        except urllib.error.HTTPError as error:
            try:
                data = error.read(65537)
                require(len(data) <= 65536, 'http_response_bound_exceeded')
                return error.code, data
            finally:
                error.close()

    def token(self, original):
        sid = original['sandboxID']
        self.unchanged(original)
        status, body = self.http(self.fixture['apiUrl'], '/v2/sandboxes/' + sid + '/connect',
                                 {'X-API-KEY': self.fixture['apiKey'], 'Content-Type': 'application/json'}, b'{}')
        require(status == 200, 'public_token_connect_failed')
        descriptor = json.loads(body)
        require(descriptor.get('sandboxID') == sid and descriptor.get('templateID') == original['templateID']
                and descriptor.get('envdVersion') == original['envdVersion'], 'public_descriptor_changed')
        token = descriptor.get('envdAccessToken')
        require(isinstance(token, str) and token, 'public_observed_token_required')
        self.unchanged(original)
        return token

    def raw_lifecycle_positive(self, sandbox, sid, token, root):
        fixture = file_lifecycle_fixture(root + '/raw-positive')

        def command(source):
            result = self.command(sandbox, source, user='user')
            require(result.exit_code == 0 and result.stderr == '', 'guest_lifecycle_command_failed')
            return result.stdout

        def positive(rpc, request):
            status, body = self.raw_filesystem(sid, token, rpc, request)
            require(status == 200, 'positive_original_token_filesystem_required')
            value = json.loads(body)
            require(isinstance(value, dict), 'raw_filesystem_positive_payload_invalid')
            return value

        def entry(actual, path):
            from datetime import datetime
            expected = file_stat_observation(command(file_stat_command(path)))
            require(isinstance(actual, dict), 'raw_filesystem_entry_mismatch')
            for key in ('name', 'path', 'permissions', 'owner', 'group'):
                require(actual.get(key) == expected[key], 'raw_filesystem_entry_mismatch')
            require(actual.get('type') == {'file': 'FILE_TYPE_FILE', 'dir': 'FILE_TYPE_DIRECTORY'}[expected['type']]
                    and int(actual.get('size', 0)) == expected['size']
                    and actual.get('mode', 0) == expected['mode']
                    and int(datetime.fromisoformat(actual['modifiedTime'].replace('Z', '+00:00')).timestamp())
                    == expected['modifiedSeconds'], 'raw_filesystem_entry_mismatch')

        def snapshot():
            return command(fixture['snapshotCommand'])

        def bytes_at(path):
            return bytes(sandbox.files.read(path, format='bytes', user='user',
                                             request_timeout=REQUEST_SECONDS))

        command(fixture['setupCommand'])
        entry(positive('MakeDir', {'path': fixture['directory']}).get('entry'), fixture['directory'])
        require(command(fixture['directorySnapshotCommand']).startswith('D\t.\t'),
                'raw_mkdir_no_guest_effect')
        command(fixture['populateCommand'])
        before_list = snapshot()
        direct = {fixture['root'] + '/' + line.split('\t')[1]
                  for line in before_list.splitlines()
                  if line.split('\t')[1].startswith('items/')
                  and line.split('\t')[1].count('/') == 1}
        entries = positive('ListDir', {'path': fixture['directory'], 'depth': 1}).get('entries')
        require(isinstance(entries, list) and len(entries) == len(direct)
                and {item.get('path') for item in entries} == direct
                and direct == {item['path'] for item in fixture['entries']},
                'raw_list_inventory_mismatch')
        for item in entries:
            entry(item, item['path'])
        require(snapshot() == before_list, 'raw_list_changed_tree')
        entry(positive('Move', {'source': fixture['binary'], 'destination': fixture['moved']}).get('entry'),
              fixture['moved'])
        tree = snapshot()
        require('\titems/z.bin\t' not in tree and '\titems/renamed.bin\t' in tree
                and bytes_at(fixture['moved']) == b'\x00a\xff', 'raw_move_no_guest_effect')
        positive('Remove', {'path': fixture['child']})
        tree = snapshot()
        require('\titems/child\t' not in tree and '\titems/child/' not in tree
                and '\titems/a.empty\t' in tree and '\titems/renamed.bin\t' in tree
                and bytes_at(fixture['moved']) == b'\x00a\xff'
                and bytes_at(fixture['empty']) == b''
                and bytes_at(fixture['sentinel']) == b'sentinel'
                and bytes_at(fixture['collision']) == b'collision', 'raw_remove_scope_mismatch')
        return {rpc: True for rpc in ('MakeDir', 'ListDir', 'Move', 'Remove')}

    def reject_filesystem_mutations(self, sid, token, requests, observe, protected_paths):
        """Pair every raw refusal with independent actual guest membership/bytes."""
        for rpc, request in requests.items():
            before = observe()
            status, _ = self.raw_filesystem(sid, token, rpc, request, protected_paths=protected_paths)
            after = observe()
            require(before == after, 'denied_filesystem_changed_tree')
            require(status == 401, 'negative_filesystem_operation_succeeded_or_wrong_status')


    def expiry(self, sandbox, root, original, ledger, case, grant):
        sid = sandbox.sandbox_id
        # Public HTTP descriptor/token observations are distinct from opaque SDK handles.
        token = self.token(original)
        async_sandbox = self.await_(self.client.AsyncSandbox.connect(sid, request_timeout=REQUEST_SECONDS))
        self.handles.append(async_sandbox)
        sync_sandbox = self.client.Sandbox.connect(sid, request_timeout=REQUEST_SECONDS)
        self.handles.append(sync_sandbox)
        require(self.token(original) == token, 'public_descriptor_token_changed')
        sandbox.files.write('/tmp/sdk-python-expiry', b'original', request_timeout=REQUEST_SECONDS)
        require(self.command(sync_sandbox, 'true').exit_code == 0, 'preexpiry_sync_process_failed')
        require(self.await_(self.acommand(async_sandbox, 'true')).exit_code == 0,
                'preexpiry_async_process_failed')
        self.file_stat_cycle(sandbox, root)
        fixture = file_stat_fixture(root)
        observed = self.file_stats(sync_sandbox, fixture)
        self.await_(self.afile_stats(async_sandbox, fixture))
        stat_path = fixture['entries'][0]['path']
        status, body = self.raw_filesystem(sid, token, 'Stat', {'path': stat_path})
        entry = json.loads(body).get('entry', {}) if status == 200 else {}
        preexpiry_stat = (status == 200 and entry.get('path') == stat_path
                         and entry.get('name') == observed[0]['name']
                         and entry.get('type') == 'FILE_TYPE_FILE'
                         and int(entry.get('size', -1)) == observed[0]['size']
                         and entry.get('mode') == observed[0]['mode'])
        require(preexpiry_stat, 'positive_original_token_stat_required')
        preexpiry_positive = {'Stat': preexpiry_stat,
                              **self.raw_lifecycle_positive(sandbox, sid, token, root)}
        wrong_tokens = (secrets.token_urlsafe(32), self.previous_token)
        watch_proof, watch_directory, sync_watch_directory, raw_watch_id, polling_custody = prepare_expiry(
            self, sandbox, sid, token, root, wrong_tokens)
        preexpiry_positive.update({rpc: True for rpc in
                                   ('CreateWatcher', 'GetWatcherEvents', 'RemoveWatcher', 'WatchDir')})
        watch_requests = {'CreateWatcher': {'path': watch_directory},
                          'GetWatcherEvents': {'watcherId': raw_watch_id},
                          'RemoveWatcher': {'watcherId': raw_watch_id}}
        ledger.state['cases'][case]['watchProofs'] = watch_proof
        ledger.save()
        denied = file_lifecycle_fixture(root + '/raw-denied')
        for command in (denied['setupCommand'],
                        guest_command('mkdir -- ' + shlex.quote(denied['directory'])),
                        denied['populateCommand']):
            result = self.command(sandbox, command, user='user')
            require(result.exit_code == 0 and result.stderr == '', 'guest_lifecycle_command_failed')
        requests = {'Stat': {'path': stat_path},
                    'MakeDir': {'path': denied['directory'] + '/new-directory'},
                    'ListDir': {'path': denied['directory'], 'depth': 1},
                    'Move': {'source': denied['binary'], 'destination': denied['moved']},
                    'Remove': {'path': denied['child']}}
        protected_paths = [denied[key] for key in
                           ('root', 'directory', 'sentinel', 'collision', 'binary', 'empty',
                            'child', 'grandchild', 'moved')]

        def observe_denied():
            result = self.command(sandbox, denied['snapshotCommand'], user='user')
            require(result.exit_code == 0 and result.stderr == '', 'guest_lifecycle_command_failed')
            require(result.stdout.startswith('D\t.\t'), 'denied_fixture_missing')
            return result.stdout

        self.reject_raw(sid, token, (200,))
        for wrong in wrong_tokens:
            require(isinstance(wrong, str) and wrong and wrong != token, 'foreign_prior_token_required')
            self.reject_raw(sid, wrong, (401,))
            self.reject_filesystem_mutations(sid, wrong, requests, observe_denied, protected_paths)
        must_deny(lambda: self.client.Sandbox.get_info(sid, api_key='invalid-' + secrets.token_hex(20),
                                                       request_timeout=REQUEST_SECONDS),
                  lambda error: isinstance(error, self.sdk.AuthenticationException))
        self.unchanged(original)
        row = ledger.state['cases'][case]
        row['publicObservedTokenSHA256'] = hashlib.sha256(token.encode()).hexdigest()
        row['foreignTokenScope'] = 'stale_prior_killed_instance_not_live_isolation'
        row['publicDescriptorStability'] = 'same_sid_template_envd_deadline_and_token_before_expiry'
        ledger.save()
        from datetime import datetime
        remaining = datetime.fromisoformat(original['endAt']).timestamp() - time.time() + 0.5
        require(0 < remaining <= grant / 1000 + 2, 'original_expiry_wait_bound')
        time.sleep(remaining)
        proof = self.reject_raw(sid, token, (401, 410))
        statuses = {}
        for rpc, request in requests.items():
            status, _ = self.raw_filesystem(sid, token, rpc, request, protected_paths=protected_paths)
            require(status in (401, 404, 410), 'negative_filesystem_operation_succeeded_or_wrong_status')
            statuses[rpc] = status
        for rpc, request in watch_requests.items():
            status, _ = self.raw_filesystem(sid, token, rpc, request,
                                             protected_paths=(watch_directory, raw_watch_id))
            require(status in (401, 404, 410), 'raw_watch_expiry_denial_required')
            statuses[rpc] = status
        status, response = open_stream(self, sid, token, watch_directory)
        if response is not None:
            response.close()
        require(status in (401, 404, 410), 'raw_watch_expiry_denial_required')
        statuses['WatchDir'] = status
        instance_absent = self.info(sid) is None
        require(instance_absent, 'terminal_token_requires_api_absence')
        typed = (self.sdk.AuthenticationException, self.sdk.SandboxNotRunningException)
        classifications = []
        def deny(operation):
            classifications.append(expiry_denial(operation, proof, typed, self.sdk.SandboxException))
        def deny_filesystem(rpc, operation):
            classifications.append(filesystem_expiry_denial(
                operation, statuses[rpc], instance_absent=instance_absent,
                preexpiry_positive=preexpiry_positive[rpc],
                typed_types=typed, opaque_type=self.sdk.SandboxException,
                not_found_type=self.sdk.FileNotFoundException))

        def operations(handle):
            opts = {'user': 'user', 'request_timeout': REQUEST_SECONDS}
            return {'Stat': lambda: handle.files.get_info(stat_path, **opts),
                    'MakeDir': lambda: handle.files.make_dir(requests['MakeDir']['path'], **opts),
                    'ListDir': lambda: handle.files.list(denied['directory'], depth=1, **opts),
                    'Move': lambda: handle.files.rename(denied['binary'], denied['moved'], **opts),
                    'Remove': lambda: handle.files.remove(denied['child'], **opts)}
        for handle in (sandbox, sync_sandbox):
            deny(lambda: self.command(handle, 'true'))
            deny(lambda: handle.files.read('/tmp/sdk-python-expiry', format='bytes',
                                           request_timeout=REQUEST_SECONDS))
            for rpc, operation in operations(handle).items():
                deny_filesystem(rpc, operation)
        deny(lambda: self.await_(self.acommand(async_sandbox, 'true')))
        deny(lambda: self.await_(async_sandbox.files.read('/tmp/sdk-python-expiry', format='bytes',
                                                         request_timeout=REQUEST_SECONDS)))
        for rpc, operation in operations(async_sandbox).items():
            deny_filesystem(rpc, lambda operation=operation: self.await_(operation()))
        deny_filesystem('GetWatcherEvents',
                        lambda: polling_custody['handle'].get_new_events(request_timeout=REQUEST_SECONDS))
        deny_filesystem('RemoveWatcher', lambda: stop_polling(polling_custody))
        # Authoritative absence was established above on this original VM.
        # This closes final custody only, never a midlife kernel-stop claim.
        polling_custody['stop'] = 'original_vm_absent'
        for handle in (sandbox, sync_sandbox):
            deny_filesystem('CreateWatcher', lambda handle=handle: handle.files.watch_dir(
                sync_watch_directory, user='user', request_timeout=REQUEST_SECONDS))
        deny_filesystem('WatchDir', lambda: self.await_(async_sandbox.files.watch_dir(
            sync_watch_directory, lambda event: None, user='user', request_timeout=REQUEST_SECONDS, timeout=10)))
        require(hashlib.sha256(token.encode()).hexdigest() == row['publicObservedTokenSHA256'],
                'public_observed_token_changed')
        row['expiryDenial'] = 'retained_original_handles_process_file_stat_lifecycle_and_watch'
        row['sdkErrorClassification'] = 'opaque' if 'opaque' in classifications else 'typed'
        row['rawOriginalTokenExpiryStatuses'] = list(proof)
        row['rawOriginalTokenFilesystemExpiryStatuses'] = statuses
        ledger.save()

    def reject_raw(self, sid, token, accepted):
        headers = {'E2b-Sandbox-Id': sid, 'E2b-Sandbox-Port': '49983', 'X-Access-Token': token}
        file_status, _ = self.http(self.fixture['sandboxUrl'], '/files?path=/tmp/sdk-python-expiry', headers)
        require(file_status in accepted, 'negative_file_operation_succeeded_or_wrong_status')
        request = json.dumps({'process': {'cmd': '/bin/true', 'args': [], 'envs': {}}}).encode()
        framed = b'\x00' + len(request).to_bytes(4, 'big') + request
        process_status, _ = self.http(self.fixture['sandboxUrl'], '/process.Process/Start',
                                     {**headers, 'Content-Type': 'application/connect+json',
                                      'Connect-Protocol-Version': '1'}, framed)
        require(process_status in accepted, 'negative_process_operation_succeeded_or_wrong_status')
        return file_status, process_status

    @staticmethod
    def filesystem_headers(sid, token):
        return {'E2b-Sandbox-Id': sid, 'E2b-Sandbox-Port': '49983', 'X-Access-Token': token,
                'Content-Type': 'application/json', 'Connect-Protocol-Version': '1',
                'Authorization': 'Basic ' + base64.b64encode(b'user:').decode()}

    @staticmethod
    def filesystem_denial(status, body, protected_paths):
        # Exact source-verified relay pairs only, never arbitrary plaintext.
        relay_denial = {401: b'invalid sandbox credentials\n', 410: b'sandbox expired\n'}
        if body and body == relay_denial.get(status):
            return
        if status in (401, 404, 410) and body:
            try:
                denial = json.loads(body)
            except (ValueError, UnicodeError):
                raise Failure('raw_filesystem_denial_payload_invalid') from None
            require(isinstance(denial, dict) and set(denial) <= {'code', 'message'}
                    and isinstance(denial.get('message', ''), str),
                    'raw_filesystem_denial_payload_invalid')
            code = denial.get('code', status)
            connect_code = {401: 'unauthenticated', 404: 'not_found'}.get(status)
            require((type(code) is int and code == status)
                    or (type(code) is str and code == connect_code),
                    'raw_filesystem_denial_payload_invalid')
            identifiers = [part for path in protected_paths for part in path.split('/') if part]
            require(not any(part in denial.get('message', '') for part in identifiers),
                    'raw_filesystem_denial_payload_invalid')

    def raw_filesystem(self, sid, token, rpc, request, *, protected_paths=()):
        fields = {'Stat': {'path'}, 'MakeDir': {'path'}, 'ListDir': {'path', 'depth'},
                  'Move': {'source', 'destination'}, 'Remove': {'path'},
                  'CreateWatcher': {'path'}, 'GetWatcherEvents': {'watcherId'},
                  'RemoveWatcher': {'watcherId'}}
        require(rpc in fields and isinstance(request, dict) and set(request) == fields[rpc],
                'raw_filesystem_request_invalid')
        paths = [value for key, value in request.items() if key in ('path', 'source', 'destination')]
        require(all(isinstance(path, str) and path.startswith('/') for path in paths),
                'raw_filesystem_request_invalid')
        if 'watcherId' in request:
            require(isinstance(request['watcherId'], str) and 0 < len(request['watcherId']) <= 256,
                    'raw_filesystem_request_invalid')
        status, body = self.http(self.fixture['sandboxUrl'], '/filesystem.Filesystem/' + rpc,
                                 self.filesystem_headers(sid, token), json.dumps(request).encode())
        self.filesystem_denial(status, body, (*paths, *protected_paths))
        return status, body

    def close(self):
        self.loop.close()

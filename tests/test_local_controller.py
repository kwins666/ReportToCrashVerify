"""Tests for the developer-only local controller process boundary.

All execution here is fake/in-process. No Docker, target program or network
socket is started by these tests.
"""

import json
import os
import socket
import contextlib
import io
import tempfile
import threading
import time
import unittest
from unittest import mock
from pathlib import Path

import controller_client as client
from tools.controller import local_operator as operator_module
from tools.controller import local_server as server_module
from tools.controller.local_runtime import LocalExecutionBackend, project_job
from tools.controller.approval import ApprovalAuthority
from tests import test_execution_jobs as job_fixtures


PLAN_ID = 'a' * 64


def _raw_request(payload):
    return json.dumps(payload, separators=(',', ':')).encode('utf-8') + b'\n'


def _round_trip(path, raw, *, limit=4096):
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.settimeout(3)
    try:
        connection.connect(str(path))
        connection.sendall(raw)
        data = b''
        while len(data) <= limit:
            chunk = connection.recv(4096)
            if not chunk:
                break
            data += chunk
            if b'\n' in data:
                break
        return data
    finally:
        connection.close()


class BoundServer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.workspace = self.root / 'workspace'
        self.workspace.mkdir()
        self.socket_path = self.root / 'controller.sock'
        self.backend = LocalControllerServerTestBackend()
        self.server = server_module.LocalControllerServer(
            socket_path=self.socket_path,
            workspace_root=self.workspace,
            backend=self.backend,
        )

    def tearDown(self):
        try:
            self.server.close()
        finally:
            self.tmp.cleanup()

    def start(self):
        self.server.bind()
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: thread.join(3))


class ProtocolTests(BoundServer):
    def test_real_client_status_round_trip(self):
        self.start()
        response = client.ControllerClient(str(self.socket_path), timeout=3).status()
        self.assertEqual(response['schema_version'], 2)
        self.assertEqual(response['operation'], 'status')
        self.assertEqual(response['status'], 'READY')
        self.assertIs(response['executed'], False)
        self.assertIs(response['ok'], True)
        self.assertEqual(self.backend.calls, ['status'])

    def test_strict_request_rules_never_dispatch(self):
        self.start()
        bad_requests = [
            _raw_request({'schema_version': 2, 'operation': 'status',
                          'request_id': 'req-' + 'b' * 32, 'extra': 1}),
            (b'{"schema_version":2,"operation":"status","request_id":"req-'
             + b'b' * 32 + b'","request_id":"req-' + b'c' * 32 + b'"}\n'),
            b'{"schema_version":2,"operation":"status","request_id":"req-' + b'b' * 32 + b'","x":NaN}\n',
            _raw_request({'schema_version': 2, 'operation': 'execute',
                          'request_id': 'req-' + 'b' * 32, 'plan_id': PLAN_ID,
                          'intent': 'build', 'command': 'id'}),
            _raw_request({'schema_version': 2, 'operation': 'cancel',
                          'request_id': 'req-' + 'b' * 32, 'plan_id': 'bad'}),
            b' ' * (server_module.MAX_REQUEST_BYTES + 1) + b'\n',
        ]
        for raw in bad_requests:
            with self.subTest(raw=raw[:80]):
                response = _round_trip(self.socket_path, raw)
                self.assertFalse(response.endswith(b'"status":"OK"\n'))
        first = _raw_request({'schema_version': 2, 'operation': 'status',
                              'request_id': 'req-' + 'b' * 32})
        self.assertEqual(_round_trip(self.socket_path, first + b'junk\n'), b'')
        self.assertEqual(self.backend.calls, [])

    def test_response_identity_is_echoed_and_extra_fields_stripped(self):
        self.backend.execute_result = {
            'status': 'COMPLETED', 'ok': True, 'executed': True,
            'finding_ids': ['FIND-001'], 'secret': 'must-not-leak',
        }
        self.start()
        response = client.ControllerClient(str(self.socket_path), timeout=3).execute_job(
            PLAN_ID, 'FIND-001', run_id='run-1')
        self.assertEqual(response['plan_id'], PLAN_ID)
        self.assertEqual(response['run_id'], 'run-1')
        self.assertIn('FIND-001', response['finding_ids'])
        self.assertNotIn('secret', response)

    def test_missing_newline_and_trailing_data_close_without_dispatch(self):
        self.start()
        request = _raw_request({'schema_version': 2, 'operation': 'status',
                                'request_id': 'req-' + 'b' * 32})
        self.assertEqual(_round_trip(self.socket_path, request[:-1]), b'')
        self.assertEqual(_round_trip(self.socket_path, request + b'{}'), b'')
        self.assertEqual(self.backend.calls, [])


class SocketSafetyTests(BoundServer):
    def test_socket_permissions_and_cleanup(self):
        self.server.bind()
        info = os.lstat(self.socket_path)
        self.assertTrue(stat_is_socket(info.st_mode))
        self.assertEqual(info.st_uid, os.getuid())
        self.assertEqual(stat_mode(info.st_mode), 0o600)
        self.server.close()
        self.assertFalse(self.socket_path.exists())

    def test_preexisting_path_and_symlink_are_not_removed(self):
        self.socket_path.write_text('foreign')
        with self.assertRaises(server_module.LocalControllerServerError):
            self.server.bind()
        self.assertEqual(self.socket_path.read_text(), 'foreign')
        self.socket_path.unlink()
        other = self.root / 'other.sock'
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(str(other))
        self.addCleanup(s.close)
        os.symlink(other, self.socket_path)
        with self.assertRaises(server_module.LocalControllerServerError):
            self.server.bind()
        self.assertTrue(self.socket_path.is_symlink())
        self.socket_path.unlink()

    def test_close_never_unlinks_replacement_inode(self):
        self.server.bind()
        original = self.server._identity
        self.socket_path.unlink()
        self.socket_path.write_text('new-file')
        self.server.close()
        self.assertTrue(self.socket_path.is_file())
        self.assertEqual(self.socket_path.read_text(), 'new-file')
        self.assertNotEqual(original, None)

    def test_socket_inside_workspace_or_relative_is_rejected(self):
        for bad in (self.workspace / 'c.sock', Path('relative.sock')):
            with self.subTest(bad=bad):
                with self.assertRaises(server_module.LocalControllerServerError):
                    bad_server = server_module.LocalControllerServer(
                        socket_path=bad, workspace_root=self.workspace,
                        backend=self.backend)
                    bad_server.bind()


class ConcurrencyTests(BoundServer):
    def test_second_connection_cancels_while_execute_is_blocked(self):
        self.backend.block_execute = True
        self.start()
        endpoint = str(self.socket_path)
        first = client.ControllerClient(endpoint, timeout=4)
        second = client.ControllerClient(endpoint, timeout=4)

        def run_execute():
            self.backend.execute_response = first.execute_job(PLAN_ID, 'FIND-001', run_id='run-1')
        worker = threading.Thread(target=run_execute)
        worker.start()
        self.assertTrue(self.backend.started.wait(2))
        cancelled = second.cancel_job(PLAN_ID, run_id='run-1')
        worker.join(3)
        self.assertFalse(worker.is_alive())
        self.assertEqual(cancelled['status'], 'CANCELLED')
        self.assertEqual(self.backend.execute_response['status'], 'CANCELLED')
        self.assertEqual(self.backend.calls, ['execute', 'cancel'])


class LocalControllerServerTestBackend:
    """Small protocol-only backend. It never executes a process."""

    def __init__(self):
        self.calls = []
        self.execute_result = None
        self.block_execute = False
        self.started = threading.Event()
        self._cancelled = threading.Event()

    def status(self, request):
        self.calls.append('status')
        return {'ok': True, 'status': 'READY', 'executed': False, 'available': True}

    def execute(self, request):
        self.calls.append('execute')
        if self.block_execute:
            self.started.set()
            self._cancelled.wait(3)
            return {'ok': False, 'status': 'CANCELLED', 'executed': False,
                    'finding_ids': [request['finding_id']]}
        result = self.execute_result or {
            'ok': True, 'status': 'COMPLETED', 'executed': True,
            'finding_ids': [request['finding_id']],
        }
        return dict(result)

    def cancel(self, request):
        self.calls.append('cancel')
        self._cancelled.set()
        return {'ok': True, 'status': 'CANCELLED', 'executed': False}


def stat_is_socket(mode):
    import stat
    return stat.S_ISSOCK(mode)


def stat_mode(mode):
    import stat
    return stat.S_IMODE(mode)


class LocalExecutionBackendTests(job_fixtures.JobsTestBase):
    def make_backend(self, *, issue=True):
        self.harness = self.run_harness(issue=issue)
        self.jobs = self.harness.jobs()
        return LocalExecutionBackend(
            jobs=self.jobs, principal=job_fixtures.PRINCIPAL,
            run_id=job_fixtures.RUN_ID, clock=self.harness.clock)

    def execute_request(self, backend):
        return backend.execute({
            'operation': 'execute', 'plan_id': self.harness.plan_id,
            'finding_id': 'FIND-001', 'finding_ids': ['FIND-001'],
            'run_id': job_fixtures.RUN_ID,
        })

    def test_missing_grant_blocks_before_probe_or_executor(self):
        backend = self.make_backend(issue=False)
        response = self.execute_request(backend)
        self.assertEqual(response['status'], 'NEED_AUTHORIZATION')
        self.assertIs(response['executed'], False)
        self.assertEqual(self.harness.build_fake.probe_count, 0)
        self.assertEqual(self.harness.build_fake.prepare_count, 0)
        self.assertEqual(self.harness.build_fake.run_count, 0)

    def test_fake_job_projects_exit_and_never_claims_real_execution(self):
        backend = self.make_backend()
        response = self.execute_request(backend)
        self.assertEqual(response['status'], 'COMPLETED')
        self.assertIs(response['executed'], False)
        self.assertIs(response['executed_real'], False)
        self.assertIs(response['simulated'], True)
        self.assertEqual(response['test']['exit_code'], 0)
        self.assertEqual(response['finding_ids'], ['FIND-001'])

    def test_wrong_run_and_legacy_intent_are_rejected_before_job_lookup(self):
        backend = self.make_backend()
        wrong = backend.execute({
            'operation': 'execute', 'plan_id': self.harness.plan_id,
            'finding_id': 'FIND-001', 'finding_ids': ['FIND-001'],
            'run_id': 'wrong-run'})
        legacy = backend.execute({
            'operation': 'execute', 'plan_id': self.harness.plan_id,
            'intent': 'build'})
        self.assertEqual(wrong['code'], 'RUN_IDENTITY_MISMATCH')
        self.assertEqual(legacy['code'], 'LEGACY_INTENT_UNSUPPORTED')
        self.assertEqual(self.harness.build_fake.probe_count, 0)

    def test_projection_strips_commands_logs_and_unknown_fields(self):
        result = project_job({
            'status': 'COMPLETED', 'ok': True, 'executed': True,
            'executed_real': True, 'private': 'secret',
            'command': 'cat secret',
            'build': {'status': 'COMPLETED', 'exit_code': 0,
                      'commands': [['secret-argv']], 'log': 'secret-log'},
            'test': {'status': 'EXECUTION_FAILED', 'exit_code': 7,
                     'resource_ids': ['secret-container']},
            'finding_ids': ['FIND-001'],
        })
        self.assertNotIn('private', result)
        self.assertNotIn('command', result)
        self.assertNotIn('commands', result['build'])
        self.assertNotIn('log', result['build'])
        self.assertNotIn('resource_ids', result['test'])
        self.assertEqual(result['test']['exit_code'], 7)


class _FakeJobs:
    def __init__(self, job_id='job-' + '1' * 32):
        self.job_id = job_id
        self.cancelled = []

    def job_id_for(self, plan_id):
        return self.job_id

    def cancel(self, job_id, *, now):
        self.cancelled.append((job_id, now))
        return {'job_id': job_id, 'status': 'CANCELLED', 'ok': True,
                'executed': False, 'cleanup': 'CLEAN'}

    def submit(self, *args, **kwargs):
        raise AssertionError('submit must not be called')


class BackendCancelMappingTests(unittest.TestCase):
    def test_cancel_calls_only_the_lookup_job(self):
        jobs = _FakeJobs()
        backend = LocalExecutionBackend(
            jobs=jobs, principal='developer', run_id='run-1', clock=lambda: 123)
        result = backend.cancel({'operation': 'cancel', 'plan_id': PLAN_ID,
                                 'run_id': 'run-1'})
        self.assertEqual(result['status'], 'CANCELLED')
        self.assertEqual(result['job_id'], jobs.job_id)
        self.assertEqual(jobs.cancelled, [(jobs.job_id, 123)])

    def test_cancel_unknown_job_has_no_side_effect(self):
        jobs = _FakeJobs()
        jobs.job_id = None
        backend = LocalExecutionBackend(
            jobs=jobs, principal='developer', run_id='run-1', clock=lambda: 1)
        result = backend.cancel({'operation': 'cancel', 'plan_id': PLAN_ID})
        self.assertEqual(result['code'], 'UNKNOWN_JOB')
        self.assertEqual(jobs.cancelled, [])


class ManualEntryPointTests(job_fixtures.JobsTestBase):
    def config(self, h):
        return {
            'schema_version': 1, 'development_only': True,
            'run_id': h.run_id, 'run_dir': str(h.run_dir),
            'workspace_root': str(h.workspace),
            'socket_path': str(self.root / 'controller.sock'),
            'state_dir': str(self.root / 'controller-state'),
            'principal': job_fixtures.PRINCIPAL,
            'expires_in_seconds': 600,
            'admin_max': job_fixtures.admin_policy(),
            'host_capacity': job_fixtures.host_capacity(),
            'image_catalog_path': str(job_fixtures.ROOT / 'tools/images/catalog.json'),
            'workspace_capacity_bytes': 1024 * 1024,
            'docker_executable': '/usr/bin/docker',
            'docker_host': 'unix:///tmp/example.sock',
        }

    def write_config(self, config):
        path = self.root / 'local-controller.json'
        path.write_text(json.dumps(config), encoding='utf-8')
        return path

    def test_serve_requires_explicit_development_flag_before_binding(self):
        harness = self.run_harness(issue=False)
        config = self.config(harness)
        path = self.write_config(config)
        call = lambda: server_module.main(['serve', '--config', str(path)])
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = call()
        self.assertEqual(code, 2)
        self.assertFalse(Path(config['socket_path']).exists())
        self.assertIn('DEVELOPMENT_FLAG_REQUIRED', output.getvalue())

    def test_denied_probe_creates_no_socket_or_job(self):
        harness = self.run_harness(issue=False)
        config = self.config(harness)
        path = self.write_config(config)

        class _DeniedExecutor:
            def probe(self):
                return {'ok': False, 'status': 'BLOCKED',
                        'code': 'DOCKER_ISOLATION_UNVERIFIED'}

        builder = lambda _config: (object(), _DeniedExecutor(), object())
        builder.load_config = lambda _path: config
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = server_module.main(
                ['serve', '--config', str(path), '--development-only'],
                runtime_builder=builder)
        self.assertEqual(code, 3)
        self.assertFalse(Path(config['socket_path']).exists())
        self.assertFalse((Path(config['state_dir']) / 'jobs').exists())
        self.assertIn('ENVIRONMENT_UNAVAILABLE', output.getvalue())

    def test_explicit_operator_grant_persists_and_reopens(self):
        harness = self.run_harness(issue=False)
        config = self.config(harness)
        config_path = self.write_config(config)
        plan_path = harness.plan_path / (harness.plan_id + '.json')
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = operator_module.main([
                'grant', '--config', str(config_path), '--plan', str(plan_path),
                '--actions', 'build,test', '--expires-in-seconds', '120'])
        envelope = json.loads(output.getvalue())
        self.assertEqual(code, 0)
        self.assertIs(envelope['success'], True)
        grant_id = envelope['data']['grant_id']
        reopened = ApprovalAuthority(
            store_dir=str(Path(config['state_dir']) / 'approvals'),
            workspace_root=str(harness.workspace))
        grant = reopened.get_grant(grant_id)
        self.assertEqual(grant['principal'], job_fixtures.PRINCIPAL)
        self.assertEqual(grant['actions'], ['build', 'test'])
        self.assertIs(grant['revoked'], False)
        self.assertNotIn('scope', envelope['data'])

    def test_socket_request_cannot_issue_or_widen_grant(self):
        harness = self.run_harness(issue=False)
        backend = LocalExecutionBackend(
            jobs=harness.jobs(), principal=job_fixtures.PRINCIPAL,
            run_id=harness.run_id, clock=harness.clock)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workspace = root / 'workspace'
            workspace.mkdir()
            server = server_module.LocalControllerServer(
                socket_path=root / 'controller.sock',
                workspace_root=workspace, backend=backend)
            server.bind()
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                raw = _raw_request({
                    'schema_version': 2, 'operation': 'execute',
                    'request_id': 'req-' + 'd' * 32,
                    'plan_id': harness.plan_id,
                    'finding_id': 'FIND-001',
                    'grant': 'attacker-supplied'})
                self.assertEqual(_round_trip(root / 'controller.sock', raw), b'')
            finally:
                server.close()
                thread.join(2)
        # No grant exists: a valid execute still fails before any executor.
        response = backend.execute({
            'plan_id': harness.plan_id, 'finding_id': 'FIND-001',
            'finding_ids': ['FIND-001'], 'run_id': harness.run_id})
        self.assertEqual(response['status'], 'NEED_AUTHORIZATION')
        self.assertEqual(harness.build_fake.probe_count, 0)


class RealSocketJobLifecycleTests(job_fixtures.JobsTestBase):
    def start_server(self, harness):
        jobs = harness.jobs()
        backend = LocalExecutionBackend(
            jobs=jobs, principal=job_fixtures.PRINCIPAL,
            run_id=harness.run_id, clock=harness.clock)
        path = self.root / 'controller.sock'
        server = server_module.LocalControllerServer(
            socket_path=path, workspace_root=harness.workspace,
            backend=backend)
        server.bind()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.close)
        self.addCleanup(lambda: thread.join(3))
        return jobs, path

    def test_authorized_socket_execute_returns_fake_job_and_no_real_claim(self):
        harness = self.run_harness()
        jobs, path = self.start_server(harness)
        response = client.ControllerClient(str(path), timeout=5).execute_job(
            harness.plan_id, 'FIND-001', run_id=harness.run_id)
        self.assertEqual(response['status'], 'COMPLETED')
        self.assertIs(response['executed'], False)
        self.assertIs(response['executed_real'], False)
        self.assertEqual(response['test']['exit_code'], 0)
        self.assertEqual(harness.build_fake.run_count, 1)
        self.assertEqual(harness.test_fake.run_count, 1)

    def test_delayed_cancel_arrives_on_second_connection(self):
        entered = threading.Event()
        release = threading.Event()
        harness = self.run_harness()

        def block_test(_executor, _prepared):
            entered.set()
            self.assertTrue(release.wait(5))

        harness.test_fake.on_run = block_test
        jobs, path = self.start_server(harness)
        endpoint = str(path)
        result = {}

        def execute():
            result['response'] = client.ControllerClient(
                endpoint, timeout=8).execute_job(
                    harness.plan_id, 'FIND-001', run_id=harness.run_id)

        worker = threading.Thread(target=execute)
        worker.start()
        self.assertTrue(entered.wait(3))
        cancel_response = client.ControllerClient(endpoint, timeout=4).cancel_job(
            harness.plan_id, run_id=harness.run_id)
        release.set()
        worker.join(5)
        self.assertFalse(worker.is_alive())
        # The cancel request can return while the active phase still owns
        # cleanup; only the finalized execute response may report CANCELLED.
        self.assertEqual(cancel_response['status'], 'TESTING')
        self.assertIs(cancel_response['executed'], False)
        self.assertEqual(result['response']['status'], 'CANCELLED')
        self.assertGreaterEqual(harness.test_fake.cancel_count, 1)
        self.assertIs(result['response']['executed'], False)
        self.assertEqual(result['response']['test']['cleanup'], 'CLEAN')

    def test_restart_with_terminal_state_does_not_launch_second_job(self):
        harness = self.run_harness()
        jobs, path = self.start_server(harness)
        endpoint = str(path)
        first = client.ControllerClient(endpoint, timeout=5).execute_job(
            harness.plan_id, 'FIND-001', run_id=harness.run_id)
        self.assertEqual(first['status'], 'COMPLETED')
        # Fresh server/backend/manager with the same durable run and authority.
        jobs2 = harness.jobs()
        backend2 = LocalExecutionBackend(
            jobs=jobs2, principal=job_fixtures.PRINCIPAL,
            run_id=harness.run_id, clock=harness.clock)
        second_path = self.root / 'controller-restarted.sock'
        server2 = server_module.LocalControllerServer(
            socket_path=second_path, workspace_root=harness.workspace,
            backend=backend2)
        server2.bind()
        thread2 = threading.Thread(target=server2.serve_forever, daemon=True)
        thread2.start()
        self.addCleanup(server2.close)
        self.addCleanup(lambda: thread2.join(3))
        second = client.ControllerClient(str(second_path), timeout=5).execute_job(
            harness.plan_id, 'FIND-001', run_id=harness.run_id)
        self.assertEqual(second['job_id'], first['job_id'])
        self.assertEqual(second['status'], 'COMPLETED')
        self.assertEqual(harness.build_fake.run_count, 1)
        self.assertEqual(harness.test_fake.run_count, 1)


class _RecoveryJobs:
    def __init__(self, result=None, error=None):
        self.calls = []
        self.result = result
        self.error = error

    def recover_and_finalize(self, *, job_id, now):
        self.calls.append((job_id, now))
        if self.error is not None:
            raise self.error
        return dict(self.result or {
            'job_id': job_id, 'status': 'CANCELLED',
            'code': 'CONTROLLER_INTERRUPTED', 'cleanup': 'CLEAN',
            'reconciled': True, 'settled': True})

    def submit(self, *args, **kwargs):
        raise AssertionError('recovery must not submit a job')

    def cancel(self, *args, **kwargs):
        raise AssertionError('recovery must not cancel a job')

    def recover(self, *args, **kwargs):
        raise AssertionError('startup must use recover_and_finalize')


class StartupRecoveryTests(job_fixtures.JobsTestBase):
    JOB_ID = 'job-' + 'e' * 32

    def config(self, h):
        return {
            'schema_version': 1, 'development_only': True,
            'run_id': h.run_id, 'run_dir': str(h.run_dir),
            'workspace_root': str(h.workspace),
            'socket_path': str(self.root / 'controller.sock'),
            'state_dir': str(self.root / 'controller-state'),
            'principal': job_fixtures.PRINCIPAL, 'expires_in_seconds': 600,
            'admin_max': job_fixtures.admin_policy(),
            'host_capacity': job_fixtures.host_capacity(),
            'image_catalog_path': str(job_fixtures.ROOT / 'tools/images/catalog.json'),
            'workspace_capacity_bytes': 1024 * 1024,
            'docker_executable': '/usr/bin/docker',
            'docker_host': 'unix:///tmp/example.sock',
        }

    def write_config(self, config):
        path = self.root / 'local-controller.json'
        path.write_text(json.dumps(config), encoding='utf-8')
        return path

    def test_recovery_uses_finalizer_for_every_pending_journal(self):
        from tools.controller import local_runtime
        jobs = _RecoveryJobs()
        with mock.patch('execution_journal.pending_recovery',
                        return_value=[{'job_id': self.JOB_ID}]):
            result = local_runtime.recover_pending_jobs(jobs, '/unused', now=123)
        self.assertEqual(jobs.calls, [(self.JOB_ID, 123)])
        self.assertEqual(result, [{
            'job_id': self.JOB_ID, 'status': 'CANCELLED',
            'code': 'CONTROLLER_INTERRUPTED', 'cleanup': 'CLEAN',
            'reconciled': True, 'settled': True}])

    def test_blocked_finalization_keeps_controller_unbound(self):
        harness = self.run_harness(issue=False)
        config = self.config(harness)
        path = self.write_config(config)
        jobs = _RecoveryJobs(result={
            'job_id': self.JOB_ID, 'status': 'BLOCKED',
            'cleanup': 'CLEANUP_PENDING', 'reconciled': False,
            'settled': False})

        class _ReadyExecutor:
            def probe(self):
                return {'ok': True, 'status': 'READY'}

        builder = lambda _config: (jobs, _ReadyExecutor(), object())
        builder.load_config = lambda _path: config
        output = io.StringIO()
        with mock.patch('execution_journal.pending_recovery',
                        return_value=[{'job_id': self.JOB_ID}]), \
                contextlib.redirect_stdout(output):
            code = server_module.main(
                ['serve', '--config', str(path), '--development-only'],
                runtime_builder=builder)
        self.assertEqual(code, 3)
        self.assertFalse(Path(config['socket_path']).exists())
        self.assertIn('RECOVERY_PENDING', output.getvalue())
        self.assertEqual(len(jobs.calls), 1)

    def test_recovery_exception_keeps_controller_unbound(self):
        harness = self.run_harness(issue=False)
        config = self.config(harness)
        path = self.write_config(config)
        jobs = _RecoveryJobs(error=RuntimeError('secret-path'))

        class _ReadyExecutor:
            def probe(self):
                return {'ok': True, 'status': 'READY'}

        builder = lambda _config: (jobs, _ReadyExecutor(), object())
        builder.load_config = lambda _path: config
        output = io.StringIO()
        with mock.patch('execution_journal.pending_recovery',
                        return_value=[{'job_id': self.JOB_ID}]), \
                contextlib.redirect_stdout(output):
            code = server_module.main(
                ['serve', '--config', str(path), '--development-only'],
                runtime_builder=builder)
        self.assertEqual(code, 3)
        self.assertFalse(Path(config['socket_path']).exists())
        self.assertIn('RECOVERY_BLOCKED', output.getvalue())
        self.assertNotIn('secret-path', output.getvalue())


if __name__ == '__main__':
    unittest.main()

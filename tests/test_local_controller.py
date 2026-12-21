"""Tests for the developer-only local controller process boundary.

All execution here is fake/in-process. No Docker, target program or network
socket is started by these tests.
"""

import json
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

import controller_client as client
from tools.controller import local_server as server_module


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


if __name__ == '__main__':
    unittest.main()

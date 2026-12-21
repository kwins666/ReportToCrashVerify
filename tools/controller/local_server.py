"""Developer-only local controller socket boundary.

This module is a transport and protocol boundary, not a production trust
boundary. It speaks the existing v2 newline-delimited JSON protocol over an
AF_UNIX socket, accepts only closed data-only requests and delegates all
execution decisions to the injected backend. No TCP endpoint, automatic
approval, Docker call or fallback execution exists here.
"""

from __future__ import annotations

import json
import os
import re
import socket
import stat
import threading
import argparse
from collections.abc import Mapping

CLIENT_SCHEMA_VERSION = 2
MAX_REQUEST_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 1024 * 1024
REQUEST_TIMEOUT_SECONDS = 2.0
ALLOWED_OPERATIONS = ('status', 'execute', 'cancel')
ALLOWED_INTENTS = ('build', 'test', 'collect_metrics')
_PLAN_ID_RE = re.compile(r'[0-9a-f]{64}\Z')
_REQUEST_ID_RE = re.compile(r'req-[0-9a-f]{32}\Z')
_FINDING_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
_RUN_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
_CODE_RE = re.compile(r'[A-Z][A-Z0-9_]{0,127}\Z')
_RESPONSE_KEYS = frozenset({
    'controller', 'ok', 'status', 'code', 'decision', 'backend', 'synthetic',
    'simulated', 'enforcement', 'executed', 'executed_real', 'started',
    'intent', 'lease_id', 'job_id', 'outcome', 'outcome_code', 'exit_code',
    'cleanup', 'resource_ids', 'remaining_resource_ids', 'missing', 'gaps',
    'retryable', 'lease_closed', 'budget', 'available', 'run_id',
    'project_id', 'recipe_id', 'recipe_version', 'recipe_commands_digest',
    'workspace_cleanup', 'build_key', 'test_key', 'build', 'test', 'attempts',
    'finding_ids', 'associations', 'finding_id', 'execution_status',
    'reconciliation_required', 'reconciled',
})


class LocalControllerServerError(ValueError):
    """Fixed server configuration/binding error; never includes raw paths."""

    def __init__(self, code, message):
        if not isinstance(message, str) or not message or '\n' in message:
            raise ValueError('invalid server error')
        self.code = code
        self.message = message
        super().__init__(message)


class ProtocolError(ValueError):
    """Malformed request; deliberately no raw value is retained."""


def _pairs_no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate key')
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError('non-finite constant')


def decode_request(raw):
    """Decode one bounded newline-terminated request; reject everything else."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ProtocolError()
    if len(raw) > MAX_REQUEST_BYTES + 1 or not raw.endswith(b'\n'):
        raise ProtocolError()
    line = bytes(raw[:-1])
    if not line or b'\n' in line or b'\r' in line:
        raise ProtocolError()
    if len(line) > MAX_REQUEST_BYTES:
        raise ProtocolError()
    try:
        text = line.decode('utf-8', 'strict')
        request = json.loads(text, object_pairs_hook=_pairs_no_duplicates,
                             parse_constant=_reject_constant)
    except (UnicodeError, ValueError, TypeError, RecursionError, OverflowError):
        raise ProtocolError() from None
    if not isinstance(request, dict):
        raise ProtocolError()
    if type(request.get('schema_version')) is not int \
            or request['schema_version'] != CLIENT_SCHEMA_VERSION:
        raise ProtocolError()
    request_id = request.get('request_id')
    if not isinstance(request_id, str) or _REQUEST_ID_RE.fullmatch(request_id) is None:
        raise ProtocolError()
    operation = request.get('operation')
    if operation not in ALLOWED_OPERATIONS:
        raise ProtocolError()
    base = {'schema_version', 'operation', 'request_id'}
    keys = set(request)
    if operation == 'status':
        if keys != base:
            raise ProtocolError()
    elif operation == 'execute':
        plan_id = request.get('plan_id')
        if not isinstance(plan_id, str) or _PLAN_ID_RE.fullmatch(plan_id) is None:
            raise ProtocolError()
        legacy = {'plan_id', 'intent'}
        job = {'plan_id', 'finding_id'}
        job_run = job | {'run_id'}
        fields = keys - base
        if fields == legacy:
            if request.get('intent') not in ALLOWED_INTENTS:
                raise ProtocolError()
        elif fields in (job, job_run):
            finding_id = request.get('finding_id')
            if not isinstance(finding_id, str) or _FINDING_ID_RE.fullmatch(finding_id) is None:
                raise ProtocolError()
            if 'run_id' in request:
                run_id = request.get('run_id')
                if not isinstance(run_id, str) or _RUN_ID_RE.fullmatch(run_id) is None:
                    raise ProtocolError()
            request = dict(request)
            request['finding_ids'] = [finding_id]
        else:
            raise ProtocolError()
    else:
        plan_id = request.get('plan_id')
        if not isinstance(plan_id, str) or _PLAN_ID_RE.fullmatch(plan_id) is None:
            raise ProtocolError()
        allowed = base | {'plan_id', 'run_id'}
        if not keys <= allowed:
            raise ProtocolError()
        if 'run_id' in request:
            run_id = request.get('run_id')
            if not isinstance(run_id, str) or _RUN_ID_RE.fullmatch(run_id) is None:
                raise ProtocolError()
    return request


def encode_response(response):
    try:
        data = json.dumps(response, ensure_ascii=False, allow_nan=False,
                          sort_keys=True, separators=(',', ':')).encode('utf-8') + b'\n'
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ProtocolError() from None
    if len(data) > MAX_RESPONSE_BYTES:
        raise ProtocolError()
    return data


def _clean_code(value, default):
    return value if isinstance(value, str) and _CODE_RE.fullmatch(value) else default


def _wrap_response(request, payload):
    """Project backend fields onto the client allowlist and fixed identities."""
    if not isinstance(payload, Mapping):
        payload = {}
    result = {
        'schema_version': CLIENT_SCHEMA_VERSION,
        'operation': request['operation'],
        'request_id': request['request_id'],
    }
    for key in sorted(_RESPONSE_KEYS & set(payload)):
        value = payload[key]
        if value is not None:
            result[key] = value
    operation = request['operation']
    if operation in ('execute', 'cancel'):
        result['plan_id'] = request['plan_id']
        if 'run_id' in request:
            result['run_id'] = request['run_id']
    if operation == 'execute':
        if 'intent' in request:
            result['intent'] = request['intent']
        if 'finding_ids' in request:
            values = result.get('finding_ids')
            if not isinstance(values, list):
                values = []
            if request['finding_ids'][0] not in values:
                values = list(values) + request['finding_ids']
            result['finding_ids'] = values
    if type(result.get('executed')) is not bool:
        result['executed'] = False
    return result


class LocalControllerServer:
    """Single-user, foreground, AF_UNIX server for one injected backend."""

    def __init__(self, *, socket_path, workspace_root, backend):
        self._socket_path = os.fspath(socket_path)
        self._workspace_root = os.path.realpath(os.fspath(workspace_root))
        self._backend = backend
        self._listener = None
        self._identity = None
        self._stop = threading.Event()
        self._closed = False
        self._serve_thread = None
        self._handlers = set()
        self._handlers_lock = threading.Lock()
        if callable(getattr(backend, 'close', None)):
            pass

    @property
    def socket_path(self):
        return self._socket_path

    def _validate_endpoint(self):
        path = self._socket_path
        if not path or not os.path.isabs(path) or '\x00' in path or '\n' in path:
            raise LocalControllerServerError('INVALID_ENDPOINT', 'socket endpoint is invalid')
        if len(os.fsencode(path)) > 103:
            raise LocalControllerServerError('INVALID_ENDPOINT', 'socket endpoint is too long')
        resolved = os.path.realpath(path)
        try:
            inside = os.path.commonpath((resolved, self._workspace_root)) == self._workspace_root
        except ValueError:
            inside = False
        if inside:
            raise LocalControllerServerError('ENDPOINT_INSIDE_WORKSPACE',
                                             'socket endpoint must be outside the workspace')
        if os.path.lexists(path):
            raise LocalControllerServerError('ENDPOINT_EXISTS', 'socket endpoint already exists')
        parent = os.path.dirname(path)
        if not os.path.isdir(parent) or os.path.islink(path):
            raise LocalControllerServerError('INVALID_ENDPOINT', 'socket parent is unavailable')

    def bind(self):
        self._validate_endpoint()
        old_umask = os.umask(0o077)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            listener.bind(self._socket_path)
            os.chmod(self._socket_path, 0o600)
            info = os.lstat(self._socket_path)
            self._identity = (info.st_dev, info.st_ino)
            if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600):
                raise LocalControllerServerError('ENDPOINT_UNVERIFIED',
                                                 'socket ownership or mode is not verified')
            listener.listen(16)
            listener.settimeout(0.2)
        except LocalControllerServerError:
            listener.close()
            if os.path.lexists(self._socket_path):
                try:
                    current = os.lstat(self._socket_path)
                    if (current.st_dev, current.st_ino) == getattr(self, '_identity', None):
                        os.unlink(self._socket_path)
                except OSError:
                    pass
            raise
        except OSError:
            listener.close()
            raise LocalControllerServerError('SOCKET_BIND_FAILED',
                                             'socket endpoint could not be bound') from None
        finally:
            os.umask(old_umask)
        self._listener = listener

    def serve_forever(self):
        if self._listener is None:
            self.bind()
        while not self._stop.is_set():
            try:
                connection, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                raise
            thread = threading.Thread(target=self._handle_connection,
                                      args=(connection,), daemon=True)
            with self._handlers_lock:
                self._handlers.add(thread)
            thread.start()
        return None

    def start_background(self):
        self.bind()
        thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._serve_thread = thread
        thread.start()
        return thread

    def _read_request(self, connection):
        data = bytearray()
        while True:
            chunk = connection.recv(4096)
            if not chunk:
                raise ProtocolError()
            data.extend(chunk)
            if len(data) > MAX_REQUEST_BYTES + 2:
                raise ProtocolError()
            end = data.find(b'\n')
            if end >= 0:
                if bytes(data[end + 1:]).strip():
                    raise ProtocolError()
                return bytes(data[:end + 1])

    def _handle_connection(self, connection):
        connection.settimeout(REQUEST_TIMEOUT_SECONDS)
        try:
            try:
                raw = self._read_request(connection)
                request = decode_request(raw)
            except (ProtocolError, OSError):
                return
            try:
                handler = getattr(self._backend, request['operation'])
                payload = handler(request)
                if not isinstance(payload, Mapping):
                    raise TypeError('backend response is not an object')
                response = _wrap_response(request, payload)
            except Exception:
                if request['operation'] != 'status':
                    # The backend may have reached an effect before raising.
                    # Closing makes the existing client report an unknown
                    # result rather than claiming ``executed: false``.
                    return
                response = _wrap_response(request, {
                    'status': 'ERROR', 'code': 'INTERNAL_ERROR',
                    'executed': False, 'ok': False,
                })
            try:
                data = encode_response(response)
            except ProtocolError:
                data = encode_response(_wrap_response(request, {
                    'status': 'ERROR', 'code': 'RESPONSE_TOO_LARGE',
                    'ok': False, 'executed': False,
                }))
            connection.sendall(data)
        except OSError:
            pass
        finally:
            try:
                connection.close()
            except OSError:
                pass
            with self._handlers_lock:
                self._handlers.discard(threading.current_thread())

    def close(self):
        if self._closed:
            return
        self._closed = True
        self._stop.set()
        if self._listener is not None:
            try:
                self._listener.close()
            except OSError:
                pass
            self._listener = None
        if self._identity is not None:
            try:
                info = os.lstat(self._socket_path)
                if ((stat.S_ISSOCK(info.st_mode)
                     and (info.st_dev, info.st_ino) == self._identity)):
                    os.unlink(self._socket_path)
            except OSError:
                pass
            self._identity = None
        if self._serve_thread is not None:
            self._serve_thread.join(timeout=1.0)


def _envelope(success, data, errors=()):
    return {'success': bool(success), 'run_id': None, 'data': data,
            'warnings': [], 'errors': list(errors)}


def main(argv=None, *, runtime_builder=None):
    """Run the explicit foreground development controller."""
    parser = argparse.ArgumentParser(prog='rtc-local-controller')
    parser.add_argument('command', choices=('serve',))
    parser.add_argument('--config', required=True)
    parser.add_argument('--development-only', action='store_true')
    args = parser.parse_args(argv)
    if not args.development_only:
        print(json.dumps(_envelope(False, {}, [{
            'code': 'DEVELOPMENT_FLAG_REQUIRED',
            'message': 'explicit --development-only is required'}]),
            sort_keys=True))
        return 2
    try:
        if runtime_builder is None:
            from .local_runtime import build_local_runtime, load_local_config
            runtime_builder = build_local_runtime
            runtime_builder.load_config = load_local_config
        load_config = getattr(runtime_builder, 'load_config', None)
        if load_config is None:
            from .local_runtime import load_local_config as load_config
        config = load_config(args.config)
        jobs, executor, backend = runtime_builder(config)
        probe = executor.probe()
        if (not isinstance(probe, Mapping) or probe.get('ok') is not True
                or probe.get('status') != 'READY'):
            print(json.dumps(_envelope(False, {
                'status': 'BLOCKED', 'code': 'ENVIRONMENT_UNAVAILABLE',
                'executed': False}, [{
                    'code': 'ENVIRONMENT_UNAVAILABLE',
                    'message': 'execution environment is not verified'}]), sort_keys=True))
            return 3
        try:
            from .local_runtime import recover_pending_jobs
            recovered = recover_pending_jobs(jobs, config['run_dir'])
            if any(item.get('cleanup') not in ('CLEAN', 'NOT_APPLICABLE')
                   or item.get('status') in ('BLOCKED', 'CLEANUP_PENDING')
                   for item in recovered):
                print(json.dumps(_envelope(False, {
                    'status': 'RECOVERY_PENDING', 'executed': False},
                    [{'code': 'RECOVERY_PENDING',
                      'message': 'interrupted job recovery is not complete'}]),
                    sort_keys=True))
                return 3
        except Exception:
            print(json.dumps(_envelope(False, {
                'status': 'RECOVERY_BLOCKED', 'executed': False},
                [{'code': 'RECOVERY_BLOCKED',
                  'message': 'interrupted job recovery could not be verified'}]),
                sort_keys=True))
            return 3
        server = LocalControllerServer(
            socket_path=config['socket_path'],
            workspace_root=config['workspace_root'], backend=backend)
        server.bind()
        stop = threading.Event()

        def request_stop(_signum, _frame):
            stop.set()
            server.close()

        import signal
        previous_handlers = []
        for number in (signal.SIGINT, signal.SIGTERM):
            previous_handlers.append((number, signal.signal(number, request_stop)))
        try:
            print(json.dumps(_envelope(True, {
                'controller': 'rtc-local-development-controller',
                'status': 'READY', 'development_only': True,
                'executed': False}), sort_keys=True), flush=True)
            server.serve_forever()
        finally:
            server.close()
            for number, handler in previous_handlers:
                signal.signal(number, handler)
        return 0
    except LocalControllerServerError as exc:
        print(json.dumps(_envelope(False, {}, [{
            'code': exc.code, 'message': exc.message}]), sort_keys=True))
        return 3


__all__ = [
    'LocalControllerServer', 'LocalControllerServerError', 'ProtocolError',
    'decode_request', 'encode_response', 'main',
]


if __name__ == '__main__':
    raise SystemExit(main())

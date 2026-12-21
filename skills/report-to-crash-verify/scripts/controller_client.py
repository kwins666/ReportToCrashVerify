"""Safe, local-only controller client endpoint helper (v0.3 Task 5).

There is intentionally **no rtc CLI wiring** in this task: the offline ``rtc``
entry point neither imports nor calls this module.  The helper only knows how
to submit a closed, data-only request to an already configured trusted
controller over a local POSIX Unix-domain socket.  It cannot start Docker,
choose a backend, supply a command, approve itself or submit a grant/lease.

Safety properties
-----------------
* The only accepted endpoint is an absolute local Unix-domain socket path
  outside an explicitly supplied project workspace.  Strings with URL schemes
  (``tcp://``, ``http://``, ``https://``, ``ssh://``, ``fd://``...), relative
  paths, traversal segments, control characters and overlong ``sun_path``
  values are rejected with a fixed :class:`ControllerClientError` code.
  No TCP/UDP/network socket is ever created.
* If no endpoint is configured, or the socket is absent/unsafe/unreachable
  before connection, every operation returns a structured
  ``status: "UNAVAILABLE"`` reply with ``executed: False`` and makes no
  fallback execution attempt.
* Protocol v2 request payloads are closed and canonical and bind a random
  ``request_id`` to the echoed operation and every supplied identity field.
  ``status`` carries only its operation and request id; ``execute`` adds only
  ``plan_id`` and either ``intent`` or ``finding_id``/``run_id``; ``cancel``
  adds only ``plan_id``/optional ``run_id``.  Caller identity, approval
  records, commands, environment values, scope or backend switches cannot
  be sent.
* Transport is newline-delimited strict JSON with bounded request/response
  sizes and a finite socket timeout.  Responses with duplicate keys, non-finite
  constants, unknown fields, malformed status/code types or trailing data are
  rejected and never echoed.  If a connection was established, a send/receive
  failure, truncated reply or identity mismatch yields ``status: "UNKNOWN"``
  with ``executed: None``, ``reconciliation_required: True`` and
  ``reconciled: False`` rather than claiming the request was not executed.
  Raw socket details are never exposed.  The client does not retry an
  ``execute`` or ``cancel`` request, does not claim reconciliation completed,
  and does not read HOME or inherited environment variables.

``main(argv)`` is a standalone helper (``status|execute|cancel`` with
``--endpoint PATH``); without an endpoint it prints one JSON envelope with
exit code 3 and executes nothing.  A real controller server, authenticated
peer identity, rate limiting and persistent job reconciliation are deployment
work outside this offline task.
"""

from __future__ import annotations

import json
import math
import os
import re
import secrets
import socket
import stat
import sys

CLIENT_SCHEMA_VERSION = 2
MAX_REQUEST_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 5.0
MAX_TIMEOUT_SECONDS = 300.0
ALLOWED_OPERATIONS = ('status', 'execute', 'cancel')
ALLOWED_INTENTS = ('build', 'test', 'collect_metrics')
_MAX_SUN_PATH_BYTES = 103
_PLAN_ID_RE = re.compile(r'[0-9a-f]{64}\Z')
_OPERATION_RE = re.compile(r'[a-z][a-z0-9_]{0,31}\Z')
_STATUS_RE = re.compile(r'[A-Z][A-Z0-9_]{0,63}\Z')
_CODE_RE = re.compile(r'[A-Z][A-Z0-9_]{0,127}\Z')
_ALLOWED_RESPONSE_KEYS = frozenset({
    'schema_version', 'controller', 'ok', 'status', 'code', 'decision',
    'backend', 'synthetic', 'simulated', 'enforcement', 'executed',
    'executed_real', 'started', 'plan_id', 'intent', 'lease_id', 'job_id',
    'outcome', 'outcome_code', 'exit_code', 'cleanup', 'resource_ids',
    'remaining_resource_ids', 'missing', 'gaps', 'retryable', 'lease_closed',
    'budget', 'available', 'operation', 'response', 'run_id', 'project_id',
    'recipe_id', 'recipe_version', 'recipe_commands_digest',
    'workspace_cleanup', 'build_key', 'test_key', 'build', 'test',
    'attempts', 'finding_ids', 'associations', 'request_id', 'finding_id',
    'execution_status', 'reconciliation_required', 'reconciled',
})
_FINDING_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
_RUN_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
_REQUEST_ID_RE = re.compile(r'req-[0-9a-f]{32}\Z')
_MESSAGE_LIMIT = 200


class ControllerClientError(ValueError):
    """Fixed client configuration/request error; never contains raw I/O text."""

    def __init__(self, code: str, message: str):
        if (_CODE_RE.fullmatch(code) is None or not isinstance(message, str)
                or not message or len(message) > _MESSAGE_LIMIT
                or '\n' in message or '\r' in message):
            raise ValueError('invalid ControllerClientError definition')
        self.code = code
        self.message = message
        super().__init__(message)


def _reject_constant(token):
    raise ValueError('non-finite JSON constant')


def _pairs_no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def _overlaps_casefold(first, second):
    """Conservative component-prefix overlap, case-folded on every platform."""
    first_parts = tuple(part.casefold() for part in first.split('/'))
    second_parts = tuple(part.casefold() for part in second.split('/'))
    shorter = min(len(first_parts), len(second_parts))
    return first_parts[:shorter] == second_parts[:shorter]


def _existing_self_and_ancestors(path):
    """Return stat of path (when it exists) plus every existing ancestor."""
    self_info = None
    chain = []
    current = path
    first = True
    while True:
        try:
            info = os.stat(current)
        except (FileNotFoundError, NotADirectoryError):
            pass
        else:
            if first:
                self_info = info
            chain.append(info)
        first = False
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    return self_info, chain


def _normalize_endpoint(endpoint, workspace_root):
    if not isinstance(endpoint, str) or not endpoint:
        raise ControllerClientError('INVALID_ENDPOINT', 'endpoint must be an absolute Unix socket path')
    if len(endpoint) > 4096 or any(ord(char) < 0x20 or ord(char) == 0x7f
                                  for char in endpoint):
        raise ControllerClientError('INVALID_ENDPOINT', 'endpoint must be an absolute Unix socket path')
    if '://' in endpoint or ':' in endpoint.split('/', 1)[0]:
        raise ControllerClientError('UNSUPPORTED_ENDPOINT', 'only local Unix domain sockets are permitted')
    if not endpoint.startswith('/'):
        raise ControllerClientError('INVALID_ENDPOINT', 'endpoint must be an absolute Unix socket path')
    if '\x00' in endpoint or '\\' in endpoint:
        raise ControllerClientError('INVALID_ENDPOINT', 'endpoint must be an absolute Unix socket path')
    raw_parts = endpoint.split('/')
    if any(part in ('.', '..') for part in raw_parts):
        raise ControllerClientError('INVALID_ENDPOINT', 'endpoint must be a normalized absolute path')
    normalized = os.path.normpath(endpoint)
    if normalized == '/' or normalized != endpoint:
        raise ControllerClientError('INVALID_ENDPOINT', 'endpoint must be a normalized absolute path')
    if len(normalized.encode('utf-8')) > _MAX_SUN_PATH_BYTES:
        raise ControllerClientError('INVALID_ENDPOINT', 'endpoint path exceeds the Unix socket limit')
    if workspace_root is not None:
        if not isinstance(workspace_root, (str, os.PathLike)):
            raise ControllerClientError('INVALID_ENDPOINT_CONFIGURATION', 'workspace root is invalid')
        try:
            workspace_raw = os.fspath(workspace_root)
            if not isinstance(workspace_raw, str) or not workspace_raw:
                raise ValueError
            workspace = os.path.normpath(os.path.abspath(workspace_raw))
            candidate = os.path.normpath(os.path.abspath(normalized))
            resolved_workspace = os.path.realpath(workspace)
            resolved_candidate = os.path.realpath(candidate)
        except (TypeError, ValueError, OSError, RuntimeError):
            raise ControllerClientError('INVALID_ENDPOINT_CONFIGURATION',
                                        'workspace root is invalid') from None
        # os.path.normcase is a no-op on POSIX/macOS.  Default APFS is
        # case-insensitive, so compare case-folded components as well as
        # resolved paths, then check filesystem identity in both directions
        # (endpoint inside/equal workspace, or endpoint an ancestor of it).
        # Any location that cannot be inspected fails closed.
        for base, candidate_path in ((workspace, candidate),
                                     (resolved_workspace, resolved_candidate)):
            if _overlaps_casefold(base, candidate_path):
                raise ControllerClientError(
                    'INVALID_ENDPOINT',
                    'controller endpoint must be outside the project workspace')
        try:
            workspace_info, workspace_chain = _existing_self_and_ancestors(
                resolved_workspace)
            candidate_info, candidate_chain = _existing_self_and_ancestors(
                resolved_candidate)
        except OSError:
            raise ControllerClientError(
                'INVALID_ENDPOINT_CONFIGURATION',
                'controller endpoint location could not be verified') from None
        if workspace_info is not None and candidate_info is not None:
            try:
                if os.path.samefile(resolved_workspace, resolved_candidate):
                    raise ControllerClientError(
                        'INVALID_ENDPOINT',
                        'controller endpoint must be outside the project workspace')
            except OSError:
                raise ControllerClientError(
                    'INVALID_ENDPOINT_CONFIGURATION',
                    'controller endpoint location could not be verified') from None
        if workspace_info is not None and stat.S_ISDIR(workspace_info.st_mode):
            workspace_identity = (workspace_info.st_dev, workspace_info.st_ino)
            for info in candidate_chain:
                if (info.st_dev, info.st_ino) == workspace_identity:
                    raise ControllerClientError(
                        'INVALID_ENDPOINT',
                        'controller endpoint must be outside the project workspace')
        if candidate_info is not None and stat.S_ISDIR(candidate_info.st_mode):
            candidate_identity = (candidate_info.st_dev, candidate_info.st_ino)
            for info in workspace_chain:
                if (info.st_dev, info.st_ino) == candidate_identity:
                    raise ControllerClientError(
                        'INVALID_ENDPOINT',
                        'controller endpoint must be outside the project workspace')
    return normalized


def _validate_timeout(timeout):
    if (type(timeout) not in (int, float) or isinstance(timeout, bool)
            or not math.isfinite(timeout) or timeout <= 0
            or timeout > MAX_TIMEOUT_SECONDS):
        raise ControllerClientError('INVALID_ENDPOINT_CONFIGURATION',
                                    'client timeout is invalid')
    return float(timeout)


class ControllerClient:
    """Safe client for a trusted local controller Unix-domain endpoint."""

    def __init__(self, endpoint=None, *, timeout=DEFAULT_TIMEOUT_SECONDS,
                 workspace_root=None):
        self._timeout = _validate_timeout(timeout)
        if endpoint is None:
            self.endpoint = None
        else:
            self.endpoint = _normalize_endpoint(endpoint, workspace_root)

    def _failure(self, operation, status, code, *, available=False,
                 executed=False, request_id=None, reconciliation_required=False):
        return {
            'schema_version': CLIENT_SCHEMA_VERSION,
            'ok': False,
            'status': status,
            'code': code,
            'available': available,
            'executed': executed,
            'operation': operation,
            'request_id': request_id,
            'response': None,
            'execution_status': 'UNKNOWN' if executed is None else None,
            'reconciliation_required': bool(reconciliation_required),
            'reconciled': False,
        }

    def _unknown(self, request, code='CONTROLLER_RESULT_UNKNOWN'):
        return self._failure(
            request.get('operation'), 'UNKNOWN', code, available=True,
            executed=None, request_id=request.get('request_id'),
            reconciliation_required=True)

    @staticmethod
    def _validate_request(operation, kwargs):
        if not isinstance(operation, str) or operation not in ALLOWED_OPERATIONS:
            raise ControllerClientError('INVALID_REQUEST', 'unsupported controller operation')
        payload = {'schema_version': CLIENT_SCHEMA_VERSION,
                   'operation': operation,
                   'request_id': 'req-' + secrets.token_hex(16)}
        if operation == 'status':
            if kwargs:
                raise ControllerClientError('INVALID_REQUEST', 'status accepts no request fields')
        elif operation == 'execute':
            keys = set(kwargs)
            if keys == {'plan_id', 'intent'}:
                plan_id = kwargs.get('plan_id')
                intent = kwargs.get('intent')
                if (not isinstance(plan_id, str)
                        or _PLAN_ID_RE.fullmatch(plan_id) is None
                        or not isinstance(intent, str)
                        or intent not in ALLOWED_INTENTS):
                    raise ControllerClientError('INVALID_REQUEST', 'execute request fields are invalid')
                payload['plan_id'] = plan_id
                payload['intent'] = intent
            elif keys in ({'plan_id', 'finding_id'},
                          {'plan_id', 'finding_id', 'run_id'}):
                plan_id = kwargs.get('plan_id')
                finding_id = kwargs.get('finding_id')
                if (not isinstance(plan_id, str)
                        or _PLAN_ID_RE.fullmatch(plan_id) is None
                        or not isinstance(finding_id, str)
                        or _FINDING_ID_RE.fullmatch(finding_id) is None):
                    raise ControllerClientError('INVALID_REQUEST', 'execute request fields are invalid')
                payload['plan_id'] = plan_id
                payload['finding_id'] = finding_id
                if 'run_id' in kwargs:
                    run_id = kwargs.get('run_id')
                    if (not isinstance(run_id, str)
                            or _RUN_ID_RE.fullmatch(run_id) is None):
                        raise ControllerClientError('INVALID_REQUEST', 'execute run_id is invalid')
                    payload['run_id'] = run_id
            else:
                raise ControllerClientError('INVALID_REQUEST', 'execute requires only plan_id and intent or finding_id')
        else:
            keys = set(kwargs)
            if keys not in ({'plan_id'}, {'plan_id', 'run_id'}):
                raise ControllerClientError('INVALID_REQUEST', 'cancel requires only plan_id')
            plan_id = kwargs.get('plan_id')
            if (not isinstance(plan_id, str)
                    or _PLAN_ID_RE.fullmatch(plan_id) is None):
                raise ControllerClientError('INVALID_REQUEST', 'cancel plan_id is invalid')
            payload['plan_id'] = plan_id
            if 'run_id' in kwargs:
                run_id = kwargs.get('run_id')
                if (not isinstance(run_id, str)
                        or _RUN_ID_RE.fullmatch(run_id) is None):
                    raise ControllerClientError('INVALID_REQUEST', 'cancel run_id is invalid')
                payload['run_id'] = run_id
        return payload

    def request(self, operation, **kwargs):
        """Submit one closed request; never raises for transport/protocol errors."""
        payload = self._validate_request(operation, kwargs)
        request_id = payload['request_id']
        if self.endpoint is None:
            return self._failure(operation, 'UNAVAILABLE', 'CONTROLLER_UNAVAILABLE',
                                 request_id=request_id)
        try:
            info = os.lstat(self.endpoint)
        except (FileNotFoundError, NotADirectoryError):
            return self._failure(operation, 'UNAVAILABLE', 'CONTROLLER_UNAVAILABLE',
                                 request_id=request_id)
        except OSError:
            return self._failure(operation, 'UNAVAILABLE', 'CONTROLLER_UNAVAILABLE',
                                 request_id=request_id)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISSOCK(info.st_mode):
            return self._failure(operation, 'UNAVAILABLE',
                                 'CONTROLLER_ENDPOINT_UNAVAILABLE',
                                 request_id=request_id)
        body = json.dumps(payload, ensure_ascii=False, allow_nan=False,
                          sort_keys=True, separators=(',', ':')).encode('utf-8') + b'\n'
        if len(body) > MAX_REQUEST_BYTES:
            raise ControllerClientError('INVALID_REQUEST', 'controller request exceeds size limit')
        try:
            connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        except OSError:
            return self._failure(operation, 'UNAVAILABLE', 'CONTROLLER_UNAVAILABLE',
                                 request_id=request_id)
        try:
            try:
                connection.settimeout(self._timeout)
                connection.connect(self.endpoint)
            except (OSError, TimeoutError):
                return self._failure(operation, 'UNAVAILABLE',
                                     'CONTROLLER_UNAVAILABLE',
                                     request_id=request_id)
            # After connect returns, bytes may have reached the controller.
            # Any failure from here on is an unknown execution, never a
            # clean "not executed" result (except read-only status).
            try:
                connection.sendall(body)
                wire = self._receive(connection)
            except (OSError, TimeoutError):
                wire = 'FAILED'
        finally:
            try:
                connection.close()
            except OSError:
                pass
        if wire == 'TOO_LARGE':
            if operation == 'status':
                return self._failure(
                    operation, 'UNAVAILABLE', 'CONTROLLER_RESPONSE_TOO_LARGE',
                    available=True, request_id=request_id)
            return self._unknown(payload, 'CONTROLLER_RESPONSE_TOO_LARGE')
        if wire is None or wire == 'FAILED':
            if operation == 'status':
                return self._failure(
                    operation, 'UNAVAILABLE', 'CONTROLLER_UNAVAILABLE',
                    available=True, request_id=request_id)
            return self._unknown(payload, 'CONTROLLER_RESULT_UNKNOWN')
        response = self._parse_response(wire)
        if response is None:
            if operation == 'status':
                return self._failure(
                    operation, 'ERROR', 'CONTROLLER_PROTOCOL_ERROR',
                    available=True, request_id=request_id)
            return self._unknown(payload, 'CONTROLLER_PROTOCOL_ERROR')
        if not self._response_matches_request(response, payload):
            if operation == 'status':
                return self._failure(
                    operation, 'ERROR', 'CONTROLLER_PROTOCOL_ERROR',
                    available=True, request_id=request_id)
            return self._unknown(payload, 'CONTROLLER_RESPONSE_MISMATCH')
        return response

    @staticmethod
    def _response_matches_request(response, request):
        """Every identity field supplied in the request must be echoed."""
        if response.get('request_id') != request.get('request_id'):
            return False
        operation = request.get('operation')
        if response.get('operation') != operation:
            return False
        if operation in ('execute', 'cancel'):
            if response.get('plan_id') != request.get('plan_id'):
                return False
            if ('run_id' in request
                    and response.get('run_id') != request.get('run_id')):
                return False
            if operation == 'execute':
                if ('intent' in request
                        and response.get('intent') != request.get('intent')):
                    return False
                if 'finding_id' in request:
                    finding_ids = response.get('finding_ids')
                    if (not isinstance(finding_ids, list)
                            or request['finding_id'] not in finding_ids):
                        return False
        return True

    def _receive(self, connection):
        data = bytearray()
        while True:
            try:
                chunk = connection.recv(16384)
            except (OSError, TimeoutError):
                return None
            if not chunk:
                # Protocol requires one complete newline-terminated response;
                # an EOF without the terminator is never accepted as success.
                return None
            data.extend(chunk)
            if len(data) > MAX_RESPONSE_BYTES:
                return 'TOO_LARGE'
            if b'\n' in data:
                line, rest = bytes(data).split(b'\n', 1)
                if rest.strip():
                    return b'__trailing__'
                if not line:
                    return b'__empty__'
                return line

    @staticmethod
    def _parse_response(raw):
        try:
            text = raw.decode('utf-8')
            payload = json.loads(text, object_pairs_hook=_pairs_no_duplicates,
                                 parse_constant=_reject_constant)
        except (UnicodeError, ValueError, TypeError, RecursionError, OverflowError):
            return None
        if not isinstance(payload, dict):
            return None
        if not set(payload) <= _ALLOWED_RESPONSE_KEYS:
            return None
        if type(payload.get('schema_version')) is not int or payload.get('schema_version') != CLIENT_SCHEMA_VERSION:
            return None
        request_id = payload.get('request_id')
        if (not isinstance(request_id, str)
                or _REQUEST_ID_RE.fullmatch(request_id) is None):
            return None
        if payload.get('operation') not in ALLOWED_OPERATIONS:
            return None
        status = payload.get('status')
        if not isinstance(status, str) or _STATUS_RE.fullmatch(status) is None:
            return None
        if type(payload.get('executed')) is not bool:
            return None
        if 'ok' in payload and type(payload.get('ok')) is not bool:
            return None
        if 'code' in payload:
            code = payload.get('code')
            if code is not None and (not isinstance(code, str)
                                     or _CODE_RE.fullmatch(code) is None):
                return None
        for key in ('decision', 'backend', 'outcome', 'outcome_code',
                    'enforcement', 'cleanup', 'controller'):
            if key in payload and payload[key] is not None and not isinstance(payload[key], str):
                return None
        if 'synthetic' in payload and type(payload['synthetic']) is not bool:
            return None
        if 'executed_real' in payload and type(payload['executed_real']) is not bool:
            return None
        if 'started' in payload and type(payload['started']) is not bool:
            return None
        if 'resource_ids' in payload and not isinstance(payload['resource_ids'], list):
            return None
        if 'remaining_resource_ids' in payload and not isinstance(payload['remaining_resource_ids'], list):
            return None
        if 'simulated' in payload and type(payload['simulated']) is not bool:
            return None
        for key in ('finding_ids', 'associations', 'missing', 'gaps',
                    'resource_ids', 'remaining_resource_ids'):
            if key in payload and not isinstance(payload[key], list):
                return None
        for key in ('build', 'test', 'attempts', 'budget'):
            if key in payload and payload[key] is not None and not isinstance(payload[key], dict):
                return None
        for key in ('run_id', 'project_id', 'recipe_id', 'build_key',
                    'test_key', 'workspace_cleanup'):
            if key in payload and payload[key] is not None and not isinstance(payload[key], str):
                return None
        for key in ('recipe_version', 'exit_code'):
            if key in payload and payload[key] is not None and type(payload[key]) is not int:
                return None
        return payload

    def status(self):
        return self.request('status')

    def execute(self, plan_id, intent):
        return self.request('execute', plan_id=plan_id, intent=intent)

    def execute_job(self, plan_id, finding_id, run_id=None):
        fields = {'plan_id': plan_id, 'finding_id': finding_id}
        if run_id is not None:
            fields['run_id'] = run_id
        return self.request('execute', **fields)

    def cancel(self, plan_id):
        return self.request('cancel', plan_id=plan_id)

    def cancel_job(self, plan_id, run_id=None):
        fields = {'plan_id': plan_id}
        if run_id is not None:
            fields['run_id'] = run_id
        return self.request('cancel', **fields)


_USAGE = 'usage: controller_client.py {status|execute|cancel} [--endpoint PATH] [--plan-id ID] [--intent NAME] [--timeout SECONDS]'


def _parse_cli(argv):
    args = list(argv)
    if not args:
        raise ControllerClientError('INVALID_REQUEST', 'missing controller operation')
    if args[0] in ('-h', '--help'):
        return 'help', {}
    operation = args.pop(0)
    if operation not in ALLOWED_OPERATIONS:
        raise ControllerClientError('INVALID_REQUEST', 'unsupported controller operation')
    options = {}
    while args:
        token = args.pop(0)
        if token in ('-h', '--help'):
            return 'help', {}
        if token not in ('--endpoint', '--plan-id', '--intent', '--timeout'):
            raise ControllerClientError('INVALID_REQUEST', 'unsupported controller client option')
        if token in options or not args:
            raise ControllerClientError('INVALID_REQUEST', 'controller client option is invalid')
        options[token] = args.pop(0)
    return operation, options


def _emit(payload):
    sys.stdout.write(json.dumps(payload, sort_keys=True, ensure_ascii=False,
                                allow_nan=False) + '\n')
    sys.stdout.flush()


def main(argv=None):
    """Standalone CLI helper; never wired into rtc in this task."""
    arguments = sys.argv[1:] if argv is None else argv
    try:
        operation, options = _parse_cli(arguments)
        if operation == 'help':
            sys.stdout.write(_USAGE + '\n')
            sys.stdout.flush()
            return 0
        timeout = DEFAULT_TIMEOUT_SECONDS
        if '--timeout' in options:
            try:
                timeout = float(options['--timeout'])
            except (TypeError, ValueError, OverflowError):
                raise ControllerClientError('INVALID_ENDPOINT_CONFIGURATION',
                                            'client timeout is invalid') from None
        client = ControllerClient(options.get('--endpoint'), timeout=timeout)
        if operation == 'status':
            if any(key in options for key in ('--plan-id', '--intent')):
                raise ControllerClientError('INVALID_REQUEST', 'status accepts no request fields')
            result = client.request('status')
        elif operation == 'execute':
            if '--plan-id' not in options or '--intent' not in options:
                raise ControllerClientError('INVALID_REQUEST', 'execute requires --plan-id and --intent')
            result = client.request('execute', plan_id=options['--plan-id'],
                                    intent=options['--intent'])
        else:
            if '--plan-id' not in options or '--intent' in options:
                raise ControllerClientError('INVALID_REQUEST', 'cancel requires only --plan-id')
            result = client.request('cancel', plan_id=options['--plan-id'])
    except ControllerClientError as exc:
        _emit({
            'schema_version': CLIENT_SCHEMA_VERSION, 'ok': False,
            'status': 'ERROR', 'code': exc.code, 'available': False,
            'executed': False, 'operation': None, 'response': None,
        })
        return 2
    _emit(result)
    if result.get('status') == 'UNAVAILABLE':
        return 3
    return 0 if result.get('ok') is True else 1


if __name__ == '__main__':
    raise SystemExit(main())

"""Controller-side approval authority and single-use task leases (Task 2).

Trust boundary
--------------
This module belongs on the trusted controller side, not in the Agent's
offline CLI.  The production-shaped backend is :class:`FileApprovalBackend`:
it keeps grants, revocations, consumed-grant markers and leases in a signed
state document inside a controller-owned private directory *outside* the
project workspace.  Every transaction takes an exclusive ``fcntl.flock`` on a
private lock file (plus an in-process re-entrant lock for threads), verifies
the HMAC-SHA256 state signature with a controller-owned key, and installs
updates with a same-directory temp file, ``fsync`` and ``os.replace``.

A grant is single-use.  :meth:`ApprovalAuthority.authorize` scans only the
controller store, validates records through the pure evaluator, and in the
same locked transaction atomically marks a matching grant consumed and
creates one ACTIVE task lease.  Replaying the grant is rejected; retries use
the same ``lease_id``.  Finishing/canceling the lease, grant revocation,
expiry, a changed plan digest or a changed requested scope invalidates it.
L2 actions require a separate L2 grant and a valid L1 approval on the same
plan; the L1 approval may be an unconsumed L1 grant or an active L1 lease.

``InMemoryApprovalBackend`` is an explicit in-process backend for tests and
offline simulation only.  It is non-persistent and is not a production
authority.  Neither backend reads grants from the workspace, environment,
CLI flags or Agent booleans.  No separate controller service, OS account,
user confirmation channel or Docker execution exists in this task; see
``docs/execution-trust.md`` for the required deployment and limitations.

Public API
----------
``ApprovalAuthority(store_dir=None, *, backend=None, workspace_root=None,
issuer=execution_policy.DEFAULT_ISSUER)``
    ``store_dir`` creates a :class:`FileApprovalBackend` and refuses a path
    inside ``workspace_root``.  Pass exactly one of ``store_dir``/``backend``.
``issue_grant(plan, *, principal, actions, issued_at, expires_at, scope=None,
level=None, grant_id=None) -> dict``
    Trusted user-confirmation/admin operation.  Only trusted controller code
    should call it after the real user confirmation channel approves the
    displayed task.  It is not reachable from ``rtc`` or Agent input.
``revoke_grant(grant_id) -> bool``
    Mark a grant revoked and every ACTIVE lease for it REVOKED; returns
    ``False`` only when the grant does not exist.
``authorize(plan, action, principal, now, *, mode='auto', gate_request=None,
requested_scope=None, lease_id=None) -> dict``
    Controller decision.  Without ``lease_id`` this consumes one matching
    grant atomically and returns the new ``lease_id`` on ``ALLOW``.  With
    ``lease_id`` it re-validates that existing lease for retries without
    consuming another grant.  Store corruption returns ``BLOCKED`` with
    ``APPROVAL_STORE_TAMPERED``.
``finish_lease(lease_id) -> bool`` / ``cancel_lease(lease_id) -> bool``
    Close a task lease.  Missing leases raise :class:`ApprovalError`; already
    terminal leases are not reopened.
``get_grant(grant_id) -> dict | None`` / ``get_lease(lease_id) -> dict | None``
    Read-only copies for trusted auditing/tests.
``ApprovalError(ValueError)``
    Stable ``code``/short ``message`` for trusted-admin or store failures.
"""

from __future__ import annotations

import copy
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import tempfile
import threading
from collections.abc import Mapping
from pathlib import Path

import execution_policy as _policy


STATE_VERSION = 1
STATE_FILE = 'state.json'
KEY_FILE = 'authority.key'
LOCK_FILE = 'approval.lock'
MAX_STATE_BYTES = 4 * 1024 * 1024
KEY_BYTES = 32
_HEX64_RE = re.compile(r'[0-9a-f]{64}\Z')
_STATE_KEYS = frozenset({
    'version', 'grants', 'leases', 'consumed', 'signature',
})


class ApprovalError(ValueError):
    """Stable controller/approval-store error with a fixed short message."""

    def __init__(self, code: str, message: str):
        if (not isinstance(code, str)
                or re.fullmatch(r'[A-Z][A-Z0-9_]+', code) is None
                or not isinstance(message, str) or not message
                or len(message) > 200 or '\n' in message or '\r' in message):
            raise ValueError('invalid ApprovalError definition')
        self.code = code
        self.message = message
        super().__init__(message)


def _empty_state():
    return {
        'version': STATE_VERSION,
        'grants': {},
        'leases': {},
        'consumed': {},
    }


def _canonical_bytes(value):
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True,
        separators=(',', ':')).encode('utf-8')


def _payload(state):
    return {
        'version': state['version'],
        'grants': state['grants'],
        'leases': state['leases'],
        'consumed': state['consumed'],
    }


def _sign_state(key, state):
    payload = _payload(state)
    signature = hmac.new(
        key, _canonical_bytes(payload), hashlib.sha256).hexdigest()
    document = dict(payload)
    document['signature'] = signature
    return document


def _reject_constant(token):
    raise ValueError('non-finite JSON constant')


def _pairs_no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON object key')
        result[key] = value
    return result


def _strict_json_bytes(raw):
    try:
        text = raw.decode('utf-8')
        return json.loads(
            text, object_pairs_hook=_pairs_no_duplicates,
            parse_constant=_reject_constant)
    except (UnicodeError, ValueError, TypeError, RecursionError,
            OverflowError):
        raise ApprovalError(
            'APPROVAL_STORE_TAMPERED',
            'approval store JSON is malformed') from None


def _verify_state_document(key, document):
    if (not isinstance(document, Mapping)
            or set(document) != _STATE_KEYS):
        raise ApprovalError(
            'APPROVAL_STORE_TAMPERED',
            'approval store document has an invalid shape')
    version = document['version']
    if type(version) is not int or version != STATE_VERSION:
        raise ApprovalError(
            'APPROVAL_STORE_TAMPERED',
            'approval store version is unsupported')
    signature = document['signature']
    if (not isinstance(signature, str)
            or _HEX64_RE.fullmatch(signature) is None):
        raise ApprovalError(
            'APPROVAL_STORE_TAMPERED',
            'approval store signature is invalid')
    payload = {
        'version': version,
        'grants': document['grants'],
        'leases': document['leases'],
        'consumed': document['consumed'],
    }
    try:
        expected = hmac.new(
            key, _canonical_bytes(payload), hashlib.sha256).hexdigest()
    except (TypeError, ValueError, UnicodeError, OverflowError,
            RecursionError):
        raise ApprovalError(
            'APPROVAL_STORE_TAMPERED',
            'approval store payload is not canonical') from None
    if not hmac.compare_digest(signature, expected):
        raise ApprovalError(
            'APPROVAL_STORE_TAMPERED',
            'approval store signature does not match')
    for field in ('grants', 'leases', 'consumed'):
        if not isinstance(document[field], Mapping):
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store sections must be mappings')
    for grant_id, record in document['grants'].items():
        if not isinstance(grant_id, str) or not isinstance(record, Mapping):
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store grant index is invalid')
    for lease_id, record in document['leases'].items():
        if not isinstance(lease_id, str) or not isinstance(record, Mapping):
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store lease index is invalid')
    for grant_id, lease_id in document['consumed'].items():
        if not isinstance(grant_id, str) or not isinstance(lease_id, str):
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store consumption index is invalid')
    return copy.deepcopy(payload)


def _fsync_directory(directory):
    flags = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0)
    descriptor = os.open(directory, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _read_bounded_regular(path, max_bytes):
    """Read a regular non-symlink file up to ``max_bytes``; None if missing."""
    path = Path(path)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    except NotADirectoryError:
        raise ApprovalError(
            'APPROVAL_STORE_TAMPERED',
            'approval store path is not a directory') from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ApprovalError(
            'APPROVAL_STORE_TAMPERED',
            'approval store file is not a regular file')
    if info.st_size < 0 or info.st_size > max_bytes:
        raise ApprovalError(
            'APPROVAL_STORE_TAMPERED',
            'approval store file is too large or invalid')
    try:
        with path.open('rb') as handle:
            raw = handle.read(max_bytes + 1)
        current = os.lstat(path)
    except OSError:
        raise ApprovalError(
            'APPROVAL_STORE_UNAVAILABLE',
            'approval store file is unavailable') from None
    if len(raw) > max_bytes:
        raise ApprovalError(
            'APPROVAL_STORE_TAMPERED',
            'approval store file exceeded its bound')
    if (not stat.S_ISREG(current.st_mode)
            or (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)
            or len(raw) != info.st_size):
        raise ApprovalError(
            'APPROVAL_STORE_TAMPERED',
            'approval store file changed while reading')
    return raw


def _check_private_mode(info, label):
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise ApprovalError(
            'UNSAFE_STORE_PERMISSIONS',
            label + ' must not be accessible by group or others')


class FileApprovalBackend:
    """Signed JSON approval store with exclusive cross-process file locking.

    This is controller-side storage, not a network service.  The directory
    and its files must be owned by the controller account with private
    permissions; the deployment of that account/service is documented as a
    prerequisite and is not provided by this module.
    """

    _thread_locks = {}
    _thread_locks_guard = threading.Lock()

    def __init__(self, directory):
        self.directory = Path(directory)
        try:
            try:
                existing = os.lstat(self.directory)
            except FileNotFoundError:
                existing = None
            if existing is None:
                self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
                os.chmod(self.directory, 0o700)
                _fsync_directory(self.directory.parent)
            else:
                if (stat.S_ISLNK(existing.st_mode)
                        or not stat.S_ISDIR(existing.st_mode)):
                    raise ApprovalError(
                        'UNSAFE_STORE_PERMISSIONS',
                        'approval store must be a real private directory')
                _check_private_mode(existing, 'approval store directory')
                if existing.st_uid != os.geteuid():
                    raise ApprovalError(
                        'UNSAFE_STORE_PERMISSIONS',
                        'approval store must be owned by the controller account')
            info = os.lstat(self.directory)
            if (stat.S_ISLNK(info.st_mode)
                    or not stat.S_ISDIR(info.st_mode)):
                raise ApprovalError(
                    'UNSAFE_STORE_PERMISSIONS',
                    'approval store must be a real private directory')
            _check_private_mode(info, 'approval store directory')
        except ApprovalError:
            raise
        except OSError:
            raise ApprovalError(
                'APPROVAL_STORE_UNAVAILABLE',
                'approval store directory is unavailable') from None
        self._key = self._load_or_create_key()

    def _load_or_create_key(self):
        path = self.directory / KEY_FILE
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            key = secrets.token_bytes(KEY_BYTES)
            try:
                descriptor = os.open(
                    path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                pass
            except OSError:
                raise ApprovalError(
                    'APPROVAL_STORE_UNAVAILABLE',
                    'approval store key could not be created') from None
            else:
                try:
                    view = memoryview(key)
                    while view:
                        written = os.write(descriptor, view)
                        if written <= 0:
                            raise OSError('short key write')
                        view = view[written:]
                    os.fchmod(descriptor, 0o600)
                    os.fsync(descriptor)
                except OSError:
                    raise ApprovalError(
                        'APPROVAL_STORE_UNAVAILABLE',
                        'approval store key could not be written') from None
                finally:
                    os.close(descriptor)
                try:
                    _fsync_directory(self.directory)
                except OSError:
                    raise ApprovalError(
                        'APPROVAL_STORE_UNAVAILABLE',
                        'approval store key could not be synced') from None
                return key
            try:
                info = os.lstat(path)
            except OSError:
                raise ApprovalError(
                    'APPROVAL_STORE_UNAVAILABLE',
                    'approval store key is unavailable') from None
        except OSError:
            raise ApprovalError(
                'APPROVAL_STORE_UNAVAILABLE',
                'approval store key is unavailable') from None
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store key must be a regular file')
        _check_private_mode(info, 'approval store key file')
        raw = _read_bounded_regular(path, KEY_BYTES)
        if raw is None or len(raw) != KEY_BYTES:
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store key is missing or invalid')
        return raw

    def _thread_lock(self):
        key = str(self.directory.resolve(strict=False))
        with self.__class__._thread_locks_guard:
            lock = self.__class__._thread_locks.get(key)
            if lock is None:
                lock = threading.RLock()
                self.__class__._thread_locks[key] = lock
            return lock

    def _load_state_locked(self):
        state_path = self.directory / STATE_FILE
        try:
            info = os.lstat(state_path)
        except FileNotFoundError:
            return _empty_state()
        except NotADirectoryError:
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store path is not a directory') from None
        except OSError:
            raise ApprovalError(
                'APPROVAL_STORE_UNAVAILABLE',
                'approval store state is unavailable') from None
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store state must be a regular file')
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store state file must be private')
        raw = _read_bounded_regular(
            state_path, MAX_STATE_BYTES)
        if raw is None:
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store state disappeared during read')
        document = _strict_json_bytes(raw)
        return _verify_state_document(self._key, document)

    def _save_state_locked(self, state):
        try:
            document = _sign_state(self._key, state)
            payload = _canonical_bytes(document) + b'\n'
        except (TypeError, ValueError, UnicodeError, OverflowError,
                RecursionError):
            raise ApprovalError(
                'APPROVAL_STORE_UNAVAILABLE',
                'approval store state is not serializable') from None
        target = self.directory / STATE_FILE
        try:
            descriptor, temp_name = tempfile.mkstemp(
                prefix='.state.', suffix='.tmp', dir=str(self.directory))
        except OSError:
            raise ApprovalError(
                'APPROVAL_STORE_UNAVAILABLE',
                'approval store temporary file could not be created') from None
        temp_path = Path(temp_name)
        installed = False
        try:
            with os.fdopen(descriptor, 'wb') as handle:
                handle.write(payload)
                handle.flush()
                os.fchmod(handle.fileno(), 0o600)
                os.fsync(handle.fileno())
            os.replace(temp_path, target)
            installed = True
            _fsync_directory(self.directory)
        except OSError:
            raise ApprovalError(
                'APPROVAL_STORE_UNAVAILABLE',
                'approval store state could not be saved') from None
        finally:
            if not installed:
                try:
                    temp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def transact(self, operation):
        """Run ``operation(state)`` under the private lock.

        ``operation`` returns ``(result, new_state_or_None)``.  A returned
        state is signed and atomically installed; ``None`` means read-only.
        """
        with self._thread_lock():
            descriptor = None
            try:
                lock_path = self.directory / LOCK_FILE
                try:
                    descriptor = os.open(
                        lock_path,
                        os.O_RDWR | os.O_CREAT
                        | getattr(os, 'O_NOFOLLOW', 0),
                        0o600)
                except OSError:
                    raise ApprovalError(
                        'APPROVAL_STORE_UNAVAILABLE',
                        'approval store lock is unavailable') from None
                info = os.fstat(descriptor)
                if not stat.S_ISREG(info.st_mode):
                    raise ApprovalError(
                        'APPROVAL_STORE_TAMPERED',
                        'approval store lock is not a regular file')
                _check_private_mode(info, 'approval store lock file')
                fcntl.flock(descriptor, fcntl.LOCK_EX)
                state = self._load_state_locked()
                result, new_state = operation(state)
                if new_state is not None:
                    self._save_state_locked(new_state)
                return result
            except ApprovalError:
                raise
            except OSError:
                raise ApprovalError(
                    'APPROVAL_STORE_UNAVAILABLE',
                    'approval store operation failed') from None
            finally:
                if descriptor is not None:
                    try:
                        fcntl.flock(descriptor, fcntl.LOCK_UN)
                    except OSError:
                        pass
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass


class InMemoryApprovalBackend:
    """Explicit in-process backend for tests/offline simulation only.

    It is not persistent, not shared across processes and is never selected
    from environment/workspace/CLI input.  Production uses the controller's
    file backend (or a future deployed service backend) instead.
    """

    def __init__(self):
        self._lock = threading.RLock()
        self._state = _empty_state()

    def transact(self, operation):
        with self._lock:
            working = copy.deepcopy(self._state)
            result, new_state = operation(working)
            if new_state is not None:
                self._state = copy.deepcopy(new_state)
            return result


class ApprovalAuthority:
    """Trusted controller-side approval authority; default storage is a file."""

    def __init__(self, store_dir=None, *, backend=None, workspace_root=None,
                 issuer=_policy.DEFAULT_ISSUER):
        if (store_dir is None) == (backend is None):
            raise ApprovalError(
                'INVALID_AUTHORITY_CONFIGURATION',
                'pass exactly one of store_dir or backend')
        try:
            _policy._check_issuer(issuer)
        except _policy.ExecutionPolicyError:
            raise ApprovalError(
                'INVALID_AUTHORITY_CONFIGURATION',
                'approval authority issuer is invalid') from None
        if store_dir is not None:
            if workspace_root is not None:
                try:
                    workspace = Path(workspace_root).resolve(strict=False)
                    candidate = Path(store_dir).resolve(strict=False)
                except (OSError, RuntimeError):
                    raise ApprovalError(
                        'UNSAFE_STORE_LOCATION',
                        'approval store location could not be verified') from None
                if candidate == workspace or candidate.is_relative_to(workspace):
                    raise ApprovalError(
                        'UNSAFE_STORE_LOCATION',
                        'approval store must live outside the project workspace')
            backend = FileApprovalBackend(store_dir)
        self._backend = backend
        self._issuer = issuer

    @property
    def issuer(self):
        return self._issuer

    def issue_grant(self, plan, *, principal, actions, issued_at, expires_at,
                    scope=None, level=None, grant_id=None):
        """Trusted user-confirmation operation: record one scoped grant."""
        if grant_id is None:
            grant_id = 'gr-' + secrets.token_hex(16)
        record = _policy.create_grant(
            plan, grant_id=grant_id, principal=principal, actions=actions,
            issued_at=issued_at, expires_at=expires_at, scope=scope,
            level=level, issuer=self._issuer)

        def operation(state):
            if record['grant_id'] in state['grants']:
                raise ApprovalError(
                    'GRANT_ID_CONFLICT', 'grant id already exists')
            state['grants'][record['grant_id']] = copy.deepcopy(record)
            return copy.deepcopy(record), state

        return self._backend.transact(operation)

    def get_grant(self, grant_id):
        def operation(state):
            record = state['grants'].get(grant_id)
            return (copy.deepcopy(record) if record is not None else None,
                    None)

        try:
            return self._backend.transact(operation)
        except ApprovalError:
            raise

    def get_lease(self, lease_id):
        def operation(state):
            record = state['leases'].get(lease_id)
            return (copy.deepcopy(record) if record is not None else None,
                    None)

        return self._backend.transact(operation)

    def revoke_grant(self, grant_id):
        """Revoke one grant and invalidate every ACTIVE lease it issued."""
        def operation(state):
            record = state['grants'].get(grant_id)
            if record is None:
                return False, None
            try:
                updated = _policy.revoke_grant_record(record)
            except _policy.ExecutionPolicyError:
                raise ApprovalError(
                    'APPROVAL_STORE_TAMPERED',
                    'approval store grant record is invalid') from None
            changed = updated != record
            state['grants'][grant_id] = updated
            for lease_id, lease in list(state['leases'].items()):
                if (isinstance(lease, Mapping)
                        and lease.get('grant_id') == grant_id
                        and lease.get('status') == _policy.LEASE_ACTIVE):
                    try:
                        state['leases'][lease_id] = (
                            _policy.with_lease_status(
                                lease, _policy.LEASE_REVOKED))
                    except _policy.ExecutionPolicyError:
                        raise ApprovalError(
                            'APPROVAL_STORE_TAMPERED',
                            'approval store lease record is invalid') from None
                    changed = True
            return True, state if changed else None

        return self._backend.transact(operation)

    def _close_lease(self, lease_id, status):
        def operation(state):
            record = state['leases'].get(lease_id)
            if not isinstance(record, Mapping):
                raise ApprovalError(
                    'LEASE_NOT_FOUND', 'lease does not exist')
            current = record.get('status')
            if current == _policy.LEASE_ACTIVE:
                try:
                    updated = _policy.with_lease_status(record, status)
                except _policy.ExecutionPolicyError:
                    raise ApprovalError(
                        'APPROVAL_STORE_TAMPERED',
                        'approval store lease record is invalid') from None
                state['leases'][lease_id] = updated
                return True, state
            return current == status, None

        return self._backend.transact(operation)

    def finish_lease(self, lease_id):
        """Close a completed task lease; retries and replay are then denied."""
        return self._close_lease(lease_id, _policy.LEASE_FINISHED)

    def cancel_lease(self, lease_id):
        """Cancel a task lease; retries and replay are then denied."""
        return self._close_lease(lease_id, _policy.LEASE_CANCELED)

    def _find_l1(self, state, plan, principal, now, ctx):
        unconsumed = [
            record for grant_id, record in state['grants'].items()
            if grant_id not in state['consumed']
            and isinstance(record, Mapping)
        ]
        leases = [
            record for record in state['leases'].values()
            if isinstance(record, Mapping)
        ]
        try:
            return _policy.find_l1_recheck(
                plan, principal, now, grants=unconsumed, leases=leases,
                issuer=self._issuer)
        except Exception:
            return None, None

    def authorize(self, plan, action, principal, now, *, mode='auto',
                  gate_request=None, requested_scope=None, lease_id=None):
        """Independently authorize or deny one task/retry; never self-issues.

        Without ``lease_id`` one matching unconsumed grant is atomically
        consumed and a fresh ACTIVE lease is returned on ``ALLOW``.  With
        ``lease_id`` an existing lease is rechecked for a retry.  Only the
        controller store is consulted for grants; no workspace JSON,
        environment variable, CLI switch or Agent boolean is read.
        """
        try:
            action_name = _policy._canonical_action(action)
        except _policy.ExecutionPolicyError as exc:
            return _policy._result(_policy.BLOCKED, exc.code)
        level = _policy.ACTION_LEVELS[action_name]
        if level == _policy.LEVEL_L3:
            return _policy._result(
                _policy.BLOCKED, _policy.FORBIDDEN_ACTION,
                level=_policy.LEVEL_L3, action=action_name)
        if level == _policy.LEVEL_L0:
            return _policy.authorize(
                plan, action_name, principal, now, mode=mode, grant=None,
                gate_request=gate_request, requested_scope=requested_scope,
                issuer=self._issuer)
        try:
            ctx = _policy._plan_context(plan)
        except _policy.ExecutionPolicyError as exc:
            return _policy._result(
                _policy.BLOCKED, exc.code, level=level, action=action_name)

        def operation(state):
            if lease_id is not None:
                lease = (state['leases'].get(lease_id)
                         if isinstance(lease_id, str) else None)
                if not isinstance(lease, Mapping):
                    return _policy._result(
                        _policy.NEED_AUTHORIZATION, _policy.LEASE_NOT_FOUND,
                        level=level, action=action_name,
                        plan_digest=ctx['digest']), None
                l1_grant = l1_lease = None
                if level == _policy.LEVEL_L2:
                    l1_grant, l1_lease = self._find_l1(
                        state, plan, principal, now, ctx)
                result = _policy.authorize(
                    plan, action_name, principal, now, mode=mode,
                    lease=lease, l1_grant=l1_grant, l1_lease=l1_lease,
                    gate_request=gate_request,
                    requested_scope=requested_scope, issuer=self._issuer)
                return result, None
            candidates = [
                record for record in state['grants'].values()
                if isinstance(record, Mapping)
                and record.get('level') == level
            ]
            candidates.sort(
                key=lambda record: str(record.get('grant_id', '')))
            if not candidates:
                return _policy.authorize(
                    plan, action_name, principal, now, mode=mode, grant=None,
                    gate_request=gate_request,
                    requested_scope=requested_scope,
                    issuer=self._issuer), None
            denials = []
            replay_denial = None
            selected = None
            selected_result = None
            for candidate in candidates:
                grant_id = candidate.get('grant_id')
                if (isinstance(grant_id, str)
                        and grant_id in state['consumed']):
                    if replay_denial is None:
                        replay_denial = _policy._result(
                            _policy.NEED_AUTHORIZATION,
                            _policy.GRANT_ALREADY_CONSUMED,
                            level=level, action=action_name,
                            plan_digest=ctx['digest'], grant_id=grant_id)
                    continue
                l1_grant = l1_lease = None
                if level == _policy.LEVEL_L2:
                    l1_grant, l1_lease = self._find_l1(
                        state, plan, principal, now, ctx)
                result = _policy.authorize(
                    plan, action_name, principal, now, mode=mode,
                    grant=candidate, l1_grant=l1_grant, l1_lease=l1_lease,
                    gate_request=gate_request,
                    requested_scope=requested_scope, issuer=self._issuer)
                if result['decision'] == _policy.ALLOW:
                    selected = candidate
                    selected_result = result
                    break
                denials.append(result)
            if selected is None:
                if denials:
                    for result in denials:
                        if result['decision'] == _policy.BLOCKED:
                            return result, None
                    return denials[0], None
                if replay_denial is not None:
                    return replay_denial, None
                return _policy.authorize(
                    plan, action_name, principal, now, mode=mode, grant=None,
                    gate_request=gate_request,
                    requested_scope=requested_scope,
                    issuer=self._issuer), None
            new_lease_id = 'lease-' + secrets.token_hex(16)
            try:
                lease_record = _policy.create_lease(
                    selected, lease_id=new_lease_id, issued_at=now)
            except _policy.ExecutionPolicyError as exc:
                reason = (exc.code if exc.code in (
                    _policy.GRANT_EXPIRED, _policy.GRANT_REVOKED,
                    _policy.INVALID_TIME) else _policy.BLOCKED)
                return _policy._result(
                    _policy.BLOCKED, reason, level=level,
                    action=action_name, plan_digest=ctx['digest'],
                    grant_id=selected.get('grant_id')), None
            state['leases'][new_lease_id] = lease_record
            state['consumed'][selected['grant_id']] = new_lease_id
            result = dict(selected_result)
            result['lease_id'] = new_lease_id
            result['grant_id'] = selected['grant_id']
            return result, state

        try:
            return self._backend.transact(operation)
        except ApprovalError as exc:
            reason = (exc.code if exc.code in (
                'APPROVAL_STORE_TAMPERED', 'APPROVAL_STORE_UNAVAILABLE')
                else 'APPROVAL_STORE_UNAVAILABLE')
            return _policy._result(
                _policy.BLOCKED, reason, level=level, action=action_name)
        except Exception:
            # Fail closed on unexpected backend trouble, never start a job.
            return _policy._result(
                _policy.BLOCKED, 'APPROVAL_STORE_UNAVAILABLE',
                level=level, action=action_name)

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
Each transaction re-verifies the pinned store directory identity, ownership
and private mode, the pinned key file identity, ownership, mode and bytes,
and opens the lock/state/key with ``O_NOFOLLOW`` and ``fstat`` checks relative
to the verified directory descriptor.

A grant is single-use.  :meth:`ApprovalAuthority.authorize` scans only the
controller store, validates records through the pure evaluator, and in the
same locked transaction atomically marks a matching grant consumed and
creates one ACTIVE task lease.  Replaying the grant is rejected; retries use
the same ``lease_id``.  Finishing/canceling the lease, grant revocation,
expiry, a changed plan digest or a changed requested scope invalidates it.
L2 actions require a separate L2 grant and a valid L1 approval on the same
plan; the L1 approval may be an unconsumed L1 grant or an active L1 lease.

Rollback is explicitly out of scope
-----------------------------------
The HMAC authenticates state and detects modification, injection, torn writes
and forgery without the controller key, but it does not prove freshness or
monotonicity.  ``state.json`` has no external monotonic anchor (no remote
counter, append-only ledger, HSM counter or trusted timestamp).  Anyone able
to restore an older validly signed ``state.json`` snapshot (for example from
a backup, filesystem snapshot or by compromising the controller account) can
undo consumption markers, revocations and lease closure.  A consumed grant or
a revoked grant recorded in that older snapshot becomes usable again.  This
restore/rollback limitation is accepted alongside compromise of the
controller account or its ``authority.key``; it is not detected here and is
not a production-ready durability guarantee.  See ``docs/execution-trust.md``.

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
    equal to, inside or an ancestor of ``workspace_root``, using filesystem
    identity through case-insensitive path aliases.  Pass exactly one of
    ``store_dir``/``backend``.  Invalid path/backend types raise
    ``ApprovalError('INVALID_AUTHORITY_CONFIGURATION', ...)``.
``issue_grant(plan, *, principal, actions, issued_at, expires_at, scope=None,
level=None, grant_id=None) -> dict``
    Trusted user-confirmation/admin operation.  Only trusted controller code
    should call it after the real user confirmation channel approves the
    displayed task.  It is not reachable from ``rtc`` or Agent input.
    Invalid plans/records raise :class:`ApprovalError` carrying the pure
    policy's stable code (never a raw ``TypeError``).
``revoke_grant(grant_id) -> bool``
    Mark a grant revoked and every ACTIVE lease for it REVOKED; returns
    ``False`` only when a valid grant id does not exist.  The revocation is
    durable only relative to the current store state; restoring an older
    signed snapshot undoes it (see the rollback limitation above).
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
    Invalid grant/lease id types or syntax raise ``ApprovalError`` with
    ``INVALID_GRANT_ID``/``INVALID_LEASE_ID`` instead of leaking ``TypeError``.
``ApprovalError(ValueError)``
    Stable ``code``/short ``message`` for trusted-admin or store failures.
    Trusted-admin methods do not leak raw ``TypeError`` or
    ``ExecutionPolicyError`` for malformed inputs.
"""

from __future__ import annotations

import copy
import errno
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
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
    'version', 'grants', 'leases', 'consumed', 'attempts', 'owner_token',
    'project_slots', 'signature',
})
ATTEMPTS_SECTION = 'attempts'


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
        'attempts': {},
        'project_slots': {},
    }


def _canonical_bytes(value):
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True,
        separators=(',', ':')).encode('utf-8')


def _payload(state):
    payload = {
        'version': state['version'],
        'grants': state['grants'],
        'leases': state['leases'],
        'consumed': state['consumed'],
        'attempts': state.get('attempts', {}),
        'owner_token': state.get('owner_token'),
    }
    if 'project_slots' in state:
        payload['project_slots'] = state['project_slots']
    return payload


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
            or set(document) - _STATE_KEYS or not {'version', 'grants', 'leases', 'consumed', 'signature'}.issubset(document)):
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
    for extra in ('attempts', 'owner_token', 'project_slots'):
        if extra in document:
            payload[extra] = document[extra]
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
    if 'owner_token' in document:
        token = document['owner_token']
        if token is not None and (not isinstance(token, str) or re.fullmatch(r'owner-[0-9a-f]{32}', token) is None):
            raise ApprovalError('APPROVAL_STORE_TAMPERED', 'approval store owner token is invalid')
    if 'attempts' in document:
        if not isinstance(document['attempts'], Mapping):
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store attempt index is invalid')
        for attempt_id, attempt in document['attempts'].items():
            if not isinstance(attempt_id, str) or not isinstance(attempt, Mapping):
                raise ApprovalError(
                    'APPROVAL_STORE_TAMPERED',
                    'approval store attempt index is invalid')
    if 'project_slots' in document:
        if not isinstance(document['project_slots'], Mapping):
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store project slot index is invalid')
        for project_id, slot in document['project_slots'].items():
            if (not isinstance(project_id, str)
                    or _HEX64_RE.fullmatch(project_id) is None
                    or not isinstance(slot, Mapping)
                    or slot.get('state') not in ('ACTIVE', 'RELEASED')
                    or type(slot.get('generation')) is not int
                    or slot.get('generation', 0) < 1
                    or not isinstance(slot.get('holder_token'), str)
                    or re.fullmatch(r'slot-[0-9a-f]{32}',
                                    slot.get('holder_token', '')) is None
                    or not (slot.get('job_id') is None
                            or (isinstance(slot.get('job_id'), str)
                                and re.fullmatch(r'job-[0-9a-f]{32}',
                                                 slot.get('job_id')) is not None))
                    or not isinstance(slot.get('run_id'), str) or not slot.get('run_id')
                    or not isinstance(slot.get('plan_id'), str)
                    or _HEX64_RE.fullmatch(slot.get('plan_id', '')) is None):
                raise ApprovalError(
                    'APPROVAL_STORE_TAMPERED',
                    'approval store project slot entry is invalid')
    return copy.deepcopy(payload)


def _fsync_directory(directory):
    flags = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0)
    descriptor = os.open(directory, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


_NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0)
_DIRECTORY = getattr(os, 'O_DIRECTORY', 0)


def _read_bounded_fd(descriptor, max_bytes, label):
    """Read at most ``max_bytes`` from an already verified descriptor."""
    chunks = []
    remaining = max_bytes + 1
    while remaining > 0:
        try:
            chunk = os.read(descriptor, min(65536, remaining))
        except OSError:
            raise ApprovalError(
                'APPROVAL_STORE_UNAVAILABLE',
                label + ' is unavailable') from None
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    raw = b''.join(chunks)
    if len(raw) > max_bytes:
        raise ApprovalError(
            'APPROVAL_STORE_TAMPERED',
            label + ' exceeded its size bound')
    return raw


def _read_key_fd(descriptor, permission_code):
    """Validate and read the key through one ``O_NOFOLLOW`` descriptor."""
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode):
        raise ApprovalError(
            'APPROVAL_STORE_TAMPERED',
            'approval store key must be a regular file')
    if info.st_uid != os.geteuid():
        raise ApprovalError(
            'APPROVAL_STORE_TAMPERED',
            'approval store key must be owned by the controller account')
    if stat.S_IMODE(info.st_mode) & 0o077:
        if permission_code == 'UNSAFE_STORE_PERMISSIONS':
            raise ApprovalError(
                permission_code,
                'approval store key file must not be accessible by '
                'group or others')
        raise ApprovalError(
            permission_code,
            'approval store key file must remain private')
    if info.st_size != KEY_BYTES:
        raise ApprovalError(
            'APPROVAL_STORE_TAMPERED',
            'approval store key is missing or invalid')
    raw = _read_bounded_fd(descriptor, KEY_BYTES, 'approval store key')
    current = os.fstat(descriptor)
    if (len(raw) != KEY_BYTES
            or (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)
            or current.st_size != info.st_size):
        raise ApprovalError(
            'APPROVAL_STORE_TAMPERED',
            'approval store key changed while reading')
    return raw, (info.st_dev, info.st_ino)


def _check_private_mode(info, label):
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise ApprovalError(
            'UNSAFE_STORE_PERMISSIONS',
            label + ' must not be accessible by group or others')


def _validated_grant_id(grant_id):
    try:
        return _policy._check_grant_id(grant_id)
    except _policy.ExecutionPolicyError:
        raise ApprovalError(
            'INVALID_GRANT_ID', 'grant id is invalid') from None


def _validated_lease_id(lease_id):
    try:
        return _policy._check_lease_id(lease_id)
    except _policy.ExecutionPolicyError:
        raise ApprovalError(
            'INVALID_LEASE_ID', 'lease id is invalid') from None


def _location_error():
    return ApprovalError(
        'UNSAFE_STORE_LOCATION',
        'approval store must live outside the project workspace')


def _overlaps_lexically(first, second):
    """Conservative component-prefix overlap (case-folded, fail closed)."""
    first_parts = tuple(part.casefold() for part in first.parts)
    second_parts = tuple(part.casefold() for part in second.parts)
    shorter = min(len(first_parts), len(second_parts))
    return first_parts[:shorter] == second_parts[:shorter]


def _existing_self_and_ancestors(path):
    """Return ``(self_stat_or_None, [stat, ...])`` following symlinks.

    The list contains the stat result for ``path`` (when it exists) and for
    every existing lexical ancestor up to the filesystem root.  Missing
    trailing components are tolerated so a not-yet-created store leaf can
    still be compared through its nearest existing ancestor's identity.
    """
    self_info = None
    chain = []
    current = path
    first = True
    while True:
        try:
            info = os.stat(current)
        except (FileNotFoundError, NotADirectoryError):
            pass
        except OSError:
            raise ApprovalError(
                'UNSAFE_STORE_LOCATION',
                'approval store location could not be verified') from None
        else:
            if first:
                self_info = info
            chain.append(info)
        first = False
        parent = current.parent
        if parent == current:
            break
        current = parent
    return self_info, chain


def _assert_store_outside_workspace(store_dir, workspace_root):
    """Refuse a store inside, equal to, or an ancestor of the workspace.

    String prefix checks alone are insufficient on case-insensitive
    filesystems such as default APFS, where ``Workspace/approvals`` and
    ``workspace/approvals`` name the same directory.  We therefore combine a
    conservative (case-folded) lexical check with filesystem identity:
    ``st_dev``/``st_ino`` from ``os.stat`` of the existing paths/ancestors
    and ``os.path.samefile`` for the two resolved paths.  Identity is checked
    in both directions so a store that contains the workspace is refused as
    well.  Any path that cannot be inspected fails closed.
    """
    try:
        store_path = Path(store_dir)
        workspace_path = Path(workspace_root)
    except TypeError:
        raise ApprovalError(
            'INVALID_AUTHORITY_CONFIGURATION',
            'store_dir and workspace_root must be filesystem paths') from None
    try:
        store_absolute = Path(os.path.abspath(os.fspath(store_path)))
        workspace_absolute = Path(os.path.abspath(os.fspath(workspace_path)))
        store_resolved = store_path.resolve(strict=False)
        workspace_resolved = workspace_path.resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        raise _location_error() from None
    if (_overlaps_lexically(store_absolute, workspace_absolute)
            or _overlaps_lexically(store_resolved, workspace_resolved)):
        raise _location_error()
    workspace_info, workspace_chain = _existing_self_and_ancestors(
        workspace_resolved)
    store_info, store_chain = _existing_self_and_ancestors(store_resolved)
    if workspace_info is not None and store_info is not None:
        try:
            if os.path.samefile(workspace_resolved, store_resolved):
                raise _location_error()
        except OSError:
            raise ApprovalError(
                'UNSAFE_STORE_LOCATION',
                'approval store location could not be verified') from None
    # Store equal to or below the workspace: some existing prefix of the
    # store (possibly an alias or a case variant) is the workspace itself.
    if workspace_info is not None and stat.S_ISDIR(workspace_info.st_mode):
        workspace_identity = (workspace_info.st_dev, workspace_info.st_ino)
        for info in store_chain:
            if (info.st_dev, info.st_ino) == workspace_identity:
                raise _location_error()
    # Store equal to or above the workspace: the store is an existing
    # ancestor of the workspace path (or of its not-yet-existing leaf).
    if store_info is not None and stat.S_ISDIR(store_info.st_mode):
        store_identity = (store_info.st_dev, store_info.st_ino)
        for info in workspace_chain:
            if (info.st_dev, info.st_ino) == store_identity:
                raise _location_error()


class FileApprovalBackend:
    """Signed JSON approval store with exclusive cross-process file locking.

    This is controller-side storage, not a network service.  The directory
    and its files must be owned by the controller account with private
    permissions; the deployment of that account/service is documented as a
    prerequisite and is not provided by this module.  Every transaction
    revalidates the directory and key identity/permissions and opens files
    with ``O_NOFOLLOW`` relative to the pinned directory descriptor.

    Limitation: the HMAC proves authenticity/integrity under the key, not
    freshness.  Restoring an older validly signed state snapshot rolls back
    consumed-grant markers, revocations and lease closures.  Restore/rollback
    resistance is out of scope, alongside compromise of the controller
    account/key; no external monotonic anchor exists.
    """

    _thread_locks = {}
    _thread_locks_guard = threading.Lock()

    def __init__(self, directory):
        try:
            self.directory = Path(directory)
        except TypeError:
            raise ApprovalError(
                'INVALID_AUTHORITY_CONFIGURATION',
                'approval store directory must be a filesystem path') from None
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
        except ValueError:
            raise ApprovalError(
                'INVALID_AUTHORITY_CONFIGURATION',
                'approval store directory path is invalid') from None
        except OSError:
            raise ApprovalError(
                'APPROVAL_STORE_UNAVAILABLE',
                'approval store directory is unavailable') from None
        self._dir_identity = (info.st_dev, info.st_ino)
        self._lock_identity = None
        key, key_identity = self._load_or_create_key()
        self._key = key
        self._key_identity = key_identity

    def _verify_directory_fd(self, descriptor):
        info = os.fstat(descriptor)
        if not stat.S_ISDIR(info.st_mode):
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store must be a real private directory')
        if (info.st_dev, info.st_ino) != self._dir_identity:
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store directory identity changed')
        if info.st_uid != os.geteuid():
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store must remain owned by the controller account')
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store directory must remain private')

    def _open_directory_fd(self):
        flags = os.O_RDONLY | _DIRECTORY | _NOFOLLOW
        try:
            descriptor = os.open(self.directory, flags)
        except FileNotFoundError:
            raise ApprovalError(
                'APPROVAL_STORE_UNAVAILABLE',
                'approval store directory is unavailable') from None
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ApprovalError(
                    'APPROVAL_STORE_TAMPERED',
                    'approval store must be a real private directory') from None
            raise ApprovalError(
                'APPROVAL_STORE_UNAVAILABLE',
                'approval store directory is unavailable') from None
        try:
            self._verify_directory_fd(descriptor)
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor

    def _read_existing_key(self, directory_fd, permission_code):
        try:
            descriptor = os.open(
                KEY_FILE, os.O_RDONLY | _NOFOLLOW, dir_fd=directory_fd)
        except FileNotFoundError:
            raise
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise ApprovalError(
                    'APPROVAL_STORE_TAMPERED',
                    'approval store key must be a regular file') from None
            raise ApprovalError(
                'APPROVAL_STORE_UNAVAILABLE',
                'approval store key is unavailable') from None
        try:
            return _read_key_fd(descriptor, permission_code)
        finally:
            os.close(descriptor)

    def _load_or_create_key(self):
        directory_fd = self._open_directory_fd()
        try:
            try:
                return self._read_existing_key(
                    directory_fd, 'UNSAFE_STORE_PERMISSIONS')
            except FileNotFoundError:
                pass
            key = secrets.token_bytes(KEY_BYTES)
            try:
                descriptor = os.open(
                    KEY_FILE,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW,
                    0o600, dir_fd=directory_fd)
            except FileExistsError:
                try:
                    return self._read_existing_key(
                        directory_fd, 'UNSAFE_STORE_PERMISSIONS')
                except FileNotFoundError:
                    raise ApprovalError(
                        'APPROVAL_STORE_UNAVAILABLE',
                        'approval store key is unavailable') from None
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                    raise ApprovalError(
                        'APPROVAL_STORE_TAMPERED',
                        'approval store key must be a regular file') from None
                raise ApprovalError(
                    'APPROVAL_STORE_UNAVAILABLE',
                    'approval store key could not be created') from None
            try:
                try:
                    view = memoryview(key)
                    while view:
                        written = os.write(descriptor, view)
                        if written <= 0:
                            raise OSError('short key write')
                        view = view[written:]
                    os.fchmod(descriptor, 0o600)
                    os.fsync(descriptor)
                    created = os.fstat(descriptor)
                    identity = (created.st_dev, created.st_ino)
                except OSError:
                    raise ApprovalError(
                        'APPROVAL_STORE_UNAVAILABLE',
                        'approval store key could not be written') from None
            finally:
                os.close(descriptor)
            try:
                os.fsync(directory_fd)
            except OSError:
                raise ApprovalError(
                    'APPROVAL_STORE_UNAVAILABLE',
                    'approval store key could not be synced') from None
            return key, identity
        finally:
            os.close(directory_fd)

    def _verify_key(self, directory_fd):
        """Re-check key type, ownership, mode, inode and bytes per tx."""
        try:
            raw, identity = self._read_existing_key(
                directory_fd, 'APPROVAL_STORE_TAMPERED')
        except FileNotFoundError:
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store key is missing') from None
        if identity != self._key_identity:
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store key identity changed')
        if not hmac.compare_digest(raw, self._key):
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store key material changed')
        return raw

    def _thread_lock(self):
        key = str(self.directory.resolve(strict=False))
        with self.__class__._thread_locks_guard:
            lock = self.__class__._thread_locks.get(key)
            if lock is None:
                lock = threading.RLock()
                self.__class__._thread_locks[key] = lock
            return lock

    def _load_state_locked(self, directory_fd, key):
        try:
            descriptor = os.open(
                STATE_FILE, os.O_RDONLY | _NOFOLLOW, dir_fd=directory_fd)
        except FileNotFoundError:
            return _empty_state()
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise ApprovalError(
                    'APPROVAL_STORE_TAMPERED',
                    'approval store state must be a regular file') from None
            raise ApprovalError(
                'APPROVAL_STORE_UNAVAILABLE',
                'approval store state is unavailable') from None
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                raise ApprovalError(
                    'APPROVAL_STORE_TAMPERED',
                    'approval store state must be a regular file')
            if info.st_uid != os.geteuid():
                raise ApprovalError(
                    'APPROVAL_STORE_TAMPERED',
                    'approval store state must be owned by the controller '
                    'account')
            if stat.S_IMODE(info.st_mode) & 0o077:
                raise ApprovalError(
                    'APPROVAL_STORE_TAMPERED',
                    'approval store state file must be private')
            if info.st_size < 0 or info.st_size > MAX_STATE_BYTES:
                raise ApprovalError(
                    'APPROVAL_STORE_TAMPERED',
                    'approval store state file is too large or invalid')
            raw = _read_bounded_fd(
                descriptor, MAX_STATE_BYTES, 'approval store state')
            current = os.fstat(descriptor)
        finally:
            os.close(descriptor)
        if (len(raw) != info.st_size
                or (current.st_dev, current.st_ino)
                != (info.st_dev, info.st_ino)):
            raise ApprovalError(
                'APPROVAL_STORE_TAMPERED',
                'approval store file changed while reading')
        document = _strict_json_bytes(raw)
        return _verify_state_document(key, document)

    def _save_state_locked(self, state, directory_fd, key):
        try:
            document = _sign_state(key, state)
            payload = _canonical_bytes(document) + b'\n'
        except (TypeError, ValueError, UnicodeError, OverflowError,
                RecursionError):
            raise ApprovalError(
                'APPROVAL_STORE_UNAVAILABLE',
                'approval store state is not serializable') from None
        if len(payload) > MAX_STATE_BYTES:
            raise ApprovalError(
                'APPROVAL_STORE_UNAVAILABLE',
                'approval store state exceeds its size bound')
        descriptor = None
        temp_name = None
        for _attempt in range(16):
            candidate = '.state.%s.tmp' % secrets.token_hex(8)
            try:
                descriptor = os.open(
                    candidate,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW,
                    0o600, dir_fd=directory_fd)
                temp_name = candidate
                break
            except FileExistsError:
                continue
            except OSError:
                raise ApprovalError(
                    'APPROVAL_STORE_UNAVAILABLE',
                    'approval store temporary file could not be created'
                ) from None
        if descriptor is None:
            raise ApprovalError(
                'APPROVAL_STORE_UNAVAILABLE',
                'approval store temporary file could not be created')
        installed = False
        try:
            try:
                view = memoryview(payload)
                while view:
                    written = os.write(descriptor, view)
                    if written <= 0:
                        raise OSError('short state write')
                    view = view[written:]
                os.fchmod(descriptor, 0o600)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.replace(temp_name, STATE_FILE,
                       src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
            installed = True
            os.fsync(directory_fd)
        except OSError:
            raise ApprovalError(
                'APPROVAL_STORE_UNAVAILABLE',
                'approval store state could not be saved') from None
        finally:
            if not installed:
                try:
                    os.unlink(temp_name, dir_fd=directory_fd)
                except OSError:
                    pass

    def transact(self, operation):
        """Run ``operation(state)`` under the private lock.

        ``operation`` returns ``(result, new_state_or_None)``.  A returned
        state is signed and atomically installed; ``None`` means read-only.
        The store directory and key file are re-verified on every call and
        all file access is relative to the pinned directory descriptor.
        Rollback of the whole signed state to an older valid snapshot is a
        documented limitation: it is not detected here.
        """
        with self._thread_lock():
            directory_fd = None
            descriptor = None
            locked = False
            try:
                directory_fd = self._open_directory_fd()
                try:
                    descriptor = os.open(
                        LOCK_FILE,
                        os.O_RDWR | os.O_CREAT | _NOFOLLOW,
                        0o600, dir_fd=directory_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.EISDIR,
                                     errno.ENOTDIR):
                        raise ApprovalError(
                            'APPROVAL_STORE_TAMPERED',
                            'approval store lock is not a regular file'
                        ) from None
                    raise ApprovalError(
                        'APPROVAL_STORE_UNAVAILABLE',
                        'approval store lock is unavailable') from None
                info = os.fstat(descriptor)
                if not stat.S_ISREG(info.st_mode):
                    raise ApprovalError(
                        'APPROVAL_STORE_TAMPERED',
                        'approval store lock is not a regular file')
                if info.st_uid != os.geteuid():
                    raise ApprovalError(
                        'APPROVAL_STORE_TAMPERED',
                        'approval store lock must be owned by the controller '
                        'account')
                if stat.S_IMODE(info.st_mode) & 0o077:
                    raise ApprovalError(
                        'APPROVAL_STORE_TAMPERED',
                        'approval store lock file must remain private')
                lock_identity = (info.st_dev, info.st_ino)
                if self._lock_identity is None:
                    self._lock_identity = lock_identity
                elif lock_identity != self._lock_identity:
                    raise ApprovalError(
                        'APPROVAL_STORE_TAMPERED',
                        'approval store lock identity changed')
                fcntl.flock(descriptor, fcntl.LOCK_EX)
                locked = True
                # Re-check after waiting for the lock, then keep all I/O
                # anchored to the verified directory descriptor.
                self._verify_directory_fd(directory_fd)
                key = self._verify_key(directory_fd)
                state = self._load_state_locked(directory_fd, key)
                result, new_state = operation(state)
                if new_state is not None:
                    self._save_state_locked(new_state, directory_fd, key)
                return result
            except ApprovalError:
                raise
            except OSError:
                raise ApprovalError(
                    'APPROVAL_STORE_UNAVAILABLE',
                    'approval store operation failed') from None
            finally:
                if descriptor is not None:
                    if locked:
                        try:
                            fcntl.flock(descriptor, fcntl.LOCK_UN)
                        except OSError:
                            pass
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass
                if directory_fd is not None:
                    try:
                        os.close(directory_fd)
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
                _assert_store_outside_workspace(store_dir, workspace_root)
            backend = FileApprovalBackend(store_dir)
        elif not callable(getattr(backend, 'transact', None)):
            raise ApprovalError(
                'INVALID_AUTHORITY_CONFIGURATION',
                'approval backend must provide transact(operation)')
        self._backend = backend
        self._issuer = issuer

    @property
    def issuer(self):
        return self._issuer

    def controller_owner_token(self):
        """Return a stable owner token for Docker work controlled by this store.

        It is deliberately read only through the signed controller backend;
        the project workspace never supplies or reads this value directly.
        """
        def operation(state):
            token = state.get('owner_token')
            if isinstance(token, str) and re.fullmatch(r'owner-[0-9a-f]{32}', token):
                return token, None
            token = 'owner-' + secrets.token_hex(16)
            state['owner_token'] = token
            return token, state
        return self._backend.transact(operation)

    def get_project_slot(self, project_id):
        """Read the durable per-project execution slot and its generation."""
        if (not isinstance(project_id, str)
                or _HEX64_RE.fullmatch(project_id) is None):
            raise ApprovalError('INVALID_PROJECT_ID', 'project id is invalid')
        def operation(state):
            value = state.get('project_slots', {}).get(project_id)
            return (copy.deepcopy(value)
                    if isinstance(value, Mapping) else None, None)
        return self._backend.transact(operation)

    def get_project_slot_by_job(self, job_id):
        """Locate the uniquely bound project slot for an executor job id."""
        if (not isinstance(job_id, str)
                or re.fullmatch(r'job-[0-9a-f]{32}', job_id) is None):
            raise ApprovalError('INVALID_JOB_ID', 'job id is invalid')
        def operation(state):
            for project_id, slot in state.get('project_slots', {}).items():
                if (isinstance(slot, Mapping)
                        and slot.get('job_id') == job_id):
                    bound = copy.deepcopy(dict(slot))
                    bound['project_id'] = project_id
                    return bound, None
            return None, None
        return self._backend.transact(operation)

    def acquire_project_slot(self, project_id, *, holder_token, job_id,
                             run_id, plan_id):
        """Conditionally occupy one project's single execution slot.

        Released records remain as tombstones carrying their generation.
        A new acquisition increments that generation; a live ACTIVE record is
        never overwritten and raises PROJECT_SLOT_BUSY.
        """
        if (not isinstance(project_id, str)
                or _HEX64_RE.fullmatch(project_id) is None):
            raise ApprovalError('INVALID_PROJECT_ID', 'project id is invalid')
        if (not isinstance(holder_token, str)
                or re.fullmatch(r'slot-[0-9a-f]{32}', holder_token) is None
                or not (job_id is None
                        or (isinstance(job_id, str)
                            and re.fullmatch(r'job-[0-9a-f]{32}', job_id) is not None))
                or not isinstance(run_id, str) or not run_id
                or not isinstance(plan_id, str)
                or _HEX64_RE.fullmatch(plan_id) is None):
            raise ApprovalError('INVALID_AUTHORITY_CONFIGURATION',
                                'project slot identity is invalid')
        def operation(state):
            slots = state.setdefault('project_slots', {})
            previous = slots.get(project_id)
            if isinstance(previous, Mapping) and previous.get('state') == 'ACTIVE':
                raise ApprovalError(
                    'PROJECT_SLOT_BUSY',
                    'project already has an active execution slot')
            # Stores written before project slots existed may still contain
            # unresolved attempts.  Attribute them through the signed lease;
            # missing attribution blocks conservatively until reconciliation.
            attempts = state.get('attempts', {})
            leases = state.get('leases', {})
            if isinstance(attempts, Mapping):
                for attempt in attempts.values():
                    if not isinstance(attempt, Mapping):
                        continue
                    if (attempt.get('state') == 'RECONCILED'
                            and attempt.get('reconciled') is True):
                        continue
                    lease_id = attempt.get('lease_id')
                    lease = (leases.get(lease_id)
                             if isinstance(lease_id, str)
                             and isinstance(leases, Mapping) else None)
                    owner_project = (lease.get('project_id')
                                     if isinstance(lease, Mapping) else None)
                    if not isinstance(owner_project, str) or _HEX64_RE.fullmatch(
                            owner_project) is None:
                        raise ApprovalError(
                            'PROJECT_SLOT_UNVERIFIED',
                            'legacy unresolved attempt attribution is missing')
                    if owner_project == project_id:
                        raise ApprovalError(
                            'PROJECT_SLOT_BUSY',
                            'legacy unresolved attempt still owns the project')
            generation = 1
            if isinstance(previous, Mapping):
                prior = previous.get('generation')
                if type(prior) is not int or prior < 1:
                    raise ApprovalError('APPROVAL_STORE_TAMPERED',
                                        'project slot generation is invalid')
                generation = prior + 1
            slot = {
                'state': 'ACTIVE', 'generation': generation,
                'holder_token': holder_token, 'job_id': job_id,
                'run_id': run_id, 'plan_id': plan_id,
                'lease_id': None,
            }
            slots[project_id] = slot
            return copy.deepcopy(slot), state
        return self._backend.transact(operation)

    def bind_project_slot(self, project_id, *, holder_token, generation,
                          job_id=None, lease_id=None):
        """Attach the actual prepared job/lease to the exact held generation."""
        if (not isinstance(project_id, str)
                or _HEX64_RE.fullmatch(project_id) is None):
            raise ApprovalError('INVALID_PROJECT_ID', 'project id is invalid')
        if (not isinstance(holder_token, str)
                or re.fullmatch(r'slot-[0-9a-f]{32}', holder_token) is None
                or type(generation) is not int or generation < 1):
            raise ApprovalError('INVALID_AUTHORITY_CONFIGURATION',
                                'project slot identity is invalid')
        if job_id is not None and (
                not isinstance(job_id, str)
                or re.fullmatch(r'job-[0-9a-f]{32}', job_id) is None):
            raise ApprovalError('INVALID_JOB_ID', 'job id is invalid')
        if lease_id is not None and (
                not isinstance(lease_id, str) or not lease_id):
            raise ApprovalError('INVALID_AUTHORITY_CONFIGURATION',
                                'lease id is invalid')
        def operation(state):
            previous = state.setdefault('project_slots', {}).get(project_id)
            if not isinstance(previous, Mapping):
                raise ApprovalError('PROJECT_SLOT_NOT_FOUND',
                                    'project execution slot was not recorded')
            if (previous.get('holder_token') != holder_token
                    or previous.get('generation') != generation
                    or previous.get('state') != 'ACTIVE'):
                raise ApprovalError('PROJECT_SLOT_STALE',
                                    'project slot belongs to another owner')
            updated = copy.deepcopy(dict(previous))
            if job_id is not None:
                updated['job_id'] = job_id
            if lease_id is not None:
                updated['lease_id'] = lease_id
            slots = state.setdefault('project_slots', {})
            slots[project_id] = updated
            return copy.deepcopy(updated), state
        return self._backend.transact(operation)

    def release_project_slot(self, project_id, *, holder_token, generation):
        """Release only the exact holder/generation; old owners cannot steal."""
        if (not isinstance(project_id, str)
                or _HEX64_RE.fullmatch(project_id) is None):
            raise ApprovalError('INVALID_PROJECT_ID', 'project id is invalid')
        if (not isinstance(holder_token, str)
                or re.fullmatch(r'slot-[0-9a-f]{32}', holder_token) is None
                or type(generation) is not int or generation < 1):
            raise ApprovalError('INVALID_AUTHORITY_CONFIGURATION',
                                'project slot identity is invalid')
        def operation(state):
            slots = state.setdefault('project_slots', {})
            previous = slots.get(project_id)
            if not isinstance(previous, Mapping):
                raise ApprovalError('PROJECT_SLOT_NOT_FOUND',
                                    'project execution slot was not recorded')
            if (previous.get('holder_token') != holder_token
                    or previous.get('generation') != generation):
                raise ApprovalError('PROJECT_SLOT_STALE',
                                    'project slot belongs to another owner')
            if previous.get('state') == 'RELEASED':
                return copy.deepcopy(previous), None
            updated = copy.deepcopy(dict(previous))
            updated['state'] = 'RELEASED'
            slots[project_id] = updated
            return copy.deepcopy(updated), state
        return self._backend.transact(operation)

    def get_attempt(self, job_id):
        """Read one durable controller ownership record by project job id."""
        if not isinstance(job_id, str) or re.fullmatch(r'job-[0-9a-f]{32}', job_id) is None:
            raise ApprovalError('INVALID_JOB_ID', 'job id is invalid')
        def operation(state):
            value = state.get('attempts', {}).get(job_id)
            return (copy.deepcopy(value) if isinstance(value, Mapping) else None, None)
        return self._backend.transact(operation)

    def record_attempt(self, job_id, record, *, owner_token, lease_id=None):
        """Persist the executor/container identity for a running project job.

        This is a controller-side mutating operation, never called by rtk or
        read from workspace input.  The caller supplies only paths/identities
        produced by trusted controller components.  Replacing an existing
        record for the same job is allowed only with the same owner token and
        lease; a conflicting attempt must be reconciled, not overwritten.
        """
        if not isinstance(job_id, str) or not isinstance(record, Mapping):
            raise ApprovalError('INVALID_AUTHORITY_CONFIGURATION', 'attempt record is invalid')
        if re.fullmatch(r'job-[0-9a-f]{32}', job_id) is None:
            raise ApprovalError('INVALID_JOB_ID', 'job id is invalid')
        if not isinstance(owner_token, str) or re.fullmatch(r'owner-[0-9a-f]{32}', owner_token) is None:
            raise ApprovalError('INVALID_AUTHORITY_CONFIGURATION', 'owner token is invalid')
        normalized = copy.deepcopy(dict(record))
        if (normalized.get('job_id') != job_id
                or normalized.get('run_id') is not None and not isinstance(normalized.get('run_id'), str)
                or normalized.get('plan_id') is not None and not isinstance(normalized.get('plan_id'), str)):
            raise ApprovalError('INVALID_AUTHORITY_CONFIGURATION', 'attempt record is invalid')
        if len(_canonical_bytes(normalized)) > 64 * 1024:
            raise ApprovalError('INVALID_AUTHORITY_CONFIGURATION', 'attempt record is too large')
        if normalized.get('resource_id') is not None and not (
                isinstance(normalized.get('resource_id'), str)
                and _HEX64_RE.fullmatch(normalized['resource_id'])):
            raise ApprovalError('INVALID_AUTHORITY_CONFIGURATION', 'attempt container id is invalid')
        if normalized.get('container_name') is not None and not isinstance(normalized.get('container_name'), str):
            raise ApprovalError('INVALID_AUTHORITY_CONFIGURATION', 'attempt container name is invalid')
        normalized['owner_token'] = owner_token
        normalized['lease_id'] = lease_id
        def operation(state):
            attempts = state.setdefault('attempts', {})
            previous = attempts.get(job_id)
            if previous is not None:
                if (not isinstance(previous, Mapping)
                        or previous.get('owner_token') != owner_token):
                    raise ApprovalError('ATTEMPT_CONFLICT',
                                        'attempt ownership conflicts with an existing attempt')
                same_attempt = previous.get('attempt_id') == normalized.get('attempt_id')
                if same_attempt:
                    if previous.get('lease_id') != lease_id:
                        raise ApprovalError('ATTEMPT_CONFLICT',
                                            'attempt lease conflicts with an existing attempt')
                elif previous.get('state') == 'RECONCILED':
                    # A reconciled tombstone proves the old resources are
                    # gone; a later grant/lease may start a new attempt for the
                    # same deterministic project job id.
                    pass
                elif previous.get('lease_id') != lease_id:
                    raise ApprovalError('ATTEMPT_CONFLICT',
                                        'attempt lease conflicts with an existing attempt')
                else:
                    no_resources = (previous.get('resource_id') is None
                                    and not previous.get('owned_ids')
                                    and not previous.get('remaining'))
                    proven_clean = (previous.get('cleanup') == 'CLEAN'
                                    and not previous.get('remaining'))
                    clean_create_failure = (
                        previous.get('cleanup') == 'NOT_APPLICABLE'
                        and previous.get('state') == 'CREATE_FAILED'
                        and no_resources)
                    if not (proven_clean or clean_create_failure):
                        # An unresolved attempt must be reconciled before
                        # another attempt may take over the same job.
                        raise ApprovalError('ATTEMPT_CONFLICT',
                                            'an unresolved attempt already exists')
            attempts[job_id] = normalized
            return copy.deepcopy(normalized), state
        return self._backend.transact(operation)

    def reconcile_attempt(self, job_id, *, owner_token, attempt_id, lease_id):
        """Mark one exact attempt reconciled, keeping a durable tombstone.

        Compare-and-set on owner, attempt id and lease id prevents an old
        journal from tombstoning a newer attempt for the same project job.
        The tombstone is what makes repeated recovery provably idempotent: an
        absent record means "never recorded", never "clean".
        """
        if not isinstance(job_id, str) or re.fullmatch(r'job-[0-9a-f]{32}', job_id) is None:
            raise ApprovalError('INVALID_JOB_ID', 'job id is invalid')
        if not isinstance(owner_token, str) or re.fullmatch(r'owner-[0-9a-f]{32}', owner_token) is None:
            raise ApprovalError('INVALID_AUTHORITY_CONFIGURATION', 'owner token is invalid')
        if (not isinstance(attempt_id, str)
                or re.fullmatch(r'job-[0-9a-f]{32}', attempt_id) is None
                or not isinstance(lease_id, str) or not lease_id):
            raise ApprovalError('INVALID_AUTHORITY_CONFIGURATION',
                                'attempt identity is invalid')
        def operation(state):
            attempts = state.setdefault('attempts', {})
            previous = attempts.get(job_id)
            if not isinstance(previous, Mapping):
                raise ApprovalError('ATTEMPT_NOT_FOUND', 'attempt ownership was not recorded')
            if (previous.get('owner_token') != owner_token
                    or previous.get('attempt_id') != attempt_id
                    or previous.get('lease_id') != lease_id):
                raise ApprovalError('ATTEMPT_CONFLICT',
                                    'attempt ownership conflicts with an existing attempt')
            updated = copy.deepcopy(dict(previous))
            updated['state'] = 'RECONCILED'
            updated['cleanup'] = 'CLEAN'
            updated['remaining'] = []
            updated['reconciled'] = True
            attempts[job_id] = updated
            return copy.deepcopy(updated), state
        return self._backend.transact(operation)

    def issue_grant(self, plan, *, principal, actions, issued_at, expires_at,
                    scope=None, level=None, grant_id=None):
        """Trusted user-confirmation operation: record one scoped grant."""
        if grant_id is None:
            grant_id = 'gr-' + secrets.token_hex(16)
        try:
            record = _policy.create_grant(
                plan, grant_id=grant_id, principal=principal, actions=actions,
                issued_at=issued_at, expires_at=expires_at, scope=scope,
                level=level, issuer=self._issuer)
        except _policy.ExecutionPolicyError as exc:
            raise ApprovalError(exc.code, exc.message) from None

        def operation(state):
            if record['grant_id'] in state['grants']:
                raise ApprovalError(
                    'GRANT_ID_CONFLICT', 'grant id already exists')
            state['grants'][record['grant_id']] = copy.deepcopy(record)
            return copy.deepcopy(record), state

        return self._backend.transact(operation)

    def get_grant(self, grant_id):
        """Return a copy of one grant; invalid ids raise ``ApprovalError``."""
        grant_id = _validated_grant_id(grant_id)

        def operation(state):
            record = state['grants'].get(grant_id)
            return (copy.deepcopy(record) if record is not None else None,
                    None)

        try:
            return self._backend.transact(operation)
        except ApprovalError:
            raise

    def get_lease(self, lease_id):
        """Return a copy of one lease; invalid ids raise ``ApprovalError``."""
        lease_id = _validated_lease_id(lease_id)

        def operation(state):
            record = state['leases'].get(lease_id)
            return (copy.deepcopy(record) if record is not None else None,
                    None)

        return self._backend.transact(operation)

    def revoke_grant(self, grant_id):
        """Revoke one grant and invalidate every ACTIVE lease it issued.

        The revocation is persisted in the signed store, but it is not
        protected against rollback: restoring an older signed snapshot
        revives the grant and its leases.  This accepted limitation is
        documented in ``docs/execution-trust.md`` alongside key compromise.
        """
        grant_id = _validated_grant_id(grant_id)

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
        lease_id = _validated_lease_id(lease_id)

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
        """Close a completed task lease; retries and replay are then denied.

        Closing is recorded in the current signed state only; an older state
        snapshot can roll the lease back to ACTIVE (documented limitation).
        """
        return self._close_lease(lease_id, _policy.LEASE_FINISHED)

    def cancel_lease(self, lease_id):
        """Cancel a task lease; retries and replay are then denied.

        Cancellation is subject to the same documented state-rollback
        limitation as :meth:`finish_lease` and :meth:`revoke_grant`.
        """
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

        Single-use and revocation semantics apply to the current signed store
        state.  Restoring an older validly signed state snapshot can revive a
        consumed or revoked grant; rollback resistance requires an external
        monotonic anchor that is not implemented here.  Store corruption or
        per-transaction identity/permission failures return ``BLOCKED`` with
        ``APPROVAL_STORE_TAMPERED``/``APPROVAL_STORE_UNAVAILABLE``.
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

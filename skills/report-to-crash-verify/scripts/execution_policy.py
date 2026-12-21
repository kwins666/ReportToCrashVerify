"""Pure task-approval policy for v0.3 engineering execution (Task 2).

This module is the decision layer of the independent approval boundary.  It
is deterministic and side-effect free: it starts no process/container, uses no
network or environment variables, reads no files and does not consult a wall
clock.  ``now`` is always supplied by the trusted caller.

Security boundary
-----------------
The pure evaluator checks *records*, not their provenance.  Production callers
must obtain records through ``tools.controller.approval.ApprovalAuthority``,
which owns the controller-side approval store, verifies the store HMAC and
atomically consumes a single-use task lease under an exclusive file lock.
Passing a self-signed dictionary or workspace JSON to :func:`authorize` or
:func:`check` grants nothing and starts no job; the CLI has no approval
command and never calls these helpers to issue a grant.
Single-use consumption and revocation are enforced by that authority only
against its current signed store state: the file backend has no external
monotonic anchor, so restoring an older validly signed snapshot can undo
consumption, revocation and lease closure.  That restore/rollback limitation
is accepted alongside controller key compromise in this offline checkpoint;
see ``docs/execution-trust.md`` and ``tools/controller/approval.py``.

Levels and actions
------------------
L0 (read-only specified materials, validation, workspace archive and report)
is allowed in both modes without a container, network or grant.
L1 (``build``, ``test``, ``collect_metrics``) requires an explicit per-task
grant in **both** ``auto`` and ``interactive`` modes, plus an ``ALLOW`` from
the unchanged ``policy.execution_gate`` (interactive mode also needs the
host's explicit confirmation in that gate request).  Auto mode never implies
or manufacture a grant.
L2 (``pull_image``, ``fetch_dependencies``, ``build_image``,
``increase_budget``) requires its own separate L2 grant for the exact new
scope *and* a valid L1 approval bound to the same (new) plan digest.  Network
sources, dependency IDs, image digest and budget are compared to the grant;
widening any of them requires a new grant and a new plan digest requires new
L1 approval.
L3 (``privileged_container``, ``host_direct``, ``host_mount``,
``sensitive_mount``, ``disable_isolation``) is permanently blocked in both
modes, even with a valid-looking record or interactive confirmation.  The
legacy gate can still return ``ALLOW`` for authorized host execution; this
new layer blocks it unconditionally, and :mod:`policy` is not modified.

Public API
----------
``check(level, mode, grant=None, *, action=None, plan=None, principal=None,
now=None, gate_request=None, requested_scope=None, l1_grant=None, lease=None,
issuer=DEFAULT_ISSUER) -> str``
    Return the decision string (``ALLOW``, ``NEED_AUTHORIZATION``,
    ``BLOCKED`` or a legacy gate decision such as ``NO_TEST_AVAILABLE``).
``authorize(plan, action, principal, now, *, mode='auto', grant=None,
lease=None, l1_grant=None, gate_request=None, requested_scope=None,
issuer=DEFAULT_ISSUER) -> dict``
    Pure detailed form returning ``decision``, ``reason``, ``level``,
    ``action``, ``plan_digest``, ``grant_id``, ``lease_id`` and ``gate``.
    It never consumes a grant; atomic consumption belongs to the authority.
``create_grant(plan, *, grant_id, principal, actions, issued_at, expires_at,
scope=None, level=None, issuer=DEFAULT_ISSUER) -> dict``
    Build and seal (``record_digest``) an immutable grant record for a
    validated plan.  Only L1/L2 records can be built.  Trusted user
    confirmation code is the only intended caller; tests use it to exercise
    the pure evaluator.
``revoke_grant_record(grant) -> dict`` / ``create_lease(grant, *, lease_id,
issued_at) -> dict`` / ``with_lease_status(lease, status) -> dict``
    Pure record transformations used by the trusted authority.
``plan_digest(plan) -> str`` / ``plan_scope(plan) -> dict``
    Canonical plan ID and offline L1 scope derived from a validated plan.
``ExecutionPolicyError(ValueError)``
    Stable ``code`` and fixed short message raised only by record builders,
    never by :func:`authorize`/:func:`check` on untrusted input.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import math
import re
from collections.abc import Mapping

import execution_plan as _execution_plan
import policy as _policy

POLICY_VERSION = _execution_plan.POLICY_VERSION
DEFAULT_ISSUER = 'rtc-trusted-approval-authority'
GRANT_SCHEMA_VERSION = 1
LEASE_SCHEMA_VERSION = 1

LEVEL_L0 = 'L0'
LEVEL_L1 = 'L1'
LEVEL_L2 = 'L2'
LEVEL_L3 = 'L3'
LEVELS = frozenset({LEVEL_L0, LEVEL_L1, LEVEL_L2, LEVEL_L3})
GRANTABLE_LEVELS = frozenset({LEVEL_L1, LEVEL_L2})

ACTION_READ_MATERIALS = 'read_materials'
ACTION_VALIDATE_MATERIALS = 'validate_materials'
ACTION_ARCHIVE_MATERIALS = 'archive_materials'
ACTION_REPORT = 'report'
ACTION_BUILD = 'build'
ACTION_TEST = 'test'
ACTION_COLLECT_METRICS = 'collect_metrics'
ACTION_PULL_IMAGE = 'pull_image'
ACTION_FETCH_DEPENDENCIES = 'fetch_dependencies'
ACTION_BUILD_IMAGE = 'build_image'
ACTION_INCREASE_BUDGET = 'increase_budget'
ACTION_PRIVILEGED_CONTAINER = 'privileged_container'
ACTION_HOST_DIRECT = 'host_direct'
ACTION_HOST_MOUNT = 'host_mount'
ACTION_SENSITIVE_MOUNT = 'sensitive_mount'
ACTION_DISABLE_ISOLATION = 'disable_isolation'

ACTIONS_BY_LEVEL = {
    LEVEL_L0: (
        ACTION_READ_MATERIALS,
        ACTION_VALIDATE_MATERIALS,
        ACTION_ARCHIVE_MATERIALS,
        ACTION_REPORT,
    ),
    LEVEL_L1: (
        ACTION_BUILD,
        ACTION_TEST,
        ACTION_COLLECT_METRICS,
    ),
    LEVEL_L2: (
        ACTION_PULL_IMAGE,
        ACTION_FETCH_DEPENDENCIES,
        ACTION_BUILD_IMAGE,
        ACTION_INCREASE_BUDGET,
    ),
    LEVEL_L3: (
        ACTION_PRIVILEGED_CONTAINER,
        ACTION_HOST_DIRECT,
        ACTION_HOST_MOUNT,
        ACTION_SENSITIVE_MOUNT,
        ACTION_DISABLE_ISOLATION,
    ),
}
ACTION_LEVELS = {
    action: level
    for level, actions in ACTIONS_BY_LEVEL.items()
    for action in actions
}

LEASE_ACTIVE = 'ACTIVE'
LEASE_FINISHED = 'FINISHED'
LEASE_CANCELED = 'CANCELED'
LEASE_REVOKED = 'REVOKED'
LEASE_STATUSES = frozenset({
    LEASE_ACTIVE, LEASE_FINISHED, LEASE_CANCELED, LEASE_REVOKED,
})

ALLOW = _policy.ALLOW
NEED_AUTHORIZATION = _policy.NEED_AUTHORIZATION
BLOCKED = _policy.BLOCKED

# ALLOW reasons.
READ_ONLY_ALLOWED = 'READ_ONLY_ALLOWED'
TASK_AUTHORIZED = 'TASK_AUTHORIZED'
LEASE_RETRY_AUTHORIZED = 'LEASE_RETRY_AUTHORIZED'

# Decision reasons (stable, short, caller-safe identifiers).
INVALID_LEVEL = 'INVALID_LEVEL'
FORBIDDEN_LEVEL = 'FORBIDDEN_LEVEL'
INVALID_MODE = 'INVALID_MODE'
INVALID_ACTION = 'INVALID_ACTION'
UNKNOWN_ACTION = 'UNKNOWN_ACTION'
FORBIDDEN_ACTION = 'FORBIDDEN_ACTION'
LEVEL_ACTION_MISMATCH = 'LEVEL_ACTION_MISMATCH'
INCOMPLETE_VALIDATION_CONTEXT = 'INCOMPLETE_VALIDATION_CONTEXT'
INVALID_PLAN = 'INVALID_PLAN'
UNSUPPORTED_POLICY_VERSION = 'UNSUPPORTED_POLICY_VERSION'
INVALID_PRINCIPAL = 'INVALID_PRINCIPAL'
INVALID_TIME = 'INVALID_TIME'
INVALID_SCOPE = 'INVALID_SCOPE'
GRANT_REQUIRED = 'GRANT_REQUIRED'
GRANT_MALFORMED = 'GRANT_MALFORMED'
GRANT_TAMPERED = 'GRANT_TAMPERED'
LEASE_MALFORMED = 'LEASE_MALFORMED'
LEASE_TAMPERED = 'LEASE_TAMPERED'
AMBIGUOUS_AUTHORIZATION = 'AMBIGUOUS_AUTHORIZATION'
UNTRUSTED_ISSUER = 'UNTRUSTED_ISSUER'
PRINCIPAL_MISMATCH = 'PRINCIPAL_MISMATCH'
PROJECT_MISMATCH = 'PROJECT_MISMATCH'
RUN_MISMATCH = 'RUN_MISMATCH'
PLAN_CHANGED = 'PLAN_CHANGED'
POLICY_VERSION_MISMATCH = 'POLICY_VERSION_MISMATCH'
LEVEL_NOT_AUTHORIZED = 'LEVEL_NOT_AUTHORIZED'
ACTION_NOT_AUTHORIZED = 'ACTION_NOT_AUTHORIZED'
GRANT_NOT_YET_VALID = 'GRANT_NOT_YET_VALID'
GRANT_EXPIRED = 'GRANT_EXPIRED'
GRANT_REVOKED = 'GRANT_REVOKED'
LEASE_NOT_YET_VALID = 'LEASE_NOT_YET_VALID'
LEASE_EXPIRED = 'LEASE_EXPIRED'
LEASE_FINISHED_REASON = 'LEASE_FINISHED'
LEASE_CANCELED_REASON = 'LEASE_CANCELED'
SCOPE_NOT_AUTHORIZED = 'SCOPE_NOT_AUTHORIZED'
L1_APPROVAL_REQUIRED = 'L1_APPROVAL_REQUIRED'
L1_APPROVAL_INVALID = 'L1_APPROVAL_INVALID'
GRANT_ALREADY_CONSUMED = 'GRANT_ALREADY_CONSUMED'
LEASE_NOT_FOUND = 'LEASE_NOT_FOUND'
EXECUTION_GATE_REQUIRED = 'EXECUTION_GATE_REQUIRED'
EXECUTION_GATE_UNAVAILABLE = 'EXECUTION_GATE_UNAVAILABLE'
INVALID_REQUEST = 'INVALID_REQUEST'
HOST_EXECUTION_FORBIDDEN = 'HOST_EXECUTION_FORBIDDEN'

# Issuance/record error codes.
INVALID_GRANT_ID = 'INVALID_GRANT_ID'
INVALID_LEASE_ID = 'INVALID_LEASE_ID'
INVALID_ISSUER = 'INVALID_ISSUER'
INVALID_LEASE_STATUS = 'INVALID_LEASE_STATUS'
INVALID_LEASE_TRANSITION = 'INVALID_LEASE_TRANSITION'
GRANT_NOT_REQUIRED = 'GRANT_NOT_REQUIRED'
MIXED_LEVEL_ACTIONS = 'MIXED_LEVEL_ACTIONS'

_MAX_INT = 2 ** 63 - 1
_DIGEST_RE = re.compile(r'sha256:[0-9a-f]{64}\Z')
_HEX64_RE = re.compile(r'[0-9a-f]{64}\Z')
_IDENTIFIER_RE = re.compile(r'[a-z0-9][a-z0-9._-]{0,127}\Z')
_GRANT_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
_PRINCIPAL_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}\Z')
_RUN_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
_NETWORK_RE = re.compile(r'[a-z0-9][a-z0-9.-]{0,253}(?::[0-9]{1,5})?\Z')
_BUDGET_KEYS = (
    'cpu_count',
    'memory_bytes',
    'max_duration_seconds',
    'build_retries',
    'test_retries',
)
_POSITIVE_BUDGET_KEYS = frozenset({
    'cpu_count', 'memory_bytes', 'max_duration_seconds',
})
_SCOPE_KEYS = frozenset({
    'image_digest', 'network', 'dependencies', 'budget',
})
_GRANT_KEYS = frozenset({
    'schema_version', 'grant_id', 'issuer', 'principal', 'project_id',
    'run_id', 'plan_digest', 'level', 'actions', 'scope', 'policy_version',
    'issued_at', 'expires_at', 'revoked', 'record_digest',
})
_LEASE_KEYS = frozenset({
    'schema_version', 'lease_id', 'grant_id', 'issuer', 'principal',
    'project_id', 'run_id', 'plan_digest', 'level', 'actions', 'scope',
    'policy_version', 'issued_at', 'expires_at', 'status', 'record_digest',
})


class ExecutionPolicyError(ValueError):
    """Stable validation failure raised by record builders/validators."""

    def __init__(self, code: str, message: str):
        if (not isinstance(code, str)
                or re.fullmatch(r'[A-Z][A-Z0-9_]+', code) is None
                or not isinstance(message, str) or not message
                or len(message) > 200 or '\n' in message or '\r' in message):
            raise ValueError('invalid ExecutionPolicyError definition')
        self.code = code
        self.message = message
        super().__init__(message)


def _fail(code, message):
    raise ExecutionPolicyError(code, message)


def _is_number(value):
    return (not isinstance(value, bool) and isinstance(value, (int, float))
            and math.isfinite(value))


def _check_time(value, label):
    if not _is_number(value) or value < 0:
        _fail(INVALID_TIME, label + ' must be finite non-negative epoch seconds')
    return value


def _check_principal(value):
    if not isinstance(value, str) or _PRINCIPAL_RE.fullmatch(value) is None:
        _fail(INVALID_PRINCIPAL, 'principal is invalid')
    return value


def _check_issuer(value):
    if not isinstance(value, str) or _IDENTIFIER_RE.fullmatch(value) is None:
        _fail(INVALID_ISSUER, 'issuer is invalid')
    return value


def _check_grant_id(value):
    if not isinstance(value, str) or _GRANT_ID_RE.fullmatch(value) is None:
        _fail(INVALID_GRANT_ID, 'grant id is invalid')
    return value


def _check_lease_id(value):
    if not isinstance(value, str) or _GRANT_ID_RE.fullmatch(value) is None:
        _fail(INVALID_LEASE_ID, 'lease id is invalid')
    return value


def _canonical_action(action):
    if not isinstance(action, str) or not action.strip():
        _fail(INVALID_ACTION, 'action must be a known action name')
    normalized = action.strip().lower()
    if normalized not in ACTION_LEVELS:
        _fail(UNKNOWN_ACTION, 'action is not recognized')
    return normalized


def action_level(action):
    """Return the canonical level of ``action``, or ``None`` if unknown."""
    if not isinstance(action, str) or not action.strip():
        return None
    return ACTION_LEVELS.get(action.strip().lower())


def _normalize_level(value):
    if not isinstance(value, str):
        _fail(INVALID_LEVEL, 'level must be L0, L1, L2 or L3')
    normalized = value.strip().upper()
    if normalized not in LEVELS:
        _fail(INVALID_LEVEL, 'level must be L0, L1, L2 or L3')
    return normalized


def _normalize_mode(value):
    if not isinstance(value, str):
        _fail(INVALID_MODE, 'mode must be auto or interactive')
    normalized = value.strip().lower()
    if normalized not in ('auto', 'interactive'):
        _fail(INVALID_MODE, 'mode must be auto or interactive')
    return normalized


def _normalize_budget(value):
    if not isinstance(value, Mapping) or set(value) != set(_BUDGET_KEYS):
        _fail(INVALID_SCOPE, 'scope budget has missing or unknown fields')
    normalized = {}
    for key in _BUDGET_KEYS:
        item = value[key]
        minimum = 1 if key in _POSITIVE_BUDGET_KEYS else 0
        if type(item) is not int or item < minimum or item > _MAX_INT:
            _fail(INVALID_SCOPE, 'scope budget values must be bounded integers')
        normalized[key] = item
    return normalized


def _normalize_name_list(value, pattern, label):
    if (not isinstance(value, (list, tuple))
            or isinstance(value, (str, bytes, bytearray))):
        _fail(INVALID_SCOPE, label + ' must be an array')
    seen = set()
    for item in value:
        if not isinstance(item, str) or pattern.fullmatch(item) is None:
            _fail(INVALID_SCOPE, label + ' contains an invalid entry')
        if item in seen:
            _fail(INVALID_SCOPE, label + ' contains duplicates')
        seen.add(item)
    return sorted(seen)


def _normalize_scope(value):
    if not isinstance(value, Mapping) or set(value) != _SCOPE_KEYS:
        _fail(INVALID_SCOPE, 'scope has missing or unknown fields')
    image = value['image_digest']
    if not isinstance(image, str) or _DIGEST_RE.fullmatch(image) is None:
        _fail(INVALID_SCOPE, 'scope image_digest must be a sha256 digest')
    return {
        'image_digest': image,
        'network': _normalize_name_list(
            value['network'], _NETWORK_RE, 'scope network'),
        'dependencies': _normalize_name_list(
            value['dependencies'], _IDENTIFIER_RE, 'scope dependencies'),
        'budget': _normalize_budget(value['budget']),
    }


def _plan_context(plan):
    try:
        normalized = _execution_plan.validate_plan(plan)
    except (ValueError, TypeError, RecursionError, OverflowError):
        _fail(INVALID_PLAN, 'engineering test plan is invalid')
    if normalized['policy_version'] != POLICY_VERSION:
        _fail(UNSUPPORTED_POLICY_VERSION,
              'plan policy version is not supported by this policy')
    digest = _execution_plan.plan_id(normalized)
    return {
        'plan': normalized,
        'digest': digest,
        'project_id': normalized['project_id'],
        'run_id': normalized['run_id'],
        'policy_version': normalized['policy_version'],
        'image_digest': normalized['image_digest'],
        'limits': dict(normalized['limits']),
        'scope': {
            'image_digest': normalized['image_digest'],
            'network': [],
            'dependencies': [],
            'budget': dict(normalized['limits']),
        },
    }


def plan_digest(plan):
    """Return the canonical SHA-256 ID of a validated, supported plan."""
    return _plan_context(plan)['digest']


def plan_scope(plan):
    """Return the normalized offline L1 scope derived from ``plan``."""
    return copy.deepcopy(_plan_context(plan)['scope'])


def _canonical_json(value):
    try:
        return json.dumps(
            value, ensure_ascii=False, allow_nan=False, sort_keys=True,
            separators=(',', ':')).encode('utf-8')
    except (TypeError, ValueError, UnicodeError, OverflowError,
            RecursionError):
        _fail(INVALID_SCOPE, 'record is not canonical JSON data')


def _record_digest(record):
    payload = {
        key: value for key, value in record.items() if key != 'record_digest'
    }
    return hashlib.sha256(_canonical_json(payload)).hexdigest()


def _seal_record(record):
    sealed = copy.deepcopy(record)
    sealed.pop('record_digest', None)
    sealed['record_digest'] = _record_digest(sealed)
    return sealed


def _verify_record_digest(record, kind):
    if not isinstance(record, Mapping):
        _fail(kind + '_MALFORMED', kind.lower() + ' record must be an object')
    if 'record_digest' not in record:
        _fail(kind + '_TAMPERED', kind.lower() + ' record is not sealed')
    try:
        expected = _record_digest(dict(record))
    except ExecutionPolicyError:
        _fail(kind + '_TAMPERED', kind.lower() + ' record is not canonical')
    actual = record.get('record_digest')
    if (not isinstance(actual, str) or _HEX64_RE.fullmatch(actual) is None
            or not hmac.compare_digest(actual, expected)):
        _fail(kind + '_TAMPERED', kind.lower() + ' record seal does not match')


def _normalize_actions(actions):
    if (not isinstance(actions, (list, tuple))
            or isinstance(actions, (str, bytes, bytearray))):
        _fail(INVALID_ACTION, 'actions must be an array of action names')
    if not actions:
        _fail(INVALID_ACTION, 'actions must not be empty')
    normalized = []
    seen = set()
    for item in actions:
        action = _canonical_action(item)
        if action in seen:
            _fail(INVALID_ACTION, 'actions must not contain duplicates')
        seen.add(action)
        level = ACTION_LEVELS[action]
        if level == LEVEL_L3:
            _fail(FORBIDDEN_ACTION, 'L3 actions are permanently forbidden')
        if level == LEVEL_L0:
            _fail(GRANT_NOT_REQUIRED, 'L0 read-only actions need no grant')
        normalized.append(action)
    return sorted(normalized)


def _check_record_scope_policy(kind, level, actions, scope):
    if level == LEVEL_L1:
        if scope['network'] or scope['dependencies']:
            _fail(kind + '_MALFORMED',
                  'L1 records cannot include network or new dependencies')
    elif level == LEVEL_L2:
        if 'pull_image' in actions and not scope['network']:
            _fail(kind + '_MALFORMED',
                  'image pull approval requires network sources')
        if 'fetch_dependencies' in actions and (
                not scope['network'] or not scope['dependencies']):
            _fail(kind + '_MALFORMED',
                  'dependency approval requires sources and dependencies')
    else:
        _fail(kind + '_MALFORMED', 'only L1 and L2 records are grantable')


def _validate_actions_in_record(raw_actions, level, kind):
    if (not isinstance(raw_actions, list) or not raw_actions
            or any(not isinstance(item, str) for item in raw_actions)):
        _fail(kind + '_MALFORMED', 'record actions must be a non-empty array')
    if raw_actions != sorted(set(raw_actions)):
        _fail(kind + '_MALFORMED', 'record actions must be sorted and unique')
    for item in raw_actions:
        if item not in ACTION_LEVELS or item != item.strip().lower():
            _fail(kind + '_MALFORMED', 'record contains an invalid action')
        if ACTION_LEVELS[item] != level:
            _fail(kind + '_MALFORMED',
                  'record actions must all match its level')
    return list(raw_actions)


def _validate_scope_in_record(raw_scope, level, actions, kind):
    scope = _normalize_scope(raw_scope)
    if not isinstance(raw_scope, Mapping) or scope != raw_scope:
        _fail(kind + '_MALFORMED', 'record scope is not normalized')
    _check_record_scope_policy(kind, level, actions, scope)
    return scope


def _validate_grant_record(record):
    _verify_record_digest(record, 'GRANT')
    if set(record) != _GRANT_KEYS:
        _fail(GRANT_MALFORMED,
              'grant record has missing or unknown fields')
    if (type(record['schema_version']) is not int
            or record['schema_version'] != GRANT_SCHEMA_VERSION):
        _fail(GRANT_MALFORMED, 'unsupported grant schema version')
    try:
        grant_id = _check_grant_id(record['grant_id'])
        issuer = _check_issuer(record['issuer'])
        principal = _check_principal(record['principal'])
    except ExecutionPolicyError:
        _fail(GRANT_MALFORMED, 'grant identity fields are invalid')
    project_id = record['project_id']
    if (not isinstance(project_id, str)
            or _HEX64_RE.fullmatch(project_id) is None):
        _fail(GRANT_MALFORMED, 'grant project_id is invalid')
    run_id = record['run_id']
    if (not isinstance(run_id, str)
            or _RUN_ID_RE.fullmatch(run_id) is None):
        _fail(GRANT_MALFORMED, 'grant run_id is invalid')
    plan_id = record['plan_digest']
    if (not isinstance(plan_id, str)
            or _HEX64_RE.fullmatch(plan_id) is None):
        _fail(GRANT_MALFORMED, 'grant plan_digest is invalid')
    level = record['level']
    if level not in GRANTABLE_LEVELS:
        _fail(GRANT_MALFORMED, 'grant level must be L1 or L2')
    actions = _validate_actions_in_record(record['actions'], level, 'GRANT')
    scope = _validate_scope_in_record(
        record['scope'], level, actions, 'GRANT')
    policy_version = record['policy_version']
    if (not isinstance(policy_version, str)
            or _IDENTIFIER_RE.fullmatch(policy_version) is None):
        _fail(GRANT_MALFORMED, 'grant policy_version is invalid')
    issued_at = record['issued_at']
    expires_at = record['expires_at']
    if not _is_number(issued_at) or not _is_number(expires_at):
        _fail(GRANT_MALFORMED, 'grant timestamps must be finite numbers')
    if expires_at <= issued_at:
        _fail(GRANT_MALFORMED, 'grant expiry must be after issuance')
    revoked = record['revoked']
    if type(revoked) is not bool:
        _fail(GRANT_MALFORMED, 'grant revoked flag must be boolean')
    return {
        'schema_version': GRANT_SCHEMA_VERSION,
        'grant_id': grant_id,
        'issuer': issuer,
        'principal': principal,
        'project_id': project_id,
        'run_id': run_id,
        'plan_digest': plan_id,
        'level': level,
        'actions': actions,
        'scope': scope,
        'policy_version': policy_version,
        'issued_at': issued_at,
        'expires_at': expires_at,
        'revoked': revoked,
        'record_digest': record['record_digest'],
    }


def _validate_lease_record(record):
    _verify_record_digest(record, 'LEASE')
    if set(record) != _LEASE_KEYS:
        _fail(LEASE_MALFORMED,
              'lease record has missing or unknown fields')
    if (type(record['schema_version']) is not int
            or record['schema_version'] != LEASE_SCHEMA_VERSION):
        _fail(LEASE_MALFORMED, 'unsupported lease schema version')
    try:
        lease_id = _check_lease_id(record['lease_id'])
        grant_id = _check_grant_id(record['grant_id'])
        issuer = _check_issuer(record['issuer'])
        principal = _check_principal(record['principal'])
    except ExecutionPolicyError:
        _fail(LEASE_MALFORMED, 'lease identity fields are invalid')
    project_id = record['project_id']
    if (not isinstance(project_id, str)
            or _HEX64_RE.fullmatch(project_id) is None):
        _fail(LEASE_MALFORMED, 'lease project_id is invalid')
    run_id = record['run_id']
    if (not isinstance(run_id, str)
            or _RUN_ID_RE.fullmatch(run_id) is None):
        _fail(LEASE_MALFORMED, 'lease run_id is invalid')
    plan_id = record['plan_digest']
    if (not isinstance(plan_id, str)
            or _HEX64_RE.fullmatch(plan_id) is None):
        _fail(LEASE_MALFORMED, 'lease plan_digest is invalid')
    level = record['level']
    if level not in GRANTABLE_LEVELS:
        _fail(LEASE_MALFORMED, 'lease level must be L1 or L2')
    actions = _validate_actions_in_record(record['actions'], level, 'LEASE')
    scope = _validate_scope_in_record(
        record['scope'], level, actions, 'LEASE')
    policy_version = record['policy_version']
    if (not isinstance(policy_version, str)
            or _IDENTIFIER_RE.fullmatch(policy_version) is None):
        _fail(LEASE_MALFORMED, 'lease policy_version is invalid')
    issued_at = record['issued_at']
    expires_at = record['expires_at']
    if not _is_number(issued_at) or not _is_number(expires_at):
        _fail(LEASE_MALFORMED, 'lease timestamps must be finite numbers')
    if expires_at < issued_at:
        _fail(LEASE_MALFORMED, 'lease expiry must not precede issuance')
    status = record['status']
    if status not in LEASE_STATUSES:
        _fail(LEASE_MALFORMED, 'lease status is invalid')
    return {
        'schema_version': LEASE_SCHEMA_VERSION,
        'lease_id': lease_id,
        'grant_id': grant_id,
        'issuer': issuer,
        'principal': principal,
        'project_id': project_id,
        'run_id': run_id,
        'plan_digest': plan_id,
        'level': level,
        'actions': actions,
        'scope': scope,
        'policy_version': policy_version,
        'issued_at': issued_at,
        'expires_at': expires_at,
        'status': status,
        'record_digest': record['record_digest'],
    }


def _check_issue_scope(ctx, level, actions, scope):
    if scope['image_digest'] != ctx['image_digest']:
        _fail(SCOPE_NOT_AUTHORIZED,
              'approved image digest does not match the plan')
    for key in _BUDGET_KEYS:
        if scope['budget'][key] < ctx['limits'][key]:
            _fail(SCOPE_NOT_AUTHORIZED,
                  'approved budget is below the plan request')
    if level == LEVEL_L1:
        if scope['network'] or scope['dependencies']:
            _fail(SCOPE_NOT_AUTHORIZED,
                  'L1 approval cannot include network or new dependencies')
    elif level == LEVEL_L2:
        if 'pull_image' in actions and not scope['network']:
            _fail(SCOPE_NOT_AUTHORIZED,
                  'image pull requires approved network sources')
        if 'fetch_dependencies' in actions and (
                not scope['network'] or not scope['dependencies']):
            _fail(SCOPE_NOT_AUTHORIZED,
                  'dependency fetch requires approved sources and dependencies')
    return scope


def create_grant(plan, *, grant_id, principal, actions, issued_at,
                 expires_at, scope=None, level=None,
                 issuer=DEFAULT_ISSUER):
    """Build a sealed immutable grant record for a validated plan.

    This pure builder is used by the trusted approval authority only after the
    real user confirmation channel approves the displayed task.  It is not a
    CLI command and does not authenticate the caller; the controller store
    HMAC is what makes a record trusted in production.
    """
    grant_id = _check_grant_id(grant_id)
    issuer = _check_issuer(issuer)
    principal = _check_principal(principal)
    issued_at = _check_time(issued_at, 'issued_at')
    expires_at = _check_time(expires_at, 'expires_at')
    if expires_at <= issued_at:
        _fail(INVALID_TIME, 'expires_at must be after issued_at')
    normalized_actions = _normalize_actions(actions)
    action_levels = {ACTION_LEVELS[item] for item in normalized_actions}
    if level is None:
        if len(action_levels) != 1:
            _fail(MIXED_LEVEL_ACTIONS,
                  'L1 and L2 actions require separate grants')
        resolved_level = next(iter(action_levels))
    else:
        if not isinstance(level, str):
            _fail(INVALID_LEVEL, 'grant level must be L1 or L2')
        resolved_level = level.strip().upper()
        if resolved_level == LEVEL_L3:
            _fail(FORBIDDEN_LEVEL, 'L3 can never be granted')
        if resolved_level not in GRANTABLE_LEVELS:
            _fail(INVALID_LEVEL, 'grant level must be L1 or L2')
        if action_levels != {resolved_level}:
            _fail(MIXED_LEVEL_ACTIONS,
                  'actions do not match the grant level')
    ctx = _plan_context(plan)
    raw_scope = ctx['scope'] if scope is None else scope
    normalized_scope = _normalize_scope(raw_scope)
    _check_issue_scope(ctx, resolved_level, normalized_actions,
                       normalized_scope)
    record = {
        'schema_version': GRANT_SCHEMA_VERSION,
        'grant_id': grant_id,
        'issuer': issuer,
        'principal': principal,
        'project_id': ctx['project_id'],
        'run_id': ctx['run_id'],
        'plan_digest': ctx['digest'],
        'level': resolved_level,
        'actions': normalized_actions,
        'scope': normalized_scope,
        'policy_version': ctx['policy_version'],
        'issued_at': issued_at,
        'expires_at': expires_at,
        'revoked': False,
    }
    return _seal_record(record)


def revoke_grant_record(grant):
    """Return a sealed copy of ``grant`` marked revoked; input is unchanged."""
    normalized = _validate_grant_record(grant)
    normalized['revoked'] = True
    return _seal_record(normalized)


def create_lease(grant, *, lease_id, issued_at):
    """Build a sealed ACTIVE task lease from a valid, unrevoked grant."""
    lease_id = _check_lease_id(lease_id)
    normalized = _validate_grant_record(grant)
    if normalized['revoked']:
        _fail(GRANT_REVOKED, 'revoked grant cannot be leased')
    issued_at = _check_time(issued_at, 'issued_at')
    if issued_at >= normalized['expires_at']:
        _fail(GRANT_EXPIRED, 'expired grant cannot be leased')
    record = {
        'schema_version': LEASE_SCHEMA_VERSION,
        'lease_id': lease_id,
        'grant_id': normalized['grant_id'],
        'issuer': normalized['issuer'],
        'principal': normalized['principal'],
        'project_id': normalized['project_id'],
        'run_id': normalized['run_id'],
        'plan_digest': normalized['plan_digest'],
        'level': normalized['level'],
        'actions': list(normalized['actions']),
        'scope': copy.deepcopy(normalized['scope']),
        'policy_version': normalized['policy_version'],
        'issued_at': issued_at,
        'expires_at': normalized['expires_at'],
        'status': LEASE_ACTIVE,
    }
    return _seal_record(record)


def with_lease_status(lease, status):
    """Return a sealed copy of ``lease`` with its lifecycle status changed."""
    normalized = _validate_lease_record(lease)
    if status not in LEASE_STATUSES:
        _fail(INVALID_LEASE_STATUS, 'unsupported lease status')
    current = normalized['status']
    if current != LEASE_ACTIVE and status != current:
        _fail(INVALID_LEASE_TRANSITION,
              'terminal lease cannot be reopened or changed')
    normalized['status'] = status
    return _seal_record(normalized)


def _result(decision, reason, *, level=None, action=None, plan_digest=None,
            grant_id=None, lease_id=None, gate=None):
    return {
        'decision': decision,
        'reason': reason,
        'level': level,
        'action': action,
        'plan_digest': plan_digest,
        'grant_id': grant_id,
        'lease_id': lease_id,
        'gate': gate,
    }


def _record_failure(record, *, lease, expected_level, ctx, action, principal,
                    now, issuer, requested_scope):
    if record['issuer'] != issuer:
        return BLOCKED, UNTRUSTED_ISSUER
    if lease:
        status = record['status']
        if status == LEASE_FINISHED:
            return NEED_AUTHORIZATION, LEASE_FINISHED_REASON
        if status == LEASE_CANCELED:
            return NEED_AUTHORIZATION, LEASE_CANCELED_REASON
        if status == LEASE_REVOKED:
            return NEED_AUTHORIZATION, GRANT_REVOKED
    if record['principal'] != principal:
        return NEED_AUTHORIZATION, PRINCIPAL_MISMATCH
    if record['project_id'] != ctx['project_id']:
        return NEED_AUTHORIZATION, PROJECT_MISMATCH
    if record['run_id'] != ctx['run_id']:
        return NEED_AUTHORIZATION, RUN_MISMATCH
    if record['plan_digest'] != ctx['digest']:
        return NEED_AUTHORIZATION, PLAN_CHANGED
    if (record['policy_version'] != POLICY_VERSION
            or record['policy_version'] != ctx['policy_version']):
        return NEED_AUTHORIZATION, POLICY_VERSION_MISMATCH
    if record['level'] != expected_level:
        return NEED_AUTHORIZATION, LEVEL_NOT_AUTHORIZED
    if action is not None and action not in record['actions']:
        return NEED_AUTHORIZATION, ACTION_NOT_AUTHORIZED
    if not lease and record['revoked']:
        return NEED_AUTHORIZATION, GRANT_REVOKED
    if now < record['issued_at']:
        return (NEED_AUTHORIZATION,
                LEASE_NOT_YET_VALID if lease else GRANT_NOT_YET_VALID)
    if now >= record['expires_at']:
        return (NEED_AUTHORIZATION,
                LEASE_EXPIRED if lease else GRANT_EXPIRED)
    scope = record['scope']
    if scope['image_digest'] != ctx['image_digest']:
        return NEED_AUTHORIZATION, SCOPE_NOT_AUTHORIZED
    for key in _BUDGET_KEYS:
        if scope['budget'][key] < ctx['limits'][key]:
            return NEED_AUTHORIZATION, SCOPE_NOT_AUTHORIZED
    if requested_scope is None:
        requested = ctx['scope'] if expected_level == LEVEL_L1 else scope
    else:
        try:
            requested = _normalize_scope(requested_scope)
        except ExecutionPolicyError:
            return BLOCKED, INVALID_SCOPE
    if requested['image_digest'] != scope['image_digest']:
        return NEED_AUTHORIZATION, SCOPE_NOT_AUTHORIZED
    if not set(requested['network']) <= set(scope['network']):
        return NEED_AUTHORIZATION, SCOPE_NOT_AUTHORIZED
    if not set(requested['dependencies']) <= set(scope['dependencies']):
        return NEED_AUTHORIZATION, SCOPE_NOT_AUTHORIZED
    for key in _BUDGET_KEYS:
        if requested['budget'][key] > scope['budget'][key]:
            return NEED_AUTHORIZATION, SCOPE_NOT_AUTHORIZED
    return None, None


def _check_l1_recheck(l1_grant, l1_lease, *, ctx, principal, now, issuer):
    if l1_grant is not None:
        try:
            normalized = _validate_grant_record(l1_grant)
        except ExecutionPolicyError as exc:
            if exc.code in (GRANT_TAMPERED, GRANT_MALFORMED,
                            UNTRUSTED_ISSUER):
                return BLOCKED, exc.code
            return NEED_AUTHORIZATION, L1_APPROVAL_INVALID
        decision, reason = _record_failure(
            normalized, lease=False, expected_level=LEVEL_L1, ctx=ctx,
            action=None, principal=principal, now=now, issuer=issuer,
            requested_scope=None)
        if decision is None:
            return None, None
        if decision == BLOCKED:
            return BLOCKED, reason
        return NEED_AUTHORIZATION, L1_APPROVAL_INVALID
    if l1_lease is not None:
        try:
            normalized = _validate_lease_record(l1_lease)
        except ExecutionPolicyError as exc:
            if exc.code in (LEASE_TAMPERED, LEASE_MALFORMED):
                return BLOCKED, exc.code
            return NEED_AUTHORIZATION, L1_APPROVAL_INVALID
        decision, reason = _record_failure(
            normalized, lease=True, expected_level=LEVEL_L1, ctx=ctx,
            action=None, principal=principal, now=now, issuer=issuer,
            requested_scope=None)
        if decision is None:
            return None, None
        if decision == BLOCKED:
            return BLOCKED, reason
        return NEED_AUTHORIZATION, L1_APPROVAL_INVALID
    return NEED_AUTHORIZATION, L1_APPROVAL_REQUIRED


def _check_gate(normalized_mode, gate_request):
    if gate_request is None:
        return {'decision': BLOCKED, 'reason': EXECUTION_GATE_REQUIRED,
                'gate': None}
    if not isinstance(gate_request, Mapping):
        return {'decision': BLOCKED, 'reason': INVALID_REQUEST, 'gate': None}
    request = dict(gate_request)
    # ``mode`` is the trusted caller's parameter; a mismatching mode in the
    # gate mapping cannot downgrade interactive confirmation to auto.
    request['mode'] = (
        'INTERACTIVE' if normalized_mode == 'interactive' else 'AUTO')
    try:
        gate = _policy.execution_gate(request)
    except Exception:
        gate = None
    if not isinstance(gate, Mapping):
        return {'decision': BLOCKED, 'reason': EXECUTION_GATE_UNAVAILABLE,
                'gate': None}
    decision = gate.get('decision')
    reason = gate.get('reason')
    if (not isinstance(decision, str) or decision not in _policy.DECISIONS
            or not isinstance(reason, str) or not reason):
        return {'decision': BLOCKED, 'reason': EXECUTION_GATE_UNAVAILABLE,
                'gate': None}
    return {
        'decision': decision,
        'reason': reason,
        'gate': {'decision': decision, 'reason': reason},
    }


def _evaluate(*, level, mode, grant=None, lease=None, l1_grant=None,
              l1_lease=None,
              action=None, plan=None, principal=None, now=None,
              gate_request=None, requested_scope=None,
              issuer=DEFAULT_ISSUER):
    try:
        normalized_level = _normalize_level(level)
    except ExecutionPolicyError as exc:
        return _result(BLOCKED, exc.code)
    if normalized_level == LEVEL_L3:
        return _result(BLOCKED, FORBIDDEN_LEVEL, level=LEVEL_L3)
    try:
        normalized_mode = _normalize_mode(mode)
    except ExecutionPolicyError as exc:
        return _result(BLOCKED, exc.code, level=normalized_level)
    action_name = None
    if action is not None:
        try:
            action_name = _canonical_action(action)
        except ExecutionPolicyError as exc:
            return _result(BLOCKED, exc.code, level=normalized_level)
        action_class = ACTION_LEVELS[action_name]
        if action_class == LEVEL_L3:
            return _result(BLOCKED, FORBIDDEN_ACTION,
                           level=normalized_level, action=action_name)
        if action_class != normalized_level:
            return _result(BLOCKED, LEVEL_ACTION_MISMATCH,
                           level=normalized_level, action=action_name)
    if normalized_level == LEVEL_L0:
        return _result(ALLOW, READ_ONLY_ALLOWED,
                       level=LEVEL_L0, action=action_name)
    if lease is not None and grant is not None:
        return _result(BLOCKED, AMBIGUOUS_AUTHORIZATION,
                       level=normalized_level, action=action_name)
    if lease is None and grant is None:
        return _result(NEED_AUTHORIZATION, GRANT_REQUIRED,
                       level=normalized_level, action=action_name)
    # Host-direct execution is L3 and can never be made safe by a grant or
    # by the legacy gate's authorized-host branch.
    if isinstance(gate_request, Mapping):
        environment = gate_request.get('environment')
        if (isinstance(environment, str)
                and environment.strip().lower() == _policy.ENVIRONMENT_HOST):
            return _result(BLOCKED, HOST_EXECUTION_FORBIDDEN,
                           level=normalized_level, action=action_name)
    if plan is None or principal is None or now is None:
        return _result(BLOCKED, INCOMPLETE_VALIDATION_CONTEXT,
                       level=normalized_level, action=action_name)
    try:
        ctx = _plan_context(plan)
    except ExecutionPolicyError as exc:
        return _result(BLOCKED, exc.code, level=normalized_level,
                       action=action_name)
    try:
        _check_principal(principal)
        now = _check_time(now, 'now')
    except ExecutionPolicyError as exc:
        return _result(BLOCKED, exc.code, level=normalized_level,
                       action=action_name, plan_digest=ctx['digest'])
    if lease is not None:
        try:
            normalized_lease = _validate_lease_record(lease)
        except ExecutionPolicyError as exc:
            return _result(BLOCKED, exc.code, level=normalized_level,
                           action=action_name, plan_digest=ctx['digest'])
        lease_id = normalized_lease['lease_id']
        grant_id = normalized_lease['grant_id']
        decision, reason = _record_failure(
            normalized_lease, lease=True, expected_level=normalized_level,
            ctx=ctx, action=action_name, principal=principal, now=now,
            issuer=issuer, requested_scope=requested_scope)
        if decision is not None:
            return _result(decision, reason, level=normalized_level,
                           action=action_name, plan_digest=ctx['digest'],
                           grant_id=grant_id, lease_id=lease_id)
        if normalized_level == LEVEL_L2:
            decision, reason = _check_l1_recheck(
                l1_grant, l1_lease, ctx=ctx, principal=principal, now=now,
                issuer=issuer)
            if decision is not None:
                return _result(decision, reason, level=normalized_level,
                               action=action_name, plan_digest=ctx['digest'],
                               grant_id=grant_id, lease_id=lease_id)
        gate_result = _check_gate(normalized_mode, gate_request)
        if gate_result['decision'] != ALLOW:
            return _result(gate_result['decision'], gate_result['reason'],
                           level=normalized_level, action=action_name,
                           plan_digest=ctx['digest'], grant_id=grant_id,
                           lease_id=lease_id, gate=gate_result['gate'])
        return _result(ALLOW, LEASE_RETRY_AUTHORIZED,
                       level=normalized_level, action=action_name,
                       plan_digest=ctx['digest'], grant_id=grant_id,
                       lease_id=lease_id, gate=gate_result['gate'])
    try:
        normalized_grant = _validate_grant_record(grant)
    except ExecutionPolicyError as exc:
        return _result(BLOCKED, exc.code, level=normalized_level,
                       action=action_name, plan_digest=ctx['digest'])
    grant_id = normalized_grant['grant_id']
    decision, reason = _record_failure(
        normalized_grant, lease=False, expected_level=normalized_level,
        ctx=ctx, action=action_name, principal=principal, now=now,
        issuer=issuer, requested_scope=requested_scope)
    if decision is not None:
        return _result(decision, reason, level=normalized_level,
                       action=action_name, plan_digest=ctx['digest'],
                       grant_id=grant_id)
    if normalized_level == LEVEL_L2:
        decision, reason = _check_l1_recheck(
            l1_grant, l1_lease, ctx=ctx, principal=principal, now=now,
            issuer=issuer)
        if decision is not None:
            return _result(decision, reason, level=normalized_level,
                           action=action_name, plan_digest=ctx['digest'],
                           grant_id=grant_id)
    gate_result = _check_gate(normalized_mode, gate_request)
    if gate_result['decision'] != ALLOW:
        return _result(gate_result['decision'], gate_result['reason'],
                       level=normalized_level, action=action_name,
                       plan_digest=ctx['digest'], grant_id=grant_id,
                       gate=gate_result['gate'])
    return _result(ALLOW, TASK_AUTHORIZED, level=normalized_level,
                   action=action_name, plan_digest=ctx['digest'],
                   grant_id=grant_id, gate=gate_result['gate'])


def find_l1_recheck(plan, principal, now, *, grants=(), leases=(),
                    issuer=DEFAULT_ISSUER):
    """Pure selector for L1 approval records used to recheck an L2 action.

    ``grants`` must contain only unconsumed grant records; active leases may be
    supplied via ``leases``.  Returns ``(grant, lease)`` with at most one
    non-None value.  A valid record is returned as a fresh copy.  If no valid
    record exists but a matching revoked/expired record does, that matching
    record is returned so the evaluator reports ``L1_APPROVAL_INVALID``.
    Nothing matching returns ``(None, None)``.
    """
    try:
        ctx = _plan_context(plan)
        _check_principal(principal)
        now = _check_time(now, 'now')
        _check_issuer(issuer)
    except ExecutionPolicyError:
        return None, None
    invalid_grant = None
    candidates = [item for item in grants if isinstance(item, Mapping)]
    candidates.sort(key=lambda item: str(item.get('grant_id', '')))
    for raw in candidates:
        try:
            normalized = _validate_grant_record(raw)
        except ExecutionPolicyError:
            continue
        if normalized['level'] != LEVEL_L1 or normalized['issuer'] != issuer:
            continue
        if (normalized['principal'] != principal
                or normalized['project_id'] != ctx['project_id']
                or normalized['run_id'] != ctx['run_id']
                or normalized['plan_digest'] != ctx['digest']
                or normalized['policy_version'] != POLICY_VERSION):
            continue
        decision, _reason = _record_failure(
            normalized, lease=False, expected_level=LEVEL_L1, ctx=ctx,
            action=None, principal=principal, now=now, issuer=issuer,
            requested_scope=None)
        if decision is None:
            return copy.deepcopy(normalized), None
        if decision == NEED_AUTHORIZATION and invalid_grant is None:
            invalid_grant = copy.deepcopy(normalized)
    invalid_lease = None
    lease_candidates = [item for item in leases if isinstance(item, Mapping)]
    lease_candidates.sort(key=lambda item: str(item.get('lease_id', '')))
    for raw in lease_candidates:
        try:
            normalized = _validate_lease_record(raw)
        except ExecutionPolicyError:
            continue
        if (normalized['level'] != LEVEL_L1
                or normalized['issuer'] != issuer
                or normalized['status'] != LEASE_ACTIVE):
            continue
        if (normalized['principal'] != principal
                or normalized['project_id'] != ctx['project_id']
                or normalized['run_id'] != ctx['run_id']
                or normalized['plan_digest'] != ctx['digest']
                or normalized['policy_version'] != POLICY_VERSION):
            continue
        decision, _reason = _record_failure(
            normalized, lease=True, expected_level=LEVEL_L1, ctx=ctx,
            action=None, principal=principal, now=now, issuer=issuer,
            requested_scope=None)
        if decision is None:
            return None, copy.deepcopy(normalized)
        if decision == NEED_AUTHORIZATION and invalid_lease is None:
            invalid_lease = copy.deepcopy(normalized)
    if invalid_grant is not None:
        return invalid_grant, None
    if invalid_lease is not None:
        return None, invalid_lease
    return None, None


def check(level, mode, grant=None, *, action=None, plan=None,
          principal=None, now=None, gate_request=None, requested_scope=None,
          l1_grant=None, l1_lease=None, lease=None, issuer=DEFAULT_ISSUER):
    """Pure decision matrix returning only the decision string."""
    return _evaluate(
        level=level, mode=mode, grant=grant, lease=lease,
        l1_grant=l1_grant, l1_lease=l1_lease, action=action, plan=plan,
        principal=principal,
        now=now, gate_request=gate_request,
        requested_scope=requested_scope, issuer=issuer)['decision']


def authorize(plan, action, principal, now, *, mode='auto', grant=None,
              lease=None, l1_grant=None, l1_lease=None, gate_request=None,
              requested_scope=None, issuer=DEFAULT_ISSUER):
    """Pure task authorization: evaluate a trusted record without consuming it."""
    try:
        action_name = _canonical_action(action)
    except ExecutionPolicyError as exc:
        return _result(BLOCKED, exc.code)
    level = ACTION_LEVELS[action_name]
    if level == LEVEL_L3:
        return _result(BLOCKED, FORBIDDEN_ACTION, level=LEVEL_L3,
                       action=action_name)
    return _evaluate(
        level=level, mode=mode, grant=grant, lease=lease,
        l1_grant=l1_grant, l1_lease=l1_lease, action=action_name, plan=plan,
        principal=principal, now=now, gate_request=gate_request,
        requested_scope=requested_scope, issuer=issuer)

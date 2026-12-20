"""Bounded execution profiles and cumulative per-run budget ledger (v0.3 Task 3).

This module is the accounting library below the trusted execution controller.
It starts no process/container, imports no Docker/network client, reads no
environment variable and never consults a wall clock: every timestamp is an
explicit integer supplied by the trusted caller (tests use a fake clock).
It does not approve, grant or authorize anything.  ``config/execution.yaml``
contains execution preferences and the fixed tier ceilings only; approval
remains an explicit record held by ``tools.controller.approval`` and is
rechecked through :mod:`execution_policy` before this ledger is consulted.

Profiles and effective limits
-----------------------------
The three tiers are fixed by ``docs/design-v0.3.md`` section 3:

===========  =====  ======  ==========  =============  ============
profile      CPUs   memory  max seconds build retries  test retries
===========  =====  ======  ==========  =============  ============
quick        2      4 GiB   900         1              1
standard     4      8 GiB   3600        2              2
deep         8      16 GiB  10800       3              3
===========  =====  ======  ==========  =============  ============

``load_config(path=None)`` / ``validate_config(value)``
    Load the closed YAML preferences (default bundled ``execution.yaml``)
    through :func:`policy.load_yaml_document` (duplicate keys, merge keys and
    arbitrary tags are rejected).  The config is *data*: it can only select
    the fixed table, never widen it and never carry permissions/grants.
``check_limits(profile, *, admin_max, host_capacity, user_hard_caps=None,
user_seconds=None, config=None) -> dict``
    Resolve limits without raising for missing inputs.  Returns
    ``{"status": "READY"|"BLOCKED", "profile": ..., "limits": Limits|None,
    "gaps": [{"code": ..., "field": ...}, ...]}``.
``effective_limits(...) -> Limits`` (alias :func:`limits`)
    Same inputs; returns a frozen :class:`Limits` or raises
    :class:`ExecutionBudgetError` with code ``LIMITS_BLOCKED`` and the same
    ``gaps`` tuple.  Every field is the minimum of the tier (where the tier
    defines it), the administrator maximum policy, the optional user hard cap
    and the optional verified host capacity.  Units are integer CPU count,
    bytes and integer seconds.  Only exact Python ``int`` values (never bool,
    float or numeric string) are accepted; retries may be 0, other limits
    must be >= 1.
    * ``admin_max`` is required and must contain all ten fields
      (:data:`ALL_LIMIT_KEYS`): the five plan budget fields plus
      ``max_processes, temp_disk_bytes, log_bytes, artifact_bytes,
      step_timeout_seconds``.  A missing process/disk/log/artifact/step cap
      blocks with a ``MISSING_LIMIT`` gap for each field.
    * ``host_capacity`` must be a mapping with exact boolean ``verified is
      True`` and known values for ``cpu_count, memory_bytes, max_processes,
      temp_disk_bytes``.  Missing/unverified capability blocks with
      ``HOST_CAPACITY_UNVERIFIED`` or ``HOST_CAPACITY_UNKNOWN``; ``None``
      values mean unknown.  Optional verified host values for
      ``max_duration_seconds, log_bytes, artifact_bytes,
      step_timeout_seconds`` also lower the effective limits.
    * ``user_hard_caps`` is an optional partial mapping over
      :data:`ALL_LIMIT_KEYS`; ``user_seconds`` is the strict shorthand for
      ``max_duration_seconds`` and may not duplicate it.
``narrow_limits(current, proposed) -> Limits`` (alias :func:`shrink_limits`)
    Adaptive change is shrink-only.  ``proposed`` is a partial mapping or a
    :class:`Limits` of the same profile; every proposed value must be <= the
    currently resolved value.  Any increase raises ``REAPPROVAL_REQUIRED``:
    widening needs a new plan and a new explicit approval (the existing
    ``increase_budget`` L2 path), never this helper.
``Limits``
    Frozen mapping over the ten limit fields with attribute access, ``.cpu_count``,
    ``.memory_bytes``, ``.max_duration_seconds``/``.seconds``, retry counts and
    extended resource caps.  ``.as_dict()`` returns the ten fields;
    ``.budget()`` returns the five plan-budget fields used by
    :mod:`execution_policy`; ``.resource_caps()`` returns the five extended caps.

Cumulative ledger
-----------------
``BudgetLedger.open_lease(run_dir, *, workspace_root, plan, lease, limits,
now) -> BudgetLedger``
    Start the one ledger for this run at the first lease start.  ``plan`` is
    validated with :func:`execution_plan.validate_plan`; ``lease`` must be a
    sealed ACTIVE :mod:`execution_policy` lease record bound to the same
    plan digest/project/run/policy, and ``limits`` must be resolved for the
    plan's profile by :func:`effective_limits`.  Effective limits may be
    tighter than both the plan limits and the lease's granted ``scope.budget``
    (adaptive shrink); any larger value raises ``REAPPROVAL_REQUIRED``.
    The snapshot is written to ``run_store.execution_ledger_path(run_dir)``
    (``<run>/execution/ledger.json``, mode 0600 in a 0700 execution directory
    owned by the current account, strict closed JSON, atomic replace under
    ``run_store.workspace_lock(workspace_root)``).  Every read/write checks
    the existing directory and ledger ownership and exact private modes;
    preexisting 0755 directories, 0666 ledgers or foreign-owned entries fail
    closed with ``LEDGER_UNSAFE`` and are never silently accepted or
    rewritten (``state.save`` preserves an existing file's mode).  Reopening
    the same plan/lease after a restart is idempotent: it never moves
    ``first_started_at``/``deadline_at`` or clears attempts/retries/usage; it
    records the trusted clock and at most shrinks limits.  A different
    plan/lease on the same run is ``LEDGER_CONFLICT``; a terminal ledger is
    never reopened.  An ACTIVE lease that has passed ``expires_at`` raises
    ``LEASE_EXPIRED`` (after persisting the later trusted reading).
    A *missing* ledger on a later call cannot be distinguished from a first
    start: if the file was deleted by the same OS account (or workspace
    tampering removed it), ``open_lease`` starts a fresh snapshot for the
    still-active lease.  This reset-by-deletion limitation is acknowledged;
    anchoring the ledger in a trusted controller is later work.
``BudgetLedger.load(run_dir, *, workspace_root) -> BudgetLedger``
    Open an existing snapshot after revalidating every field and invariant.
    Missing/corrupt/tampered/symlinked snapshots or an existing execution
    directory/ledger with loosened permissions or wrong ownership fail closed
    with ``LEDGER_NOT_FOUND``/``LEDGER_INVALID``/``LEDGER_UNSAFE``; they are
    never replaced by a fresh budget or silently repaired.
``ledger.snapshot() -> dict``
    Independent copy of the persisted snapshot: schema version, run/plan/
    lease identity, profile, effective limits, status (``ACTIVE``,
    ``FINISHED`` or ``CANCELED``), ``first_started_at``, ``deadline_at``,
    lease issue/expiry, ``last_trusted_at``, ``closed_at``,
    ``elapsed_seconds``, rollback flag/event count, ``attempts``
    (``total/build/test``), ``retries`` (``build/test``), last per-kind
    outcomes, ``active_attempt`` (or ``None``) and ``usage``
    (``cpu_seconds``, ``memory_byte_seconds``, ``attempt_seconds``).
``ledger.remaining(now) -> int`` / ``ledger.elapsed(now) -> int`` /
``ledger.can_start(now) -> bool``
    Time queries measured against the stored high-water clock.  ``now`` is
    a required strict integer fake/trusted clock reading; on an ACTIVE lease
    it is persisted as a clock observation.  ``remaining`` is
    ``deadline_at - max(last_trusted_at, now)`` clamped to zero and returns
    zero for a terminal ledger; ``can_start`` is false when closed, an
    attempt is active, the lease authorization expired, or time is exhausted.
    A rollback ``now < last_trusted_at`` increments
    ``clock_rollback_events``/sets ``clock_rollback_detected`` and uses the
    high-water time: it never extends the absolute deadline or refunds time.
    Denied attempts in this ledger and failed same-lease reopens of an ACTIVE
    ledger (expired, not yet valid, widening limits, or narrowing retry limits
    below already consumed retries) still persist the later trusted time and
    rollback observation, so rolling the clock back afterwards cannot reopen
    an exhausted budget.  Reopens conflicting on plan/lease identity fail
    before touching the snapshot, and terminal ledgers are not advanced.
``ledger.reserve_attempt(kind, now) -> dict`` / ``ledger.finish_attempt(kind,
now, *, outcome='COMPLETED', cpu_seconds=0, memory_byte_seconds=0) -> dict``
    Atomically reserve/finish one ``build`` or ``test`` attempt under the
    workspace lock using a fresh persisted snapshot.  Only one attempt is
    active at a time.  The first build/test attempt is free; every later
    attempt of the same kind is a retry that consumes one
    ``build_retries``/``test_retries`` allowance and only succeeds when the
    previous outcome is in :data:`RECOVERABLE_OUTCOMES` (currently only
    ``INFRASTRUCTURE_ERROR``).  ``TEST_FAILED``, ``POLICY_DENIED``,
    ``ABNORMAL``, ``TIMED_OUT``, ``COMPLETED`` and ``CANCELED`` are never
    retried.  Attempts, retries, elapsed wall time and measured usage are
    cumulative for the same lease/plan across restarts; finishing an attempt
    after the deadline is allowed so overrun usage is recorded, but no new
    attempt can start.  Invalid kinds/times/outcomes/usage (including bools,
    floats, strings and negative values) raise stable errors without changing
    the snapshot.
``ledger.record_usage(now, *, cpu_seconds=0, memory_byte_seconds=0)``
    Add measured resource-seconds to the active lease without resetting
    anything; returns the cumulative usage mapping.
``ledger.narrow_limits(proposed, now) -> Limits``
    Persist adaptive shrink of effective limits.  Lowering
    ``max_duration_seconds`` moves the absolute deadline earlier (never
    later); widening raises ``REAPPROVAL_REQUIRED`` without changing limits
    or accounting; a closed lease raises ``LEASE_CLOSED``.  A retry allowance
    below retries already consumed raises ``RETRY_LIMIT_EXHAUSTED`` without
    changing the stored limits, attempts or retries (an allowance equal to
    the consumed retries is allowed).  Denied narrowing/widening still
    persists the trusted clock high-water/rollback observation.
``ledger.finish_lease(now, *, status='FINISHED')`` / ``ledger.cancel_lease(now)``
    Close an idle active lease as ``FINISHED`` or ``CANCELED``.  Closing is
    idempotent for the same terminal status, never refunds elapsed time,
    attempts, retries or usage, and forbids later attempts/usage/narrowing.
    Revocation and interactive/auto rechecks remain the responsibility of
    the approval authority/:mod:`execution_policy` before every call here.

The module deliberately has no CLI integration yet: Task 3 ships the library
and the cumulative ledger used by later controller/executor tasks.  The ledger
is an accounting gate in the run workspace, not an approval authority: it
does not authenticate that a supplied lease came from the controller store
(pure policy records are self-digested, HMAC lives in the controller backend)
and it is not tamper-proof against the same OS account that can rewrite the
workspace.  That account can delete the ledger so a later ``open_lease``
looks like a fresh start, restore or forge an older snapshot, or change
ledger contents directly; the owner/mode checks below only reject loosened
or foreign-owned entries and are not a monotonic anchor.  Project-wide
single-run-slot scheduling and syncing, revoking and anchoring the ledger
from the trusted controller remain later controller tasks.
"""

from __future__ import annotations

import copy
import json
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import execution_plan
import execution_policy
import policy
import run_store
import state

CONFIG_SCHEMA_VERSION = 1
LEDGER_SCHEMA_VERSION = 1
DEFAULT_PROFILE = 'standard'
TIER_NAMES = ('quick', 'standard', 'deep')
DEFAULT_CONFIG_PATH = (
    Path(__file__).resolve().parent.parent / 'config' / 'execution.yaml')
LEDGER_MAX_BYTES = 1024 * 1024
LEDGER_DIR_MODE = 0o700
LEDGER_FILE_MODE = 0o600
_MAX_INT = 2 ** 63 - 1
_SHA256_RE = re.compile(r'[0-9a-f]{64}\Z')
_RUN_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
_LEASE_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')

BASE_BUDGET_KEYS = (
    'cpu_count', 'memory_bytes', 'max_duration_seconds',
    'build_retries', 'test_retries',
)
EXTENDED_LIMIT_KEYS = (
    'max_processes', 'temp_disk_bytes', 'log_bytes', 'artifact_bytes',
    'step_timeout_seconds',
)
ALL_LIMIT_KEYS = BASE_BUDGET_KEYS + EXTENDED_LIMIT_KEYS
POSITIVE_LIMIT_KEYS = frozenset({
    'cpu_count', 'memory_bytes', 'max_duration_seconds', 'max_processes',
    'temp_disk_bytes', 'log_bytes', 'artifact_bytes', 'step_timeout_seconds',
})
RETRY_LIMIT_KEYS = frozenset({'build_retries', 'test_retries'})
HOST_REQUIRED_KEYS = (
    'cpu_count', 'memory_bytes', 'max_processes', 'temp_disk_bytes',
)
HOST_ALLOWED_KEYS = frozenset(POSITIVE_LIMIT_KEYS)
HOST_OPTIONAL_KEYS = tuple(
    key for key in POSITIVE_LIMIT_KEYS if key not in HOST_REQUIRED_KEYS)

_FIXED_TIERS = {
    'quick': {
        'cpu_count': 2,
        'memory_bytes': 4 * 1024 ** 3,
        'max_duration_seconds': 15 * 60,
        'build_retries': 1,
        'test_retries': 1,
    },
    'standard': {
        'cpu_count': 4,
        'memory_bytes': 8 * 1024 ** 3,
        'max_duration_seconds': 60 * 60,
        'build_retries': 2,
        'test_retries': 2,
    },
    'deep': {
        'cpu_count': 8,
        'memory_bytes': 16 * 1024 ** 3,
        'max_duration_seconds': 180 * 60,
        'build_retries': 3,
        'test_retries': 3,
    },
}
_CONFIG_KEYS = frozenset({
    'schema_version', 'policy_version', 'default_profile', 'tiers',
})

STATUS_READY = 'READY'
STATUS_BLOCKED = 'BLOCKED'


class ExecutionBudgetError(ValueError):
    """Stable budget/ledger failure with a short caller-safe message."""

    def __init__(self, code: str, message: str, *, gaps=()):
        if (not isinstance(code, str)
                or re.fullmatch(r'[A-Z][A-Z0-9_]+', code) is None
                or not isinstance(message, str) or not message
                or len(message) > 200 or '\n' in message or '\r' in message):
            raise ValueError('invalid ExecutionBudgetError definition')
        self.code = code
        self.message = message
        self.gaps = tuple(copy.deepcopy(list(gaps)))
        super().__init__(message)


def _fail(code, message, *, gaps=()):
    raise ExecutionBudgetError(code, message, gaps=gaps)


def _strict_limit_value(key, value, label='limit'):
    if type(value) is not int:
        _fail('INVALID_LIMIT', label + ' must be an integer')
    minimum = 1 if key in POSITIVE_LIMIT_KEYS else 0
    if value < minimum or value > _MAX_INT:
        _fail('INVALID_LIMIT', label + ' is outside the allowed range')
    return value


# ---------------------------------------------------------------------------
# Packaged execution preferences (not a permission or approval grant)
# ---------------------------------------------------------------------------

def validate_config(value):
    """Validate closed execution preferences and return an independent copy."""
    if not isinstance(value, Mapping) or set(value) != _CONFIG_KEYS:
        _fail('CONFIG_INVALID', 'execution config has missing or unknown fields')
    if type(value['schema_version']) is not int or (
            value['schema_version'] != CONFIG_SCHEMA_VERSION):
        _fail('CONFIG_INVALID', 'execution config schema version is unsupported')
    if (not isinstance(value['policy_version'], str)
            or value['policy_version'] != execution_plan.POLICY_VERSION):
        _fail('CONFIG_INVALID', 'execution config policy version is unsupported')
    if value['default_profile'] not in TIER_NAMES:
        _fail('CONFIG_INVALID', 'execution default profile is invalid')
    tiers = value['tiers']
    if not isinstance(tiers, Mapping) or set(tiers) != set(TIER_NAMES):
        _fail('CONFIG_INVALID', 'execution tiers must be quick, standard, deep')
    normalized_tiers = {}
    for name in TIER_NAMES:
        raw = tiers[name]
        if (not isinstance(raw, Mapping)
                or set(raw) != set(BASE_BUDGET_KEYS)):
            _fail('CONFIG_INVALID',
                  'execution tier has missing or unknown limit fields')
        tier = {}
        for key in BASE_BUDGET_KEYS:
            item = raw[key]
            try:
                _strict_limit_value(key, item, 'tier limit')
            except ExecutionBudgetError:
                _fail('CONFIG_INVALID', 'execution tier limits must be integers')
            tier[key] = item
        if tier != _FIXED_TIERS[name]:
            _fail('CONFIG_INVALID', 'execution tier differs from the fixed tier')
        normalized_tiers[name] = tier
    return {
        'schema_version': CONFIG_SCHEMA_VERSION,
        'policy_version': execution_plan.POLICY_VERSION,
        'default_profile': value['default_profile'],
        'tiers': normalized_tiers,
    }


def load_config(path=None):
    """Load bundled/default or explicit execution YAML preferences strictly."""
    target = DEFAULT_CONFIG_PATH if path is None else Path(path)
    try:
        raw = policy.load_yaml_document(target)
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        _fail('CONFIG_INVALID', 'execution config is unavailable or malformed')
    return validate_config(raw)


# ---------------------------------------------------------------------------
# Effective limits
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Limits(Mapping):
    """Resolved effective limits; immutable, JSON-safe integer values."""

    profile: str
    cpu_count: int
    memory_bytes: int
    max_duration_seconds: int
    build_retries: int
    test_retries: int
    max_processes: int
    temp_disk_bytes: int
    log_bytes: int
    artifact_bytes: int
    step_timeout_seconds: int

    def __iter__(self):
        return iter(ALL_LIMIT_KEYS)

    def __len__(self):
        return len(ALL_LIMIT_KEYS)

    def __getitem__(self, key):
        if key not in ALL_LIMIT_KEYS:
            raise KeyError(key)
        return getattr(self, key)

    @property
    def seconds(self):
        """Alias for ``max_duration_seconds`` (integer seconds)."""
        return self.max_duration_seconds

    def as_dict(self):
        return {key: getattr(self, key) for key in ALL_LIMIT_KEYS}

    def budget(self):
        """The five fields bound by execution_plan/execution_policy records."""
        return {key: getattr(self, key) for key in BASE_BUDGET_KEYS}

    def resource_caps(self):
        """The five additional finite resource caps required before start."""
        return {key: getattr(self, key) for key in EXTENDED_LIMIT_KEYS}


def _validated_config(config):
    if config is None:
        return load_config()
    if isinstance(config, Mapping):
        return validate_config(config)
    if isinstance(config, (str, os.PathLike)):
        return load_config(config)
    _fail('CONFIG_INVALID', 'execution config must be a mapping or path')


def _limit_gap(code, field):
    return {'code': code, 'field': field}


def check_limits(profile, *, admin_max=None, host_capacity=None,
                 user_hard_caps=None, user_seconds=None, config=None):
    """Resolve effective limits or return structured blocking gaps.

    Missing administrator caps or unverified/unknown host capabilities never
    raise for absence; they produce ``status == 'BLOCKED'`` with finite gap
    codes.  Wrongly typed or unknown values raise ``ExecutionBudgetError``.
    """
    if not isinstance(profile, str) or profile not in TIER_NAMES:
        _fail('INVALID_PROFILE', 'profile must be quick, standard or deep')
    normalized_config = _validated_config(config)
    gaps = []

    if admin_max is None:
        admin = {}
        for key in ALL_LIMIT_KEYS:
            gaps.append(_limit_gap('MISSING_LIMIT', key))
    else:
        if not isinstance(admin_max, Mapping):
            _fail('INVALID_LIMIT', 'admin limits must be a mapping')
        if set(admin_max) - set(ALL_LIMIT_KEYS):
            _fail('INVALID_LIMIT', 'admin limits contain unknown fields')
        admin = {}
        for key in ALL_LIMIT_KEYS:
            if key not in admin_max:
                gaps.append(_limit_gap('MISSING_LIMIT', key))
                continue
            admin[key] = _strict_limit_value(key, admin_max[key],
                                             'admin limit')

    user = {}
    if user_hard_caps is not None:
        if not isinstance(user_hard_caps, Mapping):
            _fail('INVALID_LIMIT', 'user hard caps must be a mapping')
        if set(user_hard_caps) - set(ALL_LIMIT_KEYS):
            _fail('INVALID_LIMIT', 'user hard caps contain unknown fields')
        for key, value in user_hard_caps.items():
            user[key] = _strict_limit_value(key, value, 'user hard cap')
    if user_seconds is not None:
        if 'max_duration_seconds' in user:
            _fail('INVALID_LIMIT',
                  'user_seconds duplicates max_duration_seconds')
        user['max_duration_seconds'] = _strict_limit_value(
            'max_duration_seconds', user_seconds, 'user hard cap')

    host = {}
    if host_capacity is None:
        gaps.append(_limit_gap('HOST_CAPACITY_UNVERIFIED', 'host_capacity'))
    elif not isinstance(host_capacity, Mapping):
        _fail('INVALID_LIMIT', 'host capacity must be a mapping')
    else:
        if set(host_capacity) - ({'verified'} | set(HOST_ALLOWED_KEYS)):
            _fail('INVALID_LIMIT', 'host capacity contains unknown fields')
        if 'verified' not in host_capacity:
            gaps.append(_limit_gap('HOST_CAPACITY_UNVERIFIED',
                                   'host_capacity'))
        else:
            verified = host_capacity['verified']
            if type(verified) is not bool:
                _fail('INVALID_LIMIT', 'host capacity verification must be bool')
            if not verified:
                gaps.append(_limit_gap('HOST_CAPACITY_UNVERIFIED',
                                       'host_capacity'))
            else:
                for key in HOST_REQUIRED_KEYS:
                    if key not in host_capacity or host_capacity[key] is None:
                        gaps.append(_limit_gap('HOST_CAPACITY_UNKNOWN', key))
                    else:
                        host[key] = _strict_limit_value(
                            key, host_capacity[key], 'host capacity')
                for key in HOST_OPTIONAL_KEYS:
                    if key in host_capacity and host_capacity[key] is not None:
                        host[key] = _strict_limit_value(
                            key, host_capacity[key], 'host capacity')

    if gaps:
        return {
            'status': STATUS_BLOCKED,
            'profile': profile,
            'limits': None,
            'gaps': gaps,
        }
    tier = normalized_config['tiers'][profile]
    values = {}
    for key in ALL_LIMIT_KEYS:
        candidates = [admin[key]]
        if key in tier:
            candidates.append(tier[key])
        if key in user:
            candidates.append(user[key])
        if key in host:
            candidates.append(host[key])
        values[key] = min(candidates)
    return {
        'status': STATUS_READY,
        'profile': profile,
        'limits': Limits(profile=profile, **values),
        'gaps': [],
    }


def effective_limits(profile, *, admin_max=None, host_capacity=None,
                     user_hard_caps=None, user_seconds=None, config=None):
    """Return resolved :class:`Limits` or raise ``LIMITS_BLOCKED``."""
    result = check_limits(
        profile, admin_max=admin_max, host_capacity=host_capacity,
        user_hard_caps=user_hard_caps, user_seconds=user_seconds,
        config=config)
    if result['status'] != STATUS_READY:
        _fail('LIMITS_BLOCKED',
              'execution limits are blocked by missing or unverified inputs',
              gaps=result['gaps'])
    return result['limits']


def limits(profile, *, admin_max=None, host_capacity=None,
           user_hard_caps=None, user_seconds=None, config=None):
    """Convenience alias for :func:`effective_limits`."""
    return effective_limits(
        profile, admin_max=admin_max, host_capacity=host_capacity,
        user_hard_caps=user_hard_caps, user_seconds=user_seconds,
        config=config)


def narrow_limits(current, proposed):
    """Shrink resolved limits; any widening raises ``REAPPROVAL_REQUIRED``."""
    if not isinstance(current, Limits) or current.profile not in TIER_NAMES:
        _fail('INVALID_LIMIT',
              'current limits must be resolved execution limits')
    if isinstance(proposed, Limits):
        if proposed.profile != current.profile:
            _fail('INVALID_PROFILE',
                  'adaptive limits must keep the resolved profile')
        raw = proposed.as_dict()
    elif isinstance(proposed, Mapping):
        raw = proposed
        if set(raw) - set(ALL_LIMIT_KEYS):
            _fail('INVALID_LIMIT', 'narrowed limits contain unknown fields')
    else:
        _fail('INVALID_LIMIT', 'proposed limits must be a mapping or Limits')
    values = current.as_dict()
    for key, item in raw.items():
        value = _strict_limit_value(key, item, 'narrowed limit')
        if value > values[key]:
            _fail('REAPPROVAL_REQUIRED',
                  'widening execution limits requires new approval')
        values[key] = value
    return Limits(profile=current.profile, **values)


shrink_limits = narrow_limits


def requires_reapproval(current, proposed):
    """Return whether ``proposed`` would widen ``current`` (strictly typed)."""
    if not isinstance(current, Limits) or current.profile not in TIER_NAMES:
        _fail('INVALID_LIMIT',
              'current limits must be resolved execution limits')
    if isinstance(proposed, Limits):
        if proposed.profile != current.profile:
            _fail('INVALID_PROFILE',
                  'adaptive limits must keep the resolved profile')
        raw = proposed.as_dict()
    elif isinstance(proposed, Mapping):
        raw = proposed
        if set(raw) - set(ALL_LIMIT_KEYS):
            _fail('INVALID_LIMIT', 'proposed limits contain unknown fields')
    else:
        _fail('INVALID_LIMIT', 'proposed limits must be a mapping or Limits')
    return any(
        _strict_limit_value(key, item, 'proposed limit') > getattr(current, key)
        for key, item in raw.items())


# ---------------------------------------------------------------------------
# Cumulative execution budget ledger
# ---------------------------------------------------------------------------

LEDGER_ACTIVE = 'ACTIVE'
LEDGER_FINISHED = 'FINISHED'
LEDGER_CANCELED = 'CANCELED'
LEDGER_STATUSES = frozenset({
    LEDGER_ACTIVE, LEDGER_FINISHED, LEDGER_CANCELED,
})

ATTEMPT_KINDS = ('build', 'test')
OUTCOME_COMPLETED = 'COMPLETED'
OUTCOME_INFRASTRUCTURE_ERROR = 'INFRASTRUCTURE_ERROR'
OUTCOME_TEST_FAILED = 'TEST_FAILED'
OUTCOME_POLICY_DENIED = 'POLICY_DENIED'
OUTCOME_ABNORMAL = 'ABNORMAL'
OUTCOME_TIMED_OUT = 'TIMED_OUT'
OUTCOME_CANCELED = 'CANCELED'
ATTEMPT_OUTCOMES = frozenset({
    OUTCOME_COMPLETED, OUTCOME_INFRASTRUCTURE_ERROR, OUTCOME_TEST_FAILED,
    OUTCOME_POLICY_DENIED, OUTCOME_ABNORMAL, OUTCOME_TIMED_OUT,
    OUTCOME_CANCELED,
})
# Only a recoverable infrastructure error may consume another retry.
RECOVERABLE_OUTCOMES = frozenset({OUTCOME_INFRASTRUCTURE_ERROR})

_SNAPSHOT_KEYS = frozenset({
    'schema_version', 'run_id', 'plan_digest', 'lease_id', 'profile',
    'limits', 'status', 'first_started_at', 'deadline_at',
    'lease_issued_at', 'lease_expires_at', 'last_trusted_at', 'closed_at',
    'elapsed_seconds', 'clock_rollback_detected', 'clock_rollback_events',
    'attempts', 'retries', 'last_outcomes', 'active_attempt', 'usage',
})
_ATTEMPT_KEYS = frozenset({'total', 'build', 'test'})
_RETRY_KEYS = frozenset({'build', 'test'})
_OUTCOME_KEYS = frozenset({'build', 'test'})
_ACTIVE_ATTEMPT_KEYS = frozenset({'kind', 'number', 'started_at'})
_USAGE_KEYS = frozenset({
    'cpu_seconds', 'memory_byte_seconds', 'attempt_seconds',
})


def _strict_time(value, label='now'):
    if type(value) is not int or value < 0 or value > _MAX_INT:
        _fail('INVALID_TIME', label + ' must be a bounded integer timestamp')
    return value


def _strict_usage(value, label):
    if type(value) is not int or value < 0 or value > _MAX_INT:
        _fail('INVALID_USAGE', label + ' must be a non-negative integer')
    return value


def _strict_kind(kind):
    if not isinstance(kind, str) or kind not in ATTEMPT_KINDS:
        _fail('INVALID_KIND', 'attempt kind must be build or test')
    return kind


def _strict_outcome(outcome):
    if not isinstance(outcome, str) or outcome not in ATTEMPT_OUTCOMES:
        _fail('INVALID_OUTCOME', 'attempt outcome is not recognized')
    return outcome


def _reject_constant(token):
    raise ValueError('non-finite JSON constant')


def _pairs_no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON object key')
        result[key] = value
    return result


def _invalid_snapshot():
    _fail('LEDGER_INVALID', 'execution ledger snapshot is invalid')


def _is_int(value, minimum=0):
    return type(value) is int and minimum <= value <= _MAX_INT


def _validate_snapshot(snapshot):
    """Validate one closed ledger snapshot and all cross-field invariants."""
    if not isinstance(snapshot, Mapping) or set(snapshot) != _SNAPSHOT_KEYS:
        _invalid_snapshot()
    if not _is_int(snapshot['schema_version'], 1) or (
            snapshot['schema_version'] != LEDGER_SCHEMA_VERSION):
        _invalid_snapshot()
    run_id = snapshot['run_id']
    if not isinstance(run_id, str) or _RUN_ID_RE.fullmatch(run_id) is None:
        _invalid_snapshot()
    digest = snapshot['plan_digest']
    if not isinstance(digest, str) or _SHA256_RE.fullmatch(digest) is None:
        _invalid_snapshot()
    lease_id = snapshot['lease_id']
    if not isinstance(lease_id, str) or _LEASE_ID_RE.fullmatch(lease_id) is None:
        _invalid_snapshot()
    profile = snapshot['profile']
    if not isinstance(profile, str) or profile not in TIER_NAMES:
        _invalid_snapshot()

    limits = snapshot['limits']
    if not isinstance(limits, Mapping) or set(limits) != set(ALL_LIMIT_KEYS):
        _invalid_snapshot()
    for key in ALL_LIMIT_KEYS:
        minimum = 1 if key in POSITIVE_LIMIT_KEYS else 0
        if not _is_int(limits[key], minimum):
            _invalid_snapshot()

    status = snapshot['status']
    if not isinstance(status, str) or status not in LEDGER_STATUSES:
        _invalid_snapshot()
    first_started = snapshot['first_started_at']
    deadline = snapshot['deadline_at']
    lease_issued = snapshot['lease_issued_at']
    lease_expires = snapshot['lease_expires_at']
    last_trusted = snapshot['last_trusted_at']
    for value in (first_started, deadline, lease_issued, lease_expires,
                  last_trusted):
        if not _is_int(value):
            _invalid_snapshot()
    if not (lease_issued <= first_started < lease_expires):
        _invalid_snapshot()
    if first_started > last_trusted:
        _invalid_snapshot()
    if deadline != first_started + limits['max_duration_seconds']:
        _invalid_snapshot()
    if deadline > _MAX_INT:
        _invalid_snapshot()

    elapsed = snapshot['elapsed_seconds']
    if not _is_int(elapsed):
        _invalid_snapshot()
    closed_at = snapshot['closed_at']
    if status == LEDGER_ACTIVE:
        if closed_at is not None:
            _invalid_snapshot()
        if elapsed != last_trusted - first_started:
            _invalid_snapshot()
    else:
        if not _is_int(closed_at) or closed_at < first_started:
            _invalid_snapshot()
        if closed_at > last_trusted:
            _invalid_snapshot()
        if elapsed != closed_at - first_started:
            _invalid_snapshot()

    detected = snapshot['clock_rollback_detected']
    events = snapshot['clock_rollback_events']
    if type(detected) is not bool or not _is_int(events):
        _invalid_snapshot()
    if detected is not (events > 0):
        _invalid_snapshot()

    attempts = snapshot['attempts']
    if not isinstance(attempts, Mapping) or set(attempts) != _ATTEMPT_KEYS:
        _invalid_snapshot()
    if any(not _is_int(attempts[key]) for key in _ATTEMPT_KEYS):
        _invalid_snapshot()
    if attempts['total'] != attempts['build'] + attempts['test']:
        _invalid_snapshot()
    retries = snapshot['retries']
    if not isinstance(retries, Mapping) or set(retries) != _RETRY_KEYS:
        _invalid_snapshot()
    for kind in ATTEMPT_KINDS:
        used = retries[kind]
        if not _is_int(used):
            _invalid_snapshot()
        if used > attempts[kind] or used > limits[kind + '_retries']:
            _invalid_snapshot()

    outcomes = snapshot['last_outcomes']
    if not isinstance(outcomes, Mapping) or set(outcomes) != _OUTCOME_KEYS:
        _invalid_snapshot()
    for kind in ATTEMPT_KINDS:
        outcome = outcomes[kind]
        if outcome is not None and (
                not isinstance(outcome, str) or outcome not in ATTEMPT_OUTCOMES):
            _invalid_snapshot()
        if attempts[kind] == 0 and outcome is not None:
            _invalid_snapshot()

    active = snapshot['active_attempt']
    if active is not None:
        if (not isinstance(active, Mapping)
                or set(active) != _ACTIVE_ATTEMPT_KEYS):
            _invalid_snapshot()
        kind = active['kind']
        if not isinstance(kind, str) or kind not in ATTEMPT_KINDS:
            _invalid_snapshot()
        if not _is_int(active['number'], 1) or (
                active['number'] != attempts[kind]):
            _invalid_snapshot()
        if not _is_int(active['started_at']):
            _invalid_snapshot()
        if not (first_started <= active['started_at'] <= last_trusted):
            _invalid_snapshot()
        if attempts[kind] == 0:
            _invalid_snapshot()
    for kind in ATTEMPT_KINDS:
        if (attempts[kind] > 0 and outcomes[kind] is None
                and not (active is not None and active['kind'] == kind
                         and attempts[kind] == 1)):
            _invalid_snapshot()

    usage = snapshot['usage']
    if not isinstance(usage, Mapping) or set(usage) != _USAGE_KEYS:
        _invalid_snapshot()
    if any(not _is_int(usage[key]) for key in _USAGE_KEYS):
        _invalid_snapshot()
    if usage['attempt_seconds'] > elapsed:
        _invalid_snapshot()
    return snapshot


def _fsync_directory(directory):
    flags = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0)
    try:
        descriptor = os.open(directory, flags)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError:
        _fail('LEDGER_IO', 'execution ledger directory could not be synced')


def _check_private_entry(info, mode, message):
    """Require an entry owned by this account with the exact private mode."""
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != mode:
        _fail('LEDGER_UNSAFE', message)


def _new_snapshot(plan, digest, lease, limits, issued, expires, now):
    if now + limits.max_duration_seconds > _MAX_INT:
        _fail('INVALID_TIME', 'execution deadline exceeds the integer range')
    return {
        'schema_version': LEDGER_SCHEMA_VERSION,
        'run_id': plan['run_id'],
        'plan_digest': digest,
        'lease_id': lease['lease_id'],
        'profile': limits.profile,
        'limits': limits.as_dict(),
        'status': LEDGER_ACTIVE,
        'first_started_at': now,
        'deadline_at': now + limits.max_duration_seconds,
        'lease_issued_at': issued,
        'lease_expires_at': expires,
        'last_trusted_at': now,
        'closed_at': None,
        'elapsed_seconds': 0,
        'clock_rollback_detected': False,
        'clock_rollback_events': 0,
        'attempts': {'total': 0, 'build': 0, 'test': 0},
        'retries': {'build': 0, 'test': 0},
        'last_outcomes': {'build': None, 'test': None},
        'active_attempt': None,
        'usage': {
            'cpu_seconds': 0,
            'memory_byte_seconds': 0,
            'attempt_seconds': 0,
        },
    }


def _apply_clock(snapshot, now):
    """Advance trusted high-water time or record a rollback without refund."""
    last = snapshot['last_trusted_at']
    changed = False
    if now < last:
        snapshot['clock_rollback_events'] += 1
        snapshot['clock_rollback_detected'] = True
        effective = last
        changed = True
    else:
        effective = now
        if now > last:
            snapshot['last_trusted_at'] = now
            changed = True
    snapshot['elapsed_seconds'] = effective - snapshot['first_started_at']
    return effective, changed


class BudgetLedger:
    """Durable cumulative budget for one run's first-leased plan.

    Every method that reads time or changes accounting acquires
    ``run_store.workspace_lock(workspace_root)`` and re-reads the persisted
    snapshot before acting, so separate threads/processes and restarts never
    reserve from a stale in-memory copy.  Snapshots are strict closed JSON
    written with ``state.save`` (same-directory temp file, fsync, atomic
    replace, directory fsync); corruption, extra fields or symlinked targets
    fail closed with ``LEDGER_INVALID``/``LEDGER_UNSAFE`` and are never reset.
    New entries are created as a 0700 execution directory and 0600 ledger;
    because ``state.save`` preserves an existing regular file's mode, every
    read and write revalidates that the existing directory and ledger are
    owned by the current effective UID with those exact private modes.  A
    preexisting 0755 directory or 0666 ledger is rejected as ``LEDGER_UNSAFE``
    rather than used, repaired or rewritten.  These checks protect against
    accidental/other-account exposure while permissions hold, but the ledger
    is still workspace-local: the same OS account can delete it (causing a
    later ``open_lease`` to start fresh) or replace it with an older valid
    snapshot.  A trusted controller-side anchor is acknowledged as later work.

    Trusted callers must first obtain/recheck an ACTIVE task lease through
    :mod:`execution_policy`/the approval authority.  This class checks the
    lease record shape, binding, lifetime and scope budget at first start and
    caps starts by the lease expiry, but it is an accounting gate, not an
    approval authority or a tamper-proof store against the same OS account.
    """

    def __init__(self, run_dir, *, workspace_root):
        try:
            self._run_dir = Path(run_dir).resolve(strict=True)
            self.workspace_root = Path(workspace_root).resolve(strict=True)
        except (OSError, RuntimeError, TypeError, ValueError):
            _fail('LEDGER_UNSAFE', 'execution ledger paths are unavailable')
        if not self._run_dir.is_dir() or not self.workspace_root.is_dir():
            _fail('LEDGER_UNSAFE', 'execution ledger paths are not directories')

    @property
    def ledger_path(self):
        """Resolved path of the managed cumulative snapshot."""
        return run_store.execution_ledger_path(self._run_dir)

    def _execution_dir(self, *, create):
        execution = self._run_dir / 'execution'
        try:
            info = os.lstat(execution)
        except FileNotFoundError:
            if not create:
                return None
            created = False
            try:
                execution.mkdir(mode=0o700)
                created = True
            except FileExistsError:
                pass
            except OSError:
                _fail('LEDGER_IO', 'execution directory could not be created')
            try:
                info = os.lstat(execution)
            except OSError:
                _fail('LEDGER_UNSAFE', 'execution directory is unsafe')
            if created:
                _fsync_directory(self._run_dir)
        except (OSError, ValueError):
            _fail('LEDGER_UNSAFE', 'execution directory is unsafe')
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            _fail('LEDGER_UNSAFE', 'execution directory is unsafe')
        _check_private_entry(
            info, LEDGER_DIR_MODE,
            'execution directory must be owned and private (0700)')
        try:
            resolved = execution.resolve(strict=True)
        except (OSError, RuntimeError):
            _fail('LEDGER_UNSAFE', 'execution directory is unsafe')
        if resolved != execution or not resolved.is_relative_to(self._run_dir):
            _fail('LEDGER_UNSAFE', 'execution directory is unsafe')
        return execution

    def _read_snapshot_locked(self):
        execution = self._execution_dir(create=False)
        if execution is None:
            return None
        target = run_store.execution_ledger_path(self._run_dir)
        try:
            info = os.lstat(target)
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            _fail('LEDGER_UNSAFE', 'execution ledger snapshot is unsafe')
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            _fail('LEDGER_UNSAFE', 'execution ledger snapshot is unsafe')
        _check_private_entry(
            info, LEDGER_FILE_MODE,
            'execution ledger snapshot must be owned and private (0600)')
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
        try:
            descriptor = os.open(target, flags)
        except FileNotFoundError:
            return None
        except OSError:
            _fail('LEDGER_UNSAFE', 'execution ledger snapshot is unsafe')
        try:
            opened = os.fstat(descriptor)
            if not stat.S_ISREG(opened.st_mode) or (
                    opened.st_dev, opened.st_ino) != (
                    info.st_dev, info.st_ino):
                _fail('LEDGER_UNSAFE', 'execution ledger snapshot is unsafe')
            _check_private_entry(
                opened, LEDGER_FILE_MODE,
                'execution ledger snapshot must be owned and private (0600)')
            chunks = []
            total = 0
            while True:
                try:
                    chunk = os.read(descriptor, 65536)
                except OSError:
                    _fail('LEDGER_UNSAFE',
                          'execution ledger snapshot is unavailable')
                if not chunk:
                    break
                total += len(chunk)
                if total > LEDGER_MAX_BYTES:
                    _fail('LEDGER_INVALID',
                          'execution ledger snapshot is too large')
                chunks.append(chunk)
        finally:
            os.close(descriptor)
        try:
            text = b''.join(chunks).decode('utf-8')
            value = json.loads(
                text, object_pairs_hook=_pairs_no_duplicates,
                parse_constant=_reject_constant)
        except (UnicodeError, ValueError, TypeError, RecursionError,
                OverflowError):
            _invalid_snapshot()
        _validate_snapshot(value)
        return value

    def _write_snapshot_locked(self, snapshot):
        _validate_snapshot(snapshot)
        execution = self._execution_dir(create=True)
        target = run_store.execution_ledger_path(self._run_dir)
        try:
            info = os.lstat(target)
        except FileNotFoundError:
            info = None
        except (OSError, ValueError):
            _fail('LEDGER_UNSAFE', 'execution ledger snapshot is unsafe')
        if info is not None and (
                stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)):
            _fail('LEDGER_UNSAFE', 'execution ledger snapshot is unsafe')
        if info is not None:
            _check_private_entry(
                info, LEDGER_FILE_MODE,
                'execution ledger snapshot must be owned and private (0600)')
        try:
            state.save(target, snapshot)
        except (OSError, ValueError, TypeError):
            _fail('LEDGER_IO', 'execution ledger could not be saved')
        try:
            saved = os.lstat(target)
        except OSError:
            _fail('LEDGER_UNSAFE', 'execution ledger snapshot is unsafe')
        if stat.S_ISLNK(saved.st_mode) or not stat.S_ISREG(saved.st_mode):
            _fail('LEDGER_UNSAFE', 'execution ledger snapshot is unsafe')
        _check_private_entry(
            saved, LEDGER_FILE_MODE,
            'execution ledger snapshot must be owned and private (0600)')
        _fsync_directory(execution)

    def _read_snapshot(self):
        with run_store.workspace_lock(self.workspace_root):
            snapshot = self._read_snapshot_locked()
        if snapshot is None:
            _fail('LEDGER_NOT_FOUND', 'execution ledger was not found')
        return snapshot

    def _observe_time(self, now):
        """Persist a trusted clock observation and return (snapshot, effective)."""
        now = _strict_time(now)
        with run_store.workspace_lock(self.workspace_root):
            snapshot = self._read_snapshot_locked()
            if snapshot is None:
                _fail('LEDGER_NOT_FOUND', 'execution ledger was not found')
            if snapshot['status'] != LEDGER_ACTIVE:
                return snapshot, snapshot['last_trusted_at']
            candidate = copy.deepcopy(snapshot)
            effective, changed = _apply_clock(candidate, now)
            if changed:
                _validate_snapshot(candidate)
                self._write_snapshot_locked(candidate)
            return candidate, effective

    def _transaction(self, now, action):
        now = _strict_time(now)
        with run_store.workspace_lock(self.workspace_root):
            snapshot = self._read_snapshot_locked()
            if snapshot is None:
                _fail('LEDGER_NOT_FOUND', 'execution ledger was not found')
            base = copy.deepcopy(snapshot)
            effective = base['last_trusted_at']
            clock_changed = False
            if base['status'] == LEDGER_ACTIVE:
                effective, clock_changed = _apply_clock(base, now)
            candidate = copy.deepcopy(base)
            try:
                result = action(candidate, effective)
            except ExecutionBudgetError:
                # A trusted reading that denied an operation still advances
                # the high-water clock, so rolling the clock back afterwards
                # cannot undo the observation and reopen an expired budget.
                if clock_changed:
                    _validate_snapshot(base)
                    self._write_snapshot_locked(base)
                raise
            _validate_snapshot(candidate)
            self._write_snapshot_locked(candidate)
            return result

    @staticmethod
    def _validated_lease_inputs(plan, lease, limits, now):
        now = _strict_time(now)
        if not isinstance(limits, Limits) or (
                not isinstance(limits.profile, str)
                or limits.profile not in TIER_NAMES):
            _fail('INVALID_LIMIT',
                  'limits must be resolved by effective_limits')
        try:
            for key, value in limits.as_dict().items():
                _strict_limit_value(key, value, 'execution limit')
        except ExecutionBudgetError:
            _fail('INVALID_LIMIT',
                  'limits must contain strictly typed integer values')
        try:
            normalized_plan = execution_plan.validate_plan(plan)
        except (ValueError, TypeError, RecursionError, OverflowError):
            _fail('INVALID_PLAN', 'engineering test plan is invalid')
        if limits.profile != normalized_plan['profiles'][0]:
            _fail('LIMITS_PROFILE_MISMATCH',
                  'resolved limits do not match the plan profile')
        try:
            normalized_lease = execution_policy._validate_lease_record(lease)
        except Exception:
            _fail('INVALID_LEASE', 'engineering test lease is invalid')
        digest = execution_plan.plan_id(normalized_plan)
        if (normalized_lease['plan_digest'] != digest
                or normalized_lease['project_id']
                != normalized_plan['project_id']
                or normalized_lease['run_id'] != normalized_plan['run_id']
                or normalized_lease['policy_version']
                != normalized_plan['policy_version']):
            _fail('LEASE_PLAN_MISMATCH',
                  'execution lease is not bound to this plan')
        if normalized_lease['status'] != execution_policy.LEASE_ACTIVE:
            _fail('LEASE_NOT_ACTIVE', 'execution lease is not active')
        issued = normalized_lease['issued_at']
        expires = normalized_lease['expires_at']
        if type(issued) is not int or type(expires) is not int:
            _fail('INVALID_LEASE',
                  'execution lease timestamps must be integer seconds')
        budget = normalized_lease['scope']['budget']
        plan_limits = normalized_plan['limits']
        for key in BASE_BUDGET_KEYS:
            if limits[key] > plan_limits[key] or limits[key] > budget[key]:
                _fail('REAPPROVAL_REQUIRED',
                      'widening execution limits requires new approval')
        return normalized_plan, normalized_lease, digest, issued, expires, now

    @classmethod
    def open_lease(cls, run_dir, *, workspace_root, plan, lease, limits,
                   now):
        """Start or rebind idempotently the ledger for one active lease.

        The first call fixes ``first_started_at = now`` and the absolute
        deadline from the effective ``max_duration_seconds``.  A later call
        for the same plan/lease never resets that start, elapsed time,
        attempts, retries or usage: it only records the trusted clock (a
        rollback is flagged, not refunded) and may apply narrower limits.
        Another plan/lease on the same run ledger is a conflict; wider limits
        raise ``REAPPROVAL_REQUIRED``; a terminal ledger is never reopened.
        A failed widening or impossible retry shrink on an ACTIVE ledger
        persists the later trusted clock reading before raising.  Only an
        already-present snapshot is reopened: a missing ledger looks like a
        first start, so same-account deletion or workspace tampering that
        removes it resets the budget for the still-active lease.  That
        limitation is acknowledged until a trusted controller anchor exists.
        """
        normalized_plan, normalized_lease, digest, issued, expires, now = (
            cls._validated_lease_inputs(plan, lease, limits, now))
        ledger = cls(run_dir, workspace_root=workspace_root)
        with run_store.workspace_lock(ledger.workspace_root):
            existing = ledger._read_snapshot_locked()
            if existing is None:
                if now < issued:
                    _fail('LEASE_NOT_YET_VALID',
                          'execution lease is not yet valid')
                if now >= expires:
                    _fail('LEASE_EXPIRED', 'execution lease has expired')
                snapshot = _new_snapshot(
                    normalized_plan, digest, normalized_lease, limits,
                    issued, expires, now)
                _validate_snapshot(snapshot)
                ledger._write_snapshot_locked(snapshot)
                return ledger
            if (existing['plan_digest'] != digest
                    or existing['lease_id'] != normalized_lease['lease_id']
                    or existing['run_id'] != normalized_plan['run_id']
                    or existing['profile'] != limits.profile):
                _fail('LEDGER_CONFLICT',
                      'execution ledger is bound to another plan or lease')
            stored = Limits(profile=existing['profile'], **existing['limits'])
            widening = any(
                limits[key] > getattr(stored, key)
                for key in ALL_LIMIT_KEYS)
            if existing['status'] != LEDGER_ACTIVE:
                if widening:
                    _fail('REAPPROVAL_REQUIRED',
                          'widening execution limits requires new approval')
                return ledger
            candidate = copy.deepcopy(existing)
            effective, changed = _apply_clock(candidate, now)

            def deny(code, message):
                # Persist the trusted later reading before refusing, so a
                # rolled-back clock cannot revive an exhausted budget.
                if changed:
                    _validate_snapshot(candidate)
                    ledger._write_snapshot_locked(candidate)
                _fail(code, message)

            if widening:
                deny('REAPPROVAL_REQUIRED',
                     'widening execution limits requires new approval')
            if effective >= candidate['lease_expires_at']:
                # An expired authorization cannot be reopened.  Still store
                # the trusted later reading first so a subsequent rollback
                # cannot turn back the clock and revive the lease.
                deny('LEASE_EXPIRED', 'execution lease has expired')
            if effective < candidate['lease_issued_at']:
                deny('LEASE_NOT_YET_VALID',
                     'execution lease is not yet valid')
            narrowed = narrow_limits(stored, limits)
            for kind in ATTEMPT_KINDS:
                if candidate['retries'][kind] > getattr(
                        narrowed, kind + '_retries'):
                    deny('RETRY_LIMIT_EXHAUSTED',
                         'narrowed retry limit is below already consumed '
                         'retries')
            if narrowed.as_dict() != candidate['limits']:
                candidate['limits'] = narrowed.as_dict()
                candidate['deadline_at'] = (
                    candidate['first_started_at']
                    + narrowed.max_duration_seconds)
                changed = True
            if changed:
                _validate_snapshot(candidate)
                ledger._write_snapshot_locked(candidate)
            return ledger

    @classmethod
    def load(cls, run_dir, *, workspace_root):
        """Open an existing ledger after validating its persisted snapshot."""
        ledger = cls(run_dir, workspace_root=workspace_root)
        with run_store.workspace_lock(ledger.workspace_root):
            snapshot = ledger._read_snapshot_locked()
        if snapshot is None:
            _fail('LEDGER_NOT_FOUND', 'execution ledger was not found')
        return ledger

    def snapshot(self):
        """Return an independent copy of the persisted ledger snapshot."""
        return copy.deepcopy(self._read_snapshot())

    def remaining(self, now):
        """Remaining wall-clock seconds; 0 at/after the deadline or when closed.

        Passing ``now`` records it as a trusted clock observation, so a later
        rollback to an earlier reading cannot recover elapsed budget.
        """
        snapshot, effective = self._observe_time(now)
        if snapshot['status'] != LEDGER_ACTIVE:
            return 0
        return max(0, snapshot['deadline_at'] - effective)

    def elapsed(self, now):
        """Cumulative elapsed seconds since the first lease start."""
        snapshot, effective = self._observe_time(now)
        if snapshot['status'] != LEDGER_ACTIVE:
            return snapshot['elapsed_seconds']
        return effective - snapshot['first_started_at']

    def can_start(self, now):
        """Whether the active lease may start another attempt at ``now``."""
        snapshot, effective = self._observe_time(now)
        if snapshot['status'] != LEDGER_ACTIVE:
            return False
        if snapshot['active_attempt'] is not None:
            return False
        if effective < snapshot['lease_issued_at']:
            return False
        if effective >= snapshot['lease_expires_at']:
            return False
        if effective >= snapshot['deadline_at']:
            return False
        return True

    def reserve_attempt(self, kind, now):
        """Atomically reserve the next build/test attempt under the lease."""
        kind = _strict_kind(kind)

        def action(snapshot, effective):
            if snapshot['status'] != LEDGER_ACTIVE:
                _fail('LEASE_CLOSED', 'execution lease is already closed')
            if snapshot['active_attempt'] is not None:
                _fail('ATTEMPT_IN_PROGRESS',
                      'an execution attempt is already active')
            if effective < snapshot['lease_issued_at']:
                _fail('LEASE_NOT_YET_VALID',
                      'execution lease is not yet valid')
            if effective >= snapshot['lease_expires_at']:
                _fail('LEASE_EXPIRED', 'execution lease has expired')
            if effective >= snapshot['deadline_at']:
                _fail('BUDGET_EXHAUSTED',
                      'execution time budget is exhausted')
            prior = snapshot['attempts'][kind]
            retry = prior > 0
            if retry:
                if snapshot['last_outcomes'][kind] not in RECOVERABLE_OUTCOMES:
                    _fail('RETRY_NOT_ALLOWED',
                          'only recoverable infrastructure errors may be retried')
                used = snapshot['retries'][kind]
                if used >= snapshot['limits'][kind + '_retries']:
                    _fail('RETRY_LIMIT_EXHAUSTED',
                          'execution retry limit is exhausted')
            snapshot['attempts'][kind] += 1
            snapshot['attempts']['total'] += 1
            if retry:
                snapshot['retries'][kind] += 1
            number = snapshot['attempts'][kind]
            snapshot['active_attempt'] = {
                'kind': kind,
                'number': number,
                'started_at': effective,
            }
            return {
                'kind': kind,
                'number': number,
                'total_number': snapshot['attempts']['total'],
                'retry': retry,
                'retries_used': snapshot['retries'][kind],
                'started_at': effective,
                'deadline_at': snapshot['deadline_at'],
                'remaining_seconds': max(
                    0, snapshot['deadline_at'] - effective),
            }

        return self._transaction(now, action)

    def finish_attempt(self, kind, now, *, outcome=OUTCOME_COMPLETED,
                       cpu_seconds=0, memory_byte_seconds=0):
        """Finish the active attempt, recording outcome and cumulative usage."""
        kind = _strict_kind(kind)
        outcome = _strict_outcome(outcome)
        cpu_seconds = _strict_usage(cpu_seconds, 'cpu_seconds')
        memory_byte_seconds = _strict_usage(memory_byte_seconds,
                                            'memory_byte_seconds')

        def action(snapshot, effective):
            if snapshot['status'] != LEDGER_ACTIVE:
                _fail('LEASE_CLOSED', 'execution lease is already closed')
            active = snapshot['active_attempt']
            if active is None:
                _fail('NO_ACTIVE_ATTEMPT',
                      'there is no active execution attempt')
            if active['kind'] != kind:
                _fail('ATTEMPT_KIND_MISMATCH',
                      'active attempt has another kind')
            attempt_seconds = max(0, effective - active['started_at'])
            usage = snapshot['usage']
            usage['cpu_seconds'] += cpu_seconds
            usage['memory_byte_seconds'] += memory_byte_seconds
            usage['attempt_seconds'] += attempt_seconds
            snapshot['last_outcomes'][kind] = outcome
            snapshot['active_attempt'] = None
            return {
                'kind': kind,
                'outcome': outcome,
                'attempt_seconds': attempt_seconds,
                'elapsed_seconds': snapshot['elapsed_seconds'],
                'remaining_seconds': max(
                    0, snapshot['deadline_at'] - effective),
                'usage': copy.deepcopy(usage),
            }

        return self._transaction(now, action)

    def record_usage(self, now, *, cpu_seconds=0, memory_byte_seconds=0):
        """Add measured CPU/memory-byte seconds to the active lease usage."""
        cpu_seconds = _strict_usage(cpu_seconds, 'cpu_seconds')
        memory_byte_seconds = _strict_usage(memory_byte_seconds,
                                            'memory_byte_seconds')

        def action(snapshot, effective):
            if snapshot['status'] != LEDGER_ACTIVE:
                _fail('LEASE_CLOSED', 'execution lease is already closed')
            usage = snapshot['usage']
            usage['cpu_seconds'] += cpu_seconds
            usage['memory_byte_seconds'] += memory_byte_seconds
            return copy.deepcopy(usage)

        return self._transaction(now, action)

    def narrow_limits(self, proposed, now):
        """Shrink persisted effective limits; widening needs a new approval.

        A proposal below already consumed retries is denied with
        ``RETRY_LIMIT_EXHAUSTED`` without changing limits or accounting;
        the trusted clock high-water/rollback observation is still persisted.
        """
        def action(snapshot, effective):
            if snapshot['status'] != LEDGER_ACTIVE:
                _fail('LEASE_CLOSED', 'execution lease is already closed')
            current = Limits(profile=snapshot['profile'], **snapshot['limits'])
            narrowed = narrow_limits(current, proposed)
            for kind in ATTEMPT_KINDS:
                if snapshot['retries'][kind] > getattr(
                        narrowed, kind + '_retries'):
                    _fail('RETRY_LIMIT_EXHAUSTED',
                          'narrowed retry limit is below already consumed '
                          'retries')
            snapshot['limits'] = narrowed.as_dict()
            snapshot['deadline_at'] = (
                snapshot['first_started_at'] + narrowed.max_duration_seconds)
            return narrowed

        return self._transaction(now, action)

    def finish_lease(self, now, *, status=LEDGER_FINISHED):
        """Close the active lease as FINISHED/CANCELED without refunding."""
        if not isinstance(status, str) or status not in (
                LEDGER_FINISHED, LEDGER_CANCELED):
            _fail('INVALID_STATUS',
                  'lease can only finish as FINISHED or CANCELED')

        def action(snapshot, effective):
            if snapshot['status'] == status:
                return copy.deepcopy(snapshot)
            if snapshot['status'] != LEDGER_ACTIVE:
                _fail('LEASE_CLOSED', 'execution lease is already closed')
            if snapshot['active_attempt'] is not None:
                _fail('ATTEMPT_IN_PROGRESS',
                      'an execution attempt is still active')
            snapshot['status'] = status
            snapshot['closed_at'] = effective
            snapshot['elapsed_seconds'] = (
                effective - snapshot['first_started_at'])
            return copy.deepcopy(snapshot)

        return self._transaction(now, action)

    def cancel_lease(self, now):
        """Convenience wrapper closing an idle active lease as CANCELED."""
        return self.finish_lease(now, status=LEDGER_CANCELED)

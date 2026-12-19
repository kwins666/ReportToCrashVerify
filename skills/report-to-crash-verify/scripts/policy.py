"""Review budgets, execution authorization, and retry limits.

This module is deterministic policy code.  It never starts a process, touches
the network, installs software, reads report text, or builds a command from
untrusted data.  Callers supply already-collected evidence and elapsed values;
the helpers only return decisions.  Nothing here executes or schedules tests.

Task 7 API for Tasks 8-9
------------------------
``stop(elapsed, total, idle=None, *, budgets=None)``
    Return ``TOTAL_LIMIT``, ``TASK_LIMIT``, ``STAGNATION`` or ``None``.
    ``elapsed`` is the current task's active duration, ``total`` is the
    cumulative test time already consumed across every task, retry and
    restore of the run, and ``idle`` is the seconds since the last new
    coverage observation (``None`` when no reliable coverage data exists).
    Priority is TOTAL_LIMIT (``total >= max_total_duration``), then
    TASK_LIMIT (``elapsed >= max_duration``), then STAGNATION
    (``elapsed >= min_duration`` and ``idle is not None`` and
    ``idle >= coverage_stagnation``), else ``None``.  Values must be finite,
    non-negative numbers no larger than half the largest finite float;
    larger values, booleans and other types raise ``ValueError`` before any
    arithmetic.
    ``idle=None`` can never trigger stagnation.  ``budgets`` defaults to the
    bundled config; when given it must be a complete valid budget mapping.

``load_config(path=None)`` and ``validate_config(value)``
    Load YAML with a ``yaml.SafeLoader`` subclass and validate the complete
    document (no partial overrides).  Duplicate mapping keys at every nesting
    level, YAML merge keys (``<<``) and arbitrary YAML object tags raise
    ``ValueError``; duplicate keys are checked on the composed nodes before
    construction (equivalent constructed keys are also refused).  Documents
    over 1 MiB and excessively deep YAML fail with ``ValueError`` rather than
    a raw parser recursion error.  The document has exactly three required
    keys: ``version`` (exactly 1), ``budgets`` and ``retries``; each section
    has exactly the keys listed in the bundled ``config/defaults.yaml``.  The
    v0.2 CLI snapshots may add the optional preference ``mode``
    (``AUTO``/``INTERACTIVE``), which is normalized and returned and never
    grants execution on its own.
    Missing/unknown keys, bools, wrong types, non-finite or negative numbers
    and contradictory bounds raise ``ValueError``; arbitrary YAML object tags
    are never constructed.  Bounds: ``min_duration <= max_duration <=
    max_total_duration`` and ``coverage_stagnation <= max_duration``; there is
    no ordering requirement between ``min_duration`` and
    ``coverage_stagnation``.  Each call returns a fresh plain dict, so
    callers cannot mutate shared defaults.

``BudgetLedger(budgets=None, *, config=None)``
    Cumulative run budget.  Defaults come from the bundled config; pass a
    complete budget mapping or a complete validated config (not both).
    ``charge(record_id, duration)`` adds one durable test record's consumed
    duration and returns the new ``total``.  Repeated identical charges are
    idempotent; a record ID reused with a different duration raises
    ``ValueError``.  There is no reset or decrement operation, so retries and
    recovery (new record IDs) add to the same ``total``; shared records are
    charged once.  ``charges`` and ``budgets`` return copies.  ``remaining``
    is the total budget left (never negative).  ``evaluate(elapsed, idle=None)``
    returns ``stop(elapsed, self.total, idle)`` using this ledger's budgets;
    the caller supplies elapsed/idle (fake clock), this module never sleeps.
    ``snapshot()`` returns a JSON-safe ``{'version': 1, 'budgets': {...},
    'charges': {record_id: duration}}`` mapping.  ``restore(snapshot)``
    validates and monotonically merges the snapshot, returning ``self``.  A
    fresh ledger with no charge history may adopt the snapshot's budgets and
    charges; after any charge history the budgets must be exactly equal, every
    previously charged record must remain with the same duration, and the
    snapshot may only add new record IDs.  Stale, rewritten, missing-record,
    re-budgeted or overflowing snapshots raise ``ValueError`` without
    changing the ledger; replaying the same snapshot is idempotent.
    ``from_snapshot(snapshot)`` returns a new ledger, and ``load(path)`` reads
    the latest authoritative checkpoint via ``state.load`` into a new ledger.
    ``save(path)`` atomically writes JSON via ``state.save``.

``execution_gate(request)``
    Return ``{'decision': ..., 'reason': ...}`` for a pure authorization and
    environment request.  Decision constants: ``ALLOW``,
    ``NEED_AUTHORIZATION``, ``BLOCKED``, ``NO_TEST_AVAILABLE``.  Request keys
    (no others are accepted; unknown keys, including any ``command`` or
    report text, fail closed with ``BLOCKED``/``INVALID_REQUEST``):
    ``mode`` (``AUTO``/``INTERACTIVE``), ``environment``
    (``specified_isolated``/``existing_isolated``/``host``/``unknown``),
    ``authorized`` (exact bool; explicit user authorization or interactive
    confirmation), ``isolation_verified`` (exact bool capability evidence),
    ``test_available`` (exact bool), optional ``service_required`` (exact
    bool) and ``service_available`` (exact bool or ``None``).  Authorized,
    verification and availability flags default to false (fail closed).
    After validating the request shape/types and recognizing the environment,
    a missing test entry yields ``NO_TEST_AVAILABLE``/``NO_TEST_ENTRY`` and a
    required service that is not known available yields
    ``NO_TEST_AVAILABLE``/``SERVICE_UNAVAILABLE``.  Host execution is allowed
    only when ``authorized`` is explicitly true, in either mode (otherwise
    ``NEED_AUTHORIZATION``/``HOST_AUTHORIZATION_REQUIRED``).  Both isolated
    choices require ``isolation_verified is True`` (otherwise
    ``BLOCKED``/``ISOLATION_UNVERIFIED``); the user-specified isolated
    environment then needs no extra confirmation in auto mode.  In
    interactive mode an isolated environment still needs ``authorized=True``
    (otherwise ``NEED_AUTHORIZATION``/``USER_CONFIRMATION_REQUIRED``).
    ``ALLOW`` reasons are ``USER_SPECIFIED_ISOLATED``,
    ``EXISTING_ISOLATION_VERIFIED`` and ``HOST_AUTHORIZED``.  Unknown or
    missing environment is ``BLOCKED``/``UNKNOWN_ENVIRONMENT``; invalid mode
    is ``BLOCKED``/``INVALID_MODE``.  Mode and environment are normalized for
    surrounding whitespace and case.  This gate is a decision helper only: it
    never constructs commands and its request has no field for one.  Only
    ``ALLOW`` permits execution; ``NEED_AUTHORIZATION`` requests permission
    and every non-ALLOW decision is non-executable.

``can_retry(kind, attempts, last_error=None, previous_error=None, *,
new_evidence=False, config=None)`` and ``retry_limit(kind, *, config=None)``
    Kinds are ``parse``, ``agent``, ``schema``, ``build``, ``execution`` and
    ``judge`` (the last maps to ``retries.judge_rounds``).  For the first five,
    ``attempts`` is the number of retries already used; for ``judge`` it is
    the number of judge rounds already held.  Retry is allowed only while
    ``attempts`` is below the configured limit (defaults: 2/2/2/2/1, judge
    rounds 2).  It is refused when ``last_error`` and ``previous_error`` are
    the same non-blank text (compared after stripping) and ``new_evidence``
    is false.  ``new_evidence`` (exact bool) only lifts the repeated-error
    refusal and never the numeric limit.  Invalid kinds, arguments, errors,
    flags or config raise ``ValueError``.
"""

import math
import sys
from collections.abc import Hashable, Mapping
from pathlib import Path

import yaml
from yaml.constructor import ConstructorError


DEFAULT_CONFIG_PATH = (
    Path(__file__).resolve().parent.parent / 'config' / 'defaults.yaml')
CONFIG_VERSION = 1

# Reject numbers whose pairwise sum could overflow a finite float before any
# budget/charge arithmetic.  Larger integers are refused before conversion to
# float (``math.isfinite`` would raise a raw OverflowError for those).
_MAX_SAFE_NUMBER = sys.float_info.max / 2
_MAX_CONFIG_BYTES = 1_048_576

TOTAL_LIMIT = 'TOTAL_LIMIT'
TASK_LIMIT = 'TASK_LIMIT'
STAGNATION = 'STAGNATION'
STOP_REASONS = frozenset({TOTAL_LIMIT, TASK_LIMIT, STAGNATION})

_BUDGET_KEYS = (
    'min_duration',
    'coverage_stagnation',
    'max_duration',
    'max_total_duration',
)
_RETRY_KEYS = (
    'parse',
    'agent',
    'schema',
    'build',
    'execution',
    'judge_rounds',
)
_CONFIG_KEYS = frozenset({'version', 'budgets', 'retries'})
LEDGER_VERSION = 1
_SNAPSHOT_KEYS = frozenset({'version', 'budgets', 'charges'})
_MISSING = object()

ALLOW = 'ALLOW'
NEED_AUTHORIZATION = 'NEED_AUTHORIZATION'
BLOCKED = 'BLOCKED'
NO_TEST_AVAILABLE = 'NO_TEST_AVAILABLE'
DECISIONS = frozenset({ALLOW, NEED_AUTHORIZATION, BLOCKED, NO_TEST_AVAILABLE})

MODE_AUTO = 'AUTO'
MODE_INTERACTIVE = 'INTERACTIVE'
MODES = frozenset({MODE_AUTO, MODE_INTERACTIVE})

ENVIRONMENT_SPECIFIED_ISOLATED = 'specified_isolated'
ENVIRONMENT_EXISTING_ISOLATED = 'existing_isolated'
ENVIRONMENT_HOST = 'host'
ENVIRONMENT_UNKNOWN = 'unknown'
ENVIRONMENTS = frozenset({
    ENVIRONMENT_SPECIFIED_ISOLATED,
    ENVIRONMENT_EXISTING_ISOLATED,
    ENVIRONMENT_HOST,
    ENVIRONMENT_UNKNOWN,
})
_ISOLATED_ENVIRONMENTS = frozenset({
    ENVIRONMENT_SPECIFIED_ISOLATED,
    ENVIRONMENT_EXISTING_ISOLATED,
})

HOST_AUTHORIZED = 'HOST_AUTHORIZED'
HOST_AUTHORIZATION_REQUIRED = 'HOST_AUTHORIZATION_REQUIRED'
USER_CONFIRMATION_REQUIRED = 'USER_CONFIRMATION_REQUIRED'
USER_SPECIFIED_ISOLATED = 'USER_SPECIFIED_ISOLATED'
EXISTING_ISOLATION_VERIFIED = 'EXISTING_ISOLATION_VERIFIED'
ISOLATION_UNVERIFIED = 'ISOLATION_UNVERIFIED'
UNKNOWN_ENVIRONMENT = 'UNKNOWN_ENVIRONMENT'
NO_TEST_ENTRY = 'NO_TEST_ENTRY'
SERVICE_UNAVAILABLE = 'SERVICE_UNAVAILABLE'
INVALID_REQUEST = 'INVALID_REQUEST'
INVALID_MODE = 'INVALID_MODE'

_GATE_REQUEST_KEYS = frozenset({
    'mode',
    'environment',
    'authorized',
    'isolation_verified',
    'test_available',
    'service_required',
    'service_available',
})
_GATE_REQUIRED_BOOL_KEYS = (
    'authorized',
    'isolation_verified',
    'test_available',
    'service_required',
)

RETRY_KINDS = ('parse', 'agent', 'schema', 'build', 'execution', 'judge')
_RETRY_CONFIG_KEY = {
    'parse': 'parse',
    'agent': 'agent',
    'schema': 'schema',
    'build': 'build',
    'execution': 'execution',
    'judge': 'judge_rounds',
}


def _nonnegative_number(value, label):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f'{label} must be a number')
    if value < 0:
        raise ValueError(f'{label} must be non-negative')
    if value > _MAX_SAFE_NUMBER:
        raise ValueError(f'{label} must be within the safe numeric range')
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f'{label} must be finite')
    return value


def _nonnegative_int(value, label):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f'{label} must be an integer')
    if value < 0:
        raise ValueError(f'{label} must be non-negative')
    if value > _MAX_SAFE_NUMBER:
        raise ValueError(f'{label} must be within the safe numeric range')
    return value


def _validate_budgets(value):
    if not isinstance(value, Mapping):
        raise ValueError('budgets must be a mapping')
    if set(value) != set(_BUDGET_KEYS):
        raise ValueError('budgets must contain exactly: ' + ', '.join(_BUDGET_KEYS))
    budgets = {
        key: _nonnegative_number(value[key], f'budgets.{key}')
        for key in _BUDGET_KEYS
    }
    if budgets['min_duration'] > budgets['max_duration']:
        raise ValueError('budgets.min_duration must not exceed budgets.max_duration')
    if budgets['max_duration'] > budgets['max_total_duration']:
        raise ValueError(
            'budgets.max_duration must not exceed budgets.max_total_duration')
    if budgets['coverage_stagnation'] > budgets['max_duration']:
        raise ValueError(
            'budgets.coverage_stagnation must not exceed budgets.max_duration')
    return budgets


def _validate_retries(value):
    if not isinstance(value, Mapping):
        raise ValueError('retries must be a mapping')
    if set(value) != set(_RETRY_KEYS):
        raise ValueError('retries must contain exactly: ' + ', '.join(_RETRY_KEYS))
    return {
        key: _nonnegative_int(value[key], f'retries.{key}')
        for key in _RETRY_KEYS
    }


def validate_config(value):
    """Validate and return an independent plain-dict copy of a config.

    The required fields remain ``version``, ``budgets`` and ``retries``.  The
    v0.2 CLI additionally persists an optional preference ``mode`` (``AUTO``
    or ``INTERACTIVE``) in its per-run config snapshot; when present it is
    normalized and returned, so ``load_config(run_dir/config.yaml)`` works for
    both v0.1 policy files and v0.2 snapshots.  ``mode`` is a preference only
    and cannot authorize execution (``execution_gate`` still decides).
    """
    if not isinstance(value, Mapping):
        raise ValueError('config must be a mapping')
    keys = set(value)
    if not _CONFIG_KEYS <= keys or keys - (_CONFIG_KEYS | {'mode'}):
        raise ValueError(
            'config must contain version, budgets, retries and optional mode')
    version = value['version']
    if isinstance(version, bool) or not isinstance(version, int) \
            or version != CONFIG_VERSION:
        raise ValueError('unsupported config version')
    validated = {
        'version': CONFIG_VERSION,
        'budgets': _validate_budgets(value['budgets']),
        'retries': _validate_retries(value['retries']),
    }
    if 'mode' in keys:
        mode = value['mode']
        if not isinstance(mode, str):
            raise ValueError('mode must be a string')
        normalized = mode.strip().upper()
        if normalized not in MODES:
            raise ValueError('unsupported mode')
        validated['mode'] = normalized
    return validated


def _reject_duplicate_yaml_keys(root):
    """Inspect composed nodes before construction for duplicate/merge keys."""
    seen = set()
    stack = [root]
    while stack:
        node = stack.pop()
        marker = id(node)
        if marker in seen:
            continue
        seen.add(marker)
        if isinstance(node, yaml.MappingNode):
            keys = set()
            for key_node, value_node in node.value:
                if key_node.tag == 'tag:yaml.org,2002:merge':
                    raise ValueError('YAML merge keys are not supported')
                if not isinstance(key_node, yaml.ScalarNode):
                    raise ValueError('YAML mapping keys must be scalars')
                token = (key_node.tag, key_node.value)
                if token in keys:
                    raise ValueError(
                        f'duplicate YAML mapping key: {key_node.value!r}')
                keys.add(token)
                stack.append(value_node)
        elif isinstance(node, yaml.SequenceNode):
            stack.extend(node.value)


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """SafeLoader that refuses duplicate and merge keys before construction."""

    def construct_document(self, node):
        if node is not None:
            _reject_duplicate_yaml_keys(node)
        return super().construct_document(node)

    def construct_mapping(self, node, deep=False):
        # The composed-node check above catches literal duplicates first.
        # This second check refuses keys that become equal after safe scalar
        # resolution (for example ``1`` and ``true``, or ``1800`` and
        # ``1800.0``), which PyYAML would otherwise silently overwrite.
        if not isinstance(node, yaml.MappingNode):
            raise ConstructorError(
                None, None,
                'expected a mapping node, but found %s' % node.id,
                node.start_mark)
        mapping = {}
        for key_node, value_node in node.value:
            if key_node.tag == 'tag:yaml.org,2002:merge':
                raise ConstructorError(
                    'while constructing a mapping', node.start_mark,
                    'YAML merge keys are not supported', key_node.start_mark)
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, Hashable):
                raise ConstructorError(
                    'while constructing a mapping', node.start_mark,
                    'found an unhashable key', key_node.start_mark)
            if key in mapping:
                raise ConstructorError(
                    'while constructing a mapping', node.start_mark,
                    f'found duplicate key {key!r}', key_node.start_mark)
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def load_yaml_document(path, *, max_bytes=_MAX_CONFIG_BYTES):
    """Read one UTF-8 YAML document through the safe, duplicate-key loader.

    This is the shared YAML boundary for every configuration file (the v0.1
    policy defaults and the v0.2 CLI preferences).  It only constructs plain
    safe-loader data: arbitrary object tags, mapping merge keys (``<<``) and
    duplicate mapping keys at any nesting level raise ``ValueError``.
    Documents larger than ``max_bytes`` and excessively deep YAML also fail
    with ``ValueError`` instead of leaking parser recursion errors.  A
    missing file raises ``FileNotFoundError``; callers decide whether that
    means "no config layer" or an error.
    """
    target = Path(path)
    text = target.read_text(encoding='utf-8')
    if len(text.encode('utf-8')) > max_bytes:
        raise ValueError(f'YAML config exceeds {max_bytes} bytes')
    try:
        return yaml.load(text, Loader=_UniqueKeySafeLoader)
    except ValueError:
        raise
    except (yaml.YAMLError, RecursionError, OverflowError) as exc:
        raise ValueError(f'invalid YAML config: {exc}') from None


def load_config(path=None):
    """Load a YAML policy with a safe loader and validate every field.

    ``path=None`` loads the bundled defaults.  Unknown or missing keys,
    invalid numbers, and contradictory bounds raise ``ValueError``.  The
    returned plain dict is a fresh copy and cannot affect a later load.
    Duplicate mapping keys at every nesting level, YAML merge keys (``<<``)
    and arbitrary YAML object tags raise ``ValueError``.  Duplicate keys are
    checked on the composed nodes before construction, and keys that become
    equal after scalar resolution are refused during mapping construction.
    Documents larger than 1 MiB and excessively deep YAML also fail with
    ``ValueError`` instead of leaking parser recursion errors.
    """
    target = DEFAULT_CONFIG_PATH if path is None else Path(path)
    value = load_yaml_document(target)
    return validate_config(value)


def stop(elapsed, total, idle=None, *, budgets=None):
    """Return the stop reason for one task, or ``None`` when it may continue.

    ``elapsed`` is the active duration of the current task, ``total`` is the
    cumulative test time already consumed across all tasks, retries and
    restores of the run, and ``idle`` is the time since the last new coverage
    observation (``None`` when no reliable coverage data exists).

    Precedence is TOTAL_LIMIT, TASK_LIMIT, STAGNATION.  All thresholds come
    from ``budgets`` (defaults: bundled config).  Numbers must be finite,
    non-negative and not booleans.  ``idle=None`` never triggers STAGNATION.
    """
    elapsed = _nonnegative_number(elapsed, 'elapsed')
    total = _nonnegative_number(total, 'total')
    if idle is not None:
        idle = _nonnegative_number(idle, 'idle')
    if budgets is None:
        budgets = load_config()['budgets']
    else:
        budgets = _validate_budgets(budgets)
    if total >= budgets['max_total_duration']:
        return TOTAL_LIMIT
    if elapsed >= budgets['max_duration']:
        return TASK_LIMIT
    if (elapsed >= budgets['min_duration'] and idle is not None
            and idle >= budgets['coverage_stagnation']):
        return STAGNATION
    return None


def _gate_result(decision, reason):
    return {'decision': decision, 'reason': reason}


def execution_gate(request):
    """Decide whether review execution is authorized and possible.

    ``request`` must be a mapping containing only these keys:

    * ``mode`` -- ``MODE_AUTO`` or ``MODE_INTERACTIVE`` (required).
    * ``environment`` -- one of the four ``ENVIRONMENT_*`` constants
      (required; anything else is ``UNKNOWN_ENVIRONMENT``).
    * ``authorized`` -- exact bool: explicit user authorization/confirmation
      for this execution.  For ``host`` this must be explicit host
      authorization and is never implied by auto mode; for other environments
      it is the interactive confirmation.  Missing means false.
    * ``isolation_verified`` -- exact bool: reliable capability evidence that
      the isolated environment and its CPU/memory/time limits can be
      enforced.  Missing means false (unknown capability is blocked).
    * ``test_available`` -- exact bool: an approved, compliant test entry is
      available.  Missing means false (``NO_TEST_AVAILABLE``).
    * ``service_required`` -- exact bool, default false: the test needs an
      external service.
    * ``service_available`` -- optional exact bool or ``None``.

    Unknown keys (for example a ``command`` or report text) fail closed with
    ``INVALID_REQUEST`` and are never interpreted, joined into a command, or
    executed.  The function returns ``{'decision': ..., 'reason': ...}`` and
    does not touch the request mapping.  ``mode`` and ``environment`` are
    normalized for surrounding whitespace and case.

    Precedence after request/type validation and environment recognition is:
    no test entry, missing required service (``NO_TEST_AVAILABLE``), host
    authorization, isolated capability verification, interactive confirmation.
    ``ALLOW`` is only returned for one of the three explicit ALLOW reasons.
    """
    if not isinstance(request, Mapping):
        return _gate_result(BLOCKED, INVALID_REQUEST)
    if set(request) - _GATE_REQUEST_KEYS:
        return _gate_result(BLOCKED, INVALID_REQUEST)

    mode = request.get('mode')
    if not isinstance(mode, str):
        return _gate_result(BLOCKED, INVALID_MODE)
    mode = mode.strip().upper()
    if mode not in MODES:
        return _gate_result(BLOCKED, INVALID_MODE)

    values = {}
    for key in _GATE_REQUIRED_BOOL_KEYS:
        value = request.get(key, False)
        if type(value) is not bool:
            return _gate_result(BLOCKED, INVALID_REQUEST)
        values[key] = value
    service_available = request.get('service_available', None)
    if service_available is not None and type(service_available) is not bool:
        return _gate_result(BLOCKED, INVALID_REQUEST)

    environment = request.get('environment')
    if isinstance(environment, str):
        environment = environment.strip().lower()
    if environment not in _ISOLATED_ENVIRONMENTS \
            and environment != ENVIRONMENT_HOST:
        return _gate_result(BLOCKED, UNKNOWN_ENVIRONMENT)

    if not values['test_available']:
        return _gate_result(NO_TEST_AVAILABLE, NO_TEST_ENTRY)
    if values['service_required'] and service_available is not True:
        return _gate_result(NO_TEST_AVAILABLE, SERVICE_UNAVAILABLE)

    if environment == ENVIRONMENT_HOST:
        if values['authorized']:
            return _gate_result(ALLOW, HOST_AUTHORIZED)
        return _gate_result(NEED_AUTHORIZATION, HOST_AUTHORIZATION_REQUIRED)

    if not values['isolation_verified']:
        return _gate_result(BLOCKED, ISOLATION_UNVERIFIED)
    if mode == MODE_INTERACTIVE and not values['authorized']:
        return _gate_result(NEED_AUTHORIZATION, USER_CONFIRMATION_REQUIRED)
    if environment == ENVIRONMENT_SPECIFIED_ISOLATED:
        return _gate_result(ALLOW, USER_SPECIFIED_ISOLATED)
    return _gate_result(ALLOW, EXISTING_ISOLATION_VERIFIED)


def retry_limit(kind, *, config=None):
    """Return the configured retry/round limit for a retry kind.

    Kinds are ``parse``, ``agent``, ``schema``, ``build``, ``execution`` and
    ``judge`` (mapped to ``retries.judge_rounds``).  ``config=None`` loads
    the bundled defaults; a supplied config mapping is fully validated.
    """
    if not isinstance(kind, str) or kind not in RETRY_KINDS:
        raise ValueError('unknown retry kind')
    if config is None:
        config = load_config()
    else:
        config = validate_config(config)
    return config['retries'][_RETRY_CONFIG_KEY[kind]]


def _normalize_error(value, label):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f'{label} must be a string or None')
    try:
        value.encode('utf-8')
    except UnicodeEncodeError:
        raise ValueError(f'{label} must be valid UTF-8 text') from None
    value = value.strip()
    return value or None


def can_retry(kind, attempts, last_error=None, previous_error=None, *,
              new_evidence=False, config=None):
    """Return whether another try is permitted for ``kind``.

    ``attempts`` is the number of retries already used for ``parse``,
    ``agent``, ``schema``, ``build`` and ``execution``; for ``judge`` it is
    the number of judge rounds already held.  A retry is allowed only while
    ``attempts`` is below the configured limit.

    A retry is refused when ``last_error`` and ``previous_error`` are the
    same non-blank text and ``new_evidence`` is false.  ``new_evidence`` must
    be an exact bool and can only lift the repeated-error refusal; it never
    lifts the numeric limit.  Errors are compared after stripping
    surrounding whitespace; ``None``/blank means no usable error text.
    Invalid kinds, arguments, errors, flags or config raise ``ValueError``.
    """
    limit = retry_limit(kind, config=config)
    attempts = _nonnegative_int(attempts, 'attempts')
    if type(new_evidence) is not bool:
        raise ValueError('new_evidence must be a boolean')
    last = _normalize_error(last_error, 'last_error')
    previous = _normalize_error(previous_error, 'previous_error')
    if attempts >= limit:
        return False
    if (last is not None and previous is not None and last == previous
            and not new_evidence):
        return False
    return True


def _check_record_id(record_id):
    if not isinstance(record_id, str):
        raise ValueError('record id must be a string')
    try:
        record_id.encode('utf-8')
    except UnicodeEncodeError:
        raise ValueError('record id must be valid UTF-8 text') from None
    if not record_id or record_id != record_id.strip():
        raise ValueError('record id must be non-blank without padding')
    if any(ord(char) < 32 or ord(char) == 127 for char in record_id):
        raise ValueError('record id must not contain control characters')
    return record_id


def _checked_total(charges):
    """Return a finite float total, or ``ValueError`` without overflow."""
    try:
        total = math.fsum(charges)
    except (OverflowError, ValueError):
        raise ValueError('cumulative budget total is not finite') from None
    if not math.isfinite(total):
        raise ValueError('cumulative budget total is not finite')
    return total


def _parse_snapshot(snapshot):
    """Validate a ledger snapshot and return ``(budgets, charges)`` copies."""
    if not isinstance(snapshot, Mapping):
        raise ValueError('ledger snapshot must be a mapping')
    if set(snapshot) != _SNAPSHOT_KEYS:
        raise ValueError('ledger snapshot must contain exactly version, '
                         'budgets and charges')
    version = snapshot['version']
    if isinstance(version, bool) or not isinstance(version, int) \
            or version != LEDGER_VERSION:
        raise ValueError('unsupported ledger snapshot version')
    budgets = _validate_budgets(snapshot['budgets'])
    raw_charges = snapshot['charges']
    if not isinstance(raw_charges, Mapping):
        raise ValueError('ledger charges must be a mapping')
    charges = {}
    for record_id, duration in raw_charges.items():
        record_id = _check_record_id(record_id)
        charges[record_id] = _nonnegative_number(duration, 'charge duration')
    _checked_total(charges.values())
    return budgets, charges


class BudgetLedger:
    """Cumulative test budget for one run, charged per durable test record.

    ``charge(record_id, duration)`` adds the consumed duration of one record
    to the run total and returns the new total.  A record ID is counted only
    once: repeating the exact same charge is a no-op, while a different
    duration for an already charged ID raises ``ValueError``.  There is no
    operation that reduces or resets the total; retries and recovery charge
    new record IDs on top of the existing total.  An interrupted/partial
    execution is charged once its actual consumed duration is known, under
    its own record ID.

    ``evaluate(elapsed, idle=None)`` calls :func:`stop` with the cumulative
    total and this ledger's budgets.  Elapsed and idle values are supplied by
    the caller (for example from a fake clock); no wall clock or sleep is
    used here.  ``remaining`` is the total budget still available.

    ``snapshot()`` returns a JSON-safe ``{'version', 'budgets', 'charges'}``
    mapping.  ``restore(snapshot)`` validates it and merges it monotonically:
    a fresh ledger with no charge history may adopt its budgets and charges,
    while a ledger with any charge history accepts only the same budgets,
    every previously charged record with an unchanged duration, and new
    record IDs added on top.  Stale, rewritten, missing-record or re-budgeted
    snapshots raise ``ValueError`` and leave the ledger unchanged; replaying
    the same snapshot is idempotent.  ``from_snapshot`` and ``load(path)``
    build a new ledger from a snapshot (``load`` reads the latest
    authoritative checkpoint through the workspace module's strict JSON
    loader); they never downgrade an existing ledger.  ``save(path)`` uses
    that module's atomic writer.  Restoring never resets prior charges.
    """

    def __init__(self, budgets=None, *, config=None):
        if budgets is not None and config is not None:
            raise ValueError('pass budgets or config, not both')
        if config is not None:
            budgets = validate_config(config)['budgets']
        elif budgets is None:
            budgets = load_config()['budgets']
        else:
            budgets = _validate_budgets(budgets)
        self._budgets = budgets
        self._charges = {}
        self._has_history = False

    @property
    def budgets(self):
        """Return a copy of the validated budget mapping."""
        return dict(self._budgets)

    @property
    def charges(self):
        """Return a copy of the charged ``record_id -> duration`` mapping."""
        return dict(self._charges)

    @property
    def total(self):
        """Return the cumulative charged duration across the whole run."""
        return _checked_total(self._charges.values())

    @property
    def remaining(self):
        """Return seconds left in the cumulative total budget (never < 0)."""
        return max(0, self._budgets['max_total_duration'] - self.total)

    def charge(self, record_id, duration):
        """Charge one durable record once and return the new cumulative total."""
        record_id = _check_record_id(record_id)
        duration = _nonnegative_number(duration, 'duration')
        existing = self._charges.get(record_id, _MISSING)
        if existing is not _MISSING:
            if existing != duration:
                raise ValueError(
                    'record id was already charged with a different duration')
            return self.total
        new_total = _checked_total((*self._charges.values(), duration))
        self._charges[record_id] = duration
        self._has_history = True
        return new_total

    def evaluate(self, elapsed, idle=None):
        """Return :func:`stop` for this ledger's cumulative total."""
        return stop(elapsed, self.total, idle, budgets=self._budgets)

    def snapshot(self):
        """Return a JSON-compatible copy of budgets and all charged records."""
        return {
            'version': LEDGER_VERSION,
            'budgets': dict(self._budgets),
            'charges': dict(self._charges),
        }

    def restore(self, snapshot):
        """Validate ``snapshot`` and monotonically merge it into this ledger.

        A fresh ledger with no charge history adopts the snapshot.  After any
        charge history, budgets must be exactly equal, every previously
        charged record must still be present with its original duration, and
        the snapshot may only add new record IDs.  Rejected snapshots and
        non-finite prospective totals leave every field unchanged.
        """
        budgets, charges = _parse_snapshot(snapshot)
        if self._has_history:
            if budgets != self._budgets:
                raise ValueError(
                    'cannot change budgets after charge history')
            for record_id, duration in self._charges.items():
                candidate = charges.get(record_id, _MISSING)
                if candidate is _MISSING:
                    raise ValueError(
                        'snapshot is missing previously charged record '
                        f'{record_id!r}')
                if candidate != duration:
                    raise ValueError(
                        'snapshot changed the duration of previously charged '
                        f'record {record_id!r}')
        _checked_total(charges.values())
        self._budgets = budgets
        self._charges = charges
        self._has_history = True
        return self

    @classmethod
    def from_snapshot(cls, snapshot):
        """Return a new ledger validated and populated from ``snapshot``."""
        budgets, charges = _parse_snapshot(snapshot)
        ledger = cls(budgets=budgets)
        ledger._charges = charges
        ledger._has_history = bool(charges)
        return ledger

    def save(self, path):
        """Atomically write this ledger's JSON snapshot to ``path``."""
        import state as _state_store
        _state_store.save(path, self.snapshot())

    @classmethod
    def load(cls, path):
        """Load a strict JSON snapshot from ``path`` into a new ledger."""
        import state as _state_store
        return cls.from_snapshot(_state_store.load(path))

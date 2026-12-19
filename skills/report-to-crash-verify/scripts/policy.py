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
    non-negative numbers (booleans and other types raise ``ValueError``).
    ``idle=None`` can never trigger stagnation.  ``budgets`` defaults to the
    bundled config; when given it must be a complete valid budget mapping.

``load_config(path=None)`` and ``validate_config(value)``
    Load YAML with ``yaml.safe_load`` only and validate the complete document
    (no partial overrides).  The document has exactly three required keys:
    ``version`` (exactly 1), ``budgets`` and ``retries``; each section has
    exactly the keys listed in the bundled ``config/defaults.yaml``.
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
    validates and atomically replaces the ledger's budgets and charges and
    returns ``self``; ``from_snapshot(snapshot)`` returns a new ledger.
    ``save(path)`` atomically writes JSON via ``state.save``; ``load(path)``
    uses ``state.load`` and returns a new ledger.  Restoring never resets
    prior charges, and a malformed snapshot leaves the ledger unchanged.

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
    never constructs commands and its request has no field for one.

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
from collections.abc import Mapping
from pathlib import Path

import yaml


DEFAULT_CONFIG_PATH = (
    Path(__file__).resolve().parent.parent / 'config' / 'defaults.yaml')
CONFIG_VERSION = 1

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
    if not math.isfinite(value):
        raise ValueError(f'{label} must be finite')
    if value < 0:
        raise ValueError(f'{label} must be non-negative')
    return value


def _nonnegative_int(value, label):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f'{label} must be an integer')
    if value < 0:
        raise ValueError(f'{label} must be non-negative')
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
    """Validate and return an independent plain-dict copy of a config."""
    if not isinstance(value, Mapping):
        raise ValueError('config must be a mapping')
    if set(value) != _CONFIG_KEYS:
        raise ValueError('config must contain exactly version, budgets, retries')
    version = value['version']
    if isinstance(version, bool) or not isinstance(version, int) \
            or version != CONFIG_VERSION:
        raise ValueError('unsupported config version')
    return {
        'version': CONFIG_VERSION,
        'budgets': _validate_budgets(value['budgets']),
        'retries': _validate_retries(value['retries']),
    }


def load_config(path=None):
    """Load a YAML policy with ``yaml.safe_load`` and validate every field.

    ``path=None`` loads the bundled defaults.  Unknown or missing keys,
    invalid numbers, and contradictory bounds raise ``ValueError``.  The
    returned plain dict is a fresh copy and cannot affect a later load.
    """
    target = DEFAULT_CONFIG_PATH if path is None else Path(path)
    text = target.read_text(encoding='utf-8')
    try:
        value = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f'invalid YAML config: {exc}') from None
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
    mapping.  ``restore(snapshot)`` validates it and replaces every field of
    this ledger atomically; ``from_snapshot`` returns a fresh ledger.
    ``save(path)`` / ``load(path)`` use the workspace module's atomic JSON
    writer and strict loader.  Restoring never resets prior charges.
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
        return math.fsum(self._charges.values())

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
        self._charges[record_id] = duration
        return self.total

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
        """Validate ``snapshot`` and replace this ledger's state with it."""
        budgets, charges = _parse_snapshot(snapshot)
        self._budgets = budgets
        self._charges = charges
        return self

    @classmethod
    def from_snapshot(cls, snapshot):
        """Return a new ledger validated and populated from ``snapshot``."""
        budgets, charges = _parse_snapshot(snapshot)
        ledger = cls(budgets=budgets)
        ledger._charges = charges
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

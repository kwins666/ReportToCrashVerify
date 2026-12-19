"""Classify dynamic execution observations conservatively.

``classify(status, covered, related)`` returns the dynamic verdict for one
execution observation.  ``assess`` returns the same verdict together with the
``evidence_conflict`` flag, and ``record_observation`` builds a separate
observation record that keeps collection outcome, raw exit code and target
observation independent.  ``coverage_flag`` normalizes raw coverage labels to
the tri-state coverage flag.  Nothing here guesses missing evidence or
executes a process.

Execution status
----------------
``status`` must be one of ``EXECUTION_STATUSES``:

* ``COMPLETED`` -- the run finished; the two evidence flags are interpreted.
* ``BUILD_FAILED``, ``EXECUTION_FAILED``, ``NO_TEST_AVAILABLE`` -- terminal
  execution gaps.  They are returned unchanged when the flags are valid, so
  they never become a positive or negative finding observation.
* ``INTERRUPTED``, ``BLOCKED``, ``FAILED``, ``SKIPPED``, ``PENDING``,
  ``RUNNING``, ``INCONCLUSIVE`` -- any other recognised non-completed state
  yields ``INCONCLUSIVE``.

Unknown strings and non-string statuses raise ``ValueError``.

Evidence flags
--------------
``covered`` is a tri-state judgement about coverage of the *target*, never
merely about the containing file or function:

* ``True`` -- reliable evidence that the target was covered;
* ``False`` -- reliable evidence that the target was not covered;
* ``None`` -- coverage is missing, partial or otherwise unverified.

A function hit does not by itself establish target-line coverage.  If only a
function is known to be covered while the target line is uncovered or
unknown, pass ``False`` or ``None`` according to the reliable line evidence;
never pass ``True``.  Partial coverage of the target (for example only some
target lines were executed) is not reliable target coverage and must be
passed as ``None`` unless reliable evidence shows the target was not covered.
Unknown coverage yields ``COVERAGE_UNKNOWN`` and can never become
``NOT_REPRODUCED``.

``related`` is the independently reviewed evidence judgement that an observed
anomaly is this finding's target: literal ``True``, literal ``False``, or
``None`` when no such judgement is available.  Truthy or falsy stand-ins
(strings, integers, containers, ...) are not accepted.  Only ``None`` or an
exact ``bool`` is allowed for either flag.  Both flags are validated for
*every* recognised status before any verdict is returned, including the three
propagated failure statuses; invalid flags always raise ``ValueError``.

Verdict order
-------------
``BUILD_FAILED``, ``EXECUTION_FAILED`` and ``NO_TEST_AVAILABLE`` propagate.
Every other non-``COMPLETED`` status yields ``INCONCLUSIVE``.  For
``COMPLETED``: missing ``related`` evidence is ``INCONCLUSIVE``; ``related``
``False`` consumes ``covered`` as ``NOT_REPRODUCED`` (``True``),
``NOT_COVERED`` (``False``) or ``COVERAGE_UNKNOWN`` (``None``).  ``related``
``True`` with reliable uncovered evidence (``covered`` ``False``) is
contradictory: the observed anomaly cannot be the target's manifestation when
the target was reliably not executed, so the verdict is ``INCONCLUSIVE`` and
``evidence_conflict`` is ``True``.  ``related`` ``True`` with ``covered``
``True`` or ``None`` remains ``REPRODUCED``.  Only a completed run with a
related anomaly is ``REPRODUCED``; unrelated anomalies are never evidence of
reproduction.

``assess(status, covered, related)`` returns
``{'verdict': <dynamic verdict>, 'evidence_conflict': <bool>}`` and
``classify`` returns only the verdict from it.  ``evidence_conflict`` is the
raw flag contradiction ``related is True and covered is False``: it is
computed for every recognised status, even where an execution or collection
status already gates the verdict.  Callers that route conflicts to review
must look at this flag as well as the verdict.

Record builder and coverage labels
----------------------------------
``record_observation(collection_status, process_exit_code, target_status,
covered, related)`` returns a dict with keys ``collection_status``,
``process_exit_code``, ``target_status``, ``covered``, ``related``,
``dynamic_verdict`` and ``evidence_conflict``.  ``collection_status`` is one
of ``COLLECTION_STATUSES`` (``COMPLETED``, ``FAILED``, ``INTERRUPTED``).
``process_exit_code`` is ``None`` or an exact ``int`` (``bool`` is rejected)
and is stored unchanged: a nonzero target exit code never implies that
collection or execution failed.  ``target_status`` is stripped, upper-cased
and validated against ``EXECUTION_STATUSES`` before storage.  With collection
``FAILED`` the verdict is ``EXECUTION_FAILED``; with collection
``INTERRUPTED`` it is ``INCONCLUSIVE``; with collection ``COMPLETED`` it is
``classify(target_status, covered, related)``.  The record still preserves
all supplied fields independently of that choice.

``coverage_flag(level)`` maps exact lowercase level labels to the tri-state
flag used by ``classify``: ``full``, ``fully_covered`` and
``target_covered`` mean ``True``; ``uncovered`` and ``none`` mean ``False``;
``function_only``, ``partial`` and ``unknown`` mean ``None``.  Anything else,
including non-strings and Python ``None`` (use the ``'unknown'`` label), raises
``ValueError``.
"""

REPRODUCED = 'REPRODUCED'
NOT_REPRODUCED = 'NOT_REPRODUCED'
NOT_COVERED = 'NOT_COVERED'
COVERAGE_UNKNOWN = 'COVERAGE_UNKNOWN'
BUILD_FAILED = 'BUILD_FAILED'
EXECUTION_FAILED = 'EXECUTION_FAILED'
NO_TEST_AVAILABLE = 'NO_TEST_AVAILABLE'
INCONCLUSIVE = 'INCONCLUSIVE'

DYNAMIC_VERDICTS = frozenset({
    REPRODUCED,
    NOT_REPRODUCED,
    NOT_COVERED,
    COVERAGE_UNKNOWN,
    BUILD_FAILED,
    EXECUTION_FAILED,
    NO_TEST_AVAILABLE,
    INCONCLUSIVE,
})

COMPLETED = 'COMPLETED'
FAILURE_STATUSES = frozenset({
    BUILD_FAILED,
    EXECUTION_FAILED,
    NO_TEST_AVAILABLE,
})
EXECUTION_STATUSES = FAILURE_STATUSES | frozenset({
    COMPLETED,
    'INTERRUPTED',
    'BLOCKED',
    'FAILED',
    'SKIPPED',
    'PENDING',
    'RUNNING',
    INCONCLUSIVE,
})

COLLECTION_STATUSES = frozenset({
    COMPLETED,
    'FAILED',
    'INTERRUPTED',
})

_COVERAGE_LEVELS = {
    'full': True,
    'fully_covered': True,
    'target_covered': True,
    'uncovered': False,
    'none': False,
    'function_only': None,
    'partial': None,
    'unknown': None,
}


def _check_status(status):
    if not isinstance(status, str) or status not in EXECUTION_STATUSES:
        raise ValueError('invalid execution status')


def _check_flag(value, name):
    if value is not None and type(value) is not bool:
        raise ValueError(f'invalid {name} flag')


def _normalize_target_status(status):
    if not isinstance(status, str):
        raise ValueError('invalid target status')
    normalized = status.strip().upper()
    if normalized not in EXECUTION_STATUSES:
        raise ValueError('invalid target status')
    return normalized


def coverage_flag(level):
    """Normalize a raw coverage level label to ``True``/``False``/``None``.

    Exact lowercase labels are accepted; see the module docstring for the
    mapping.  Invalid types and values raise ``ValueError``.
    """
    if not isinstance(level, str) or level not in _COVERAGE_LEVELS:
        raise ValueError('invalid coverage level')
    return _COVERAGE_LEVELS[level]


def assess(status, covered, related):
    """Return ``{'verdict': ..., 'evidence_conflict': ...}`` for an observation.

    ``status`` is an execution status from ``EXECUTION_STATUSES``.
    ``covered`` is the tri-state target-coverage flag (``True``/``False``/
    ``None``) and ``related`` is the reviewed anomaly-relation flag
    (``True``/``False``/``None``).  Both flags are validated for every
    recognised status before any early return.  ``evidence_conflict`` is
    ``True`` exactly when ``related is True and covered is False``.  See the
    module docstring for the verdict precedence and coverage semantics.
    """
    _check_status(status)
    _check_flag(covered, 'coverage')
    _check_flag(related, 'related evidence')
    evidence_conflict = related is True and covered is False
    if status in FAILURE_STATUSES:
        verdict = status
    elif status != COMPLETED or related is None:
        verdict = INCONCLUSIVE
    elif related is True:
        verdict = INCONCLUSIVE if covered is False else REPRODUCED
    elif covered is None:
        verdict = COVERAGE_UNKNOWN
    else:
        verdict = NOT_REPRODUCED if covered else NOT_COVERED
    return {'verdict': verdict, 'evidence_conflict': evidence_conflict}


def classify(status, covered, related):
    """Return the conservative dynamic verdict for one execution observation.

    ``status`` is an execution status from ``EXECUTION_STATUSES``.
    ``covered`` is the tri-state target-coverage flag (``True``/``False``/
    ``None``) and ``related`` is the reviewed anomaly-relation flag
    (``True``/``False``/``None``).  See the module docstring for the exact
    precedence and for how function-, line- and partial-coverage evidence
    must be represented.  Invalid statuses and flags raise ``ValueError``.
    """
    return assess(status, covered, related)['verdict']


def record_observation(collection_status, process_exit_code, target_status,
                       covered, related):
    """Build an observation record without executing anything.

    Returns a fresh dict with ``collection_status``, the unchanged raw
    ``process_exit_code`` (``None`` or exact ``int``; ``bool`` is rejected),
    normalized ``target_status``, the ``covered`` and ``related`` flags, the
    ``dynamic_verdict`` and ``evidence_conflict``.  Collection ``FAILED``
    yields ``EXECUTION_FAILED``, collection ``INTERRUPTED`` yields
    ``INCONCLUSIVE``, and collection ``COMPLETED`` delegates to
    ``classify(target_status, covered, related)``.  Raw exit codes are never
    inferred from or written into the collection outcome.  Invalid types or
    values raise ``ValueError``.
    """
    if (not isinstance(collection_status, str)
            or collection_status not in COLLECTION_STATUSES):
        raise ValueError('invalid collection status')
    if process_exit_code is not None and type(process_exit_code) is not int:
        raise ValueError('invalid process exit code')
    target_status = _normalize_target_status(target_status)
    assessment = assess(target_status, covered, related)
    if collection_status == 'FAILED':
        verdict = EXECUTION_FAILED
    elif collection_status == 'INTERRUPTED':
        verdict = INCONCLUSIVE
    else:
        verdict = assessment['verdict']
    return {
        'collection_status': collection_status,
        'process_exit_code': process_exit_code,
        'target_status': target_status,
        'covered': covered,
        'related': related,
        'dynamic_verdict': verdict,
        'evidence_conflict': assessment['evidence_conflict'],
    }

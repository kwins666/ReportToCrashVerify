"""Classify dynamic execution observations conservatively.

``classify(status, covered, related)`` is the public entry point.  It maps a
recorded execution observation to exactly one of the design's dynamic
verdicts (``DYNAMIC_VERDICTS``) and never guesses missing evidence.

Execution status
----------------
``status`` must be one of ``EXECUTION_STATUSES``:

* ``COMPLETED`` -- the run finished; the two evidence flags are interpreted.
* ``BUILD_FAILED``, ``EXECUTION_FAILED``, ``NO_TEST_AVAILABLE`` -- terminal
  execution gaps.  They are returned unchanged before flags are inspected,
  so they never become a positive or negative finding observation.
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
(strings, integers, containers, ...) are not accepted.  Both flags must be
``bool`` or ``None``; any other value raises ``ValueError`` as soon as the
status is not one of the three propagated failure statuses (for those, the
status wins without inspecting flags).

Verdict order
-------------
``BUILD_FAILED``, ``EXECUTION_FAILED`` and ``NO_TEST_AVAILABLE`` propagate.
Every other non-``COMPLETED`` status yields ``INCONCLUSIVE``.  For
``COMPLETED``: missing ``related`` evidence is ``INCONCLUSIVE``; ``related``
``True`` yields ``REPRODUCED`` regardless of the coverage flag; ``related``
``False`` consumes ``covered`` as ``NOT_REPRODUCED`` (``True``),
``NOT_COVERED`` (``False``) or ``COVERAGE_UNKNOWN`` (``None``).  Only a
completed run with a related anomaly is ``REPRODUCED``; unrelated anomalies
are never evidence of reproduction.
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


def _check_flag(value, name):
    if value is not None and type(value) is not bool:
        raise ValueError(f'invalid {name} flag')


def classify(status, covered, related):
    """Return the conservative dynamic verdict for one execution observation.

    ``status`` is an execution status from ``EXECUTION_STATUSES``.
    ``covered`` is the tri-state target-coverage flag (``True``/``False``/
    ``None``) and ``related`` is the reviewed anomaly-relation flag
    (``True``/``False``/``None``).  See the module docstring for the exact
    precedence and for how function-, line- and partial-coverage evidence
    must be represented.  Invalid statuses and flags raise ``ValueError``.
    """
    if not isinstance(status, str) or status not in EXECUTION_STATUSES:
        raise ValueError('invalid execution status')
    if status in FAILURE_STATUSES:
        return status
    _check_flag(related, 'related evidence')
    _check_flag(covered, 'coverage')
    if status != COMPLETED:
        return INCONCLUSIVE
    if related is None:
        return INCONCLUSIVE
    if related is True:
        return REPRODUCED
    if covered is None:
        return COVERAGE_UNKNOWN
    return NOT_REPRODUCED if covered else NOT_COVERED

"""Conservative verdict combination and bounded independent review routing.

The tuple APIs ``decide`` and ``resolve`` return a ``(verdict, basis)`` tuple
of strings; the verdict is one of the five final categories or the internal
action ``REVIEW``, and the basis is ``STATIC_ONLY``, ``DYNAMIC_ONLY``,
``BOTH`` or ``NONE``.  ``decide_assessment`` and ``resolve_assessment`` are
the preferred adapters when an assessment mapping is already available.  No
confidence, probability or score is computed or inferred anywhere.

Upstream precondition: the static verdict must come from an independent
static reviewer, whose review is separate from dynamic testing.  This module
validates only verdicts and assessment shapes; it never re-checks evidence
references, evidence versions or whether counter-evidence was reviewed.
Callers that detect those design section 5 review triggers must pass the
corresponding reviewed code explicitly; triggers are never inferred from
evidence text, logs or a verdict string.  Confidence or probability must
never be inferred from those reasons, from anomaly counts or from any other
evidence.

``REVIEW_REASONS`` is the tuple of allowed reviewed trigger codes:
``INVALID_EVIDENCE_REFERENCE``, ``VERSION_MISMATCH``,
``MISSING_COUNTER_EVIDENCE_REVIEW`` and ``EVIDENCE_CONFLICT``.

``decide(static, dynamic, *, evidence_conflict=False, review_reasons=())``
    ``static`` must be one of the five static verdicts: ``CONFIRMED``,
    ``LIKELY_TRUE``, ``INCONCLUSIVE``, ``LIKELY_FALSE``, ``FALSE_POSITIVE``.
    ``dynamic`` must be one of the eight dynamic verdicts in
    ``observations.DYNAMIC_VERDICTS``: ``REPRODUCED``, ``NOT_REPRODUCED``,
    ``NOT_COVERED``, ``COVERAGE_UNKNOWN``, ``BUILD_FAILED``,
    ``EXECUTION_FAILED``, ``NO_TEST_AVAILABLE`` or ``INCONCLUSIVE``.
    Accepted values are exact, case-sensitive strings; anything else is
    ``ValueError``.  ``evidence_conflict`` is an optional keyword-only exact
    bool (``True``/``False``, not ``0``/``1``/``None``); any other type is
    ``ValueError``.  ``review_reasons`` is an optional keyword-only iterable
    of distinct codes from ``REVIEW_REASONS``.  A bare string is not an
    iterable of reasons, and an unknown, non-string or duplicate code is
    ``ValueError``; the accepted reasons keep their iterable order.

    A true ``evidence_conflict`` (for example the flag returned by
    ``observations.assess``) or any non-empty ``review_reasons`` always
    returns ``('REVIEW', 'NONE')`` for every valid static and dynamic
    verdict.  Otherwise the design section 5 matrix is:

    * dynamic ``REPRODUCED`` with static ``CONFIRMED`` yields
      ``('CONFIRMED', 'BOTH')``;
    * dynamic ``REPRODUCED`` with static ``LIKELY_TRUE`` or
      ``INCONCLUSIVE`` yields ``('CONFIRMED', 'DYNAMIC_ONLY')``;
    * dynamic ``REPRODUCED`` with static ``LIKELY_FALSE`` or
      ``FALSE_POSITIVE`` yields ``('REVIEW', 'NONE')``;
    * static ``CONFIRMED`` with any other dynamic verdict (negative,
      uncovered, coverage unknown, failure, no test or inconclusive) yields
      ``('CONFIRMED', 'STATIC_ONLY')`` when static evidence is independently
      sufficient upstream;
    * every other combination keeps the static verdict with basis ``NONE``.

    Only a final ``CONFIRMED`` may carry ``STATIC_ONLY``, ``DYNAMIC_ONLY`` or
    ``BOTH``; all other final verdicts carry ``NONE``.  ``('CONFIRMED',
    'NONE')`` is never returned.  ``REVIEW`` is an internal action, never a
    member of the five-category final verdicts, and must not be counted in
    that distribution.

``decide_assessment(static, assessment)``
    Preferred app-facing entry point instead of extracting
    ``assessment['verdict']`` by hand, which can silently drop
    ``evidence_conflict``.  ``assessment`` must be a ``collections.abc``
    ``Mapping`` with a valid dynamic ``verdict`` and an explicit exact-bool
    ``evidence_conflict``; a missing required field, a non-mapping or an
    invalid value raises ``ValueError``.  If the mapping contains
    ``review_reasons``, those reviewed codes are validated exactly as by
    ``decide`` and forwarded; an absent key means ``()``.  The adapter
    forwards the verdict, conflict flag and reasons to ``decide`` and returns
    its pair, so it works for every static verdict whether or not the
    assessment reports a conflict.

``resolve(static, dynamic, *, evidence_conflict=False,
independent_review_done=False, review_reasons=())``
    Calls ``decide`` and returns its pair unless that pair is ``REVIEW``.
    While no independent review has happened, a review action is returned as
    ``('REVIEW', 'NONE')`` so the caller can schedule exactly one review.
    Once ``independent_review_done`` is true, an unresolved review becomes
    ``('INCONCLUSIVE', 'NONE')``: the gap is reported as the final
    inconclusive verdict, no second review is scheduled, and the result is
    idempotent if called again.  It never promotes an unresolved review to
    ``CONFIRMED``.  A non-review decision is returned unchanged either way;
    if a review genuinely resolves the evidence upstream, the caller passes
    the revised verdicts through the normal matrix.  All keyword-only flags
    and ``review_reasons`` are validated as by ``decide``.  This tuple API has
    no slot for gaps; use ``resolve_assessment`` when recording them.

``resolve_assessment(static, assessment, *, independent_review_done=False,
missing_info=())``
    Structured equivalent of ``resolve`` for an assessment mapping.  It
    validates the assessment and ``review_reasons`` through
    ``decide_assessment`` and returns a fresh dict with exactly the keys
    ``verdict``, ``basis``, ``review_required``, ``review_reasons`` and
    ``missing_info``.  ``review_reasons`` and ``missing_info`` are fresh
    JSON-safe lists.  The first unresolved review returns
    ``verdict='REVIEW'``, ``basis='NONE'`` and ``review_required=True`` with
    the validated ``review_reasons``.  With ``independent_review_done=True``
    an unresolved review returns ``verdict='INCONCLUSIVE'``, ``basis='NONE'``
    and ``review_required=False`` while preserving ``review_reasons`` and
    ``missing_info``; repeating that call is idempotent.  Already-decided
    paths keep their verdict and basis, return ``review_required=False``,
    and still return the validated ``review_reasons`` and a copy of
    ``missing_info``.

    ``missing_info`` is ``None`` or a list/tuple of non-blank strings and is
    always returned as a fresh list, so callers' lists are never aliased and
    mutating an input or result cannot change another result.  Invalid
    containers or items raise ``ValueError``.  An unresolved review is
    expected to carry the gaps the independent review could not close; the
    structured result preserves them through the review and the final
    ``INCONCLUSIVE`` decision so they can be listed in the report.  Reason
    and gap recording never changes the matrix or produces a confidence
    value.
"""

from collections.abc import Mapping

from observations import DYNAMIC_VERDICTS, INCONCLUSIVE, REPRODUCED

STATIC_VERDICTS = frozenset({
    'CONFIRMED',
    'LIKELY_TRUE',
    'INCONCLUSIVE',
    'LIKELY_FALSE',
    'FALSE_POSITIVE',
})

REVIEW_REASONS = (
    'INVALID_EVIDENCE_REFERENCE',
    'VERSION_MISMATCH',
    'MISSING_COUNTER_EVIDENCE_REVIEW',
    'EVIDENCE_CONFLICT',
    'QUALITY_EVIDENCE_MISSING',
    'QUALITY_REVIEW_REQUIRED',
)

_REVIEW_REASON_SET = frozenset(REVIEW_REASONS)


def _check_choice(value, allowed, label):
    if not isinstance(value, str) or value not in allowed:
        raise ValueError(f'invalid {label}')


def _check_bool(value, label):
    if type(value) is not bool:
        raise ValueError(f'invalid {label} flag')


def _normalize_review_reasons(review_reasons):
    if isinstance(review_reasons, (str, bytes, bytearray)):
        raise ValueError('invalid review reasons')
    try:
        reasons = tuple(review_reasons)
    except TypeError:
        raise ValueError('invalid review reasons') from None
    seen = set()
    for reason in reasons:
        if (not isinstance(reason, str)
                or reason not in _REVIEW_REASON_SET
                or reason in seen):
            raise ValueError('invalid review reasons')
        seen.add(reason)
    return reasons


def _normalize_missing_info(missing_info):
    if missing_info is None:
        return []
    if not isinstance(missing_info, (list, tuple)):
        raise ValueError('invalid missing info')
    for item in missing_info:
        if not isinstance(item, str) or not item.strip():
            raise ValueError('invalid missing info')
    return list(missing_info)


def _read_assessment(assessment):
    if not isinstance(assessment, Mapping):
        raise ValueError('assessment must be a mapping')
    if 'verdict' not in assessment:
        raise ValueError('assessment is missing verdict')
    if 'evidence_conflict' not in assessment:
        raise ValueError('assessment is missing evidence_conflict flag')
    review_reasons = (assessment['review_reasons']
                      if 'review_reasons' in assessment else ())
    return (assessment['verdict'], assessment['evidence_conflict'],
            _normalize_review_reasons(review_reasons))


def decide(static, dynamic, *, evidence_conflict=False, review_reasons=()):
    """Return the conservative ``(verdict, basis)`` pair for two verdicts.

    ``static`` comes from the independent static reviewer and ``dynamic``
    from dynamic execution/observation classification.  A true
    ``evidence_conflict`` or any non-empty validated ``review_reasons``
    forces ``('REVIEW', 'NONE')``; otherwise the design section 5 matrix
    applies.  See the module docstring for the matrix, allowed values,
    review reason validation and the upstream precondition.
    """
    _check_choice(static, STATIC_VERDICTS, 'static verdict')
    _check_choice(dynamic, DYNAMIC_VERDICTS, 'dynamic verdict')
    _check_bool(evidence_conflict, 'evidence conflict')
    reasons = _normalize_review_reasons(review_reasons)
    if evidence_conflict or reasons:
        return 'REVIEW', 'NONE'
    if dynamic == REPRODUCED:
        if static in {'LIKELY_FALSE', 'FALSE_POSITIVE'}:
            return 'REVIEW', 'NONE'
        return 'CONFIRMED', 'BOTH' if static == 'CONFIRMED' else 'DYNAMIC_ONLY'
    if static == 'CONFIRMED':
        return static, 'STATIC_ONLY'
    return static, 'NONE'


def decide_assessment(static, assessment):
    """Decide from a validated assessment mapping without losing its flags.

    Preferred over ``decide(static, assessment['verdict'])``, which silently
    drops ``evidence_conflict`` and any ``review_reasons``.  The assessment
    must be a ``Mapping`` with a valid dynamic ``verdict`` and an explicit
    exact-bool ``evidence_conflict``; optional ``review_reasons`` are
    validated and forwarded.  Invalid or missing required fields raise
    ``ValueError``.  See the module docstring for the full contract.
    """
    dynamic, evidence_conflict, review_reasons = _read_assessment(assessment)
    return decide(static, dynamic, evidence_conflict=evidence_conflict,
                  review_reasons=review_reasons)


def resolve(static, dynamic, *, evidence_conflict=False,
            independent_review_done=False, review_reasons=()):
    """Resolve a tuple decision, allowing at most one independent review.

    Returns ``('REVIEW', 'NONE')`` until the one independent review has
    happened; afterwards an unresolved review becomes
    ``('INCONCLUSIVE', 'NONE')``.  Non-review decisions pass through
    unchanged.  ``review_reasons`` is validated and forwarded to ``decide``.
    This tuple API cannot carry missing-information gaps; use
    ``resolve_assessment`` for a structured result.
    """
    verdict, basis = decide(static, dynamic,
                            evidence_conflict=evidence_conflict,
                            review_reasons=review_reasons)
    _check_bool(independent_review_done, 'independent review done')
    if verdict != 'REVIEW':
        return verdict, basis
    if independent_review_done:
        return INCONCLUSIVE, 'NONE'
    return 'REVIEW', 'NONE'


def resolve_assessment(static, assessment, *, independent_review_done=False,
                       missing_info=()):
    """Resolve a validated assessment mapping into a traceable result.

    Returns a fresh dict with exactly ``verdict``, ``basis``,
    ``review_required``, ``review_reasons`` and ``missing_info``.  The first
    unresolved review is ``REVIEW``/``NONE`` with ``review_required=True``;
    after one independent review it is ``INCONCLUSIVE``/``NONE`` with
    ``review_required=False``.  In both cases the validated reasons and a
    copy of the validated ``missing_info`` list are preserved, and repeated
    post-review calls are idempotent.  Already-decided paths keep their
    verdict and basis while preserving both fields.  ``review_reasons`` is
    returned as a fresh list independent of the assessment; ``missing_info``
    is ``None`` or a list/tuple of non-blank strings.  See the module docstring
    for the full contract.
    """
    dynamic, evidence_conflict, review_reasons = _read_assessment(assessment)
    verdict, basis = decide(static, dynamic,
                            evidence_conflict=evidence_conflict,
                            review_reasons=review_reasons)
    _check_bool(independent_review_done, 'independent review done')
    gaps = _normalize_missing_info(missing_info)
    if verdict == 'REVIEW':
        if independent_review_done:
            verdict, basis = INCONCLUSIVE, 'NONE'
            review_required = False
        else:
            review_required = True
    else:
        review_required = False
    return {
        'verdict': verdict,
        'basis': basis,
        'review_required': review_required,
        'review_reasons': list(review_reasons),
        'missing_info': gaps,
    }

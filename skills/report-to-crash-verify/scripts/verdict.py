"""Conservative verdict combination and bounded independent review routing.

Both public functions return a ``(verdict, basis)`` tuple of strings; the
verdict is the final five-category result or the internal action ``REVIEW``,
and the basis is ``STATIC_ONLY``, ``DYNAMIC_ONLY``, ``BOTH`` or ``NONE``.
No confidence, probability or score is computed or inferred.

``decide(static, dynamic, *, evidence_conflict=False)``
    ``static`` must be one of the five static verdicts: ``CONFIRMED``,
    ``LIKELY_TRUE``, ``INCONCLUSIVE``, ``LIKELY_FALSE``, ``FALSE_POSITIVE``.
    ``dynamic`` must be one of the eight dynamic verdicts: ``REPRODUCED``,
    ``NOT_REPRODUCED``, ``NOT_COVERED``, ``COVERAGE_UNKNOWN``,
    ``BUILD_FAILED``, ``EXECUTION_FAILED``, ``NO_TEST_AVAILABLE`` or
    ``INCONCLUSIVE``.  Accepted values are exact, case-sensitive strings;
    anything else is ``ValueError``.  ``evidence_conflict`` is an optional
    keyword-only exact bool (``True``/``False``, not ``0``/``1``/``None``);
    any other type is ``ValueError``.

    A true ``evidence_conflict`` -- for example the flag returned by
    ``observations.assess`` -- always returns ``('REVIEW', 'NONE')`` for
    every valid static and dynamic verdict.  Otherwise the design section 5
    matrix is:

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
    that distribution.  This module trusts that verdict strings were already
    validated upstream and never checks evidence references, versions or
    whether a conclusion has counter-evidence; callers that detect those
    design section 5 review triggers must route them to review themselves.

``resolve(static, dynamic, *, evidence_conflict=False,
independent_review_done=False)``
    Calls ``decide`` and returns its pair unless that pair is ``REVIEW``.
    While no independent review has happened, a review action is returned as
    ``('REVIEW', 'NONE')`` so the caller can schedule exactly one review.
    Once ``independent_review_done`` is true, an unresolved review becomes
    ``('INCONCLUSIVE', 'NONE')``: the gap is reported as the final
    inconclusive verdict, no second review is scheduled, and the result is
    idempotent if called again.  It never promotes an unresolved review to
    ``CONFIRMED``.  A non-review decision is returned unchanged either way;
    if a review genuinely resolves the evidence upstream, the caller passes
    the revised verdicts through the normal matrix.  Both keyword-only flags
    are exact bools and everything ``decide`` rejects is still rejected.
"""

STATIC_VERDICTS = frozenset({
    'CONFIRMED',
    'LIKELY_TRUE',
    'INCONCLUSIVE',
    'LIKELY_FALSE',
    'FALSE_POSITIVE',
})

DYNAMIC_VERDICTS = frozenset({
    'REPRODUCED',
    'NOT_REPRODUCED',
    'NOT_COVERED',
    'COVERAGE_UNKNOWN',
    'BUILD_FAILED',
    'EXECUTION_FAILED',
    'NO_TEST_AVAILABLE',
    'INCONCLUSIVE',
})


def _check_choice(value, allowed, label):
    if not isinstance(value, str) or value not in allowed:
        raise ValueError(f'invalid {label}')


def _check_bool(value, label):
    if type(value) is not bool:
        raise ValueError(f'invalid {label} flag')


def decide(static, dynamic, *, evidence_conflict=False):
    _check_choice(static, STATIC_VERDICTS, 'static verdict')
    _check_choice(dynamic, DYNAMIC_VERDICTS, 'dynamic verdict')
    _check_bool(evidence_conflict, 'evidence conflict')
    if evidence_conflict:
        return 'REVIEW', 'NONE'
    if dynamic == 'REPRODUCED':
        if static in {'LIKELY_FALSE', 'FALSE_POSITIVE'}:
            return 'REVIEW', 'NONE'
        return 'CONFIRMED', 'BOTH' if static == 'CONFIRMED' else 'DYNAMIC_ONLY'
    if static == 'CONFIRMED':
        return static, 'STATIC_ONLY'
    return static, 'NONE'


def resolve(static, dynamic, *, evidence_conflict=False,
            independent_review_done=False):
    verdict, basis = decide(static, dynamic,
                            evidence_conflict=evidence_conflict)
    _check_bool(independent_review_done, 'independent review done')
    if verdict != 'REVIEW':
        return verdict, basis
    if independent_review_done:
        return 'INCONCLUSIVE', 'NONE'
    return 'REVIEW', 'NONE'

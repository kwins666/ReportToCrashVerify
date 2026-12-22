"""DQM v1 driver-quality evaluation.

The public entry point is ``evaluate(items, *, conflict=False)``.  It accepts
only an already validated mapping of the fifteen DQM item ids to one of the
four allowed statuses and returns the ``(profile, eligibility)`` pair.  It is
a pure function: it reads no files, clocks, environment, or prior verdicts,
and it never mutates its input.

The module also exposes ``reason_codes(items, *, conflict=False)``, which
collects every quality problem from the raw item mapping in item-number order
so that a hard failure never hides other reasons.  Each blocking or limiting
item contributes ``<item>_<status>``; a justified ``NOT_APPLICABLE`` in G2 is
not a limitation and contributes nothing.  ``conflict=True`` adds
``QUALITY_CONFLICT``.  The returned tuple is sorted.
"""

from collections.abc import Mapping

ALL = frozenset(f'Q{i:02}' for i in range(1, 16))
G0 = frozenset({'Q01', 'Q02', 'Q03', 'Q04', 'Q06'})
G1 = frozenset({'Q07', 'Q11', 'Q12', 'Q13', 'Q14', 'Q15'})
G2 = ALL - G0 - G1
VALID = frozenset({'PASS', 'FAIL', 'UNKNOWN', 'NOT_APPLICABLE'})

CONFLICT_REASON = 'QUALITY_CONFLICT'


def _check_items(items):
    """Reject anything other than the complete, allowed quality mapping."""
    if not isinstance(items, Mapping):
        raise ValueError('invalid quality items')
    try:
        keys = set(items)
        values = set(items.values())
    except TypeError:
        raise ValueError('invalid quality items') from None
    if keys != ALL or not values <= VALID:
        raise ValueError('invalid quality items')


def evaluate(items, *, conflict=False):
    """Return ``(profile, eligibility)`` for the validated quality items."""
    _check_items(items)
    eng = {items[key] for key in G0}
    trust = {items[key] for key in G1}
    extra = {items[key] for key in G2}
    if 'FAIL' in eng:
        return 'UNQUALIFIED', 'EXCLUDED'
    if eng != {'PASS'}:
        profile = 'INSUFFICIENT_EVIDENCE'
    elif extra & {'FAIL', 'UNKNOWN'}:
        profile = 'LIMITED'
    else:
        profile = 'QUALIFIED'
    if 'FAIL' in trust:
        return profile, 'EXCLUDED'
    if conflict or trust != {'PASS'} or profile != 'QUALIFIED':
        return profile, 'REVIEW_REQUIRED'
    return profile, 'ELIGIBLE'


def reason_codes(items, *, conflict=False):
    """Return every quality reason code in stable order."""
    _check_items(items)
    codes = []
    for key in sorted(ALL):
        status = items[key]
        if status == 'PASS':
            continue
        if key in G2 and status == 'NOT_APPLICABLE':
            continue
        codes.append(f'{key}_{status}')
    if conflict:
        codes.append(CONFLICT_REASON)
    return tuple(sorted(codes))

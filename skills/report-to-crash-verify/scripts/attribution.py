"""Pure comparison of recorded attribution opinions.

``OWNERS`` are the only values an opinion may record.  Review states are
computed from pairs of opinions by ``compare`` and are never themselves
opinion values or fields of a record.
"""

from collections.abc import Mapping


OWNERS = frozenset(
    'TARGET HARNESS DEPENDENCY SANITIZER '
    'ENVIRONMENT MIXED UNDETERMINED'.split())

#: The only opinion fields a comparison may report as differing.  Private
#: reasoning never participates in the derived disagreement.
DISAGREEMENT_FIELDS = ('owner', 'confidence', 'public_basis')

#: Review states are derived, never stored as opinion values or record fields.
REVIEW_STATES = frozenset((
    'PENDING', 'AGREED', 'UNDETERMINED', 'ATTRIBUTION_CONFLICT',
    'ADJUDICATED', 'STALE',
))

_CONFIDENCE_ORDER = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2}
_ROLE_ORDER = {'EXECUTOR': 0, 'BLIND': 1}


def compare(a, b):
    for value in (a, b):
        if value is not None and value not in OWNERS:
            raise ValueError('unknown attribution')
    if a is None or b is None:
        return 'PENDING'
    if a != b:
        return 'ATTRIBUTION_CONFLICT'
    return 'UNDETERMINED' if a == 'UNDETERMINED' else 'AGREED'


def disagreement_fields(left, right):
    """Return the public opinion fields on which two opinions disagree.

    Missing optional fields compare as absent (``None``); ``private_reason``
    and other non-public data are deliberately ignored.  The result is a
    deterministic list in :data:`DISAGREEMENT_FIELDS` order.
    """
    if not isinstance(left, Mapping) or not isinstance(right, Mapping):
        raise ValueError('opinions must be mappings')
    return [field for field in DISAGREEMENT_FIELDS
            if left.get(field) != right.get(field)]


def is_current(bound, current):
    """Return whether a non-empty bound ID-to-digest map is still current.

    Both arguments describe one finding's complete dependency map (materials
    plus the frozen opinions, comparison and optional predecessor), not a
    subset chosen by a submitter.  An empty or missing binding is never
    current.
    """
    return bool(bound) and bound == current


def agreeing_summary(left, right):
    """Return the deterministic public summary for agreeing opinions.

    Confidence is the lower confidence of the two opinions (``LOW`` is the
    weakest).  Ties are ordered with the ``EXECUTOR`` opinion first.  The
    public basis is the first supplied ``public_basis`` in that order; no
    private field or comparison text is used as a fallback.
    """
    if not isinstance(left, Mapping) or not isinstance(right, Mapping):
        raise ValueError('opinions must be mappings')
    opinions = sorted(
        (left, right),
        key=lambda opinion: (
            _CONFIDENCE_ORDER.get(opinion.get('confidence'), 3),
            _ROLE_ORDER.get(opinion.get('kind'), 2),
        ))
    basis = next(
        (opinion.get('public_basis') for opinion in opinions
         if opinion.get('public_basis') is not None),
        None,
    )
    return {
        'confidence': opinions[0].get('confidence'),
        'public_basis': basis,
    }

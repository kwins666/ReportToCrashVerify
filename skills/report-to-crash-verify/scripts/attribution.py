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

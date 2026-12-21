"""Pure comparison of recorded attribution opinions.

``OWNERS`` are the only values an opinion may record.  Review states are
computed from pairs of opinions by ``compare`` and are never themselves
opinion values or fields of a record.
"""


OWNERS = frozenset(
    'TARGET HARNESS DEPENDENCY SANITIZER '
    'ENVIRONMENT MIXED UNDETERMINED'.split())


def compare(a, b):
    for value in (a, b):
        if value is not None and value not in OWNERS:
            raise ValueError('unknown attribution')
    if a is None or b is None:
        return 'PENDING'
    if a != b:
        return 'ATTRIBUTION_CONFLICT'
    return 'UNDETERMINED' if a == 'UNDETERMINED' else 'AGREED'

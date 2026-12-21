"""Pure comparison of recorded attribution opinions.

``OWNERS`` are the only values an opinion may record.  Review states are
computed from pairs of opinions by ``compare`` and are never themselves
opinion values or fields of a record.
"""

import re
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

#: The complete allowlist of fields a public report row may copy from one
#: derived status.  Record ids, digests, actors, raw dependencies and private
#: reasoning are deliberately not part of this projection.
PUBLIC_STATUS_FIELDS = (
    'review_state',
    'current_owner',
    'confidence',
    'public_basis',
    'public_difference',
    'disagreement_fields',
    'human_pending',
    'needs_review',
    'unresolved',
    'stale_reason_codes',
)

#: Approved public summary text is single-line and bounded per field.
MAX_PUBLIC_TEXT_BYTES = 512

#: The only safe reason codes the store derives for stale attribution.
STALE_REASON_CODES = frozenset((
    'INDEXED_RECORD_MISSING',
    'SUPERSEDES_MISSING',
    'SUPERSEDES_DIGEST_MISMATCH',
    'SUPERSEDES_KIND',
    'MATERIALS_CHANGED',
    'REVIEW_REF_MISSING',
    'REVIEW_REF_DIGEST_MISMATCH',
    'REVIEW_REF_KIND',
    'REVIEW_ROLES_INVALID',
    'COMPARISON_MISSING',
    'COMPARISON_DIGEST_MISMATCH',
    'COMPARISON_KIND',
    'COMPARISON_OPINIONS_MISMATCH',
    'COMPARISON_STALE',
    'DEPENDENCIES_CHANGED',
))

_LINE_BREAKS = '\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029'
_LINE_BREAK_RUN_RE = re.compile('[' + re.escape(_LINE_BREAKS) + ']+')
_NO_CURRENT_OWNER_STATES = frozenset((
    'PENDING', 'ATTRIBUTION_CONFLICT', 'STALE',
))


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


def _public_text(value):
    """Return bounded single-line public text, or None when absent.

    No other field is consulted as a fallback: a missing or unsuitable public
    summary stays missing rather than becoming private reasoning.  Existing
    line separators are folded to spaces and overlong UTF-8 text is cut on a
    character boundary without exceeding :data:`MAX_PUBLIC_TEXT_BYTES`.
    """
    if not isinstance(value, str) or not value:
        return None
    folded = _LINE_BREAK_RUN_RE.sub(' ', value).strip()
    if not folded:
        return None
    encoded = folded.encode('utf-8')
    if len(encoded) > MAX_PUBLIC_TEXT_BYTES:
        folded = encoded[:MAX_PUBLIC_TEXT_BYTES].decode('utf-8', 'ignore')
    return folded or None


def public_status(status):
    """Project one derived attribution status into the public report allowlist.

    This is a pure presentation projection; it never reads records, infers a
    current owner or fills missing public text from private fields.  Conflict,
    stale and pending states never expose an owner, confidence or basis even
    if a caller supplies an internally inconsistent mapping.  Stale and
    pending states also hide any old comparison difference while a conflict
    may show its approved public difference and the public fields that differ.
    """
    if not isinstance(status, Mapping):
        raise ValueError('attribution status must be a mapping')
    review_state = status.get('review_state')
    if review_state not in REVIEW_STATES:
        raise ValueError('unknown attribution review state')
    owner = status.get('current_owner')
    if owner is not None and owner not in OWNERS:
        raise ValueError('unknown attribution owner')
    confidence = status.get('confidence')
    if confidence is not None and confidence not in _CONFIDENCE_ORDER:
        raise ValueError('unknown attribution confidence')
    disagreement = status.get('disagreement_fields')
    if not isinstance(disagreement, (list, tuple)):
        disagreement = ()
    disagreement_fields = [
        field for field in DISAGREEMENT_FIELDS if field in disagreement
    ]
    reason_codes = status.get('stale_reason_codes')
    if not isinstance(reason_codes, (list, tuple)):
        reason_codes = ()
    stale_reason_codes = sorted({
        code for code in reason_codes
        if isinstance(code, str) and code in STALE_REASON_CODES
    })

    public_basis = _public_text(status.get('public_basis'))
    public_difference = _public_text(status.get('public_difference'))
    if review_state in _NO_CURRENT_OWNER_STATES:
        owner = None
        confidence = None
        public_basis = None
    if review_state in ('PENDING', 'STALE'):
        public_difference = None
        disagreement_fields = []
    if review_state != 'STALE':
        stale_reason_codes = []

    projected = {
        'review_state': review_state,
        'current_owner': owner,
        'confidence': confidence,
        'public_basis': public_basis,
        'public_difference': public_difference,
        'disagreement_fields': disagreement_fields,
        'human_pending': status.get('human_pending') is True,
        'needs_review': status.get('needs_review') is True,
        'unresolved': status.get('unresolved') is True,
        'stale_reason_codes': stale_reason_codes,
    }
    return {field: projected[field] for field in PUBLIC_STATUS_FIELDS}

"""Stable IDs and conservative duplicate links for original report claims.

Public API
----------
``register(items)``
    Consume claims in source order and return record dicts containing
    ``id``, ``source_ref``, ``original_text`` and ``duplicate_of``.

    A claim is either a ``(source_ref, text)`` pair or a mapping with
    ``source_ref`` and ``text`` plus optional metadata.  Any mapping field
    besides those two marks the claim as context-bound: the metadata is
    copied onto the record, but the claim is never auto-merged, even when
    another claim carries the same metadata.  Only self-contained claims
    (pairs, or mappings with just ``source_ref`` and ``text``) are
    deduplicated, with later exact copies pointing at the first record's ID.

    Text is never stripped, collapsed or otherwise normalized.  Non-string,
    empty and whitespace-only text raises ``ValueError``; a malformed claim
    also raises ``ValueError``.  Identifiers are ``FIND-001``, ``FIND-002``,
    ... and follow input order, including items that become duplicates.

``restore(rows)``
    Return deep copies of saved records, preserving saved IDs and
    ``duplicate_of`` links verbatim.  Filtering or reordering saved rows
    therefore never renumbers them.  Every row needs a unique, non-blank
    string ``id``.
"""

from collections.abc import Mapping
from copy import deepcopy


def _unpack(item):
    """Return (source_ref, text, extra_fields, is_self_contained)."""
    if isinstance(item, Mapping):
        if 'source_ref' not in item or 'text' not in item:
            raise ValueError('claim mapping needs source_ref and text')
        reserved = {'id', 'original_text', 'duplicate_of'} & set(item)
        if reserved:
            raise ValueError('claim mapping must not set record fields')
        ref, text = item['source_ref'], item['text']
        extra = {key: value for key, value in item.items()
                 if key not in ('source_ref', 'text')}
        return ref, text, extra, not extra
    if isinstance(item, (tuple, list)) and len(item) == 2:
        ref, text = item
        return ref, text, {}, True
    raise ValueError('claim must be a (source_ref, text) pair or mapping')


def register(items):
    """Assign stable IDs and duplicate links to claims in source order."""
    first, rows = {}, []
    for n, item in enumerate(items, 1):
        ref, text, extra, self_contained = _unpack(item)
        if not isinstance(text, str) or not text.strip():
            raise ValueError('empty claim')
        key = f'FIND-{n:03d}'
        duplicate_of = None
        if self_contained:
            duplicate_of = first.get(text)
            first.setdefault(text, key)
        row = dict(id=key, source_ref=ref, original_text=text,
                   duplicate_of=duplicate_of)
        row.update(extra)
        rows.append(row)
    return rows


def restore(rows):
    """Return saved records as deep copies, preserving their saved IDs."""
    restored = []
    seen = set()
    for row in rows:
        if not isinstance(row, Mapping):
            raise ValueError('record must be a mapping')
        record_id = row.get('id')
        if not isinstance(record_id, str) or not record_id.strip():
            raise ValueError('record needs a non-empty id')
        if record_id in seen:
            raise ValueError('duplicate record id')
        seen.add(record_id)
        restored.append(deepcopy(dict(row)))
    return restored

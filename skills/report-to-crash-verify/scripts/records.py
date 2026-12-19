"""Stable IDs and conservative duplicate links for original report claims.

Public API
----------
``register(items)``
    Consume claims in source order and return record dicts containing
    ``id``, ``source_ref``, ``original_text`` and ``duplicate_of``.

    A claim is either a ``(source_ref, text)`` pair or a mapping with
    ``source_ref`` and ``text`` plus optional metadata.  Context-bound claims
    carry an explicit ``identity`` mapping describing their complete claim
    context (for example type/CWE, rule and all source locations).  Identity
    must be a non-empty mapping with string keys and JSON-safe values, and is
    canonicalized as sorted JSON; invalid identity raises ``ValueError``.
    Context-bound claims are deduplicated only when their exact text and
    canonical identity are equal.  A mapping with extra metadata but no
    ``identity`` is never auto-merged.  Self-contained claims (pairs, or
    mappings with just ``source_ref`` and ``text``) are deduplicated by exact
    text alone, with later copies pointing at the first matching record's ID.

    Identity and all metadata are deep-copied onto each record.  Text and
    ``source_ref`` are never stripped, collapsed or otherwise normalized;
    ``source_ref`` must be a non-blank string.  Non-string, empty and
    whitespace-only text, an invalid identity, and malformed claims raise
    ``ValueError``.  Identifiers are ``FIND-001``, ``FIND-002``, ... and
    follow input order, including items that become duplicates.

``restore(rows)``
    Return deep copies of saved records, preserving saved IDs and
    ``duplicate_of`` links verbatim.  Filtering or reordering saved rows
    therefore never renumbers them.  Every row needs a unique, non-blank
    string ``id``.
"""

import json
import math
from collections.abc import Mapping
from copy import deepcopy


def _unpack(item):
    """Return (source_ref, text, extra_fields)."""
    if isinstance(item, Mapping):
        if 'source_ref' not in item or 'text' not in item:
            raise ValueError('claim mapping needs source_ref and text')
        reserved = {'id', 'original_text', 'duplicate_of'} & set(item)
        if reserved:
            raise ValueError('claim mapping must not set record fields')
        ref, text = item['source_ref'], item['text']
        extra = {key: value for key, value in item.items()
                 if key not in ('source_ref', 'text')}
        return ref, text, deepcopy(extra)
    if isinstance(item, (tuple, list)) and len(item) == 2:
        ref, text = item
        return ref, text, {}
    raise ValueError('claim must be a (source_ref, text) pair or mapping')


def _check_json_value(value, active):
    if value is None or isinstance(value, (bool, int, str)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError('identity values must be finite JSON numbers')
        return
    if isinstance(value, (Mapping, list, tuple)):
        marker = id(value)
        if marker in active:
            raise ValueError('identity must not be circular')
        active.add(marker)
        try:
            if isinstance(value, Mapping):
                for key, item in value.items():
                    if not isinstance(key, str):
                        raise ValueError('identity mapping keys must be strings')
                    _check_json_value(item, active)
            else:
                for item in value:
                    _check_json_value(item, active)
        finally:
            active.remove(marker)
        return
    raise ValueError('identity values must be JSON-safe')


def _canonical_identity(identity):
    if not isinstance(identity, Mapping) or not identity:
        raise ValueError('identity must be a non-empty mapping')
    _check_json_value(identity, set())
    try:
        return json.dumps(identity, sort_keys=True, separators=(',', ':'),
                          ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError('identity values must be JSON-safe') from exc


def register(items):
    """Assign stable IDs and duplicate links to claims in source order."""
    first_text, first_context, rows = {}, {}, []
    for n, item in enumerate(items, 1):
        ref, text, extra = _unpack(item)
        if not isinstance(ref, str) or not ref.strip():
            raise ValueError('source_ref must be a non-empty string')
        if not isinstance(text, str) or not text.strip():
            raise ValueError('empty claim')
        key = f'FIND-{n:03d}'
        duplicate_of = None
        if 'identity' in extra:
            identity = _canonical_identity(extra['identity'])
            bucket = (text, identity)
            duplicate_of = first_context.get(bucket)
            first_context.setdefault(bucket, key)
        elif not extra:
            duplicate_of = first_text.get(text)
            first_text.setdefault(text, key)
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

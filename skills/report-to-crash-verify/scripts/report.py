"""Render deterministic offline evidence views from review rows.

``render(rows)`` accepts one complete list of record mappings and returns a
dict with exactly the keys ``json``, ``md`` and ``html``.  The three strings
are generated from the same validated, canonical list of rows.  Rendering
never executes anything, reads external resources or infers verdicts.

Rendering is a presentation layer, not an automatic secret sanitizer.  Callers
must pass already-redacted public display rows.  Arbitrary free text and prose
(titles, descriptions, notes, verdict text, reference paths and so on) is
never scanned or sanitized by this module; the fixed raw-log placeholders
described below are only a narrow structural guard and are not complete
sanitization.

Input contract
--------------
* ``rows`` must be a list (not a tuple, mapping or other iterable).  Every
  row must be a mapping.  All input is copied; the caller's objects are never
  modified or aliased into the result.
* Each row needs a unique, non-blank string ``id`` and a non-blank string
  ``title``.  ``duplicate_of`` is optional: it must be ``None`` or a
  non-blank string.  After all ids have been collected, every non-``None``
  ``duplicate_of`` must resolve to an existing row in the same full list
  whose own ``duplicate_of`` is ``None``.  Dangling targets, self-references
  and references to another duplicate (chains or cycles) raise
  ``ValueError`` naming the offending row index.  ``render`` therefore
  requires the complete validated row list.  Do not filter rows and pass the
  subset to ``render``: its primary may be absent, leaving a dangling
  reference.  Build filtered exports from the validated full render payload
  (``json.loads(out['json'])['rows']``) or filter in browser JavaScript.
  References are not followed transitively.
* ``final_verdict`` and ``confirmation_type`` are optional and are never
  validated as a condition of rendering: a missing, ``None``, unknown or
  wrongly typed final verdict is simply counted as incomplete.  No verdict is
  computed from ``static_verdict``, ``dynamic_verdict`` or any other field.
* ``render(rows, *, metadata=None)`` accepts optional JSON-safe metadata such
  as report/skill version, environment and elapsed time.  Supplying it adds a
  single top-level ``metadata`` key (preserving the default exact
  ``{'summary','rows'}`` envelope) and displays an escaped Metadata section
  in Markdown and HTML.  Metadata is copied and passed through the same raw
  log-key placeholder guard as rows.
* All nested values must be JSON-safe: strings, finite int/float numbers,
  booleans, ``None``, mappings with string keys, and lists/tuples.  Tuples
  are normalized to lists and mappings are copied to plain dicts.  Circular
  references, non-finite numbers, non-string mapping keys and values such as
  sets, bytes, objects or complex numbers raise ``ValueError``.  Nesting is
  limited to 100 nested container levels; deeper input raises ``ValueError``
  naming the row index instead of leaking ``RecursionError``.  Strings must
  be valid Unicode encodable as UTF-8; lone surrogate code points raise
  ``ValueError`` naming the row index.  Valid Unicode, including Chinese text
  and U+2028/U+2029, is preserved.  Every error names the offending row
  index.  Invalid top-level containers and rows also raise ``ValueError``.

Redaction contract
------------------
* The renderer is a presentation layer, not an automatic secret sanitizer.
  Callers must pass already-redacted public display rows.  Arbitrary free text
  or prose (for example titles, notes, descriptions, explanations and
  reference paths) is the caller's responsibility: it is rendered as supplied
  and is never scanned for secrets.  Placeholders are a convenience guard and
  are not complete sanitization.
* As a narrow structural guard, mapping keys at any depth are normalized
  case-insensitively by removing spaces, hyphens and underscores.  Keys that
  match a known raw-log name are replaced with the fixed string
  ``[redacted raw log]``.  This includes ``log``, ``logs``, ``raw_log``,
  ``rawLog``, ``log_data``, ``logData``, ``log_text``, ``log_output``,
  ``raw_output``, ``test_log``, ``command_output``, ``console_output``,
  ``stdout``, ``stderr``, ``trace``, ``stackTrace``, ``traceback`` and their
  plural and compound forms.  This is key-name detection, not content
  scanning.
* Generic ambiguous fields named ``output`` or ``outputs`` are preserved
  rather than silently destroyed; callers must ensure any raw log or secret
  in them has already been redacted.  Reference fields such as ``log_ref``,
  ``log_refs``, ``logRef``, ``logRefs``, ``source_ref``, ``evidence_refs``
  and ``trace_ref`` are kept verbatim and shown in the per-row view; their
  text must also be safe to publish.

JSON payload and summary schema
------------------------------
``json`` is deterministic UTF-8 JSON text (``ensure_ascii=False``,
``sort_keys=True``, ``allow_nan=False``, two-space indentation and a final
newline) with exactly two top-level keys:

``rows``
    The canonical, JSON-safe copies, in input order, with all original fields
    except that raw log-like fields are replaced by the redaction marker
    described above.
``summary``
    Counts computed once from those rows::

        total_records          len(rows)
        unique_primaries       rows whose duplicate_of is absent/None
        duplicates             total_records - unique_primaries
        incomplete             unique primaries not counted in the five-way
                               verdict_distribution
        verdict_distribution   exact counts for CONFIRMED, LIKELY_TRUE,
                               INCONCLUSIVE, LIKELY_FALSE, FALSE_POSITIVE
        confirmation_types     exact counts for STATIC_ONLY, DYNAMIC_ONLY,
                               BOTH, NONE

    Only unique primaries participate in ``verdict_distribution`` and
    ``incomplete``; a duplicate's own verdict is ignored.  A final verdict is
    counted only when it is the exact case-sensitive string of one of the five
    categories.  Missing values, ``None``, ``REVIEW``, lowercase categories,
    unknown strings and non-string values are incomplete and are not counted
    in any category.  The invariants are
    ``total_records == unique_primaries + duplicates`` and
    ``unique_primaries == sum(verdict_distribution.values()) + incomplete``.
    ``confirmation_types`` separately counts the exact supplied top-level
    ``confirmation_type`` strings over unique primaries; missing or
    unrecognized values are ignored there and do not affect completeness.
    ``basis`` is never used as a fallback or counted: it remains a separate
    detail-view field only.  Missing, null and empty field values are
    displayed as the literal text ``missing`` by the Python and browser
    renderers alike.

Markdown output
---------------
``md`` is a readable summary and per-row view (id, title, state, duplicate
reference, final verdict, confirmation type and evidence references).  Plain
dynamic text is HTML-escaped and inline markdown punctuation is
backslash-escaped; newlines become character references.  Line-leading
block markers (ATX headings, blockquotes, bullet/ordered list markers,
thematic breaks and indented-code prefixes) are escaped or entity-encoded,
so hostile text cannot become a Markdown block; multiline text stays inline
because newlines are character references.  Bare GFM autolink
candidates (``http://``, ``https://``, ``www.`` and email patterns) are
wrapped in renderer-created code spans using a dynamically sized backtick
fence, so GFM cannot turn row data into links.  Text inside those code spans
is literal and compliant Markdown renderers HTML-escape code span content.
Apart from those autolink-neutralizing code spans, hostile report text cannot
become raw HTML, links, images, emphasis, code spans or Markdown blocks.
The output contains no raw HTML and no remote resources.

HTML output
-----------
``html`` is one self-contained offline document rendered from the static
``templates/summary.html`` template.  It has inline CSS and one local inline
JavaScript application; no external resources, imports, fonts, images or
network calls are loaded.  A visible summary, verdict/record bars, per-row
table, filter/search/sort controls, a side-by-side static/dynamic finding
detail panel and a safely HTML-escaped ``<pre>`` copy of the canonical JSON
are included.  Controls operate only on the validated rows embedded by the
Python renderer; filtering, sorting and export never call :func:`render` with
a subset.  Export creates a local JSON download from the full rows with the
original summary and explicit subset metadata, including any primary row
needed to resolve a selected duplicate reference.  Untrusted strings are
written with DOM text nodes (``textContent``/``createTextNode``), never raw
HTML.  The canonical payload is embedded as JSON in exactly one
``<script type="application/json" data-rows>`` block from the template's one
``<!--DATA-->`` slot with ``&``, ``<``, ``>`` and line-separator characters
escaped, so report text cannot close the block or inject markup.  The
remaining executable script is fixed template code with no ``eval``,
``Function`` constructor, or network API.
"""

import html
import json
import math
import re
from collections.abc import Mapping
from pathlib import Path

import attribution as attribution_module
import crash_stack


VERDICTS = (
    'CONFIRMED',
    'LIKELY_TRUE',
    'INCONCLUSIVE',
    'LIKELY_FALSE',
    'FALSE_POSITIVE',
)

CONFIRMATION_TYPES = ('STATIC_ONLY', 'DYNAMIC_ONLY', 'BOTH', 'NONE')

SCRIPT_START = '<script type="application/json" data-rows>'

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / 'templates'

_ATTRIBUTION_STATE_LABELS = {
    'PENDING': 'Pending comparison',
    'AGREED': 'Agreed',
    'UNDETERMINED': 'Undetermined',
    'ATTRIBUTION_CONFLICT': 'Attribution conflict',
    'ADJUDICATED': 'Adjudicated',
    'STALE': 'Stale',
}
_ATTRIBUTION_OWNER_LABELS = {
    'TARGET': 'Target',
    'HARNESS': 'Harness',
    'DEPENDENCY': 'Dependency',
    'SANITIZER': 'Sanitizer',
    'ENVIRONMENT': 'Environment',
    'MIXED': 'Mixed',
    'UNDETERMINED': 'Undetermined',
}
_ATTRIBUTION_CONFIDENCE_LABELS = {
    'LOW': 'Low',
    'MEDIUM': 'Medium',
    'HIGH': 'High',
}
_ATTRIBUTION_DISAGREEMENT_LABELS = {
    'owner': 'Owner',
    'confidence': 'Confidence',
    'public_basis': 'Public basis',
}
_ATTRIBUTION_STALE_REASON_LABELS = {
    'INDEXED_RECORD_MISSING': 'Indexed record missing',
    'SUPERSEDES_MISSING': 'Superseded record missing',
    'SUPERSEDES_DIGEST_MISMATCH': 'Superseded digest mismatch',
    'SUPERSEDES_KIND': 'Superseded record kind invalid',
    'MATERIALS_CHANGED': 'Materials changed',
    'REVIEW_REF_MISSING': 'Review reference missing',
    'REVIEW_REF_DIGEST_MISMATCH': 'Review reference digest mismatch',
    'REVIEW_REF_KIND': 'Review reference kind invalid',
    'REVIEW_ROLES_INVALID': 'Review roles invalid',
    'COMPARISON_MISSING': 'Comparison missing',
    'COMPARISON_DIGEST_MISMATCH': 'Comparison digest mismatch',
    'COMPARISON_KIND': 'Comparison kind invalid',
    'COMPARISON_OPINIONS_MISMATCH': 'Comparison opinions mismatch',
    'COMPARISON_STALE': 'Comparison stale',
    'DEPENDENCIES_CHANGED': 'Dependencies changed',
}
_ATTRIBUTION_NO_OWNER_STATES = frozenset((
    'PENDING', 'ATTRIBUTION_CONFLICT', 'STALE',
))

_PLACEHOLDER_RE = re.compile(r'\{\{([A-Z][A-Z0-9_]*)\}\}')

REDACTED_LOG = '[redacted raw log]'

_MAX_NESTING_DEPTH = 100

_RAW_LOG_KEYS = frozenset({
    'log', 'logs', 'logline', 'loglines',
    'rawlog', 'rawlogs',
    'logtext', 'logtexts',
    'logdata', 'logdatas', 'logsdata',
    'logcontent', 'logcontents',
    'logexcerpt', 'logexcerpts',
    'logsnippet', 'logsnippets',
    'logentry', 'logentries',
    'logoutput', 'logoutputs',
    'rawoutput', 'rawoutputs',
    'stdout', 'stderr', 'stdoutlines', 'stderrlines',
    'stdouttext', 'stderrtext', 'stdoutdata', 'stderrdata',
    'rawstdout', 'rawstderr', 'rawstdouttext', 'rawstderrtext',
    'testoutput', 'testoutputs', 'testlog', 'testlogs',
    'commandoutput', 'commandoutputs',
    'commandstdout', 'commandstderr',
    'cmdoutput', 'cmdoutputs', 'cmdstdout', 'cmdstderr',
    'consoleoutput', 'consoleoutputs',
    'consolelog', 'consolelogs',
    'trace', 'traces', 'tracetext', 'tracetexts',
    'traceoutput', 'traceoutputs', 'tracelog', 'tracelogs',
    'traceback', 'tracebacks',
    'stacktrace', 'stacktraces',
    'rawtrace', 'rawtraces',
    'runlog', 'runlogs',
    'executionlog', 'executionlogs',
    'buildlog', 'buildlogs',
    'errorlog', 'errorlogs',
    'rawlogdata',
})

_AUTOLINK_RE = re.compile(
    r"(?:[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]+@[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+"
    r"|(?:https?://|www\.)[^\s<>]+)",
    re.IGNORECASE,
)


def _summary(rows):
    primaries = [row for row in rows if row.get('duplicate_of') is None]
    verdicts = {name: 0 for name in VERDICTS}
    confirmation_types = {name: 0 for name in CONFIRMATION_TYPES}
    incomplete = 0
    for row in primaries:
        verdict = row.get('final_verdict')
        if isinstance(verdict, str) and verdict in verdicts:
            verdicts[verdict] += 1
        else:
            incomplete += 1
        confirmation_type = row.get('confirmation_type')
        if (isinstance(confirmation_type, str)
                and confirmation_type in confirmation_types):
            confirmation_types[confirmation_type] += 1
    return {
        'total_records': len(rows),
        'unique_primaries': len(primaries),
        'duplicates': len(rows) - len(primaries),
        'incomplete': incomplete,
        'verdict_distribution': verdicts,
        'confirmation_types': confirmation_types,
    }


def _check_utf8(value, path):
    try:
        str.encode(value, 'utf-8')
    except UnicodeEncodeError:
        raise ValueError(
            f'{path} contains a lone surrogate code point') from None


def _copy_json(value, path, active, depth=0):
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, str):
        _check_utf8(value, path)
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f'{path} contains a non-finite number')
        return value
    if isinstance(value, (Mapping, list, tuple)):
        if depth >= _MAX_NESTING_DEPTH:
            raise ValueError(
                f'{path} has nesting deeper than '
                f'{_MAX_NESTING_DEPTH} container levels')
        marker = id(value)
        if marker in active:
            raise ValueError(f'{path} contains a circular reference')
        active.add(marker)
        try:
            if isinstance(value, Mapping):
                result = {}
                for key, item in value.items():
                    if not isinstance(key, str):
                        raise ValueError(f'{path} has a non-string mapping key')
                    _check_utf8(key, path)
                    result[key] = _copy_json(item, path, active, depth + 1)
                return result
            return [_copy_json(item, path, active, depth + 1)
                    for item in value]
        finally:
            active.remove(marker)
    raise ValueError(f'{path} contains a non-JSON-safe value')


def _normalize_log_key(key):
    return ''.join(character for character in key.casefold()
                   if character not in '_-' and not character.isspace())


def _redact_raw_logs(value):
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if _normalize_log_key(key) in _RAW_LOG_KEYS:
                result[key] = REDACTED_LOG
            else:
                result[key] = _redact_raw_logs(item)
        return result
    if isinstance(value, list):
        return [_redact_raw_logs(item) for item in value]
    return value


def _public_attribution(row):
    """Return only the allowlisted public attribution projection, or None.

    Missing or malformed attribution data is treated as absent: no section is
    emitted and no raw field from the row is consulted as a fallback.
    """
    if not isinstance(row, Mapping):
        return None
    value = row.get('attribution')
    if not isinstance(value, Mapping):
        return None
    try:
        return attribution_module.public_status(value)
    except (TypeError, ValueError):
        return None


def _sanitize_attribution(row):
    """Replace row attribution with its public allowlist or remove it."""
    if 'attribution' not in row:
        return row
    public = _public_attribution(row)
    if public is None:
        row.pop('attribution', None)
    else:
        row['attribution'] = public
    return row


def _attribution_counts(rows):
    pending_ids = []
    other_needs_review = 0
    for row in rows:
        public = _public_attribution(row)
        if public is None:
            continue
        if public['human_pending'] is True:
            pending_ids.append(row['id'])
        elif public['needs_review'] is True:
            other_needs_review += 1
    return {
        'human_pending': len(pending_ids),
        'pending_ids': sorted(pending_ids),
        'other_needs_review': other_needs_review,
    }


def _validated_rows(rows):
    if not isinstance(rows, list):
        raise ValueError('rows must be a list of mappings')
    canonical, seen = [], set()
    for index, row in enumerate(rows):
        path = f'row {index}'
        if not isinstance(row, Mapping):
            raise ValueError(f'{path} must be a mapping')
        try:
            copied = _copy_json(row, path, set())
        except RecursionError:
            raise ValueError(f'{path} has excessive nesting') from None
        record_id = copied.get('id')
        if not isinstance(record_id, str) or not record_id.strip():
            raise ValueError(f'{path} needs a non-empty string id')
        if record_id in seen:
            raise ValueError(f'{path} repeats id {record_id!r}')
        seen.add(record_id)
        title = copied.get('title')
        if not isinstance(title, str) or not title.strip():
            raise ValueError(f'{path} needs a non-empty string title')
        duplicate_of = copied.get('duplicate_of')
        if (duplicate_of is not None
                and (not isinstance(duplicate_of, str)
                     or not duplicate_of.strip())):
            raise ValueError(
                f'{path} duplicate_of must be null or a non-empty string')
        if duplicate_of == record_id:
            raise ValueError(f'{path} duplicate_of must not reference itself')
        canonical.append(_sanitize_attribution(_redact_raw_logs(copied)))

    by_id = {row['id']: index for index, row in enumerate(canonical)}
    for index, row in enumerate(canonical):
        duplicate_of = row.get('duplicate_of')
        if duplicate_of is None:
            continue
        target_index = by_id.get(duplicate_of)
        if target_index is None:
            raise ValueError(
                f'row {index} duplicate_of references missing id '
                f'{duplicate_of!r}')
        target = canonical[target_index]
        if target.get('duplicate_of') is not None:
            raise ValueError(
                f'row {index} duplicate_of {duplicate_of!r} references '
                f'duplicate row {target_index}; chains and cycles are not '
                'allowed')
    return canonical


def _display(value):
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, allow_nan=False,
                      sort_keys=True)


def _field_text(row, key):
    if key not in row:
        return 'missing'
    return _missing_text(row[key])


def _missing_text(value):
    """Plain display text shared with the browser's displayOrMissing()."""
    if value is None or value == '':
        return 'missing'
    return _display(value)


def _row_state(row):
    if row.get('duplicate_of') is not None:
        return 'duplicate'
    verdict = row.get('final_verdict')
    if isinstance(verdict, str) and verdict in VERDICTS:
        return 'complete primary'
    return 'incomplete primary'


def _is_reference_key(key):
    normalized = _normalize_log_key(key)
    return (normalized in {'ref', 'refs', 'reference', 'references',
                           'evidenceindex'}
            or normalized.endswith('ref') or normalized.endswith('refs'))


def _reference_fields(row):
    return [(key, row[key]) for key in sorted(row)
            if _is_reference_key(key)]


def _markdown_references(row):
    references = _reference_fields(row)
    if not references:
        return 'none'
    return '; '.join(
        _md_text(key) + '=' + _md_text(_display(value))
        for key, value in references)


def _html_references(row):
    references = _reference_fields(row)
    if not references:
        return 'none'
    return '; '.join(
        key + ': ' + _display(value) for key, value in references)


def _load_template(name):
    """Read one static UTF-8 template shipped beside the scripts."""
    try:
        return (TEMPLATES_DIR / name).read_text(encoding='utf-8')
    except OSError as exc:
        raise ValueError(f'cannot load report template {name}') from exc


def _fill_template(template, values, name='template'):
    """Substitute ``{{UPPER_NAME}}`` placeholders without rescanning values."""
    def replace(match):
        key = match.group(1)
        if key not in values:
            raise ValueError(f'{name} has unknown placeholder {key!r}')
        return values[key]

    return _PLACEHOLDER_RE.sub(replace, template)


def _nonempty_text(value):
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _cwe_text(value):
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (list, tuple)):
        parts = [item.strip() for item in value
                 if isinstance(item, str) and item.strip()]
        return ', '.join(parts)
    return ''


def _category(row):
    """Derive the display category used by filters and the detail view.

    The precedence is shared with the browser script: direct category, type,
    vulnerability_type/vulnerabilityType, classification.type/category,
    classification.cwe, then a top-level cwe, and finally ``Uncategorized``.
    """
    for key in ('category', 'type', 'vulnerability_type',
                'vulnerabilityType'):
        value = _nonempty_text(row.get(key))
        if value:
            return value
    classification = row.get('classification')
    if isinstance(classification, str):
        value = _nonempty_text(classification)
        if value:
            return value
    if isinstance(classification, Mapping):
        for key in ('type', 'category'):
            value = _nonempty_text(classification.get(key))
            if value:
                return value
        value = _cwe_text(classification.get('cwe'))
        if value:
            return value
    value = _cwe_text(row.get('cwe'))
    if value:
        return value
    return 'Uncategorized'


def _first_value(row, keys):
    for key in keys:
        if key in row and row[key] is not None:
            return row[key]
    return None


def _nested_mapping(row, keys):
    for key in keys:
        value = row.get(key)
        if isinstance(value, Mapping):
            return value
    return {}


def _static_verdict(row):
    value = _first_value(row, ('static_verdict',))
    if value is not None:
        return value
    return _nested_mapping(
        row, ('static', 'static_review', 'static_result')).get('verdict')


def _dynamic_verdict(row):
    value = _first_value(row, ('dynamic_verdict',))
    if value is not None:
        return value
    return _nested_mapping(
        row, ('dynamic', 'dynamic_review', 'dynamic_result')).get('verdict')


def _confidence(row):
    return _first_value(row, ('confidence', 'final_confidence'))


def _confirmation(row):
    # ``basis`` is a separate detail field, never a fallback for the
    # top-level confirmation_type used by summary counts and UI filters.
    return row.get('confirmation_type')


def _line_range(value):
    if not isinstance(value, Mapping):
        return ''
    start = value.get('start_line')
    if start is None:
        start = value.get('line')
    end = value.get('end_line')
    if start is not None and end is not None and start != end:
        return f'{_display(start)}-{_display(end)}'
    if start is not None:
        return _display(start)
    if end is not None:
        return _display(end)
    if value.get('lines') is not None:
        return _display(value.get('lines'))
    return ''


def _location_lines(row):
    result = []
    locations = row.get('locations')
    if isinstance(locations, (list, tuple)):
        for location in locations:
            if not isinstance(location, Mapping):
                continue
            path = _first_value(location, ('path', 'file', 'filename'))
            parts = [_display(path) if path is not None
                     else '(unknown file)']
            function = _first_value(location, ('function',))
            if function is not None:
                parts.append(_display(function))
            span = _line_range(location)
            if span:
                parts.append(span)
            role = location.get('role')
            if role is not None:
                parts.append(f'({_display(role)})')
            result.append(' - '.join(parts))
    if not result:
        path = _first_value(row, ('file', 'path', 'filename'))
        function = _first_value(row, ('function',))
        span = _line_range(row)
        parts = []
        if path is not None:
            parts.append(_display(path))
        if function is not None:
            parts.append(_display(function))
        if span:
            parts.append(span)
        if parts:
            result.append(' - '.join(parts))
    return result


def _as_items(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _collect_fields(row, keys):
    found = []
    for key in keys:
        if key in row and row[key] is not None:
            found.extend(_as_items(row[key]))
    for nested_key in ('static', 'static_review', 'static_result',
                       'dynamic', 'dynamic_review', 'dynamic_result'):
        nested = row.get(nested_key)
        if isinstance(nested, Mapping):
            for key in keys:
                if key in nested and nested[key] is not None:
                    found.extend(_as_items(nested[key]))
    return found


def _markdown_items(items):
    if not items:
        return 'none'
    return '\n'.join('- ' + _md_text(_display(item)) for item in items)


def _metadata_html(metadata):
    if metadata is None:
        return ''
    parts = ['<section class="metadata" aria-label="Metadata">',
             '<h2>Metadata</h2>']
    if not metadata:
        parts.append('<p>No metadata provided.</p>')
    else:
        parts.extend([
            '<table>',
            '<thead><tr><th scope="col">Field</th>'
            '<th scope="col">Value</th></tr></thead>',
            '<tbody>',
        ])
        for key in sorted(metadata):
            parts.append(
                f'<tr><th scope="row">{_escaped(str(key))}</th>'
                f'<td>{_escaped(_display(metadata[key]))}</td></tr>')
        parts.extend(['</tbody>', '</table>'])
    parts.append('</section>')
    return '\n'.join(parts)


def _metadata_markdown(metadata):
    if metadata is None:
        return ''
    lines = ['## Metadata', '']
    if not metadata:
        lines.append('No metadata provided.')
        return '\n'.join(lines)
    lines.extend(['| Field | Value |', '| --- | --- |'])
    for key in sorted(metadata):
        lines.append('| ' + _md_table_cell(str(key)) + ' | '
                     + _md_table_cell(_display(metadata[key])) + ' |')
    return '\n'.join(lines)


def _stat_tables_markdown(summary):
    lines = ['| Metric | Count |', '| --- | ---: |']
    for label, key in (('Total records', 'total_records'),
                       ('Unique primaries', 'unique_primaries'),
                       ('Duplicates', 'duplicates'),
                       ('Incomplete', 'incomplete')):
        lines.append(f'| {label} | {summary[key]} |')
    lines.extend(['', '| Verdict | Count |', '| --- | ---: |'])
    for name, count in summary['verdict_distribution'].items():
        lines.append(f'| {name} | {count} |')
    lines.extend(['', '| Confirmation type | Count |',
                  '| --- | ---: |'])
    for name, count in summary['confirmation_types'].items():
        lines.append(f'| {name} | {count} |')
    return '\n'.join(lines)


def _chart_html(summary):
    rows = [(name, summary['verdict_distribution'][name], 'verdict')
            for name in VERDICTS]
    rows.append(('Incomplete (unique primaries only)', summary['incomplete'],
                 'incomplete'))
    rows.append(('Duplicates (records only)', summary['duplicates'],
                 'duplicates'))
    maximum = max([count for _, count, _ in rows] + [1])
    label = ('Verdict bars: unique primaries (all records; unaffected by '
             'filters). Incomplete is a separate unique-primary bucket; '
             'duplicates are a separate record count. '
             + ', '.join(f'{name}: {count}' for name, count, _ in rows))
    parts = ['<div class="chart" role="group" aria-label="'
             + _escaped(label) + '">', '<ul class="chart-list">']
    for name, count, kind in rows:
        percent = (count * 100.0 / maximum) if count else 0.0
        parts.append(
            '<li class="chart-row">'
            f'<span class="chart-label">{_escaped(name)}</span>'
            '<span class="chart-track" aria-hidden="true">'
            f'<span class="chart-fill chart-{kind}" '
            f'style="width: {percent:.2f}%"></span></span>'
            f'<span class="chart-count">{count}</span></li>')
    parts.extend(['</ul>', '</div>'])
    return '\n'.join(parts)


def _summary_html(summary, rows):
    attribution_counts = _attribution_counts(rows)
    pending_ids = ', '.join(attribution_counts['pending_ids']) or 'none'
    parts = ['<table class="summary-table">', '<tbody>']
    for label, key in (('Total records', 'total_records'),
                       ('Unique primaries', 'unique_primaries'),
                       ('Duplicates', 'duplicates'),
                       ('Incomplete', 'incomplete')):
        parts.append(_table_row(label, summary[key]))
    parts.extend([
        _table_row('Human pending attribution conflicts',
                   attribution_counts['human_pending']),
        _table_row('Pending conflict IDs', pending_ids),
        _table_row('Other attribution needs review',
                   attribution_counts['other_needs_review']),
    ])
    parts.extend([
        '</tbody>', '</table>',
        '<h3>Final verdict distribution</h3>',
        '<table>',
        '<thead><tr><th scope="col">Verdict</th>'
        '<th scope="col">Count</th></tr></thead>',
        '<tbody>',
    ])
    parts.extend(_table_row(name, count)
                 for name, count in summary['verdict_distribution'].items())
    parts.extend([
        '</tbody>', '</table>',
        '<h3>Confirmation types</h3>',
        '<table>',
        '<thead><tr><th scope="col">Confirmation type</th>'
        '<th scope="col">Count</th></tr></thead>',
        '<tbody>',
    ])
    parts.extend(_table_row(name, count)
                 for name, count in summary['confirmation_types'].items())
    parts.extend(['</tbody>', '</table>'])
    return '\n'.join(parts)


def _html_record_rows(rows):
    parts = []
    for row in rows:
        duplicate_of = row.get('duplicate_of')
        duplicate_text = ('none' if duplicate_of is None
                          else _display(duplicate_of))
        cells = [
            row['id'],
            row['title'],
            _row_state(row),
            duplicate_text,
            _field_text(row, 'final_verdict'),
            _field_text(row, 'confirmation_type'),
            _missing_text(_confidence(row)),
            _category(row),
            _missing_text(_static_verdict(row)) + ' / '
            + _missing_text(_dynamic_verdict(row)),
            _html_references(row),
        ]
        button = (
            '<button type="button" class="details-button" '
            f'data-detail-id="{_escaped(row["id"])}" '
            'aria-controls="detail-panel" aria-expanded="false" '
            f'aria-label="Show details for {_escaped(row["id"])}">Details'
            '</button>')
        parts.append(
            '<tr>' + ''.join(f'<td>{_escaped(cell)}</td>' for cell in cells)
            + '<td>' + button + '</td></tr>')
    return '\n'.join(parts)


def _category_options_html(rows):
    categories = sorted({_category(row) for row in rows})
    parts = ['<option value="">All categories</option>']
    for category in categories:
        parts.append(
            f'<option value="{_escaped(category)}">'
            f'{_escaped(category)}</option>')
    return '\n'.join(parts)


def _empty_state_html(rows):
    if rows:
        return '<p id="empty-state" hidden>No records.</p>'
    return '<p id="empty-state">No records.</p>'


_BLOCK_START_RE = re.compile(
    r'^(?P<indent> {0,3})(?P<marker>'
    r'#{1,6}(?=[ \t]|$)'
    r'|[-+](?=[ \t]|$)'
    r'|\d{1,9}[.)](?=[ \t]|$)'
    r')', re.MULTILINE)

_THEMATIC_BREAK_RE = re.compile(
    r'^(?P<indent> {0,3})(?P<marker>-)(?=(?:[ \t]*-){2,}[ \t]*$)',
    re.MULTILINE)

_LEADING_WHITESPACE_RE = re.compile(r'^[ \t]+', re.MULTILINE)


def _protect_markdown_blocks(text):
    """Neutralize line-leading Markdown block constructs after escaping."""
    def escape(match):
        indent = match.group('indent')
        marker = match.group('marker')
        if marker[0].isdigit():
            # An ordered-list marker is digits plus punctuation; escape the
            # punctuation (a backslash before a digit is not a Markdown
            # escape and would become visible text).
            return indent + marker[:-1] + '\\' + marker[-1]
        return indent + '\\' + marker

    text = _BLOCK_START_RE.sub(escape, text)
    text = _THEMATIC_BREAK_RE.sub(escape, text)

    def protect_whitespace(match):
        return ''.join('&#9;' if character == '\t' else '&#32;'
                       for character in match.group(0))

    return _LEADING_WHITESPACE_RE.sub(protect_whitespace, text)


def _md_escape(text):
    text = text.replace('\\', '\\\\')
    for character in '`*_{}[]~$':
        text = text.replace(character, '\\' + character)
    text = html.escape(text, quote=True)
    text = _protect_markdown_blocks(text)
    return (text.replace('\r\n', '&#10;')
                .replace('\r', '&#13;')
                .replace('\n', '&#10;'))


def _md_code_span(text):
    longest_run = max((len(match.group(0))
                       for match in re.finditer(r'`+', text)), default=0)
    fence = '`' * (longest_run + 1)
    if text.startswith(('`', ' ')) or text.endswith(('`', ' ')):
        return f'{fence} {text} {fence}'
    return f'{fence}{text}{fence}'


def _md_text(value):
    text = value if isinstance(value, str) else _display(value)
    pieces = []
    cursor = 0
    for match in _AUTOLINK_RE.finditer(text):
        if match.start() > cursor:
            pieces.append(_md_escape(text[cursor:match.start()]))
        pieces.append(_md_code_span(match.group(0)))
        cursor = match.end()
    pieces.append(_md_escape(text[cursor:]))
    return ''.join(pieces)


def _md_table_cell(value):
    return _md_text(value).replace('|', '&#124;')


def _markdown_crash_stack(value, heading_level):
    """Render one validated structured crash-stack excerpt as Markdown."""
    # Fenced Markdown displays escaped HTML entities literally.
    excerpt = crash_stack.format_excerpt(value, annotation_arrow='→')
    issue = (crash_stack.issue_label(value)
             if isinstance(value.get('error_type'), str) else None)
    span_labels = []
    source_spans = value.get('source_spans')
    if isinstance(source_spans, (list, tuple)):
        for span in source_spans:
            if not isinstance(span, Mapping):
                continue
            part = span.get('part')
            start = span.get('start_line')
            end = span.get('end_line')
            if part is None or start is None:
                continue
            label = f'{_display(part)} {_display(start)}'
            if end is not None and end != start:
                label += f'-{_display(end)}'
            span_labels.append(label)
    caption = 'Source: ' + _display(value.get('source_log_ref'))
    if span_labels:
        caption += ' (' + '; '.join(span_labels) + ')'
    symbolization = value.get('symbolization')
    annotations = value.get('source_annotations')
    if isinstance(symbolization, Mapping) and isinstance(annotations, list):
        shown = len(value.get('head_frames', [])) + len(value.get('tail_frames', []))
        caption += (
            f'; Symbolized {len(annotations)}/{shown} frames '
            f'({_display(symbolization.get("tool"))} '
            f'{_display(symbolization.get("tool_version"))})')
    lines = ['#' * heading_level + ' Sanitizer crash stack', '']
    if issue:
        lines.extend(['Issue type: ' + _md_text(issue), ''])
    lines.extend([_md_fenced_text(excerpt), '', _md_text(caption)])
    return '\n'.join(lines)


def _row_markdown_crash_stack(row, heading_level):
    value = row.get('crash_stack')
    if not isinstance(value, Mapping):
        return ''
    try:
        return _markdown_crash_stack(value, heading_level)
    except (KeyError, TypeError, AttributeError):
        return ''


def _label_with_code(labels, value, unavailable='unavailable'):
    if not isinstance(value, str) or not value:
        return unavailable
    label = labels.get(value)
    if label is None:
        return value
    return f'{label} ({value})'


def _markdown_attribution(row, heading_level):
    """Render the independent attribution review section as safe Markdown."""
    public = _public_attribution(row)
    if public is None:
        return ''
    state = public['review_state']
    no_owner = state in _ATTRIBUTION_NO_OWNER_STATES
    state_text = _label_with_code(_ATTRIBUTION_STATE_LABELS, state)
    owner = public.get('current_owner')
    if no_owner or owner is None:
        owner_text = 'unavailable'
    else:
        owner_text = _label_with_code(_ATTRIBUTION_OWNER_LABELS, owner)
    confidence = public.get('confidence')
    if no_owner or confidence is None:
        confidence_text = 'unavailable'
    else:
        confidence_text = _label_with_code(
            _ATTRIBUTION_CONFIDENCE_LABELS, confidence)
    basis = public.get('public_basis')
    if isinstance(basis, str) and basis:
        basis_text = _md_text(basis)
    elif no_owner:
        basis_text = 'unavailable'
    else:
        basis_text = 'not provided'
    difference = public.get('public_difference')
    if isinstance(difference, str) and difference:
        difference_text = _md_text(difference)
    else:
        difference_text = 'none'
    fields = public.get('disagreement_fields')
    if isinstance(fields, (list, tuple)) and fields:
        fields_text = ', '.join(
            _label_with_code(_ATTRIBUTION_DISAGREEMENT_LABELS, field)
            for field in fields)
    else:
        fields_text = 'none'
    codes = public.get('stale_reason_codes')
    if isinstance(codes, (list, tuple)) and codes:
        codes_text = ', '.join(
            _label_with_code(_ATTRIBUTION_STALE_REASON_LABELS, code)
            for code in codes)
    else:
        codes_text = 'none'
    lines = [
        '#' * heading_level + ' Attribution review',
        '',
        f'- Review state: {state_text}',
        f'- Current owner: {owner_text}',
        f'- Confidence: {confidence_text}',
        f'- Public basis: {basis_text}',
        f'- Public difference: {difference_text}',
        f'- Disagreement fields: {fields_text}',
        '- Human pending: '
        + ('Yes' if public.get('human_pending') is True else 'No'),
        '- Needs review: '
        + ('Yes' if public.get('needs_review') is True else 'No'),
        '- Unresolved: '
        + ('Yes' if public.get('unresolved') is True else 'No'),
        f'- Stale reason codes: {codes_text}',
    ]
    return '\n'.join(lines)


def _markdown(payload):
    summary = payload['summary']
    rows = payload['rows']
    attribution_counts = _attribution_counts(rows)
    pending_ids = (_md_text(', '.join(attribution_counts['pending_ids']))
                   if attribution_counts['pending_ids'] else 'none')
    summary_bullets = '\n'.join([
        f'- Total records: {summary["total_records"]}',
        f'- Unique primaries: {summary["unique_primaries"]}',
        f'- Duplicates: {summary["duplicates"]}',
        f'- Incomplete: {summary["incomplete"]}',
        f'- Human pending attribution conflicts: '
        f'{attribution_counts["human_pending"]}',
        f'- Pending conflict IDs: {pending_ids}',
        f'- Other attribution needs review: '
        f'{attribution_counts["other_needs_review"]}',
    ])
    verdict_bullets = '\n'.join(
        f'- {name}: {count}'
        for name, count in summary['verdict_distribution'].items())
    confirmation_bullets = '\n'.join(
        f'- {name}: {count}'
        for name, count in summary['confirmation_types'].items())
    if not rows:
        records = 'No records.'
    else:
        lines = [
            '### Record overview', '',
            '| ID | Title | State | Final verdict | Confirmation type '
            '| Duplicate of |',
            '| --- | --- | --- | --- | --- | --- |',
        ]
        for row in rows:
            duplicate_of = row.get('duplicate_of')
            duplicate_text = ('none' if duplicate_of is None
                              else _md_table_cell(_display(duplicate_of)))
            lines.append('| ' + ' | '.join([
                _md_table_cell(row['id']),
                _md_table_cell(row['title']),
                _row_state(row),
                _md_table_cell(_field_text(row, 'final_verdict')),
                _md_table_cell(_field_text(row, 'confirmation_type')),
                duplicate_text,
            ]) + ' |')
        lines.extend(['', '### Record details', ''])
        for index, row in enumerate(rows, 1):
            duplicate_of = row.get('duplicate_of')
            duplicate_text = ('none' if duplicate_of is None
                              else _md_text(duplicate_of))
            lines.extend([
                f'#### Record {index}', '',
                f'- ID: {_md_text(row["id"])}',
                f'- Title: {_md_text(row["title"])}',
                f'- State: {_row_state(row)}',
                f'- Duplicate of: {duplicate_text}',
                '- Final verdict: '
                + _md_text(_field_text(row, 'final_verdict')),
                '- Confirmation type: '
                + _md_text(_field_text(row, 'confirmation_type')),
                f'- References: {_markdown_references(row)}',
                '',
            ])
            crash_stack_section = _row_markdown_crash_stack(row, 5)
            if crash_stack_section:
                lines.extend([crash_stack_section, ''])
            attribution_section = _markdown_attribution(row, 5)
            if attribution_section:
                lines.extend([attribution_section, ''])
            quality = row.get('quality')
            if isinstance(quality, Mapping):
                lines.extend([
                    '##### Quality evidence', '',
                    f'- Policy: {_md_text(quality.get("policy"))}',
                    f'- Driver profile: {_md_text(quality.get("profile"))}',
                    f'- Eligibility: {_md_text(quality.get("eligibility"))}',
                    '- Reasons: ' + _md_text(
                        ', '.join(quality.get('reasons', [])) or 'none'),
                    f'- Binding SHA-256: {_md_text(quality.get("binding_sha256"))}',
                    '',
                ])
        records = '\n'.join(lines).rstrip()
    values = {
        'SUMMARY_BULLETS': summary_bullets,
        'VERDICT_BULLETS': verdict_bullets,
        'CONFIRMATION_BULLETS': confirmation_bullets,
        'STAT_TABLES': _stat_tables_markdown(summary),
        'METADATA_SECTION': (_metadata_markdown(payload['metadata'])
                             if 'metadata' in payload else ''),
        'RECORDS': records,
    }
    template = _load_template('summary.md')
    return _fill_template(template, values, 'summary.md').rstrip() + '\n'


def _escaped(value):
    return html.escape(value, quote=True)


def _table_row(label, count):
    return (f'<tr><th scope="row">{_escaped(label)}</th>'
            f'<td>{_escaped(str(count))}</td></tr>')


def _scriptsafe(raw):
    return (raw.replace('&', '\\u0026')
               .replace('<', '\\u003c')
               .replace('>', '\\u003e')
               .replace('\u2028', '\\u2028')
               .replace('\u2029', '\\u2029'))


def _normalize_metadata(metadata):
    if metadata is None:
        return None
    if not isinstance(metadata, Mapping):
        raise ValueError('metadata must be a mapping')
    try:
        copied = _copy_json(metadata, 'metadata', set())
    except RecursionError:
        raise ValueError('metadata has excessive nesting') from None
    try:
        json.dumps(copied, ensure_ascii=False, allow_nan=False, sort_keys=True)
    except (TypeError, ValueError, RecursionError, OverflowError) as exc:
        raise ValueError(
            f'metadata cannot be serialized as JSON: {exc}') from None
    return _redact_raw_logs(copied)


def _html(payload, raw):
    summary = payload['summary']
    rows = payload['rows']
    template = _load_template('summary.html')
    if template.count('<!--DATA-->') != 1:
        raise ValueError(
            'summary.html must contain exactly one <!--DATA--> slot')
    values = {
        'SUMMARY_HTML': _summary_html(summary, rows),
        'CHART_HTML': _chart_html(summary),
        'METADATA_HTML': _metadata_html(payload.get('metadata')),
        'RECORD_ROWS_HTML': _html_record_rows(rows),
        'CATEGORY_OPTIONS_HTML': _category_options_html(rows),
        'CANONICAL_JSON_HTML': _escaped(raw),
        'EMPTY_STATE_HTML': _empty_state_html(rows),
        'RESULT_COUNT': f'Showing {len(rows)} of {len(rows)} records.',
    }
    document = _fill_template(template, values, 'summary.html')
    data_block = (SCRIPT_START + '\n' + _scriptsafe(raw) + '</script>')
    return document.replace('<!--DATA-->', data_block, 1)


def _validated_single_row(row):
    if not isinstance(row, Mapping):
        raise ValueError('row must be a mapping')
    try:
        copied = _copy_json(row, 'row 0', set())
    except RecursionError:
        raise ValueError('row 0 has excessive nesting') from None
    record_id = copied.get('id')
    if not isinstance(record_id, str) or not record_id.strip():
        raise ValueError('row 0 needs a non-empty string id')
    title = copied.get('title')
    if not isinstance(title, str) or not title.strip():
        raise ValueError('row 0 needs a non-empty string title')
    duplicate_of = copied.get('duplicate_of')
    if (duplicate_of is not None
            and (not isinstance(duplicate_of, str)
                 or not duplicate_of.strip())):
        raise ValueError(
            'row 0 duplicate_of must be null or a non-empty string')
    if duplicate_of == record_id:
        raise ValueError('row 0 duplicate_of must not reference itself')
    return _sanitize_attribution(_redact_raw_logs(copied))


def _md_fenced_json(row):
    text = json.dumps(row, ensure_ascii=False, sort_keys=True, indent=2,
                      allow_nan=False)
    return _md_fenced_text(text, 'json')


def _md_fenced_text(text, language='text'):
    text = html.escape(text, quote=False)
    longest_run = max((len(match.group(0))
                       for match in re.finditer(r'`+', text)), default=0)
    fence = '`' * max(3, longest_run + 1)
    return f'{fence}{language}\n{text}\n{fence}'


def _display_or_missing(value):
    if value is None or value == '':
        return 'missing'
    return _md_text(_display(value))


def render_finding(row):
    """Render one validated, already-redacted finding as safe Markdown.

    This single-finding detail view uses the static ``templates/finding.md``
    template.  It accepts a duplicate whose primary is not included (the
    reference is displayed, not resolved); full-report duplicate validation
    belongs to :func:`render`.  All dynamic fields are escaped for Markdown,
    including hostile HTML and GFM autolink candidates, and the available row
    JSON is shown in a dynamically sized fence with HTML escaping.  The
    caller is responsible for redaction, exactly as for :func:`render`.
    """
    canonical = _validated_single_row(row)
    row = canonical
    duplicate_of = row.get('duplicate_of')
    description = _first_value(row, ('description',))
    supporting = _collect_fields(
        row, ('supporting_evidence', 'supporting', 'supportingEvidence'))
    counter = _collect_fields(
        row, ('counter_evidence', 'counter', 'counterEvidence'))
    unknowns = _collect_fields(
        row, ('unknowns', 'unknown', 'limitations', 'limitation',
              'missing_info', 'static_limitation', 'dynamic_limitation',
              'review_reasons'))
    crash_stack_markdown = _row_markdown_crash_stack(row, 2)
    attribution_markdown = _markdown_attribution(row, 2)
    values = {
        'ID': _md_text(row['id']),
        'TITLE': _md_text(row['title']),
        'STATE': _row_state(row),
        'DUPLICATE_OF': (_md_text(duplicate_of)
                         if duplicate_of is not None else 'none'),
        'FINAL_VERDICT': _md_text(_field_text(row, 'final_verdict')),
        'CONFIRMATION': _display_or_missing(_confirmation(row)),
        'CONFIDENCE': _display_or_missing(_confidence(row)),
        'CATEGORY': _md_text(_category(row)),
        'STATIC_VERDICT': _display_or_missing(_static_verdict(row)),
        'DYNAMIC_VERDICT': _display_or_missing(_dynamic_verdict(row)),
        'DESCRIPTION': _display_or_missing(description),
        'LOCATIONS': _markdown_items(_location_lines(row)),
        'SUPPORTING': _markdown_items(supporting),
        'COUNTER': _markdown_items(counter),
        'UNKNOWNS': _markdown_items(unknowns),
        'REFERENCES': _markdown_references(row),
        'CRASH_STACK': (
            '\n' + crash_stack_markdown + '\n'
            if crash_stack_markdown else ''),
        'ATTRIBUTION_REVIEW': (
            '\n' + attribution_markdown + '\n'
            if attribution_markdown else ''),
        'ROW_JSON': _md_fenced_json(row),
    }
    template = _load_template('finding.md')
    return _fill_template(template, values, 'finding.md').rstrip() + '\n'


def render(rows, *, metadata=None):
    """Return ``{'json': ..., 'md': ..., 'html': ...}`` for a complete row list.

    ``metadata`` is optional.  When supplied it must be a JSON-safe mapping
    (for example report/skill version, environment and elapsed time).  It is
    copied and redacted like any other display data, included as an extra
    top-level ``metadata`` key in the JSON envelope, and shown in Markdown
    and HTML.  With ``metadata=None`` the envelope is exactly
    ``{'summary', 'rows'}`` for backward compatibility.

    Rendering is presentation only.  The caller must pass already-redacted
    public display rows; arbitrary free text is not sanitized and the fixed
    raw-log placeholders are not complete sanitization.  Duplicate references
    require the complete list, so filtered exports must be derived from a
    full render rather than passed back as partial rows.  Validation, summary
    semantics and output guarantees are documented in the module docstring.
    Invalid input raises ``ValueError`` naming the row.  Use
    :func:`render_finding` for a one-row Markdown detail view.
    """
    canonical = _validated_rows(rows)
    normalized_metadata = _normalize_metadata(metadata)
    for index, row in enumerate(canonical):
        try:
            json.dumps(row, ensure_ascii=False, allow_nan=False,
                       sort_keys=True)
        except (TypeError, ValueError, RecursionError, OverflowError) as exc:
            raise ValueError(
                f'row {index} cannot be serialized as JSON: {exc}') from None
    payload = {'summary': _summary(canonical), 'rows': canonical}
    if normalized_metadata is not None:
        payload['metadata'] = normalized_metadata
    try:
        raw = json.dumps(payload, ensure_ascii=False, indent=2,
                         allow_nan=False, sort_keys=True) + '\n'
    except (TypeError, ValueError, RecursionError, OverflowError) as exc:
        raise ValueError(
            f'report data cannot be serialized as JSON: {exc}') from None
    return {
        'json': raw,
        'md': _markdown(payload),
        'html': _html(payload, raw),
    }

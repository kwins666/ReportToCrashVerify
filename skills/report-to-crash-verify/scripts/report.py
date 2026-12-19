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
    ``confirmation_types`` separately counts the exact supplied
    ``confirmation_type`` strings over unique primaries; missing or
    unrecognized values are ignored there and do not affect completeness.

Markdown output
---------------
``md`` is a readable summary and per-row view (id, title, state, duplicate
reference, final verdict, confirmation type and evidence references).  Plain
dynamic text is HTML-escaped and inline markdown punctuation is
backslash-escaped; newlines become character references.  Bare GFM autolink
candidates (``http://``, ``https://``, ``www.`` and email patterns) are
wrapped in renderer-created code spans using a dynamically sized backtick
fence, so GFM cannot turn row data into links.  Text inside those code spans
is literal and compliant Markdown renderers HTML-escape code span content.
Apart from those autolink-neutralizing code spans, hostile report text cannot
become raw HTML, links, images, emphasis or code spans.  The output contains
no raw HTML and no remote resources.

HTML output
-----------
``html`` is one self-contained document with inline CSS, a visible summary,
the same per-row view and a safely HTML-escaped ``<pre>`` copy of the
canonical JSON.  The canonical payload is also embedded as JSON in a single
``<script type="application/json" data-rows>`` block with ``&``, ``<``, ``>``
and line-separator characters escaped, so report text cannot close the block
or inject markup.  There is no executable JavaScript and no network access.
"""

import html
import json
import math
import re
from collections.abc import Mapping


VERDICTS = (
    'CONFIRMED',
    'LIKELY_TRUE',
    'INCONCLUSIVE',
    'LIKELY_FALSE',
    'FALSE_POSITIVE',
)

CONFIRMATION_TYPES = ('STATIC_ONLY', 'DYNAMIC_ONLY', 'BOTH', 'NONE')

SCRIPT_START = '<script type="application/json" data-rows>'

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
        canonical.append(_redact_raw_logs(copied))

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
    return _display(row[key])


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


def _md_escape(text):
    text = text.replace('\\', '\\\\')
    for character in '`*_{}[]~$':
        text = text.replace(character, '\\' + character)
    text = html.escape(text, quote=True)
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


def _markdown(payload):
    summary = payload['summary']
    lines = [
        '# Evidence summary', '',
        '## Summary', '',
        f'- Total records: {summary["total_records"]}',
        f'- Unique primaries: {summary["unique_primaries"]}',
        f'- Duplicates: {summary["duplicates"]}',
        f'- Incomplete: {summary["incomplete"]}',
        '',
        '### Final verdict distribution', '',
    ]
    lines.extend(f'- {name}: {count}'
                 for name, count in summary['verdict_distribution'].items())
    lines.extend(['', '### Confirmation types', ''])
    lines.extend(f'- {name}: {count}'
                 for name, count in summary['confirmation_types'].items())
    lines.extend(['', '## Records', ''])
    rows = payload['rows']
    if not rows:
        lines.append('No records.')
    for index, row in enumerate(rows, 1):
        duplicate_of = row.get('duplicate_of')
        duplicate_text = ('none' if duplicate_of is None
                          else _md_text(duplicate_of))
        lines.extend([
            f'### Record {index}', '',
            f'- ID: {_md_text(row["id"])}',
            f'- Title: {_md_text(row["title"])}',
            f'- State: {_row_state(row)}',
            f'- Duplicate of: {duplicate_text}',
            f'- Final verdict: {_md_text(_field_text(row, "final_verdict"))}',
            '- Confirmation type: '
            + _md_text(_field_text(row, 'confirmation_type')),
            f'- References: {_markdown_references(row)}',
            '',
        ])
    return '\n'.join(lines).rstrip() + '\n'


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


def _html(payload, raw):
    summary = payload['summary']
    rows = payload['rows']
    parts = [
        '<!doctype html>',
        '<html lang="en">',
        '<head>',
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<title>Evidence summary</title>',
        '<style>',
        'body { font-family: system-ui, sans-serif; line-height: 1.5;'
        ' margin: 2rem; }',
        'main { max-width: 72rem; }',
        'table { border-collapse: collapse; margin: 1rem 0; width: 100%; }',
        'th, td { border: 1px solid #888; padding: 0.35rem 0.5rem;'
        ' text-align: left; vertical-align: top; }',
        'thead th { background: #eee; }',
        'pre { background: #f6f6f6; padding: 1rem; white-space: pre-wrap;'
        ' overflow-wrap: anywhere; }',
        '</style>',
        '</head>',
        '<body>',
        '<main>',
        '<h1>Evidence summary</h1>',
        '<section>',
        '<h2>Summary</h2>',
        '<table>',
        '<tbody>',
    ]
    parts.extend([
        _table_row('Total records', summary['total_records']),
        _table_row('Unique primaries', summary['unique_primaries']),
        _table_row('Duplicates', summary['duplicates']),
        _table_row('Incomplete', summary['incomplete']),
        '</tbody>',
        '</table>',
        '<h3>Final verdict distribution</h3>',
        '<table>',
        '<thead><tr><th>Verdict</th><th>Count</th></tr></thead>',
        '<tbody>',
    ])
    parts.extend(_table_row(name, count)
                 for name, count in summary['verdict_distribution'].items())
    parts.extend([
        '</tbody>',
        '</table>',
        '<h3>Confirmation types</h3>',
        '<table>',
        '<thead><tr><th>Confirmation type</th><th>Count</th></tr></thead>',
        '<tbody>',
    ])
    parts.extend(_table_row(name, count)
                 for name, count in summary['confirmation_types'].items())
    parts.extend([
        '</tbody>',
        '</table>',
        '</section>',
        '<section>',
        '<h2>Records</h2>',
    ])
    if not rows:
        parts.append('<p>No records.</p>')
    else:
        parts.extend([
            '<table>',
            '<thead><tr>'
            '<th>ID</th><th>Title</th><th>State</th>'
            '<th>Duplicate of</th><th>Final verdict</th>'
            '<th>Confirmation type</th><th>References</th>'
            '</tr></thead>',
            '<tbody>',
        ])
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
                _html_references(row),
            ]
            parts.append(
                '<tr>' + ''.join(f'<td>{_escaped(cell)}</td>'
                                 for cell in cells) + '</tr>')
        parts.extend(['</tbody>', '</table>'])
    parts.extend([
        '</section>',
        '<section>',
        '<h2>Canonical JSON</h2>',
        '<details>',
        '<summary>Show the canonical data</summary>',
        f'<pre>{_escaped(raw)}</pre>',
        '</details>',
        '</section>',
        f'{SCRIPT_START}',
        _scriptsafe(raw),
        '</script>',
        '</main>',
        '</body>',
        '</html>',
    ])
    return '\n'.join(parts) + '\n'


def render(rows):
    """Return ``{'json': ..., 'md': ..., 'html': ...}`` for a complete row list.

    Rendering is presentation only.  The caller must pass already-redacted
    public display rows; arbitrary free text is not sanitized and the fixed
    raw-log placeholders are not complete sanitization.  Duplicate references
    require the complete list, so filtered exports must be derived from a
    full render rather than passed back as partial rows.  Validation, summary
    semantics and output guarantees are documented in the module docstring.
    Invalid input raises ``ValueError`` naming the row.
    """
    canonical = _validated_rows(rows)
    for index, row in enumerate(canonical):
        try:
            json.dumps(row, ensure_ascii=False, allow_nan=False,
                       sort_keys=True)
        except (TypeError, ValueError, RecursionError, OverflowError) as exc:
            raise ValueError(
                f'row {index} cannot be serialized as JSON: {exc}') from None
    payload = {'summary': _summary(canonical), 'rows': canonical}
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

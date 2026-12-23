"""Normalize report claims into traceable findings without dereferencing them.

Public intake API
-----------------
``claims(doc)``
    Return intermediate ``(source_ref, message_text)`` pairs from an in-memory
    SARIF mapping.  Only results with a usable message are returned; a message
    may use ``message.text`` or, when text is absent or blank,
    ``message.markdown``.  The exact selected string is preserved.

``sarif_claim(doc, run_index, result_index, *, version=None, origin='REPORT',
supplements=())``
    Build one pre-registration claim candidate from a SARIF result.  The
    candidate carries a context identity only when rule, type/CWE and every
    source location are complete and certain.

``json_claim(doc, pointer, context, *, version=None, origin='REPORT',
supplements=())``
    Resolve an RFC 6901 JSON Pointer in memory and combine the exact string at
    that pointer with caller-supplied context.  A missing pointer, non-string
    target, missing context or missing location is never repaired by guessing.
    The root pointer ``""`` is recorded as the URI-fragment spelling ``"#"``
    because ``source_ref`` must be non-blank.

``text_claim(segment, *, source='MARKDOWN', version=None, origin='REPORT',
supplements=())``
    Wrap a role-supplied natural-language or Markdown segment.  A segment is a
    mapping with ``source_ref`` and exact ``original_text`` plus optional
    ``context``.  No headings, line numbers, paths, types or CWE values are
    guessed from the text.

``normalize_claims(candidates)``
    Register candidates through :func:`records.register`, preserving IDs,
    duplicate links and every candidate's context.  Returns an
    :class:`IntakeResult`.  Candidates without usable claim text or source
    reference are kept separately in ``result.unresolved`` with an explicit
    reason and are never passed to ``records.register``.

``normalize_sarif``, ``normalize_json`` and ``normalize_text`` (plus
``normalize_markdown``) are the format adapters returning ``IntakeResult``.

A pre-registration candidate is a mapping with ``source_ref``, ``text``,
``source``, ``origin``, ``version``, ``title``, ``description``,
``classification``, ``locations``, ``missing_fields``, ``readiness``,
``parse_confidence``, ``supplements``, ``rejected_locations`` and
``ambiguity``.  ``identity`` is present only when context is complete.  Once
registered, a finding also has the stable ``id``, ``original_text`` and
``duplicate_of`` fields.  The finding schemas under ``schemas/`` are the final
contract; ``validate_document('finding', finding)`` checks one.

Context mapping
---------------
The JSON and natural-language adapters accept an optional ``context`` mapping
with any of:

* ``version`` -- caller-supplied source version (never inferred from a report
  or document); omit it and the finding is at best ``PARTIAL``.
* ``classification`` -- mapping with ``type``, ``cwe``, ``severity``,
  ``rule_id``, ``rule_index``, ``message_id``, ``level``, ``help_uri``,
  ``tags``, ``rule_properties`` and ``result_properties``.  The same names can
  also be supplied directly on the context.
* ``locations`` -- a list of location mappings, or ``location`` for one.
  A location has a project-relative ``path`` and optional ``function``,
  ``start_line``, ``start_column``, ``end_line``, ``end_column``,
  ``logical_locations``, ``message`` and ``snippet``.  A flat context with a
  ``path`` (and optional location keys) is also accepted.  Only safe relative
  paths without absolute prefixes, URL schemes, backslashes, encoded traversal
  or ``..`` segments are accepted; nothing is opened or resolved on disk.
* ``ambiguity`` -- ``ambiguous`` may be true or a reason string/list; a
  ``candidates`` list (also accepted as ``candidate_locations``) retains
  candidate locations and marks two or more candidates as ``AMBIGUOUS``.
* ``title`` and ``description`` -- optional display text.  Otherwise the title
  is the first non-blank line and the description is the exact claim text.
* ``report_evidence`` -- optional list of report-cited evidence references
  (for example a report attachment pointer).  It is copied verbatim and never
  dereferenced.
* ``origin`` -- ``REPORT`` (default) or ``SUPPLEMENT``.
* ``supplements`` -- supplement references with ``source``, ``source_ref`` and
  optional text/title; every such reference is marked ``origin: SUPPLEMENT``.
* ``rejected_locations`` and ``extensions`` -- already flagged unsafe
  references and preserved unknown fields.

Readiness never means truth.  ``READY`` needs claim text, at least one safe
located path with a start line, a type or CWE, a known version and no missing
or uncertain context.  ``PARTIAL`` is locatable but has missing or rejected
context.  ``AMBIGUOUS`` has multiple or explicitly uncertain candidates.
``UNRESOLVED`` has no usable claim text or no usable location.  A missing
message or unreadable JSON target is kept in ``IntakeResult.unresolved`` with
a reason instead of fabricating claim text.

Identity and duplicate handling
-------------------------------
A finding receives an ``identity`` mapping only when it has a stable rule
identifier (``rule_id``, or ``rule_index`` together with ``run_index``), a
``type`` or at least one parsed CWE, every source location as a safe path with
``start_line``, and no rejected or ambiguous location.  The identity contains
the rule fields, type, CWE list and every location (including related
locations, function/logical location and region coordinates, treated as an
unordered set).  Missing or uncertain context omits ``identity``; because
candidates also carry other metadata, :func:`records.register` never falls
back to text-only merging for them.  Only exact text plus an equal canonical
identity merges.  External URIs, absolute paths and traversing paths are
reported in ``rejected_locations`` and are never fetched or opened.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

import records


SOURCES = frozenset({'SARIF', 'JSON', 'MARKDOWN', 'NATURAL_LANGUAGE'})
ORIGINS = frozenset({'REPORT', 'SUPPLEMENT'})
READINESS_VALUES = frozenset({'READY', 'PARTIAL', 'AMBIGUOUS', 'UNRESOLVED'})
CONFIDENCE_VALUES = frozenset({'HIGH', 'MEDIUM', 'LOW'})

SCHEMA_DIR = Path(__file__).resolve().parent.parent / 'schemas'
SCHEMA_KINDS = frozenset({'finding', 'evidence', 'verdict'})

_CWE_RE = re.compile(
    r'(?i)(?:^|[^A-Za-z0-9])cwe[-_ ]?0*([0-9]{1,6})(?:$|[^0-9])')
_SCHEME_RE = re.compile(r'^[A-Za-z][A-Za-z0-9+.-]*:')
_ARRAY_INDEX_RE = re.compile(r'0|[1-9][0-9]*\Z')
_ODD_SEPARATORS = frozenset(
    '\\\u2215\u2044\u29f5\uff0f\uff3c\uff5c\ufe68\u2216')

_CLASSIFICATION_KEYS = (
    'type', 'cwe', 'severity', 'rule_id', 'rule_index', 'message_id',
    'level', 'help_uri', 'tags', 'rule_properties', 'result_properties',
    'run_index',
)
_CLASSIFICATION_ALIASES = {
    'ruleId': 'rule_id',
    'ruleIndex': 'rule_index',
    'messageId': 'message_id',
    'helpUri': 'help_uri',
    'ruleProperties': 'rule_properties',
    'resultProperties': 'result_properties',
    'runIndex': 'run_index',
}
_LOCATION_KEYS = {
    'path', 'uri', 'function', 'start_line', 'start_column', 'end_line',
    'end_column', 'logical_locations', 'role', 'message', 'snippet',
    # Accepted input aliases; normalized locations always use snake_case.
    'line', 'column', 'startLine', 'startColumn', 'endLine', 'endColumn',
}
_ALIASES = {
    'line': 'start_line',
    'column': 'start_column',
    'startLine': 'start_line',
    'startColumn': 'start_column',
    'endLine': 'end_line',
    'endColumn': 'end_column',
}
_CONTEXT_KEYS = {
    'classification', 'locations', 'location', 'candidates',
    'candidate_locations', 'ambiguous', 'version', 'origin', 'supplements',
    'title', 'description', 'report_evidence', 'rejected_locations', 'extensions',
    'message_field',
} | set(_CLASSIFICATION_KEYS) | _LOCATION_KEYS | set(_CLASSIFICATION_ALIASES)

_SARIF_RESULT_KEYS = {
    'ruleId', 'ruleIndex', 'messageId', 'level', 'message', 'locations',
    'relatedLocations', 'properties', 'rule', 'helpUri', 'kind',
}


@dataclass
class IntakeResult:
    """Result of registering candidates: findings plus skipped diagnostics."""

    findings: list = field(default_factory=list)
    unresolved: list = field(default_factory=list)

    def as_dict(self):
        """Return a JSON-friendly view with independent list copies."""
        return {'findings': list(self.findings), 'unresolved': list(self.unresolved)}


class _LocationProblem(ValueError):
    """Internal path/location validation error with a stable reason code."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _nonblank(value):
    return isinstance(value, str) and bool(value.strip())


def _nonneg_int(value):
    return type(value) is int and value >= 0


def _positive_int(value, reason='INVALID_REGION'):
    if value is None:
        return None
    if type(value) is not int or value < 1:
        raise _LocationProblem(reason)
    return value


def _path_problem(value):
    """Return ``(decoded_path, None)`` or ``(None, reason_code)``."""
    if not isinstance(value, str) or not value.strip():
        return None, 'INVALID_PATH'
    if '\\' in value:
        return None, 'UNSAFE_PATH_BACKSLASH'
    decoded = unquote(value)
    if '%' in decoded:
        return None, 'UNSAFE_PATH_ENCODING'
    if '\\' in decoded:
        return None, 'UNSAFE_PATH_BACKSLASH'
    if any(ord(char) < 32 or ord(char) == 127 for char in decoded):
        return None, 'UNSAFE_PATH_CONTROL'
    if any(char in _ODD_SEPARATORS for char in decoded):
        return None, 'UNSAFE_PATH_SEPARATOR'
    if decoded.startswith('/') or decoded.startswith('~'):
        return None, 'UNSAFE_PATH_ABSOLUTE'
    if _SCHEME_RE.match(decoded) or _SCHEME_RE.match(value):
        return None, 'UNSAFE_PATH_URL'
    segments = decoded.split('/')
    if '..' in segments:
        return None, 'UNSAFE_PATH_TRAVERSAL'
    if any(segment == '' for segment in segments):
        return None, 'INVALID_PATH'
    return decoded, None


def safe_relative_path(value):
    """Return a decoded safe relative path or raise ``ValueError``.

    The check is purely lexical and in memory: it rejects absolute paths, URL
    schemes, backslashes, control characters, encoded traversal and ``..``
    segments.  It never touches the filesystem.
    """
    path, reason = _path_problem(value)
    if reason is not None:
        raise ValueError(reason)
    return path


def _copy_mapping(value):
    if isinstance(value, Mapping):
        return copy.deepcopy(dict(value))
    return {}


def _iter_strings(value):
    if isinstance(value, str):
        if value:
            yield value
    elif isinstance(value, (list, tuple)):
        for item in value:
            if isinstance(item, str) and item:
                yield item


def _cwes_from_value(value):
    cwes = set()
    for text in _iter_strings(value):
        for match in _CWE_RE.finditer(text):
            cwes.add('CWE-' + str(int(match.group(1))))
    return cwes


def _dedupe_strings(values):
    seen, result = set(), []
    for value in values:
        if isinstance(value, str) and value not in seen:
            seen.add(value)
            result.append(value)
    return result


def _normalize_classification(nested, flat):
    nested = nested if isinstance(nested, Mapping) else {}
    flat = flat if isinstance(flat, Mapping) else {}

    def pick(name):
        if name in flat:
            return flat[name]
        if name in nested:
            return nested[name]
        alias = next((key for key, target in _CLASSIFICATION_ALIASES.items()
                      if target == name), None)
        if alias is not None:
            if alias in flat:
                return flat[alias]
            if alias in nested:
                return nested[alias]
        return None

    rule_properties = _copy_mapping(pick('rule_properties'))
    result_properties = _copy_mapping(pick('result_properties'))

    def property_text(name):
        for properties in (result_properties, rule_properties):
            value = properties.get(name)
            if _nonblank(value):
                return value
        return None

    type_value = pick('type')
    type_value = type_value if _nonblank(type_value) else property_text('type')
    severity = pick('severity')
    severity = severity if _nonblank(severity) else property_text('severity')

    tags = []
    for value in (pick('tags'), rule_properties.get('tags'),
                  result_properties.get('tags')):
        tags.extend(_iter_strings(value))
    tags = _dedupe_strings(tag for tag in tags if tag.strip())

    cwes = set()
    for value in (pick('cwe'), rule_properties.get('cwe'),
                  result_properties.get('cwe')):
        cwes |= _cwes_from_value(value)
    for tag in tags:
        cwes |= _cwes_from_value(tag)

    rule_id = pick('rule_id')
    message_id = pick('message_id')
    level = pick('level')
    help_uri = pick('help_uri')
    rule_index = pick('rule_index')
    run_index = pick('run_index')

    classification = {
        'type': type_value if _nonblank(type_value) else None,
        'cwe': sorted(cwes, key=lambda item: int(item.split('-')[1])),
        'severity': severity if _nonblank(severity) else None,
        'rule_id': rule_id if _nonblank(rule_id) else None,
        'rule_index': rule_index if _nonneg_int(rule_index) else None,
        'message_id': message_id if _nonblank(message_id) else None,
        'level': level if _nonblank(level) else None,
        'help_uri': help_uri if _nonblank(help_uri) else None,
        'tags': tags,
        'rule_properties': rule_properties,
        'result_properties': result_properties,
        'run_index': run_index if _nonneg_int(run_index) else None,
    }
    return classification


def _raw_location_value(raw, name):
    if name in raw:
        return raw[name]
    for alias, target in _ALIASES.items():
        if target == name and alias in raw:
            return raw[alias]
    return None


def _normalize_location(raw, role=None):
    if not isinstance(raw, Mapping):
        raise _LocationProblem('INVALID_LOCATION')
    candidate_path = raw.get('path')
    if candidate_path is None:
        candidate_path = raw.get('uri')
    if candidate_path is None:
        raise _LocationProblem('MISSING_PATH')
    path, reason = _path_problem(candidate_path)
    if reason is not None:
        raise _LocationProblem(reason)

    selected_role = role if role is not None else raw.get('role', 'primary')
    if selected_role not in {'primary', 'related', 'candidate'}:
        raise _LocationProblem('INVALID_ROLE')

    function = raw.get('function')
    if function is not None and not _nonblank(function):
        raise _LocationProblem('INVALID_FUNCTION')

    raw_logical = raw.get('logical_locations', [])
    if raw_logical is None:
        raw_logical = []
    if not isinstance(raw_logical, (list, tuple)):
        raise _LocationProblem('INVALID_LOGICAL_LOCATIONS')
    logical_locations = []
    for item in raw_logical:
        if not isinstance(item, Mapping):
            raise _LocationProblem('INVALID_LOGICAL_LOCATIONS')
        logical_locations.append({
            key: copy.deepcopy(item[key])
            for key in ('name', 'fullyQualifiedName', 'kind', 'decoratedName')
            if key in item and isinstance(item[key], str)
        })
    if function is None and logical_locations:
        first = logical_locations[0]
        function = first.get('fullyQualifiedName') or first.get('name')
        if not _nonblank(function):
            function = None

    start_line = _positive_int(_raw_location_value(raw, 'start_line'))
    start_column = _positive_int(_raw_location_value(raw, 'start_column'))
    end_line = _positive_int(_raw_location_value(raw, 'end_line'))
    end_column = _positive_int(_raw_location_value(raw, 'end_column'))
    if start_line is not None and end_line is not None and end_line < start_line:
        raise _LocationProblem('INVALID_REGION')
    if (start_line is not None and end_line == start_line
            and start_column is not None and end_column is not None
            and end_column < start_column):
        raise _LocationProblem('INVALID_REGION')

    message = raw.get('message')
    snippet = raw.get('snippet')
    return {
        'path': path,
        'role': selected_role,
        'function': function if _nonblank(function) else None,
        'start_line': start_line,
        'start_column': start_column,
        'end_line': end_line,
        'end_column': end_column,
        'logical_locations': logical_locations,
        'message': message if isinstance(message, str) else None,
        'snippet': snippet if isinstance(snippet, str) else None,
    }


def _normalize_supplements(items):
    if items is None:
        return []
    if isinstance(items, Mapping):
        items = [items]
    if not isinstance(items, (list, tuple)):
        raise ValueError('supplements must be a list of mappings')
    result = []
    for item in items:
        if not isinstance(item, Mapping):
            raise ValueError('supplement must be a mapping')
        source = item.get('source')
        source_ref = item.get('source_ref')
        if source not in SOURCES or not _nonblank(source_ref):
            raise ValueError('supplement needs a valid source and source_ref')
        if 'origin' in item and item['origin'] != 'SUPPLEMENT':
            raise ValueError('supplement origin must be SUPPLEMENT')
        if 'text' in item and not isinstance(item['text'], str):
            raise ValueError('supplement text must be a string')
        normalized = copy.deepcopy(dict(item))
        normalized['source'] = source
        normalized['source_ref'] = source_ref
        normalized['origin'] = 'SUPPLEMENT'
        result.append(normalized)
    return result


def _derive_title(text):
    if not isinstance(text, str):
        return None
    for line in text.splitlines():
        if line.strip():
            return line.strip()
    return None


def _identity_for(classification, locations, ambiguity, rejected_locations):
    if ambiguity or rejected_locations or not locations:
        return None
    if any(location['role'] == 'candidate' for location in locations):
        return None
    if any(location.get('start_line') is None for location in locations):
        return None
    rule_ok = _nonblank(classification.get('rule_id')) or (
        classification.get('rule_index') is not None
        and classification.get('run_index') is not None)
    if not rule_ok:
        return None
    if not (classification.get('type') or classification.get('cwe')):
        return None

    identity_locations = []
    for location in locations:
        identity_locations.append({
            'path': location['path'],
            'role': location['role'],
            'function': location.get('function'),
            'start_line': location.get('start_line'),
            'start_column': location.get('start_column'),
            'end_line': location.get('end_line'),
            'end_column': location.get('end_column'),
            'logical_locations': copy.deepcopy(
                location.get('logical_locations', [])),
        })
    unique = {}
    for location in identity_locations:
        key = json.dumps(location, sort_keys=True, separators=(',', ':'),
                         ensure_ascii=False)
        unique[key] = location
    ordered_locations = [unique[key] for key in sorted(unique)]
    return {
        'rule': {
            'id': classification.get('rule_id') or None,
            'index': classification.get('rule_index'),
            'message_id': classification.get('message_id'),
            'run_index': classification.get('run_index'),
        },
        'type': classification.get('type'),
        'cwe': list(classification.get('cwe', [])),
        'locations': ordered_locations,
    }


def _build_candidate(*, text, source_ref, source, context, default_version=None,
                     default_origin='REPORT', supplements=(), message_field=None,
                     reason=None):
    if source not in SOURCES:
        raise ValueError('invalid source')
    if default_origin not in ORIGINS:
        raise ValueError('invalid origin')
    context_is_mapping = isinstance(context, Mapping)
    ctx = dict(context) if context_is_mapping else {}
    context_missing = not context_is_mapping or not ctx

    missing = []
    if not _nonblank(text):
        missing.append('text')
    if context_missing:
        missing.append('context')

    origin = ctx.get('origin', default_origin)
    if origin not in ORIGINS:
        raise ValueError('invalid origin')
    if 'version' in ctx:
        raw_version = ctx.get('version')
    else:
        raw_version = default_version
    version = raw_version if _nonblank(raw_version) else None

    nested_classification = ctx.get('classification', {})
    if not isinstance(nested_classification, Mapping):
        nested_classification = {}
    classification = _normalize_classification(nested_classification, ctx)

    raw_locations = []
    if 'locations' in ctx:
        value = ctx.get('locations')
        if isinstance(value, Mapping):
            raw_locations.append(value)
        elif isinstance(value, (list, tuple)):
            raw_locations.extend(value)
        elif value is not None:
            missing.append('location')
    elif 'location' in ctx:
        value = ctx.get('location')
        if isinstance(value, Mapping):
            raw_locations.append(value)
        elif isinstance(value, (list, tuple)):
            raw_locations.extend(value)
        elif value is not None:
            missing.append('location')
    elif any(key in ctx for key in _LOCATION_KEYS):
        raw_locations.append({
            key: ctx[key] for key in _LOCATION_KEYS if key in ctx
        })

    rejected_locations = []
    raw_rejected = ctx.get('rejected_locations')
    if raw_rejected is None:
        raw_rejected = []
    elif isinstance(raw_rejected, Mapping):
        raw_rejected = [raw_rejected]
    elif not isinstance(raw_rejected, (list, tuple)):
        raw_rejected = []
        rejected_locations.append({'reason': 'INVALID_REJECTED_LOCATIONS'})
    for item in raw_rejected:
        if isinstance(item, Mapping):
            entry = copy.deepcopy(dict(item))
            if not _nonblank(entry.get('reason')):
                entry['reason'] = 'INVALID_REJECTED_LOCATION'
            rejected_locations.append(entry)
        else:
            rejected_locations.append({'reason': 'INVALID_REJECTED_LOCATION'})

    locations = []
    for raw in raw_locations:
        try:
            locations.append(_normalize_location(raw))
        except _LocationProblem as exc:
            entry = {'reason': exc.reason}
            if isinstance(raw, Mapping):
                if _nonblank(raw.get('path')):
                    entry['ref'] = raw['path']
                elif _nonblank(raw.get('uri')):
                    entry['ref'] = raw['uri']
            rejected_locations.append(entry)

    candidates = ctx.get('candidates', ctx.get('candidate_locations'))
    candidate_count = 0
    if candidates is not None:
        if isinstance(candidates, Mapping):
            candidates = [candidates]
        elif not isinstance(candidates, (list, tuple)):
            rejected_locations.append({'reason': 'INVALID_CANDIDATES'})
            candidates = []
        for raw in candidates:
            candidate_count += 1
            if not isinstance(raw, Mapping):
                rejected_locations.append({'reason': 'INVALID_CANDIDATE'})
                continue
            try:
                locations.append(_normalize_location(raw, role='candidate'))
            except _LocationProblem as exc:
                entry = {'reason': exc.reason}
                if _nonblank(raw.get('path')):
                    entry['ref'] = raw['path']
                elif _nonblank(raw.get('uri')):
                    entry['ref'] = raw['uri']
                rejected_locations.append(entry)

    ambiguity = []
    ambiguous = ctx.get('ambiguous')
    if ambiguous is True:
        ambiguity.append('AMBIGUOUS_CONTEXT')
    elif isinstance(ambiguous, str) and ambiguous.strip():
        ambiguity.append(ambiguous)
    elif isinstance(ambiguous, (list, tuple)):
        for item in ambiguous:
            if isinstance(item, str) and item.strip():
                if item not in ambiguity:
                    ambiguity.append(item)
            elif 'AMBIGUOUS_CONTEXT' not in ambiguity:
                ambiguity.append('AMBIGUOUS_CONTEXT')
    elif ambiguous is not None and ambiguous is not False:
        ambiguity.append('AMBIGUOUS_CONTEXT')
    if candidate_count > 1:
        ambiguity.append('MULTIPLE_CANDIDATES')
    ambiguity = _dedupe_strings(ambiguity)
    if (not ambiguity
            and any(location.get('role') == 'candidate'
                    for location in locations)):
        ambiguity.append('CANDIDATE_LOCATION')

    if not locations:
        missing.append('location')
    else:
        if any(location.get('start_line') is None for location in locations):
            missing.append('location.start_line')
    if rejected_locations:
        missing.append('location.rejected')
    if not (classification.get('type') or classification.get('cwe')):
        missing.append('classification')
    if version is None:
        missing.append('version')
    missing = sorted(set(missing))

    if not _nonblank(text) or not locations:
        readiness = 'UNRESOLVED'
    elif ambiguity:
        readiness = 'AMBIGUOUS'
    elif missing:
        readiness = 'PARTIAL'
    else:
        readiness = 'READY'
    parse_confidence = {
        'READY': 'HIGH', 'PARTIAL': 'MEDIUM', 'AMBIGUOUS': 'LOW',
        'UNRESOLVED': 'LOW',
    }[readiness]

    title = ctx.get('title')
    if not _nonblank(title):
        title = _derive_title(text)
    description = ctx.get('description')
    if not _nonblank(description):
        description = text
    report_evidence = None
    if 'report_evidence' in ctx:
        raw_evidence = ctx.get('report_evidence')
        if (isinstance(raw_evidence, (list, tuple))
                and all(_nonblank(item) for item in raw_evidence)):
            report_evidence = _dedupe_strings(raw_evidence)

    supplement_items = []
    if supplements is not None:
        if isinstance(supplements, Mapping):
            supplement_items.append(supplements)
        elif isinstance(supplements, (list, tuple)):
            supplement_items.extend(supplements)
        else:
            raise ValueError('supplements must be a list of mappings')
    context_supplements = ctx.get('supplements')
    if context_supplements is not None:
        if isinstance(context_supplements, Mapping):
            supplement_items.append(context_supplements)
        elif isinstance(context_supplements, (list, tuple)):
            supplement_items.extend(context_supplements)
        else:
            raise ValueError('supplements must be a list of mappings')
    normalized_supplements = _normalize_supplements(supplement_items)

    extensions = {}
    context_extensions = ctx.get('extensions')
    if isinstance(context_extensions, Mapping):
        extensions.update(copy.deepcopy(dict(context_extensions)))
    for key, value in ctx.items():
        if key not in _CONTEXT_KEYS:
            extensions[key] = copy.deepcopy(value)

    candidate = {
        'source_ref': source_ref,
        'text': text,
        'source': source,
        'origin': origin,
        'version': version,
        'title': title,
        'description': description,
        'classification': classification,
        'locations': locations,
        'readiness': readiness,
        'missing_fields': missing,
        'parse_confidence': parse_confidence,
        'supplements': normalized_supplements,
        'rejected_locations': rejected_locations,
        'ambiguity': ambiguity,
    }
    if message_field is not None:
        candidate['message_field'] = message_field
    if report_evidence is not None:
        candidate['report_evidence'] = report_evidence
    if extensions:
        candidate['extensions'] = extensions

    identity = _identity_for(classification, locations, ambiguity,
                             rejected_locations)
    if identity is not None:
        candidate['identity'] = identity
    if reason is not None:
        candidate['reason'] = reason
    return candidate


def normalize_claims(candidates):
    """Register candidates with :mod:`records` and retain skipped reasons."""
    pending, unresolved = [], []
    for item in candidates:
        if not isinstance(item, Mapping):
            unresolved.append({
                'source': None, 'source_ref': None, 'origin': None,
                'text': None, 'readiness': 'UNRESOLVED',
                'reason': 'INVALID_CLAIM', 'missing_fields': [],
            })
            continue
        candidate = copy.deepcopy(dict(item))
        reason = candidate.pop('reason', None)
        missing = list(candidate.get('missing_fields', []))
        if not _nonblank(candidate.get('source_ref')):
            if 'source_ref' not in missing:
                missing.append('source_ref')
            candidate['missing_fields'] = missing
            candidate['readiness'] = 'UNRESOLVED'
            candidate['reason'] = reason or 'INVALID_SOURCE_REF'
            unresolved.append(candidate)
            continue
        if not _nonblank(candidate.get('text')):
            if 'text' not in missing:
                missing.append('text')
            candidate['missing_fields'] = missing
            candidate['readiness'] = 'UNRESOLVED'
            candidate['reason'] = reason or 'MISSING_CLAIM_TEXT'
            unresolved.append(candidate)
            continue
        pending.append(candidate)

    rows = records.register(pending)
    for row in rows:
        row['text'] = row['original_text']
        validate_document('finding', row)
    return IntakeResult(rows, unresolved)


def _runs(doc):
    if not isinstance(doc, Mapping) or not isinstance(doc.get('runs'), list):
        raise ValueError('SARIF document needs an in-memory runs list')
    return doc['runs']


def _results(run):
    if not isinstance(run, Mapping):
        return []
    results = run.get('results', [])
    if not isinstance(results, list):
        raise ValueError('SARIF results must be a list')
    return results


def _message(item):
    if not isinstance(item, Mapping):
        return None, None
    message = item.get('message')
    if not isinstance(message, Mapping):
        return None, None
    for name in ('text', 'markdown'):
        value = message.get(name)
        if isinstance(value, str) and value.strip():
            return value, name
    return None, None


def claims(doc):
    """Return exact ``(result_pointer, message_text)`` pairs from SARIF."""
    rows = []
    for i, run in enumerate(_runs(doc)):
        for j, item in enumerate(_results(run)):
            text, _ = _message(item)
            if text is not None:
                rows.append((f'/runs/{i}/results/{j}', text))
    return rows


def _sarif_artifact_uri(run, artifact):
    uri = artifact.get('uri')
    base_id = artifact.get('uriBaseId')
    if not _nonblank(uri) and _nonneg_int(artifact.get('index')):
        artifacts = run.get('artifacts', [])
        if isinstance(artifacts, list) and artifact['index'] < len(artifacts):
            artifact_ref = artifacts[artifact['index']]
            if isinstance(artifact_ref, Mapping):
                location = artifact_ref.get('location')
                if isinstance(location, Mapping):
                    uri = location.get('uri')
                    if base_id is None:
                        base_id = location.get('uriBaseId')
    return uri, base_id


def _sarif_location(run, raw, role):
    """Return ``(raw_location_or_None, rejected_entry_or_None)``."""
    if not isinstance(raw, Mapping):
        return None, {'reason': 'INVALID_LOCATION'}
    physical = raw.get('physicalLocation')
    if physical is None:
        return None, {'reason': 'MISSING_ARTIFACT_LOCATION'}
    if not isinstance(physical, Mapping):
        return None, {'reason': 'INVALID_PHYSICAL_LOCATION'}
    artifact = physical.get('artifactLocation')
    if not isinstance(artifact, Mapping):
        return None, {'reason': 'MISSING_ARTIFACT_LOCATION'}
    uri, base_id = _sarif_artifact_uri(run, artifact)
    rejected_ref = uri if isinstance(uri, str) and uri else None
    if _nonblank(base_id):
        entry = {'reason': 'UNRESOLVED_URI_BASE'}
        if rejected_ref is not None:
            entry['ref'] = rejected_ref
        return None, entry
    if not _nonblank(uri):
        return None, {'reason': 'MISSING_ARTIFACT_LOCATION'}

    region = physical.get('region')
    if region is not None and not isinstance(region, Mapping):
        return None, {'reason': 'INVALID_REGION', 'ref': uri}
    region = region if isinstance(region, Mapping) else {}

    normalized_raw = {'path': uri, 'role': role}
    for source_key, target_key in (
        ('startLine', 'start_line'), ('startColumn', 'start_column'),
        ('endLine', 'end_line'), ('endColumn', 'end_column'),
    ):
        if source_key in region:
            normalized_raw[target_key] = region[source_key]

    logical = raw.get('logicalLocations')
    if logical is not None:
        normalized_raw['logical_locations'] = logical
    message, _ = _message(raw)
    if message is not None:
        normalized_raw['message'] = message
    snippet = region.get('snippet')
    if isinstance(snippet, Mapping) and isinstance(snippet.get('text'), str):
        normalized_raw['snippet'] = snippet['text']
    return normalized_raw, None


def _sarif_locations(run, item):
    raw_locations, rejected = [], []
    for key, role in (('locations', 'primary'),
                      ('relatedLocations', 'related')):
        values = item.get(key, [])
        if values is None:
            values = []
        if not isinstance(values, (list, tuple)):
            rejected.append({'reason': 'INVALID_LOCATIONS'})
            continue
        for raw in values:
            location_value, problem = _sarif_location(run, raw, role)
            if problem is not None:
                rejected.append(problem)
            else:
                raw_locations.append(location_value)
    return raw_locations, rejected


def _sarif_rule(run, item):
    rules = []
    tool = run.get('tool')
    if isinstance(tool, Mapping):
        driver = tool.get('driver')
        if isinstance(driver, Mapping) and isinstance(driver.get('rules'), list):
            rules = driver['rules']
    rule_index = item.get('ruleIndex')
    if not _nonneg_int(rule_index):
        rule_index = None
    rule_object = None
    if rule_index is not None and rule_index < len(rules):
        selected = rules[rule_index]
        if isinstance(selected, Mapping):
            rule_object = selected
        else:
            rule_index = None
    if rule_object is None:
        rule_id = item.get('ruleId')
        if _nonblank(rule_id):
            for index, candidate in enumerate(rules):
                if (isinstance(candidate, Mapping)
                        and candidate.get('id') == rule_id):
                    rule_object = candidate
                    rule_index = index
                    break
    if rule_object is None:
        result_rule = item.get('rule')
        rule_object = result_rule if isinstance(result_rule, Mapping) else {}
    return rule_object if isinstance(rule_object, Mapping) else {}, rule_index


def _sarif_context(run, run_index, item):
    rule_object, rule_index = _sarif_rule(run, item)
    rule_id = item.get('ruleId')
    if not _nonblank(rule_id):
        rule_id = rule_object.get('id')

    message_id = item.get('messageId')
    level = item.get('level')
    if not _nonblank(level):
        default_config = rule_object.get('defaultConfiguration')
        if isinstance(default_config, Mapping):
            level = default_config.get('level')
    help_uri = rule_object.get('helpUri')
    if not _nonblank(help_uri):
        help_uri = item.get('helpUri')

    rule_properties = rule_object.get('properties')
    result_properties = item.get('properties')
    classification = {
        'rule_id': rule_id if _nonblank(rule_id) else None,
        'rule_index': rule_index,
        'message_id': message_id if _nonblank(message_id) else None,
        'level': level if _nonblank(level) else None,
        'help_uri': help_uri if _nonblank(help_uri) else None,
        'rule_properties': rule_properties if isinstance(rule_properties, Mapping) else {},
        'result_properties': result_properties if isinstance(result_properties, Mapping) else {},
        'run_index': run_index,
    }
    raw_locations, rejected = _sarif_locations(run, item)
    extra = {
        key: copy.deepcopy(value) for key, value in item.items()
        if key not in _SARIF_RESULT_KEYS
    }
    context = {
        'classification': classification,
        'locations': raw_locations,
        'rejected_locations': rejected,
    }
    if extra:
        context['extensions'] = {'sarif_result': extra}
    return context


def _sarif_candidate(doc, run_index, result_index, *, version=None,
                     origin='REPORT', supplements=()):
    runs = _runs(doc)
    if type(run_index) is not int or not 0 <= run_index < len(runs):
        raise ValueError('invalid SARIF run index')
    if type(result_index) is not int:
        raise ValueError('invalid SARIF result index')
    run = runs[run_index]
    if not isinstance(run, Mapping):
        source_ref = f'/runs/{run_index}'
        context = {'classification': {}, 'locations': []}
        return _build_candidate(
            text=None, source_ref=source_ref, source='SARIF', context=context,
            default_version=version, default_origin=origin,
            supplements=supplements, reason='INVALID_RUN')
    results = _results(run)
    if not 0 <= result_index < len(results):
        raise ValueError('invalid SARIF result index')
    item = results[result_index]
    source_ref = f'/runs/{run_index}/results/{result_index}'
    if not isinstance(item, Mapping):
        context = {'classification': {}, 'locations': []}
        return _build_candidate(
            text=None, source_ref=source_ref, source='SARIF', context=context,
            default_version=version, default_origin=origin,
            supplements=supplements, reason='INVALID_RESULT')
    text, message_field = _message(item)
    context = _sarif_context(run, run_index, item)
    return _build_candidate(
        text=text, source_ref=source_ref, source='SARIF', context=context,
        default_version=version, default_origin=origin,
        supplements=supplements, message_field=message_field,
        reason=None if text is not None else 'MISSING_MESSAGE')


def sarif_claim(doc, run_index, result_index, *, version=None, origin='REPORT',
                supplements=()):
    """Build the pre-registration context-bearing claim for one SARIF result."""
    return _sarif_candidate(doc, run_index, result_index, version=version,
                            origin=origin, supplements=supplements)


def normalize_sarif(doc, *, version=None, origin='REPORT', supplements=()):
    """Normalize every SARIF result, retaining missing-message diagnostics."""
    candidates = []
    for run_index, run in enumerate(_runs(doc)):
        if not isinstance(run, Mapping):
            candidates.append(_sarif_candidate(
                doc, run_index, 0, version=version, origin=origin,
                supplements=supplements))
            continue
        for result_index in range(len(_results(run))):
            candidates.append(_sarif_candidate(
                doc, run_index, result_index, version=version, origin=origin,
                supplements=supplements))
    return normalize_claims(candidates)


# -- Generic JSON pointers -------------------------------------------------


def _pointer_array_index(token, length):
    """Return a valid RFC 6901 array index or ``None`` without coercion."""
    if not isinstance(token, str) or _ARRAY_INDEX_RE.fullmatch(token) is None:
        return None
    if len(token) > len(str(length)):
        return None
    index = int(token)
    return index if index < length else None


def _resolve_pointer(doc, pointer):
    """Return ``(found, value, reason)`` for an RFC 6901 JSON Pointer."""
    if not isinstance(pointer, str):
        return False, None, 'INVALID_POINTER'
    if pointer == '':
        return True, doc, None
    if not pointer.startswith('/'):
        return False, None, 'INVALID_POINTER'
    current = doc
    for raw_token in pointer[1:].split('/'):
        token = raw_token.replace('~1', '/').replace('~0', '~')
        bad_escape = False
        index = 0
        while index < len(raw_token):
            if raw_token[index] == '~':
                if index + 1 >= len(raw_token) or raw_token[index + 1] not in '01':
                    bad_escape = True
                    break
                index += 2
            else:
                index += 1
        if bad_escape:
            return False, None, 'INVALID_POINTER'
        if isinstance(current, Mapping):
            if token not in current:
                return False, None, 'POINTER_NOT_FOUND'
            current = current[token]
        elif isinstance(current, list):
            index = _pointer_array_index(token, len(current))
            if index is None:
                return False, None, 'POINTER_NOT_FOUND'
            current = current[index]
        else:
            return False, None, 'POINTER_NOT_FOUND'
    return True, current, None


def json_claim(doc, pointer, context=None, *, version=None, origin='REPORT',
               supplements=()):
    """Build a claim candidate from a JSON Pointer and caller-supplied context."""
    found, value, pointer_reason = _resolve_pointer(doc, pointer)
    # ``records`` requires a non-blank source_ref.  The URI-fragment spelling
    # of the root JSON Pointer is "#", so use that for pointer "".
    if pointer == '':
        source_ref = '#'
    else:
        source_ref = pointer if isinstance(pointer, str) else None
    text = None
    reason = pointer_reason
    if found:
        if isinstance(value, str):
            text = value
        else:
            reason = 'POINTER_NOT_TEXT'
    candidate = _build_candidate(
        text=text, source_ref=source_ref, source='JSON', context=context,
        default_version=version, default_origin=origin, supplements=supplements,
        reason=reason,
    )
    return candidate


def normalize_json(doc, requests, *, version=None, origin='REPORT',
                   supplements=()):
    """Normalize JSON pointer requests into registered findings.

    ``requests`` is an iterable of ``(pointer, context)`` pairs or mappings
    with ``pointer`` and optional ``context``.  A single pointer string is
    accepted only when no context is available, producing an unresolved
    diagnostic rather than guessing.
    """
    if isinstance(requests, str):
        requests = [(requests, None)]
    elif isinstance(requests, Mapping):
        requests = [requests]
    elif (isinstance(requests, (tuple, list)) and len(requests) == 2
          and isinstance(requests[0], str)):
        requests = [requests]
    candidates = []
    for request in requests:
        if isinstance(request, Mapping):
            pointer = request.get('pointer')
            context = request.get('context')
        elif isinstance(request, (tuple, list)) and len(request) == 2:
            pointer, context = request
        else:
            candidates.append(_build_candidate(
                text=None, source_ref=None, source='JSON', context=None,
                default_version=version, default_origin=origin,
                supplements=supplements, reason='INVALID_REQUEST'))
            continue
        candidates.append(json_claim(
            doc, pointer, context, version=version, origin=origin,
            supplements=supplements))
    return normalize_claims(candidates)


# -- Role-supplied natural-language and Markdown segments ------------------


def text_claim(segment, *, source='MARKDOWN', version=None, origin='REPORT',
               supplements=()):
    """Build a claim candidate from a role-supplied text segment.

    The segment must carry ``source_ref`` and exact ``original_text`` (the
    alias ``text`` is accepted for the latter), and may carry optional
    ``context``.  Nothing is parsed out of the prose.
    """
    if source not in {'MARKDOWN', 'NATURAL_LANGUAGE'}:
        raise ValueError('text source must be MARKDOWN or NATURAL_LANGUAGE')
    if not isinstance(segment, Mapping):
        return _build_candidate(
            text=None, source_ref=None, source=source, context=None,
            default_version=version, default_origin=origin,
            supplements=supplements, reason='INVALID_SEGMENT')
    source_ref = segment.get('source_ref')
    if 'original_text' in segment:
        text = segment.get('original_text')
    else:
        text = segment.get('text')
    context = segment.get('context')
    reason = None
    if not _nonblank(source_ref):
        reason = 'INVALID_SOURCE_REF'
    elif not _nonblank(text):
        reason = 'MISSING_CLAIM_TEXT'
    return _build_candidate(
        text=text, source_ref=source_ref, source=source, context=context,
        default_version=version, default_origin=origin, supplements=supplements,
        reason=reason,
    )


def normalize_text(segments, *, source='MARKDOWN', version=None,
                   origin='REPORT', supplements=()):
    """Normalize role-supplied Markdown or natural-language segments."""
    if source not in {'MARKDOWN', 'NATURAL_LANGUAGE'}:
        raise ValueError('text source must be MARKDOWN or NATURAL_LANGUAGE')
    if isinstance(segments, (str, bytes, bytearray)):
        raise ValueError('segments must be an iterable of mappings')
    if isinstance(segments, Mapping):
        segments = [segments]
    candidates = [text_claim(segment, source=source, version=version,
                             origin=origin, supplements=supplements)
                  for segment in segments]
    return normalize_claims(candidates)


def markdown_claim(segment, *, version=None, origin='REPORT', supplements=()):
    """Convenience wrapper for a role-supplied Markdown segment."""
    return text_claim(segment, source='MARKDOWN', version=version,
                      origin=origin, supplements=supplements)


def normalize_markdown(segments, *, version=None, origin='REPORT',
                       supplements=()):
    """Convenience wrapper for role-supplied Markdown segments."""
    return normalize_text(segments, source='MARKDOWN', version=version,
                          origin=origin, supplements=supplements)


# -- Schema loading and validation ----------------------------------------

_SCHEMA_CACHE = {}


def _iter_refs(value):
    if isinstance(value, Mapping):
        for key, item in value.items():
            if key == '$ref':
                yield item
            else:
                yield from _iter_refs(item)
    elif isinstance(value, list):
        for item in value:
            yield from _iter_refs(item)


def _resolve_local_ref(schema, ref):
    if not isinstance(ref, str) or not ref.startswith('#/'):
        raise ValueError('schema $ref must be a local JSON Pointer')
    current = schema
    for raw_token in ref[2:].split('/'):
        token = raw_token.replace('~1', '/').replace('~0', '~')
        if isinstance(current, Mapping) and token in current:
            current = current[token]
        elif isinstance(current, list):
            index = _pointer_array_index(token, len(current))
            if index is None:
                raise ValueError('unresolved local schema $ref: ' + ref)
            current = current[index]
        else:
            raise ValueError('unresolved local schema $ref: ' + ref)
    return current


def load_schema(kind):
    """Load and check one local Draft 2020-12 schema by short kind name."""
    if not isinstance(kind, str) or kind not in SCHEMA_KINDS:
        raise ValueError('unknown schema kind')
    from jsonschema import Draft202012Validator

    if kind not in _SCHEMA_CACHE:
        path = SCHEMA_DIR / (kind + '.schema.json')
        with path.open('r', encoding='utf-8') as handle:
            schema = json.load(handle)
        if not isinstance(schema, Mapping):
            raise ValueError('schema must be a JSON object')
        if schema.get('$schema') != 'https://json-schema.org/draft/2020-12/schema':
            raise ValueError('schema must declare JSON Schema Draft 2020-12')
        for ref in _iter_refs(schema):
            _resolve_local_ref(schema, ref)
        Draft202012Validator.check_schema(schema)
        _SCHEMA_CACHE[kind] = schema
    return _SCHEMA_CACHE[kind]


def validate_document(kind, data):
    """Validate a finding, evidence or verdict against its local schema.

    Returns ``None`` on success and raises ``jsonschema.ValidationError`` for a
    contract violation.  Unknown kinds raise ``ValueError``.
    """
    from jsonschema import Draft202012Validator
    from jsonschema.exceptions import ValidationError

    schema = load_schema(kind)
    Draft202012Validator(schema).validate(data)
    if kind == 'evidence':
        def reserved_paths(value, path=()):
            if isinstance(value, Mapping):
                for key, child in value.items():
                    child_path = path + (key,)
                    if (key == 'driver_quality_v1'
                            and child_path != ('extensions',
                                               'driver_quality_v1')):
                        raise ValidationError(
                            'driver_quality_v1 is only allowed at the '
                            'dynamic record top-level extensions')
                    yield from reserved_paths(child, child_path)
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    yield from reserved_paths(child, path + (index,))

        list(reserved_paths(data))
    return None


def validate_verdict(data):
    """Validate a final verdict document, including its cross-field rules."""
    return validate_document('verdict', data)

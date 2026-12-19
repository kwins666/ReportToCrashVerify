"""Task 3 of the v0.2 CLI: import report claims and inspect them read-only.

Public API for later tasks
--------------------------
``import_report(project=None, output=None, run_id=None, *, report_format,
file_path=None, use_stdin=False, mapping=None, cwd=None, environ=None)``
    Read one bounded UTF-8 report, normalize its claims through :mod:`intake`,
    snapshot the original input, persist diagnostics and findings, and update
    state last.  Repeating the exact same import is a no-op; a different
    import for an already imported run raises ``STATE_CONFLICT`` without
    touching any artifact or state byte.  Only a freshly initialized run
    (empty ``input/`` and ``findings/``, no findings in state) is importable.
``list_findings(...) -> dict`` and ``show_finding(finding_id, ...) -> dict``
    Read-only paginated summaries and one full normalized finding with its
    state status and run-relative artifact paths.  Neither helper writes.
``load_import_record(run_dir) -> dict | None``
    Read and validate the versioned ``import.json`` record, or return ``None``
    when the run has not been imported.  Invalid records are state conflicts.
``load_finding(run_dir, finding_id) -> dict``
    Read and schema-validate ``findings/<id>/finding.json`` (read-only).

Formats and immutable artifacts
-------------------------------
``--format`` is one of ``sarif``, ``json``, ``markdown`` or ``text``.
``natural`` is accepted as an alias of ``text`` and records the canonical
format ``text`` and the intake source ``NATURAL_LANGUAGE``.  SARIF is handed
directly to ``intake.normalize_sarif`` with no role-supplied mapping.  JSON
uses ``intake.normalize_json`` with pointer requests.  Markdown and text use
``intake.normalize_markdown`` / ``intake.normalize_text`` with exact slices of
the role-supplied ranges.  ``records.register`` inside intake assigns stable
``FIND-###`` IDs in request order; later imports never renumber them.

The original report bytes are stored verbatim as ``input/report.sarif.json``,
``input/report.json``, ``input/report.md`` or ``input/report.txt``.  A
mapping, when used, is stored as canonical compact JSON in
``input/mapping.json``.  Diagnostics (including every unresolved candidate)
are stored in ``import_result.json``.  ``import.json`` is the versioned
record required by Tasks 4 and 5: it carries the input/mapping digests, the
combined ``import_digest``, finding file references and per-file SHA-256
digests, and counts.  The state fingerprint remains ``None``: a report
digest is not a source revision and this task never fabricates one.  The
record is available for a later task to combine with real source/build/
environment inputs.

Mapping input and format
------------------------
``--mapping VALUE`` accepts inline JSON (first non-blank character ``[`` or
``{``), an explicit ``@FILE`` (the path follows ``@``), or a plain file path.
A file is read as bounded strict UTF-8 JSON.  The parsed mapping must be a
JSON array; each element is an object.

For ``--format json`` every element is a pointer request::

    {"pointer": "/issues/0/description", "path": "src/a.c",
     "start_line": 12, "type": "CWE-787", "cwe": ["CWE-787"],
     "rule_id": "R-1", "version": "rev-1"}

or the intake-native nested form::

    {"pointer": "/issues/0/description",
     "context": {"version": "rev-1", "classification": {...},
                 "locations": [...]}}

With flat form every key other than ``pointer`` is the intake context
(``version``, ``classification`` fields, ``location`` keys, ``locations``,
``ambiguity``, ``title``, ``description``, ``origin``, ``supplements``,
``report_evidence``, ``extensions``, ...).  With the nested form no other
keys except ``pointer`` and ``context`` are accepted.  A missing pointer,
non-string target or absent context is normalized into an unresolved
diagnostic exactly as ``intake.normalize_json`` specifies; a malformed
mapping (bad types, pointer syntax, extra keys) is ``BAD_ARGUMENTS``.

For ``--format markdown`` and ``--format text`` every element supplies a
range in the decoded original text::

    {"start": 10, "end": 42, "path": "src/a.c", "start_line": 12,
     "type": "CWE-787", "cwe": ["CWE-787"], "rule_id": "R-1",
     "version": "rev-1"}

``start`` and ``end`` are Python ``str`` character offsets into the decoded
original text, in ``[start, end)``; they are Unicode code points, not UTF-8
byte offsets.  Non-negative, integer (never bool), ``0 <= start < end <=
len(text)`` and the slice is always taken from the original text.  Optional
``text`` and/or ``original_text`` fields are assertions: each must be a
string exactly equal to that original slice or the import is rejected
(``BAD_ARGUMENTS``).  The generated ``source_ref`` is ``chars:<start>-<end>``.
The remaining keys are the same flat intake context as above; alternatively
``"context": {...}`` is accepted with no other keys besides ``start``,
``end``, ``text`` and ``original_text``.

SARIF rejects ``--mapping``.  JSON, Markdown and text require it; the empty
array is valid and produces zero findings.  Limits are
``MAX_INPUT_BYTES`` bytes for the report and ``MAX_MAPPING_BYTES`` bytes for
the mapping (inline JSON is measured after UTF-8 encoding).  All decoding is
strict UTF-8, invalid JSON constants are rejected, and only fixed short
error messages are ever exposed.

Commit protocol and recovery
----------------------------
Everything is validated and normalized in memory first.  New artifacts are
written under a private staging directory inside the run, installed as
versioned artifacts, and state is saved atomically last.  Any exception
(including an injected write failure) removes installed files/directories,
restores the previous state bytes if they changed, and removes the staging
directory.  If a process dies between artifact installation and the final
state save, ``import.json`` is not yet committed state: a later call detects
the state/record mismatch as ``STATE_CONFLICT`` and Task 5 recovery can
validate or reset it; it is never treated as a successful import.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path

from jsonschema.exceptions import ValidationError

import intake
import run_store
import state
from rtc import CommandError


MAX_INPUT_BYTES = 1024 * 1024
MAX_MAPPING_BYTES = 1024 * 1024
DEFAULT_LIMIT = 100
IMPORT_VERSION = 1

IMPORT_RECORD_REF = 'import.json'
IMPORT_RESULT_REF = 'import_result.json'
MAPPING_REF = 'input/mapping.json'
IMPORT_TRANSACTION_REF = '.import-transaction.json'
IMPORT_TRANSACTION_VERSION = 1
STAGING_OWNER_FILENAME = '.rtc-staging-owner.json'
STAGING_OWNER_VERSION = 1
_STAGING_PURPOSE = 'report-to-crash-verify/import-staging'
_FINDING_ARTIFACT_RE = re.compile(r'findings/FIND-[0-9]+/finding\.json\Z')

_REPORT_REFS = {
    'sarif': 'input/report.sarif.json',
    'json': 'input/report.json',
    'markdown': 'input/report.md',
    'text': 'input/report.txt',
}
_FORMAT_ALIASES = {
    'sarif': 'sarif',
    'json': 'json',
    'markdown': 'markdown',
    'text': 'text',
    'natural': 'text',
}
_FORMATS = frozenset(_REPORT_REFS)
_READINESS_ORDER = ('READY', 'PARTIAL', 'AMBIGUOUS', 'UNRESOLVED')
_SHA256_RE = re.compile(r'[0-9a-f]{64}\Z')
_DIGEST_RE = re.compile(r'sha256:[0-9a-f]{64}\Z')
_FINDING_ID_RE = re.compile(r'FIND-[0-9]+\Z')

_JSON_STRUCTURAL = frozenset({'pointer', 'context'})
_TEXT_STRUCTURAL = frozenset(
    {'start', 'end', 'text', 'original_text', 'context'})
_RECORD_KEYS = frozenset({
    'version', 'format', 'import_digest', 'input', 'mapping', 'findings',
    'unresolved', 'counts',
})
_COUNT_KEYS = frozenset({'findings', 'unresolved', 'duplicates',
                         'by_readiness'})


# ---------------------------------------------------------------------------
# Fixed error helpers
# ---------------------------------------------------------------------------

def _bad(message):
    raise CommandError('BAD_ARGUMENTS', message)


def _conflict(message):
    raise CommandError('STATE_CONFLICT', message)


def _missing(message):
    raise CommandError('MISSING_MATERIAL', message)


# ---------------------------------------------------------------------------
# Small validation and serialization helpers
# ---------------------------------------------------------------------------

def _sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def _is_hex_digest(value):
    return isinstance(value, str) and _SHA256_RE.fullmatch(value) is not None


def _is_int(value, minimum=0):
    return type(value) is int and value >= minimum


def _canonical_json_bytes(value):
    try:
        return json.dumps(
            value, ensure_ascii=False, allow_nan=False, sort_keys=True,
            separators=(',', ':')).encode('utf-8')
    except (TypeError, ValueError, UnicodeError, RecursionError):
        _bad('mapping cannot be stored as canonical JSON')


def _serialize_document(value):
    """Serialize exactly as ``state.save`` does so file digests are stable."""
    try:
        return state._serialize(value)
    except (TypeError, ValueError, UnicodeError, RecursionError):
        _bad('import artifacts cannot be serialized')


def _reject_json_constant(token):
    raise ValueError('non-finite JSON constant')


def _parse_json_text(text, message):
    try:
        return json.loads(text, parse_constant=_reject_json_constant)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        _bad(message)


def _decode_utf8(raw, message):
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        _bad(message)


def _canonical_format(value):
    if not isinstance(value, str) or value not in _FORMAT_ALIASES:
        _bad('unsupported report format')
    return _FORMAT_ALIASES[value]


# ---------------------------------------------------------------------------
# Bounded report and mapping input
# ---------------------------------------------------------------------------

def _read_stdin_bytes(limit):
    stream = sys.stdin
    buffer = getattr(stream, 'buffer', None)
    if buffer is not None:
        raw = buffer.read(limit + 1)
    else:
        text = stream.read(limit + 1)
        if not isinstance(text, str):
            _bad('report input is not valid UTF-8')
        try:
            raw = text.encode('utf-8')
        except UnicodeEncodeError:
            _bad('report input is not valid UTF-8')
    if not isinstance(raw, (bytes, bytearray)):
        _bad('report input is not valid UTF-8')
    if len(raw) > limit:
        _bad('report input exceeds the size limit')
    return bytes(raw)


def _read_regular_bytes(path, limit, *, missing_message, too_large_message,
                        not_regular_message, invalid_path_message):
    if not isinstance(path, (str, os.PathLike)):
        _bad(invalid_path_message)
    try:
        path_text = os.fspath(path)
    except TypeError:
        _bad(invalid_path_message)
    if not isinstance(path_text, str) or not path_text.strip():
        _bad(invalid_path_message)
    try:
        info = os.stat(path_text)
    except (FileNotFoundError, NotADirectoryError):
        _missing(missing_message)
    except ValueError:
        _bad(invalid_path_message)
    if not stat.S_ISREG(info.st_mode):
        _bad(not_regular_message)
    if info.st_size > limit:
        _bad(too_large_message)
    try:
        with open(path_text, 'rb') as handle:
            raw = handle.read(limit + 1)
    except (FileNotFoundError, NotADirectoryError):
        _missing(missing_message)
    except ValueError:
        _bad(invalid_path_message)
    if len(raw) > limit:
        _bad(too_large_message)
    return raw


def _read_report(file_path, use_stdin):
    if type(use_stdin) is not bool:
        _bad('report source is invalid')
    if use_stdin:
        if file_path is not None:
            _bad('choose exactly one report source')
        raw = _read_stdin_bytes(MAX_INPUT_BYTES)
        source = {'kind': 'stdin'}
        return raw, source
    if file_path is None:
        _bad('choose exactly one report source')
    raw = _read_regular_bytes(
        file_path, MAX_INPUT_BYTES,
        missing_message='the report file was not found',
        too_large_message='report input exceeds the size limit',
        not_regular_message='report input must be a regular file',
        invalid_path_message='report path is invalid')
    absolute = os.path.abspath(os.fspath(file_path))
    return raw, {'kind': 'file', 'path': absolute}


def _load_mapping_argument(value):
    if not isinstance(value, str) or not value:
        _bad('mapping is missing or empty')
    stripped = value.lstrip()
    if stripped.startswith('@'):
        path = stripped[1:]
        raw = _read_regular_bytes(
            path, MAX_MAPPING_BYTES,
            missing_message='the mapping file was not found',
            too_large_message='mapping exceeds the size limit',
            not_regular_message='mapping path must be a regular file',
            invalid_path_message='mapping path is invalid')
        text = _decode_utf8(raw, 'mapping is not valid UTF-8')
    elif stripped[:1] in ('[', '{'):
        text = value
    else:
        raw = _read_regular_bytes(
            value, MAX_MAPPING_BYTES,
            missing_message='the mapping file was not found',
            too_large_message='mapping exceeds the size limit',
            not_regular_message='mapping path must be a regular file',
            invalid_path_message='mapping path is invalid')
        text = _decode_utf8(raw, 'mapping is not valid UTF-8')
    try:
        if len(text.encode('utf-8')) > MAX_MAPPING_BYTES:
            _bad('mapping exceeds the size limit')
    except UnicodeEncodeError:
        _bad('mapping is not valid UTF-8')
    return _parse_json_text(text, 'mapping is not valid JSON')


# ---------------------------------------------------------------------------
# Mapping validation and intake normalization
# ---------------------------------------------------------------------------

def _valid_pointer(pointer):
    if pointer == '':
        return True
    if not pointer.startswith('/'):
        return False
    for raw_token in pointer[1:].split('/'):
        index = 0
        while index < len(raw_token):
            if raw_token[index] == '~':
                if (index + 1 >= len(raw_token)
                        or raw_token[index + 1] not in '01'):
                    return False
                index += 2
            else:
                index += 1
    return True


def _request_context(entry, structural):
    if 'context' in entry:
        context = entry['context']
        if not isinstance(context, Mapping):
            _bad('mapping context must be a JSON object')
        extra = set(entry) - structural - {'context'}
        if extra:
            _bad('mapping request has unexpected fields')
        return dict(context)
    return {key: value for key, value in entry.items()
            if key not in structural}


def _json_requests(mapping):
    if not isinstance(mapping, list):
        _bad('mapping must be a JSON array')
    requests = []
    for entry in mapping:
        if not isinstance(entry, Mapping):
            _bad('each mapping request must be a JSON object')
        if 'pointer' not in entry or not isinstance(entry['pointer'], str):
            _bad('a JSON mapping request needs a string pointer')
        pointer = entry['pointer']
        if not _valid_pointer(pointer):
            _bad('a JSON mapping pointer is invalid')
        context = _request_context(entry, _JSON_STRUCTURAL)
        requests.append({'pointer': pointer, 'context': context})
    return requests


def _text_segments(report_format, mapping, text):
    if not isinstance(mapping, list):
        _bad('mapping must be a JSON array')
    segments = []
    for entry in mapping:
        if not isinstance(entry, Mapping):
            _bad('each mapping segment must be a JSON object')
        start = entry.get('start')
        end = entry.get('end')
        if type(start) is not int or type(end) is not int:
            _bad('text mapping offsets must be integers')
        if start < 0 or end <= start or end > len(text):
            _bad('text mapping range is invalid')
        original_text = text[start:end]
        for key in ('text', 'original_text'):
            if key in entry:
                expected = entry[key]
                if not isinstance(expected, str) or expected != original_text:
                    _bad('text mapping text does not match the original slice')
        context = _request_context(entry, _TEXT_STRUCTURAL)
        segments.append({
            'source_ref': f'chars:{start}-{end}',
            'original_text': original_text,
            'context': context,
        })
    return segments


def _normalize(report_format, text, mapping):
    if report_format == 'sarif':
        document = _parse_json_text(text, 'report input is not valid JSON')
        try:
            result = intake.normalize_sarif(document)
        except (ValueError, TypeError, KeyError, UnicodeError,
                RecursionError, ValidationError):
            _bad('report input is not valid SARIF')
        return result
    if report_format == 'json':
        requests = _json_requests(mapping)
        document = _parse_json_text(text, 'report input is not valid JSON')
        try:
            result = intake.normalize_json(document, requests)
        except (ValueError, TypeError, KeyError, UnicodeError,
                RecursionError, ValidationError):
            _bad('report input cannot be normalized')
        return result
    segments = _text_segments(report_format, mapping, text)
    try:
        if report_format == 'markdown':
            result = intake.normalize_markdown(segments)
        else:
            result = intake.normalize_text(
                segments, source='NATURAL_LANGUAGE')
    except (ValueError, TypeError, KeyError, UnicodeError, RecursionError,
            ValidationError):
        _bad('report input cannot be normalized')
    return result


def _counts_for(result):
    by_readiness = {label: 0 for label in _READINESS_ORDER}
    duplicates = 0
    for finding in result.findings:
        by_readiness[finding['readiness']] += 1
        if finding.get('duplicate_of') is not None:
            duplicates += 1
    return {
        'findings': len(result.findings),
        'unresolved': len(result.unresolved),
        'duplicates': duplicates,
        'by_readiness': by_readiness,
    }


def _import_digest(report_format, input_sha256, mapping_sha256):
    return state.digest_value({
        'kind': 'report-to-crash-verify/import',
        'version': IMPORT_VERSION,
        'format': report_format,
        'input_sha256': input_sha256,
        'mapping_sha256': mapping_sha256,
    })


# ---------------------------------------------------------------------------
# Versioned import record and diagnostics documents
# ---------------------------------------------------------------------------

def _validate_import_record(record):
    def invalid():
        _conflict('the run import record is invalid')

    if not isinstance(record, Mapping) or set(record) != _RECORD_KEYS:
        invalid()
    if record['version'] != IMPORT_VERSION or type(record['version']) is not int:
        invalid()
    report_format = record['format']
    if report_format not in _FORMATS:
        invalid()
    input_record = record['input']
    if (not isinstance(input_record, Mapping)
            or set(input_record) != {'ref', 'sha256', 'size', 'source'}):
        invalid()
    if input_record['ref'] != _REPORT_REFS[report_format]:
        invalid()
    if not _is_hex_digest(input_record['sha256']):
        invalid()
    if not _is_int(input_record['size']):
        invalid()
    source = input_record['source']
    if not isinstance(source, Mapping):
        invalid()
    if source.get('kind') == 'stdin':
        if set(source) != {'kind'}:
            invalid()
    elif source.get('kind') == 'file':
        if set(source) != {'kind', 'path'}:
            invalid()
        if not isinstance(source.get('path'), str) or not source['path']:
            invalid()
    else:
        invalid()

    mapping_record = record['mapping']
    if report_format == 'sarif':
        if mapping_record is not None:
            invalid()
        mapping_sha256 = None
    else:
        if (not isinstance(mapping_record, Mapping)
                or set(mapping_record) != {'ref', 'sha256', 'size'}):
            invalid()
        if mapping_record['ref'] != MAPPING_REF:
            invalid()
        if not _is_hex_digest(mapping_record['sha256']):
            invalid()
        if not _is_int(mapping_record['size']):
            invalid()
        mapping_sha256 = mapping_record['sha256']

    findings = record['findings']
    if not isinstance(findings, list):
        invalid()
    seen = set()
    for entry in findings:
        if (not isinstance(entry, Mapping)
                or set(entry) != {'id', 'ref', 'sha256'}):
            invalid()
        finding_id = entry['id']
        if not isinstance(finding_id, str):
            invalid()
        try:
            state.validate_finding_id(finding_id)
        except ValueError:
            invalid()
        if _FINDING_ID_RE.fullmatch(finding_id) is None:
            invalid()
        if finding_id in seen:
            invalid()
        seen.add(finding_id)
        if entry['ref'] != f'findings/{finding_id}/finding.json':
            invalid()
        if not _is_hex_digest(entry['sha256']):
            invalid()

    unresolved = record['unresolved']
    if (not isinstance(unresolved, Mapping)
            or set(unresolved) != {'ref', 'count', 'sha256'}):
        invalid()
    if unresolved['ref'] != IMPORT_RESULT_REF:
        invalid()
    if not _is_int(unresolved['count']):
        invalid()
    if not _is_hex_digest(unresolved['sha256']):
        invalid()

    counts = record['counts']
    if not isinstance(counts, Mapping) or set(counts) != _COUNT_KEYS:
        invalid()
    for key in ('findings', 'unresolved', 'duplicates'):
        if not _is_int(counts[key]):
            invalid()
    by_readiness = counts['by_readiness']
    if (not isinstance(by_readiness, Mapping)
            or set(by_readiness) != set(_READINESS_ORDER)):
        invalid()
    for value in by_readiness.values():
        if not _is_int(value):
            invalid()
    if (counts['findings'] != len(findings)
            or counts['unresolved'] != unresolved['count']
            or counts['duplicates'] > counts['findings']
            or sum(by_readiness.values()) != counts['findings']):
        invalid()

    digest = record['import_digest']
    if (not isinstance(digest, str)
            or _DIGEST_RE.fullmatch(digest) is None
            or digest != _import_digest(
                report_format, input_record['sha256'], mapping_sha256)):
        invalid()


def load_import_record(run_dir):
    """Read and validate ``import.json``; return ``None`` when absent."""
    path = Path(run_dir) / IMPORT_RECORD_REF
    value = run_store.read_managed_json(path)
    if value is None:
        return None
    _validate_import_record(value)
    return value


def _make_diagnostics_document(report_format, digest, counts, unresolved):
    return {
        'version': IMPORT_VERSION,
        'format': report_format,
        'import_digest': digest,
        'counts': copy.deepcopy(counts),
        'unresolved': copy.deepcopy(list(unresolved)),
    }


def _make_import_record(report_format, digest, input_bytes, source,
                        mapping_bytes, findings, counts,
                        diagnostics_bytes):
    finding_entries = []
    for finding in findings:
        finding_id = finding['id']
        try:
            state.validate_finding_id(finding_id)
        except ValueError:
            _bad('normalized finding identifier is invalid')
        if _FINDING_ID_RE.fullmatch(finding_id) is None:
            _bad('normalized finding identifier is invalid')
        raw = _serialize_document(finding)
        finding_entries.append({
            'id': finding_id,
            'ref': f'findings/{finding_id}/finding.json',
            'sha256': _sha256_hex(raw),
        })
    record = {
        'version': IMPORT_VERSION,
        'format': report_format,
        'import_digest': digest,
        'input': {
            'ref': _REPORT_REFS[report_format],
            'sha256': _sha256_hex(input_bytes),
            'size': len(input_bytes),
            'source': copy.deepcopy(source),
        },
        'mapping': None if mapping_bytes is None else {
            'ref': MAPPING_REF,
            'sha256': _sha256_hex(mapping_bytes),
            'size': len(mapping_bytes),
        },
        'findings': finding_entries,
        'unresolved': {
            'ref': IMPORT_RESULT_REF,
            'count': counts['unresolved'],
            'sha256': _sha256_hex(diagnostics_bytes),
        },
        'counts': copy.deepcopy(counts),
    }
    return record


def _import_data(run_id, record):
    return {
        'run_id': run_id,
        'format': record['format'],
        'total': record['counts']['findings'],
        'counts': copy.deepcopy(record['counts']),
        'finding_ids': [entry['id'] for entry in record['findings']],
        'input': copy.deepcopy(record['input']),
        'mapping': copy.deepcopy(record['mapping']),
        'import_digest': record['import_digest'],
        'import_ref': IMPORT_RECORD_REF,
        'diagnostics_ref': IMPORT_RESULT_REF,
    }


# ---------------------------------------------------------------------------
# Safe artifact reads, staging, install and rollback
# ---------------------------------------------------------------------------

def _artifact_path(run_dir, ref):
    try:
        return state.workspace_path(run_dir, ref)
    except (ValueError, OSError):
        _conflict('a stored import artifact is unavailable')


def _read_artifact_bytes(run_dir, ref):
    target = _artifact_path(run_dir, ref)
    try:
        return target.read_bytes()
    except (FileNotFoundError, NotADirectoryError):
        _conflict('a stored import artifact is missing')


def _write_new_bytes(path, data):
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, 'wb') as handle:
            descriptor = None
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), 0o600)
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _replace_bytes(path, data):
    """Atomically replace one file with raw bytes, preserving its mode."""
    path = Path(path)
    try:
        old = os.lstat(path)
    except FileNotFoundError:
        old = None
    mode = 0o600 if old is None else stat.S_IMODE(old.st_mode)
    parent = path.parent
    descriptor, temp_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=str(parent))
    temp_path = Path(temp_name)
    try:
        with os.fdopen(descriptor, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), mode)
        os.replace(temp_path, path)
    except BaseException:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _ensure_import_parent(run_dir, ref, created_dirs):
    parts = ref.split('/')
    parent_ref = '/'.join(parts[:-1])
    if not parent_ref:
        try:
            return run_dir.resolve(strict=True), parts[-1]
        except OSError:
            _conflict('managed import path is unavailable')
    probe = run_dir
    missing = []
    for part in parent_ref.split('/'):
        probe = probe / part
        if not os.path.lexists(probe):
            missing.append(probe)
    created_dirs.extend(missing)
    try:
        parent = state._ensure_directory(run_dir, parent_ref)
    except ValueError:
        _conflict('managed import path is unsafe')
    return parent, parts[-1]


def _stage_artifacts(staging, artifacts):
    for ref, kind, value in artifacts:
        staged = staging.joinpath(*ref.split('/'))
        if kind == 'bytes':
            staged.parent.mkdir(parents=True, exist_ok=True)
            _write_new_bytes(staged, value)
        else:
            try:
                state.save(staged, value)
            except (ValueError, TypeError, UnicodeError, RecursionError):
                _bad('import artifacts cannot be serialized')


def _install_artifacts(staging, run_dir, artifacts, installed, created_dirs):
    for ref, _kind, _value in artifacts:
        parent, name = _ensure_import_parent(run_dir, ref, created_dirs)
        target = parent / name
        if os.path.lexists(target):
            _conflict('managed import path already exists')
        staged = staging.joinpath(*ref.split('/'))
        os.replace(staged, target)
        installed.append(target)


def _rollback_import(state_path, old_state_bytes, installed, created_dirs):
    """Best-effort rollback after a failed install or state save."""
    try:
        if state_path.read_bytes() != old_state_bytes:
            _replace_bytes(state_path, old_state_bytes)
    except OSError:
        pass
    for target in reversed(installed):
        try:
            os.unlink(target)
        except OSError:
            pass
    for directory in reversed(created_dirs):
        try:
            os.rmdir(directory)
        except OSError:
            pass


def _fresh_directories(run_dir):
    for name in ('input', 'findings'):
        path = run_dir / name
        try:
            with os.scandir(path) as entries:
                if next(entries, None) is not None:
                    _conflict(
                        'run contains files that were not created by an import')
        except (FileNotFoundError, NotADirectoryError):
            _conflict('run is missing its managed directories')
    if os.path.lexists(run_dir / IMPORT_RESULT_REF):
        _conflict('run contains files that were not created by an import')


# ---------------------------------------------------------------------------
# Import transaction marker, crash recovery and artifact verification
# ---------------------------------------------------------------------------

def _sha256_hex_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _allowed_artifact_ref(ref):
    if ref in set(_REPORT_REFS.values()) | {
            MAPPING_REF, IMPORT_RESULT_REF, IMPORT_RECORD_REF}:
        return True
    return _FINDING_ARTIFACT_RE.fullmatch(ref) is not None


def _transaction_path(run_dir):
    return Path(run_dir) / IMPORT_TRANSACTION_REF


def _validate_import_transaction(marker, run_dir, run_id):
    if not isinstance(marker, Mapping) or set(marker) != {
            'version', 'kind', 'run_id', 'import_digest',
            'state_before_sha256', 'artifacts', 'created_dirs'}:
        raise ValueError('the import transaction has the wrong fields')
    if (type(marker['version']) is not int
            or marker['version'] != IMPORT_TRANSACTION_VERSION):
        raise ValueError('unsupported import transaction version')
    if marker['kind'] != 'import':
        raise ValueError('unsupported import transaction kind')
    if marker['run_id'] != run_id:
        raise ValueError('the import transaction belongs to another run')
    if (not isinstance(marker['import_digest'], str)
            or _DIGEST_RE.fullmatch(marker['import_digest']) is None):
        raise ValueError('the import transaction digest is invalid')
    if (not isinstance(marker['state_before_sha256'], str)
            or _SHA256_RE.fullmatch(marker['state_before_sha256']) is None):
        raise ValueError('the import transaction state digest is invalid')
    artifacts = marker['artifacts']
    if not isinstance(artifacts, list) or not artifacts:
        raise ValueError('the import transaction has no artifacts')
    seen = set()
    for entry in artifacts:
        if not isinstance(entry, Mapping) or set(entry) != {
                'ref', 'sha256', 'size'}:
            raise ValueError('the import transaction artifact is invalid')
        ref = entry['ref']
        if not isinstance(ref, str) or not _allowed_artifact_ref(ref):
            raise ValueError('the import transaction artifact is invalid')
        try:
            state.relative_parts(ref)
        except ValueError:
            raise ValueError(
                'the import transaction artifact is unsafe') from None
        if ref in seen:
            raise ValueError('the import transaction repeats an artifact')
        seen.add(ref)
        if (not isinstance(entry['sha256'], str)
                or _SHA256_RE.fullmatch(entry['sha256']) is None):
            raise ValueError('the import transaction artifact digest is invalid')
        if not _is_int(entry['size']):
            raise ValueError('the import transaction artifact size is invalid')
    directories = marker['created_dirs']
    if not isinstance(directories, list):
        raise ValueError('the import transaction directories are invalid')
    for reference in directories:
        if not isinstance(reference, str) or not reference:
            raise ValueError('the import transaction directory is invalid')
        try:
            parts = state.relative_parts(reference)
            state.workspace_path(run_dir, reference)
        except (ValueError, OSError):
            raise ValueError(
                'the import transaction directory is unsafe') from None
        if not parts:
            raise ValueError('the import transaction directory is invalid')
    return marker


def _load_import_transaction(run_dir, run_id):
    path = _transaction_path(run_dir)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    except NotADirectoryError:
        _conflict('the interrupted import record is unsafe')
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _conflict('the interrupted import record is unsafe')
    try:
        value = state.load(path)
        return _validate_import_transaction(value, run_dir, run_id)
    except (ValueError, TypeError, KeyError, OSError, UnicodeError):
        _conflict('the interrupted import record is invalid')


def _try_read_import_file(run_dir, ref):
    """Read one run-relative regular file, or return ``None``."""
    try:
        target = state.workspace_path(run_dir, ref, must_exist=True)
        info = os.stat(target)
        if not stat.S_ISREG(info.st_mode):
            return None
        return target.read_bytes()
    except (OSError, ValueError):
        return None


def _remove_transaction(run_dir):
    path = _transaction_path(run_dir)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _conflict('the interrupted import record is unsafe')
    try:
        os.unlink(path)
    except OSError:
        _conflict('the interrupted import record cannot be removed')


def _prune_created_directories(run_dir, directories):
    """Remove only the empty directories the interrupted import created."""
    ordered = sorted(
        directories, key=lambda item: (len(state.relative_parts(item)),
                                       item), reverse=True)
    for reference in ordered:
        try:
            target = state.workspace_path(run_dir, reference)
            if target != Path(run_dir).resolve():
                os.rmdir(target)
        except (OSError, ValueError):
            continue


def _rollback_import_transaction(run_dir, marker):
    """Remove only marker-listed files whose bytes still match the marker."""
    removed = []
    for entry in marker['artifacts']:
        target_ref = entry['ref']
        data = _try_read_import_file(run_dir, target_ref)
        if data is None:
            continue
        if (len(data) != entry['size']
                or _sha256_hex_bytes(data) != entry['sha256']):
            _conflict('an interrupted import artifact was changed')
        try:
            target = state.workspace_path(run_dir, target_ref, must_exist=True)
            info = os.lstat(target)
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                _conflict('an interrupted import artifact is unsafe')
            os.unlink(target)
            removed.append(target_ref)
        except (OSError, ValueError):
            _conflict('an interrupted import artifact cannot be removed')
    _prune_created_directories(run_dir, marker['created_dirs'])
    _remove_transaction(run_dir)
    return removed


def _state_matches_import(state_doc, record):
    return (set(state_doc.get('findings', {}))
            == {entry['id'] for entry in record['findings']})


def recover_import_transaction(run_dir, state_doc):
    """Repair an interrupted CLI import, mutating ``state_doc`` in memory.

    Returns ``{'status', 'changed', 'removed', 'adopted'}`` where status is
    ``none``, ``finalize``, ``rollback`` or ``adopt``.  The caller must save
    ``state_doc`` when ``changed`` is true.  Recovery is conservative: only
    marker-listed artifact paths whose bytes exactly match the marker are
    touched, marker-listed directories are removed only when empty, and any
    unknown/tampered state is left untouched with a state-conflict error.
    """
    run_dir = Path(run_dir)
    marker = _load_import_transaction(run_dir, state_doc.get('run_id'))
    if marker is None:
        return {'status': 'none', 'changed': False, 'removed': [],
                'adopted': []}
    has_findings = bool(state_doc.get('findings'))
    record_exists = os.path.lexists(run_dir / IMPORT_RECORD_REF)
    record = None
    if record_exists:
        # Structural record validation only; artifact checks follow.
        try:
            candidate = run_store.read_managed_json(run_dir / IMPORT_RECORD_REF)
            if candidate is not None:
                _validate_import_record(candidate)
                record = candidate
        except (CommandError, ValueError, TypeError):
            record = None

    if has_findings:
        if (record is not None and _state_matches_import(state_doc, record)
                and not check_import_artifacts(run_dir, record)
                and record['import_digest'] == marker['import_digest']):
            _remove_transaction(run_dir)
            return {'status': 'finalize', 'changed': False, 'removed': [],
                    'adopted': []}
        _conflict('the interrupted import cannot be repaired safely')

    if record is not None:
        if record['import_digest'] != marker['import_digest']:
            _conflict('the interrupted import record does not match its marker')
        # Confirm every marker-listed byte before trusting the record.
        for entry in marker['artifacts']:
            data = _try_read_import_file(run_dir, entry['ref'])
            if data is None:
                _conflict('an interrupted import artifact is missing')
            if (len(data) != entry['size']
                    or _sha256_hex_bytes(data) != entry['sha256']):
                _conflict('an interrupted import artifact was changed')
        if check_import_artifacts(run_dir, record):
            _conflict('the interrupted import record is inconsistent')
        for entry in record['findings']:
            try:
                state.add_finding(state_doc, entry['id'])
            except ValueError:
                _conflict('the interrupted import finding already exists')
        try:
            state.validate_state(state_doc)
        except (ValueError, TypeError, KeyError):
            _conflict('the interrupted import state is invalid')
        _remove_transaction(run_dir)
        return {'status': 'adopt', 'changed': True, 'removed': [],
                'adopted': [entry['id'] for entry in record['findings']]}

    # No import record yet: a crash mid-install leaves only artifacts that
    # the marker says this import wrote.  Roll those back to a pristine run.
    removed = _rollback_import_transaction(run_dir, marker)
    return {'status': 'rollback', 'changed': False, 'removed': removed,
            'adopted': []}


def _staging_owner_valid(path):
    owner = path / STAGING_OWNER_FILENAME
    try:
        info = os.lstat(owner)
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return False
    try:
        value = state.load(owner)
    except (ValueError, OSError):
        return False
    return (isinstance(value, Mapping)
            and value == {'version': STAGING_OWNER_VERSION,
                          'purpose': _STAGING_PURPOSE})


def _staging_layout_safe(path):
    """Whether a marker-less ``.import-*`` directory contains only our layout."""
    allowed_files = set(_REPORT_REFS.values()) | {
        MAPPING_REF, IMPORT_RESULT_REF, IMPORT_RECORD_REF,
        STAGING_OWNER_FILENAME}
    allowed_dirs = {'input', 'findings'}
    try:
        for current, directories, files in os.walk(path, followlinks=False):
            current_path = Path(current)
            for name in directories:
                candidate = current_path / name
                info = os.lstat(candidate)
                if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                    return False
                relative = candidate.relative_to(path).as_posix()
                if (relative not in allowed_dirs
                        and re.fullmatch(r'findings/FIND-[0-9]+', relative)
                        is None):
                    return False
            for name in files:
                candidate = current_path / name
                info = os.lstat(candidate)
                if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                    return False
                relative = candidate.relative_to(path).as_posix()
                if relative in allowed_files:
                    continue
                if _FINDING_ARTIFACT_RE.fullmatch(relative):
                    continue
                if name.startswith('.') and name.endswith('.tmp'):
                    continue
                return False
    except OSError:
        return False
    return True


def cleanup_import_staging(run_dir):
    """Remove only safe/owned abandoned ``.import-*`` staging directories.

    A directory is owned when it carries our exact staging-owner record, or
    when every entry inside follows the import staging layout and is a real
    file/directory (never a symlink).  Unknown directories with other names or
    foreign contents are left untouched.  Returns removed directory names.
    """
    removed = []
    try:
        entries = list(os.scandir(run_dir))
    except OSError:
        return removed
    for entry in entries:
        if not entry.name.startswith('.import-'):
            continue
        try:
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                continue
            owned = (_staging_owner_valid(Path(entry.path))
                     or _staging_layout_safe(Path(entry.path)))
            if not owned:
                continue
            shutil.rmtree(entry.path, ignore_errors=True)
            removed.append(entry.name)
        except OSError:
            continue
    return removed


def _write_staging_owner(staging):
    owner = {'version': STAGING_OWNER_VERSION, 'purpose': _STAGING_PURPOSE}
    try:
        _write_new_bytes(
            Path(staging) / STAGING_OWNER_FILENAME, state._serialize(owner))
    except OSError:
        pass


def check_import_artifacts(run_dir, record):
    """Verify import snapshots, diagnostics, findings and counts against a record.

    Returns a list of ``{'code', 'path'}`` issue mappings (empty when every
    snapshot/diagnostic/finding/count agrees).  Read-only; the record must
    already have passed the structural ``_validate_import_record`` check.
    """
    run_dir = Path(run_dir)
    issues = []

    def add(code, path):
        issues.append({'code': code, 'path': path})

    input_ref = record['input']['ref']
    raw = _try_read_import_file(run_dir, input_ref)
    if raw is None or len(raw) != record['input']['size'] \
            or _sha256_hex_bytes(raw) != record['input']['sha256']:
        add('IMPORT_INPUT_MISMATCH', input_ref)

    if record['mapping'] is not None:
        mapping_ref = record['mapping']['ref']
        mapping_bytes = _try_read_import_file(run_dir, mapping_ref)
        if (mapping_bytes is None
                or len(mapping_bytes) != record['mapping']['size']
                or _sha256_hex_bytes(mapping_bytes)
                != record['mapping']['sha256']):
            add('IMPORT_MAPPING_MISMATCH', mapping_ref)

    diagnostics_ref = record['unresolved']['ref']
    diagnostics = None
    raw = _try_read_import_file(run_dir, diagnostics_ref)
    if raw is None or _sha256_hex_bytes(raw) != record['unresolved']['sha256']:
        add('IMPORT_DIAGNOSTICS_MISMATCH', diagnostics_ref)
    else:
        try:
            diagnostics = json.loads(
                raw.decode('utf-8'), parse_constant=_reject_json_constant)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            diagnostics = None
            add('IMPORT_DIAGNOSTICS_MISMATCH', diagnostics_ref)
        if diagnostics is not None:
            if (not isinstance(diagnostics, Mapping)
                    or set(diagnostics) != {'version', 'format',
                                            'import_digest', 'counts',
                                            'unresolved'}
                    or diagnostics.get('version') != IMPORT_VERSION
                    or type(diagnostics.get('version')) is not int
                    or diagnostics.get('format') != record['format']
                    or diagnostics.get('import_digest')
                    != record['import_digest']
                    or diagnostics.get('counts') != record['counts']
                    or not isinstance(diagnostics.get('unresolved'), list)
                    or len(diagnostics['unresolved'])
                    != record['counts']['unresolved']):
                add('IMPORT_DIAGNOSTICS_MISMATCH', diagnostics_ref)
                diagnostics = None

    parsed = []
    for entry in record['findings']:
        finding_ref = entry['ref']
        raw = _try_read_import_file(run_dir, finding_ref)
        if raw is None or _sha256_hex_bytes(raw) != entry['sha256']:
            add('IMPORT_FINDING_MISMATCH', finding_ref)
            continue
        try:
            value = json.loads(
                raw.decode('utf-8'), parse_constant=_reject_json_constant)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            add('IMPORT_FINDING_MISMATCH', finding_ref)
            continue
        try:
            canonical = _serialize_document(value)
        except CommandError:
            canonical = None
        if canonical != raw:
            add('IMPORT_FINDING_MISMATCH', finding_ref)
            continue
        try:
            intake.validate_document('finding', value)
        except (ValidationError, ValueError, TypeError, KeyError):
            add('IMPORT_FINDING_INVALID', finding_ref)
            continue
        if not isinstance(value, Mapping) or value.get('id') != entry['id']:
            add('IMPORT_FINDING_INVALID', finding_ref)
            continue
        parsed.append(value)

    if len(parsed) != record['counts']['findings']:
        add('IMPORT_COUNTS_MISMATCH', IMPORT_RECORD_REF)
    else:
        by_readiness = {label: 0 for label in _READINESS_ORDER}
        duplicates = 0
        valid_readiness = True
        for value in parsed:
            label = value.get('readiness')
            if label not in by_readiness:
                valid_readiness = False
                break
            by_readiness[label] += 1
            if value.get('duplicate_of') is not None:
                duplicates += 1
        if (not valid_readiness
                or by_readiness != record['counts']['by_readiness']
                or duplicates != record['counts']['duplicates']):
            add('IMPORT_COUNTS_MISMATCH', IMPORT_RECORD_REF)

    if diagnostics is not None and len(diagnostics['unresolved']) \
            != record['counts']['unresolved']:
        add('IMPORT_COUNTS_MISMATCH', IMPORT_RECORD_REF)
    return issues


def _verify_reimport(context, record, report_format, input_bytes,
                     mapping_bytes, result, counts, digest,
                     diagnostics_document, diagnostics_bytes):
    """Verify an identical import without mutating it; conflicts otherwise."""
    run_dir = Path(context['run_dir'])
    input_sha256 = _sha256_hex(input_bytes)
    mapping_sha256 = (None if mapping_bytes is None
                      else _sha256_hex(mapping_bytes))
    record_mapping_sha256 = (
        None if record['mapping'] is None else record['mapping']['sha256'])
    if (record['format'] != report_format
            or record['import_digest'] != digest
            or record['input']['sha256'] != input_sha256
            or record['input']['size'] != len(input_bytes)
            or record_mapping_sha256 != mapping_sha256
            or (record['mapping'] is not None
                and record['mapping']['size'] != len(mapping_bytes))):
        _conflict('run already contains a different report import')
    if record['counts'] != counts:
        _conflict('the run import record is inconsistent')
    if [entry['id'] for entry in record['findings']] != [
            finding['id'] for finding in result.findings]:
        _conflict('the run import record is inconsistent')

    if _read_artifact_bytes(run_dir, record['input']['ref']) != input_bytes:
        _conflict('the stored report snapshot does not match the import record')
    if mapping_bytes is not None and _read_artifact_bytes(
            run_dir, record['mapping']['ref']) != mapping_bytes:
        _conflict('the stored mapping does not match the import record')
    stored_diagnostics = _read_artifact_bytes(run_dir, IMPORT_RESULT_REF)
    if (stored_diagnostics != diagnostics_bytes
            or _sha256_hex(stored_diagnostics)
            != record['unresolved']['sha256']):
        _conflict('the stored import diagnostics do not match the import record')
    for entry, finding in zip(record['findings'], result.findings):
        raw = _read_artifact_bytes(run_dir, entry['ref'])
        if (_sha256_hex(raw) != entry['sha256']
                or raw != _serialize_document(finding)):
            _conflict('the stored finding does not match the import record')
    if set(context['state']['findings']) != {
            entry['id'] for entry in record['findings']}:
        _conflict('the run state does not match the import record')


def _artifact_payload(ref, kind, value):
    if kind == 'bytes':
        return value
    return _serialize_document(value)


def _marker_for_import(run_dir, state_doc, digest, old_state_bytes,
                       artifacts, marker_path):
    entries = []
    for ref, kind, value in artifacts:
        data = _artifact_payload(ref, kind, value)
        entries.append({
            'ref': ref,
            'sha256': _sha256_hex_bytes(data),
            'size': len(data),
        })
    created = []
    seen = set()
    for ref, _kind, _value in artifacts:
        probe = Path(run_dir)
        for part in ref.split('/')[:-1]:
            probe = probe / part
            if not os.path.lexists(probe):
                relative = probe.relative_to(run_dir).as_posix()
                if relative not in seen:
                    seen.add(relative)
                    created.append(relative)
    return {
        'version': IMPORT_TRANSACTION_VERSION,
        'kind': 'import',
        'run_id': state_doc.get('run_id'),
        'import_digest': digest,
        'state_before_sha256': _sha256_hex_bytes(old_state_bytes),
        'artifacts': entries,
        'created_dirs': created,
    }


def _commit_import(context, report_format, input_bytes, mapping_bytes, source,
                   result, counts, digest, diagnostics_document,
                   diagnostics_bytes, record):
    run_dir = Path(context['run_dir'])
    state_path = Path(context['state_path'])
    state_doc = context['state']
    if state_doc['findings']:
        _conflict('run already contains findings without an import record')
    _fresh_directories(run_dir)
    try:
        old_state_bytes = state_path.read_bytes()
    except FileNotFoundError:
        _conflict('run state is missing or invalid')
    if os.path.lexists(_transaction_path(run_dir)):
        _conflict('an interrupted import needs recovery before retrying')
    old_state = copy.deepcopy(state_doc)
    for finding in result.findings:
        try:
            state.add_finding(state_doc, finding['id'])
        except ValueError:
            state_doc.clear()
            state_doc.update(old_state)
            _conflict('run already contains the imported finding')
    state.validate_state(state_doc)

    artifacts = [
        (_REPORT_REFS[report_format], 'bytes', input_bytes),
    ]
    if mapping_bytes is not None:
        artifacts.append((MAPPING_REF, 'bytes', mapping_bytes))
    artifacts.append((IMPORT_RESULT_REF, 'json', diagnostics_document))
    for finding in result.findings:
        artifacts.append((
            f"findings/{finding['id']}/finding.json", 'json', finding))
    artifacts.append((IMPORT_RECORD_REF, 'json', record))

    marker = _marker_for_import(
        run_dir, state_doc, digest, old_state_bytes, artifacts,
        _transaction_path(run_dir))
    marker_written = False
    staging = None
    installed = []
    created_dirs = []
    try:
        staging = Path(tempfile.mkdtemp(
            prefix='.import-', dir=str(run_dir)))
        _write_staging_owner(staging)
        _stage_artifacts(staging, artifacts)
        # The marker is the ownership journal: it lists exactly the artifact
        # paths and bytes this import may have installed.  It lives outside
        # input/ and findings/ and is installed atomically before any rename.
        state.save(_transaction_path(run_dir), marker)
        marker_written = True
        _install_artifacts(
            staging, run_dir, artifacts, installed, created_dirs)
        state.save(state_path, state_doc)
    except BaseException:
        _rollback_import(
            state_path, old_state_bytes, installed, created_dirs)
        state_doc.clear()
        state_doc.update(old_state)
        if marker_written:
            try:
                os.unlink(_transaction_path(run_dir))
            except OSError:
                pass
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)
        raise
    else:
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)
        # State is committed.  A failed marker removal is harmless: the next
        # resume/import retry validates state+record and finalizes the marker.
        try:
            os.unlink(_transaction_path(run_dir))
        except OSError:
            pass
    return _import_data(context['run_id'], record)


# ---------------------------------------------------------------------------
# Public import, list and show API
# ---------------------------------------------------------------------------

def import_report(project=None, output=None, run_id=None, *, report_format,
                  file_path=None, use_stdin=False, mapping=None, cwd=None,
                  environ=None):
    """Import one report into a fresh or identically imported run.

    See the module docstring for accepted mapping formats, limits and the
    commit/rollback protocol.  ``report_format`` is one of ``sarif``,
    ``json``, ``markdown``, ``text`` (``natural`` aliases ``text``).
    """
    canonical = _canonical_format(report_format)
    if canonical == 'sarif':
        if mapping is not None:
            _bad('mapping is not allowed for SARIF input')
    elif mapping is None:
        _bad('mapping is required for this format')

    input_bytes, source = _read_report(file_path, use_stdin)
    text = _decode_utf8(input_bytes, 'report input is not valid UTF-8')

    mapping_document = None
    mapping_bytes = None
    if canonical != 'sarif':
        mapping_document = _load_mapping_argument(mapping)
        mapping_bytes = _canonical_json_bytes(mapping_document)

    result = _normalize(canonical, text, mapping_document)
    # Validate JSON-safety (including lone surrogates) before any write.
    try:
        state.digest_value({
            'findings': list(result.findings),
            'unresolved': list(result.unresolved),
        })
    except (TypeError, ValueError, UnicodeError, RecursionError):
        _bad('report input cannot be normalized')

    counts = _counts_for(result)
    input_sha256 = _sha256_hex(input_bytes)
    mapping_sha256 = (None if mapping_bytes is None
                      else _sha256_hex(mapping_bytes))
    digest = _import_digest(canonical, input_sha256, mapping_sha256)
    diagnostics_document = _make_diagnostics_document(
        canonical, digest, counts, result.unresolved)
    diagnostics_bytes = _serialize_document(diagnostics_document)
    record = _make_import_record(
        canonical, digest, input_bytes, source, mapping_bytes,
        result.findings, counts, diagnostics_bytes)

    # Confirm that the record itself is JSON-safe/serializable before writes.
    _serialize_document(record)

    context = run_store.locate_run(
        project=project, output=output, run_id=run_id, cwd=cwd,
        environ=environ)
    workspace = Path(context['workspace_root'])
    with run_store.workspace_lock(workspace):
        context = run_store.locate_run(
            project=project, output=output, run_id=run_id, cwd=cwd,
            environ=environ)
        # A retry after an interrupted import repairs the journaled
        # transaction before deciding whether an identical import exists.
        cleanup_import_staging(context['run_dir'])
        marker_path = _transaction_path(context['run_dir'])
        marker_before = None
        if os.path.lexists(marker_path):
            try:
                marker_before = marker_path.read_bytes()
            except OSError:
                marker_before = None
            recovery = recover_import_transaction(
                context['run_dir'], context['state'])
            if recovery['changed']:
                try:
                    state.save(context['state_path'], context['state'])
                except BaseException:
                    # Adoption removes the journal before the caller saves
                    # state.  If that save fails, put the journal back so a
                    # retry can adopt the same complete record again.
                    if marker_before is not None and not os.path.lexists(
                            marker_path):
                        try:
                            marker_path.write_bytes(marker_before)
                        except OSError:
                            pass
                    raise
        existing = load_import_record(context['run_dir'])
        if existing is not None:
            _verify_reimport(
                context, existing, canonical, input_bytes, mapping_bytes,
                result, counts, digest, diagnostics_document,
                diagnostics_bytes)
            return _import_data(context['run_id'], existing)
        return _commit_import(
            context, canonical, input_bytes, mapping_bytes, source, result,
            counts, digest, diagnostics_document, diagnostics_bytes, record)


def _validate_page(value, *, limit):
    if type(value) is not int or value < 0:
        _bad('limit must be a non-negative integer' if limit else
             'offset must be a non-negative integer')
    return value


def _ordered_finding_ids(findings):
    def sort_key(finding_id):
        match = re.fullmatch(r'FIND-([0-9]+)', finding_id)
        if match is not None:
            return (0, int(match.group(1)), finding_id)
        return (1, 0, finding_id)
    return sorted(findings, key=sort_key)


def load_finding(run_dir, finding_id, *, verify_digest=False):
    """Read and schema-validate ``findings/<id>/finding.json`` (read-only).

    With ``verify_digest=True`` the selected finding bytes must also match the
    digest pinned by the run's import record.  The read-only ``list`` and
    ``show`` commands use this strict binding; Task 4's review commands keep
    their own archive/state binding and may accept a deliberately re-versioned
    finding fixture without the old import digest.
    """
    try:
        state.validate_finding_id(finding_id)
    except ValueError:
        _bad('invalid finding id')
    try:
        directory = state.finding_dir(run_dir, finding_id)
    except (ValueError, OSError):
        _conflict('stored finding path is unavailable')
    value = run_store.read_managed_json(directory / 'finding.json')
    if value is None:
        _conflict('stored finding is missing')
    try:
        intake.validate_document('finding', value)
    except (ValidationError, ValueError, TypeError, KeyError):
        _conflict('stored finding is invalid')
    if not isinstance(value, dict) or value.get('id') != finding_id:
        _conflict('stored finding is invalid')
    if verify_digest:
        record = load_import_record(run_dir)
        entry = None
        if record is not None:
            entry = next((item for item in record['findings']
                          if item['id'] == finding_id), None)
        if entry is None:
            _conflict('the stored finding is not bound to an import record')
        try:
            raw = (directory / 'finding.json').read_bytes()
        except OSError:
            _conflict('stored finding is unavailable')
        if (_sha256_hex(raw) != entry['sha256']
                or raw != _serialize_document(value)):
            _conflict('the stored finding does not match its import record')
    return value


def _finding_summary(finding):
    classification = finding.get('classification', {})
    return {
        'id': finding['id'],
        'title': finding['title'],
        'readiness': finding['readiness'],
        'source': finding['source'],
        'source_ref': finding['source_ref'],
        'origin': finding['origin'],
        'version': finding['version'],
        'type': classification.get('type'),
        'cwe': list(classification.get('cwe', [])),
        'severity': classification.get('severity'),
        'rule_id': classification.get('rule_id'),
        'duplicate_of': finding.get('duplicate_of'),
        'locations': copy.deepcopy(finding['locations']),
        'missing_fields': list(finding['missing_fields']),
        'parse_confidence': finding['parse_confidence'],
    }


def list_findings(project=None, output=None, run_id=None, *,
                  limit=DEFAULT_LIMIT, offset=0, cwd=None, environ=None):
    """Return read-only paginated finding summaries in numeric ID order."""
    limit = _validate_page(limit, limit=True)
    offset = _validate_page(offset, limit=False)
    context = run_store.locate_run(
        project=project, output=output, run_id=run_id, cwd=cwd,
        environ=environ)
    run_dir = Path(context['run_dir'])
    ids = _ordered_finding_ids(context['state']['findings'])
    items = []
    for finding_id in ids[offset:offset + limit]:
        items.append(_finding_summary(
            load_finding(run_dir, finding_id, verify_digest=True)))
    return {
        'run_id': context['run_id'],
        'items': items,
        'total': len(ids),
        'limit': limit,
        'offset': offset,
    }


def _show_paths(context, record, finding_id):
    paths = {
        'state': 'state.json',
        'metadata': 'metadata.json',
        'manifest': 'manifest.json',
        'config': 'config.yaml',
        'environment': 'environment.json',
        'finding': f'findings/{finding_id}/finding.json',
    }
    if record is not None:
        paths.update({
            'input': record['input']['ref'],
            'mapping': (None if record['mapping'] is None
                        else record['mapping']['ref']),
            'diagnostics': record['unresolved']['ref'],
            'import': IMPORT_RECORD_REF,
        })
    return paths


def show_finding(finding_id, project=None, output=None, run_id=None, *,
                 cwd=None, environ=None):
    """Return one full normalized finding, its stage status and artifact refs."""
    if (not isinstance(finding_id, str)
            or _FINDING_ID_RE.fullmatch(finding_id) is None):
        _bad('invalid finding id')
    try:
        state.validate_finding_id(finding_id)
    except ValueError:
        _bad('invalid finding id')
    context = run_store.locate_run(
        project=project, output=output, run_id=run_id, cwd=cwd,
        environ=environ)
    finding_state = context['state']['findings'].get(finding_id)
    if finding_state is None:
        _missing('the requested finding was not found')
    finding = load_finding(
        context['run_dir'], finding_id, verify_digest=True)
    record = load_import_record(context['run_dir'])
    stages = {
        stage: {
            'status': finding_state['stages'][stage]['status'],
            'attempt': finding_state['stages'][stage]['attempt'],
            'evidence_version':
                finding_state['stages'][stage]['evidence_version'],
        }
        for stage in state.STAGES
    }
    return {
        'run_id': context['run_id'],
        'finding': finding,
        'status': run_store.finding_status(finding_state),
        'stages': stages,
        'paths': _show_paths(context, record, finding_id),
    }

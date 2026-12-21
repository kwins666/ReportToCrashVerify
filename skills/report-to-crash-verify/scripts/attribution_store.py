"""Immutable attribution records and the filtered blind-review materials.

This module is Task 2 of the attribution plan.  It provides the read-only
material snapshot, the allowlisted blind bundle, opinion/comparison record
creation and record loading.  Adjudication, expiry and the unattended CLI
belong to later tasks and are intentionally absent here.

Public API
----------
``current_materials(run_dir, finding_id)``
    Return the sorted list of ``{"id", "sha256"}`` references for the current
    material snapshot of one finding: every ``evidence/<id>/record.json`` and
    ``evidence/<id>/manifest.json`` whose archive belongs to the finding,
    ``findings/<finding>/finding.json`` and the current ``verdict.json`` when
    it exists.  Digests are over the exact file bytes.  State, reports,
    historical verdicts, logs, attribution records and other findings are
    excluded.  A missing referenced file raises ``MISSING_MATERIAL``; a
    symlink, non-regular file, inconsistent archive or corrupt relevant JSON
    raises ``STATE_CONFLICT``.

``blind_bundle(run_dir, finding_id)`` / ``blind_bundle_bytes`` /
``blind_bundle_sha256``
    Build the version-1 blind input package.  It contains the material map,
    an allowlisted objective subset of the finding, and allowlisted static
    and dynamic evidence records only.  Review/limitation archives remain in
    the material map (path and digest only) but their content is never
    included.  No reports, verdict history, state, logs, attribution
    opinions, reviews, adjudications, run id or absolute workspace path is
    read into the bundle.  The allowlist is constructed field by field; raw
    objects are never deep-copied and then pruned by deletion.

``record_opinion(run_dir, payload)`` / ``record_opinion_locked``
    Validate and append an EXECUTOR or BLIND opinion at
    ``attribution/<finding>/<record-id>.json``.  The host recomputes
    ``dependencies`` from the current material snapshot, ignoring any
    submitter-supplied subset.  An omitted ``kind`` is filled as ``BLIND``
    (the independent reviewer submission path); an explicit kind must be
    EXECUTOR or BLIND.  The input mapping is never mutated.

``create_comparison(run_dir, finding_id, executor_id, blind_id, ...)`` /
``create_comparison_locked``
    Validate that both frozen opinions are current (their dependency lists
    exactly equal the current material snapshot), assign the EXECUTOR and
    BLIND roles, derive the public disagreement fields and append a new
    COMPARISON with references to both opinion records.  Existing opinions
    and the material snapshot are never rewritten.

``load_record(run_dir, finding_id, record_id)``
    Load and re-validate one stored record.  Identity fields must match the
    run directory and requested finding/record; the schema plus host rules
    (unique dependency ids, unique comparison opinion ids) must hold.  A
    stored record may be stale with respect to the current material snapshot;
    loading never re-anchors it.

Locking and durability
----------------------
Only the public write operations ``record_opinion`` and
``create_comparison`` acquire ``run_store.workspace_lock(workspace_root)``.
Reads and the ``*_locked`` helpers never acquire the lock.  Inside the lock
the host validates everything, writes deterministic canonical JSON to a
unique temporary file in the destination directory, flushes and fsyncs it,
publishes it with the no-clobber primitive ``os.link`` and removes the
temporary entry.  An identical retry returns the stored record; the same id
with different bytes is a ``STATE_CONFLICT``.  A failure before publication
leaves no temporary file.  A failure after ``os.link`` (for example the
directory fsync) leaves the complete published record in place, so an
identical retry recovers it.
"""

from __future__ import annotations

import copy
import errno
import hashlib
import json
import os
import re
import stat
import tempfile
from collections.abc import Mapping
from pathlib import Path

from jsonschema import Draft202012Validator

import attribution
import run_store
import state
from rtc import CommandError


SCHEMA_PATH = (Path(__file__).resolve().parent.parent / 'schemas'
               / 'attribution.schema.json')

RECORD_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
FINDING_RECORD_RE = re.compile(r'FIND-[0-9]{3,}\Z')
HEX64_RE = re.compile(r'[0-9a-f]{64}\Z')

ATTRIBUTION_DIRNAME = 'attribution'
EVIDENCE_DIRNAME = 'evidence'
FINDINGS_DIRNAME = 'findings'
RECORD_FILENAME = 'record.json'
MANIFEST_FILENAME = 'manifest.json'
FINDING_FILENAME = 'finding.json'
VERDICT_FILENAME = 'verdict.json'

VERSION = 1
CONFIDENCE_VALUES = frozenset(('LOW', 'MEDIUM', 'HIGH'))
OPINION_KINDS = frozenset(('EXECUTOR', 'BLIND'))
RECORD_KINDS = frozenset(
    ('EXECUTOR', 'BLIND', 'COMPARISON', 'ADJUDICATION'))

_common_fields = (
    'version', 'id', 'run_id', 'finding_id', 'kind', 'created_at',
    'actor', 'dependencies',
)
_opinion_fields = frozenset(set(_common_fields) | {
    'owner', 'confidence', 'private_reason', 'public_basis',
})

# -- allowlists for the blind bundle ----------------------------------------
# Each list is the complete set of fields copied from the corresponding
# source object.  Everything else on the source object is dropped instead of
# being copied and then deleted.  These fields were chosen from the objective
# parts of finding.schema.json and evidence.schema.json.
_FINDING_FIELDS = (
    'id', 'title', 'description', 'classification', 'locations', 'readiness',
)
_CLASSIFICATION_FIELDS = (
    'type', 'cwe', 'severity', 'rule_id', 'rule_index', 'message_id',
    'level', 'help_uri', 'tags', 'run_index',
)
_LOCATION_FIELDS = (
    'path', 'role', 'function', 'start_line', 'start_column', 'end_line',
    'end_column', 'logical_locations',
)
_LOGICAL_LOCATION_FIELDS = (
    'name', 'fullyQualifiedName', 'kind', 'decoratedName',
)
_EVIDENCE_FIELDS = (
    'id', 'finding_id', 'version', 'kind', 'provenance', 'refs',
)
_PROVENANCE_FIELDS = ('kind', 'source')
_STATIC_FIELDS = (
    'verdict', 'confidence', 'reason', 'supporting', 'counter', 'unknown',
    'levels', 'limitations',
)
_STATIC_ENTRY_FIELDS = (
    'id', 'kind', 'statement', 'refs', 'limitations',
)
_OBSERVATION_FIELDS = (
    'collection_status', 'process_exit_code', 'target_status', 'covered',
    'related', 'dynamic_verdict', 'evidence_conflict', 'coverage',
)
_DYNAMIC_FIELDS = _OBSERVATION_FIELDS + (
    'log_refs', 'duration_ms', 'stop_reason', 'crash_stack', 'limitations',
    'observations',
)
_COVERAGE_FIELDS = ('level', 'refs')
_CRASH_STACK_FIELDS = (
    'sanitizer', 'error_text', 'summary_text', 'head_frames', 'tail_frames',
    'total_frames', 'omitted_frames', 'source_log_ref', 'source_spans',
)
_CRASH_SPAN_FIELDS = ('part', 'start_line', 'end_line')

_SCHEMA = None
_VALIDATOR = None


def _bad(message):
    raise CommandError('BAD_ARGUMENTS', message)


def _conflict(message):
    raise CommandError('STATE_CONFLICT', message)


def _missing(message):
    raise CommandError('MISSING_MATERIAL', message)


def _reject_constant(token):
    raise ValueError('non-finite JSON constant')


def _parse_json(raw):
    """Parse strict UTF-8 JSON, rejecting NaN/Infinity and invalid input."""
    try:
        return json.loads(raw.decode('utf-8'), parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError):
        raise ValueError('invalid UTF-8 JSON') from None


def _validator():
    global _SCHEMA, _VALIDATOR
    if _VALIDATOR is None:
        _SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding='utf-8'))
        _VALIDATOR = Draft202012Validator(_SCHEMA)
    return _VALIDATOR


def _validate_schema(record, *, error, message):
    """Validate a record against the attribution schema or raise ``error``."""
    if list(_validator().iter_errors(record)):
        raise error(message)


def _check_finding_id(finding_id):
    try:
        state.validate_finding_id(finding_id)
    except (TypeError, ValueError):
        _bad('finding id is invalid')


def _check_finding_record_id(finding_id):
    """Finding ids that can appear inside an attribution record."""
    _check_finding_id(finding_id)
    if FINDING_RECORD_RE.fullmatch(finding_id) is None:
        _bad('finding id is invalid for an attribution record')


def _check_record_id(record_id):
    if (not isinstance(record_id, str)
            or RECORD_ID_RE.fullmatch(record_id) is None):
        _bad('attribution record id is invalid')


def _check_run_id(run_id):
    try:
        state.validate_run_id(run_id)
    except (TypeError, ValueError):
        _bad('run id is invalid')


def _check_nonempty_text(value, name):
    if not isinstance(value, str) or not value:
        _bad('{} must be a non-empty string'.format(name))


def _check_materials_arg(finding_id):
    _check_finding_id(finding_id)


# -- safe filesystem access --------------------------------------------------

def _lstat_or_none(path):
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None
    except NotADirectoryError:
        _conflict('path component is not a directory')


def _dir_is_safe(path):
    """Return True if *path* is a safe existing directory, False if missing."""
    info = _lstat_or_none(path)
    if info is None:
        return False
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        _conflict('directory path is a symlink or not a directory')
    return True


def _read_regular_file(path, missing_message):
    """Read a regular file without following a symlink at the final component."""
    info = _lstat_or_none(path)
    if info is None:
        _missing(missing_message)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _conflict('material path must be a regular file')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
    try:
        descriptor = os.open(str(path), flags)
    except FileNotFoundError:
        _missing(missing_message)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR):
            _conflict('material path is unsafe')
        raise
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode):
            _conflict('material path must be a regular file')
    except BaseException:
        os.close(descriptor)
        raise
    with os.fdopen(descriptor, 'rb') as handle:
        return handle.read()


def _optional_regular_file(path):
    """Return file bytes, None when absent, and conflict on unsafe entries."""
    info = _lstat_or_none(path)
    if info is None:
        return None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _conflict('material path must be a regular file')
    return _read_regular_file(path, 'required material is missing')


# -- material snapshot -------------------------------------------------------

def _parse_finding_id_metadata(raw):
    """Return an archive's finding id when the bytes parse as a mapping."""
    if raw is None:
        return None, False
    try:
        value = _parse_json(raw)
    except ValueError:
        return None, True
    if not isinstance(value, Mapping):
        return None, False
    finding_id = value.get('finding_id')
    return (finding_id if isinstance(finding_id, str) else None), False


def _snapshot_bytes(run_dir, finding_id):
    """Return an id -> exact-bytes mapping for the current material snapshot."""
    run_dir = Path(run_dir)
    _check_materials_arg(finding_id)
    files = {}

    findings_root = run_dir / FINDINGS_DIRNAME
    _dir_is_safe(findings_root) or _missing('finding directory is missing')
    finding_dir = findings_root / finding_id
    _dir_is_safe(finding_dir) or _missing('finding directory is missing')
    finding_name = '{}/{}/{}'.format(
        FINDINGS_DIRNAME, finding_id, FINDING_FILENAME)
    files[finding_name] = _read_regular_file(
        finding_dir / FINDING_FILENAME,
        'the finding file is missing from the material snapshot')
    verdict_name = '{}/{}/{}'.format(
        FINDINGS_DIRNAME, finding_id, VERDICT_FILENAME)
    verdict_raw = _optional_regular_file(finding_dir / VERDICT_FILENAME)
    if verdict_raw is not None:
        files[verdict_name] = verdict_raw

    evidence_root = run_dir / EVIDENCE_DIRNAME
    if _dir_is_safe(evidence_root):
        with os.scandir(evidence_root) as iterator:
            entries = sorted(list(iterator), key=lambda item: item.name)
        for entry in entries:
            # Invalid, hidden and staging directory names are not evidence
            # archives.  A symlink at any name stays suspicious.
            if entry.is_symlink():
                _conflict('evidence archive is a symlink')
            if RECORD_ID_RE.fullmatch(entry.name) is None:
                continue
            info = entry.stat(follow_symlinks=False)
            if not stat.S_ISDIR(info.st_mode):
                _conflict('evidence archive must be a directory')
            archive = Path(entry.path)
            record_path = archive / RECORD_FILENAME
            manifest_path = archive / MANIFEST_FILENAME
            record_raw = _optional_regular_file(record_path)
            manifest_raw = _optional_regular_file(manifest_path)
            record_finding, record_invalid = _parse_finding_id_metadata(
                record_raw)
            manifest_finding, manifest_invalid = _parse_finding_id_metadata(
                manifest_raw)
            relevant = finding_id in (record_finding, manifest_finding)
            if not relevant:
                continue
            if record_raw is None or manifest_raw is None:
                _missing(
                    'an evidence archive referenced by the snapshot is '
                    'incomplete')
            if record_invalid or manifest_invalid:
                _conflict('an evidence archive contains corrupt JSON')
            if (record_finding != finding_id
                    or manifest_finding != finding_id):
                _conflict('an evidence archive names another finding')
            prefix = '{}/{}/'.format(EVIDENCE_DIRNAME, entry.name)
            files[prefix + RECORD_FILENAME] = record_raw
            files[prefix + MANIFEST_FILENAME] = manifest_raw

    return files


def current_materials(run_dir, finding_id):
    """Return the sorted current material snapshot for one finding."""
    files = _snapshot_bytes(run_dir, finding_id)
    return [
        {'id': name, 'sha256': hashlib.sha256(files[name]).hexdigest()}
        for name in sorted(files)
    ]


# -- blind bundle ------------------------------------------------------------

def _pick(value, fields):
    """Copy only the named fields of a mapping, in allowlist order."""
    if not isinstance(value, Mapping):
        _conflict('objective material has an unexpected shape')
    return {field: copy.deepcopy(value[field])
            for field in fields if field in value}


def _blind_location(value):
    location = _pick(value, _LOCATION_FIELDS)
    if 'logical_locations' in location:
        logical = value['logical_locations']
        if not isinstance(logical, list):
            _conflict('finding location metadata has an unexpected shape')
        location['logical_locations'] = [
            _pick(item, _LOGICAL_LOCATION_FIELDS) for item in logical
        ]
    return location


def _blind_finding(finding):
    if not isinstance(finding, Mapping):
        _conflict('the finding material is not an object')
    result = _pick(finding, _FINDING_FIELDS)
    if 'classification' in result:
        result['classification'] = _pick(
            finding['classification'], _CLASSIFICATION_FIELDS)
    if 'locations' in result:
        locations = finding['locations']
        if not isinstance(locations, list):
            _conflict('finding locations have an unexpected shape')
        result['locations'] = [_blind_location(item) for item in locations]
    return result


def _blind_coverage(value):
    return _pick(value, _COVERAGE_FIELDS)


def _blind_crash_stack(value):
    stack = _pick(value, _CRASH_STACK_FIELDS)
    if 'source_spans' in stack:
        spans = value['source_spans']
        if not isinstance(spans, list):
            _conflict('crash stack spans have an unexpected shape')
        stack['source_spans'] = [
            _pick(item, _CRASH_SPAN_FIELDS) for item in spans
        ]
    return stack


def _blind_observation(value):
    observation = _pick(value, _OBSERVATION_FIELDS)
    if 'coverage' in observation:
        observation['coverage'] = _blind_coverage(value['coverage'])
    return observation


def _blind_static(record):
    result = _pick(record, _EVIDENCE_FIELDS)
    result['provenance'] = _pick(record.get('provenance'),
                                 _PROVENANCE_FIELDS)
    static = _pick(record.get('static'), _STATIC_FIELDS)
    for field in ('supporting', 'counter', 'unknown'):
        if field in static:
            entries = record['static'][field]
            if not isinstance(entries, list):
                _conflict('static evidence entries have an unexpected shape')
            static[field] = [
                _pick(item, _STATIC_ENTRY_FIELDS) for item in entries
            ]
    result['static'] = static
    return result


def _blind_dynamic(record):
    result = _pick(record, _EVIDENCE_FIELDS)
    result['provenance'] = _pick(record.get('provenance'),
                                 _PROVENANCE_FIELDS)
    dynamic = _pick(record.get('dynamic'), _DYNAMIC_FIELDS)
    if 'coverage' in dynamic:
        dynamic['coverage'] = _blind_coverage(record['dynamic']['coverage'])
    if 'crash_stack' in dynamic:
        dynamic['crash_stack'] = _blind_crash_stack(
            record['dynamic']['crash_stack'])
    if 'observations' in dynamic:
        observations = record['dynamic']['observations']
        if not isinstance(observations, list):
            _conflict('dynamic observations have an unexpected shape')
        dynamic['observations'] = [
            _blind_observation(item) for item in observations
        ]
    result['dynamic'] = dynamic
    return result


def blind_bundle(run_dir, finding_id):
    """Build the allowlisted, objective-only blind input bundle."""
    run_dir = Path(run_dir)
    files = _snapshot_bytes(run_dir, finding_id)
    finding_name = '{}/{}/{}'.format(
        FINDINGS_DIRNAME, finding_id, FINDING_FILENAME)
    try:
        finding = _parse_json(files[finding_name])
    except (KeyError, ValueError):
        _conflict('the finding material is not valid JSON')
    if (not isinstance(finding, Mapping)
            or finding.get('id') != finding_id):
        _conflict('the finding material does not match the requested finding')

    evidence = []
    for name in sorted(files):
        if not name.startswith(EVIDENCE_DIRNAME + '/'):
            continue
        if not name.endswith('/' + RECORD_FILENAME):
            continue
        try:
            record = _parse_json(files[name])
        except ValueError:
            _conflict('an evidence record is not valid JSON')
        if not isinstance(record, Mapping):
            _conflict('an evidence record is not an object')
        if record.get('finding_id') != finding_id:
            _conflict('an evidence record names another finding')
        kind = record.get('kind')
        if kind == 'static':
            evidence.append(_blind_static(record))
        elif kind == 'dynamic':
            evidence.append(_blind_dynamic(record))
        # independent_review, limitation and unknown kinds stay excluded:
        # their paths/digests remain in the material map only.
    evidence.sort(key=lambda item: item.get('id', ''))

    materials = [
        {'id': name, 'sha256': hashlib.sha256(files[name]).hexdigest()}
        for name in sorted(files)
    ]
    return {
        'version': VERSION,
        'finding_id': finding_id,
        'materials': materials,
        'finding': _blind_finding(finding),
        'evidence': evidence,
    }


def blind_bundle_bytes(run_dir, finding_id):
    """Return the canonical byte encoding of :func:`blind_bundle`."""
    return state._serialize(blind_bundle(run_dir, finding_id))


def blind_bundle_sha256(run_dir, finding_id):
    """Return the hex SHA-256 of :func:`blind_bundle_bytes`."""
    return hashlib.sha256(blind_bundle_bytes(run_dir, finding_id)).hexdigest()


# -- stored record validation ------------------------------------------------

def _validate_host_record(record, *, error):
    """Apply host-only record constraints that JSON Schema cannot express."""
    dependencies = record.get('dependencies')
    if isinstance(dependencies, list):
        ids = [item.get('id') for item in dependencies
               if isinstance(item, Mapping)]
        if len(ids) != len(set(ids)):
            raise error('attribution dependencies repeat an id')
    if record.get('kind') == 'COMPARISON':
        opinions = record.get('opinions')
        if isinstance(opinions, list):
            ids = [item.get('id') for item in opinions
                   if isinstance(item, Mapping)]
            if len(ids) != len(set(ids)):
                raise error('comparison references repeat an opinion id')


def _validate_stored_record(record, *, run_dir, finding_id, record_id):
    """Validate one stored attribution record and its identity."""
    if not isinstance(record, Mapping):
        _conflict('attribution record is not an object')
    _validate_schema(record, error=lambda message: CommandError(
        'STATE_CONFLICT', message),
        message='stored attribution record does not satisfy its schema')
    _validate_host_record(record, error=lambda message: CommandError(
        'STATE_CONFLICT', message))
    stored_id = record.get('id')
    if (not isinstance(stored_id, str)
            or RECORD_ID_RE.fullmatch(stored_id) is None
            or stored_id != record_id):
        _conflict('stored attribution record id does not match its path')
    if record.get('run_id') != Path(run_dir).name:
        _conflict('stored attribution record belongs to another run')
    if record.get('finding_id') != finding_id:
        _conflict('stored attribution record belongs to another finding')
    if record.get('kind') not in RECORD_KINDS:
        _conflict('stored attribution record has an unknown kind')


def _attribution_finding_dir(run_dir, finding_id, *, create):
    """Return the safe attribution finding directory, creating when asked."""
    attribution_root = Path(run_dir) / ATTRIBUTION_DIRNAME
    finding_dir = attribution_root / finding_id
    if create:
        for directory in (attribution_root, finding_dir):
            try:
                os.mkdir(directory)
            except FileExistsError:
                pass
            except FileNotFoundError:
                _missing('run directory is missing')
            except NotADirectoryError:
                _conflict('attribution storage path is unsafe')
            info = _lstat_or_none(directory)
            if info is None:
                _missing('attribution directory could not be created')
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                _conflict('attribution storage path is a symlink or not a '
                          'directory')
    else:
        if not _dir_is_safe(attribution_root):
            _missing('attribution directory is missing')
        if not _dir_is_safe(finding_dir):
            _missing('attribution finding directory is missing')
    _reject_unsafe_entries(finding_dir)
    return finding_dir


def _reject_unsafe_entries(directory):
    """Reject symlinks and unexpected non-file entries in one storage dir."""
    with os.scandir(directory) as iterator:
        entries = sorted(list(iterator), key=lambda item: item.name)
    for entry in entries:
        if entry.is_symlink():
            _conflict('attribution storage contains a symlink')
        try:
            info = entry.stat(follow_symlinks=False)
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode):
            _conflict('attribution storage contains an unsafe entry')


def _record_path(finding_dir, record_id):
    return Path(finding_dir) / (record_id + '.json')


def _load_record_bytes(run_dir, finding_id, record_id):
    """Return ``(record, raw_bytes)`` for one existing stored record."""
    run_dir = Path(run_dir)
    _check_finding_id(finding_id)
    _check_record_id(record_id)
    finding_dir = _attribution_finding_dir(run_dir, finding_id, create=False)
    target = _record_path(finding_dir, record_id)
    info = _lstat_or_none(target)
    if info is None:
        _missing('attribution record is missing')
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _conflict('attribution record path is not a regular file')
    raw = _read_regular_file(target, 'attribution record is missing')
    try:
        record = _parse_json(raw)
    except ValueError:
        _conflict('stored attribution record is not valid JSON')
    _validate_stored_record(record, run_dir=run_dir,
                            finding_id=finding_id, record_id=record_id)
    return record, raw


def load_record(run_dir, finding_id, record_id):
    """Load and re-validate one immutable attribution record."""
    record, _ = _load_record_bytes(run_dir, finding_id, record_id)
    return record


# -- immutable publishing ----------------------------------------------------

def _fsync_directory(path):
    """Flush a directory entry update to durable storage."""
    descriptor = os.open(str(path), os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _publish_record(run_dir, finding_id, record_id, candidate):
    """Publish canonical record bytes without ever replacing an existing id."""
    raw = state._serialize(candidate)
    finding_dir = _attribution_finding_dir(run_dir, finding_id, create=True)
    target = _record_path(finding_dir, record_id)
    info = _lstat_or_none(target)
    if info is not None:
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            _conflict('attribution record path is not a regular file')
        existing = _read_regular_file(target, 'attribution record is missing')
        if existing == raw:
            return candidate
        _conflict('an attribution record with this id already has different '
                  'content')

    descriptor, temp_name = tempfile.mkstemp(
        prefix='.{}.'.format(record_id), suffix='.tmp',
        dir=str(finding_dir))
    temp_path = Path(temp_name)
    try:
        with os.fdopen(descriptor, 'wb') as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(str(temp_path), str(target))
        except FileExistsError:
            existing = _read_regular_file(
                target, 'attribution record is missing')
            if existing != raw:
                _conflict('an attribution record with this id already '
                          'has different content')
            return candidate
        temp_path.unlink()
        _fsync_directory(finding_dir)
        return candidate
    finally:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass


def _workspace_root(run_dir):
    """Return the workspace root whose lock serializes attribution writes."""
    return Path(run_dir).parent.parent


# -- opinions ----------------------------------------------------------------

def _opinion_candidate(payload, run_dir):
    """Validate an opinion payload and build its host-anchored candidate."""
    if not isinstance(payload, Mapping):
        _bad('attribution opinion must be an object')
    unexpected = set(payload) - _opinion_fields
    if unexpected:
        _bad('attribution opinion contains unknown fields')
    record_id = payload.get('id')
    _check_record_id(record_id)
    finding_id = payload.get('finding_id')
    _check_finding_record_id(finding_id)
    run_id = payload.get('run_id')
    _check_run_id(run_id)
    if run_id != Path(run_dir).name:
        _bad('attribution opinion names another run')
    if type(payload.get('version')) is not int or payload['version'] != VERSION:
        _bad('attribution opinion version must be 1')
    if 'kind' in payload:
        kind = payload['kind']
        if not isinstance(kind, str) or kind not in OPINION_KINDS:
            _bad('record_opinion only accepts EXECUTOR or BLIND opinions')
    else:
        # Submissions from the independent blind reviewer omit the kind; the
        # host fills the only reviewer kind it can accept on that path.
        kind = 'BLIND'
    _check_nonempty_text(payload.get('created_at'), 'created_at')
    _check_nonempty_text(payload.get('actor'), 'actor')
    owner = payload.get('owner')
    if not isinstance(owner, str) or owner not in attribution.OWNERS:
        _bad('attribution owner is unknown')
    confidence = payload.get('confidence')
    if not isinstance(confidence, str) or confidence not in CONFIDENCE_VALUES:
        _bad('attribution confidence is unknown')
    _check_nonempty_text(payload.get('private_reason'), 'private_reason')
    if 'public_basis' in payload:
        _check_nonempty_text(payload['public_basis'], 'public_basis')

    materials = current_materials(run_dir, finding_id)
    candidate = {key: copy.deepcopy(value) for key, value in payload.items()
                 if key != 'dependencies'}
    candidate['kind'] = kind
    candidate['version'] = VERSION
    candidate['dependencies'] = materials
    _validate_schema(
        candidate,
        error=lambda message: CommandError('BAD_ARGUMENTS', message),
        message='attribution opinion does not satisfy its schema')
    _validate_host_record(candidate, error=lambda message: CommandError(
        'BAD_ARGUMENTS', message))
    return candidate


def record_opinion_locked(run_dir, payload):
    """Record one opinion; the caller already holds the workspace lock."""
    run_dir = Path(run_dir)
    candidate = _opinion_candidate(payload, run_dir)
    return _publish_record(run_dir, candidate['finding_id'], candidate['id'],
                           candidate)


def record_opinion(run_dir, payload):
    """Record one immutable EXECUTOR or BLIND opinion under the lock."""
    run_dir = Path(run_dir)
    with run_store.workspace_lock(_workspace_root(run_dir)):
        return record_opinion_locked(run_dir, payload)


# -- comparisons -------------------------------------------------------------

def _comparison_candidate(run_dir, finding_id, first_id, second_id, *,
                          record_id, actor, created_at, public_difference):
    _check_record_id(record_id)
    _check_finding_record_id(finding_id)
    _check_record_id(first_id)
    _check_record_id(second_id)
    if first_id == second_id:
        _bad('a comparison needs two distinct opinions')
    _check_nonempty_text(actor, 'actor')
    _check_nonempty_text(created_at, 'created_at')
    if public_difference is not None:
        _check_nonempty_text(public_difference, 'public_difference')

    first, first_raw = _load_record_bytes(run_dir, finding_id, first_id)
    second, second_raw = _load_record_bytes(run_dir, finding_id, second_id)
    if first.get('kind') not in OPINION_KINDS or second.get('kind') not in (
            OPINION_KINDS):
        _bad('a comparison only references EXECUTOR and BLIND opinions')
    if first.get('kind') == second.get('kind'):
        _bad('a comparison needs one EXECUTOR and one BLIND opinion')
    if first['kind'] == 'EXECUTOR':
        executor, executor_raw = first, first_raw
        blind, blind_raw = second, second_raw
    else:
        executor, executor_raw = second, second_raw
        blind, blind_raw = first, first_raw

    materials = current_materials(run_dir, finding_id)
    if executor.get('dependencies') != materials:
        _conflict('the EXECUTOR opinion is stale for the current materials')
    if blind.get('dependencies') != materials:
        _conflict('the BLIND opinion is stale for the current materials')

    references = [
        {'id': executor['id'],
         'sha256': hashlib.sha256(executor_raw).hexdigest()},
        {'id': blind['id'],
         'sha256': hashlib.sha256(blind_raw).hexdigest()},
    ]
    dependencies = sorted(materials + references,
                          key=lambda item: item['id'])
    candidate = {
        'version': VERSION,
        'id': record_id,
        'run_id': Path(run_dir).name,
        'finding_id': finding_id,
        'kind': 'COMPARISON',
        'created_at': created_at,
        'actor': actor,
        'dependencies': dependencies,
        'opinions': references,
        'disagreement': {
            'fields': attribution.disagreement_fields(executor, blind),
        },
    }
    if public_difference is not None:
        candidate['public_difference'] = public_difference
    _validate_schema(
        candidate,
        error=lambda message: CommandError('BAD_ARGUMENTS', message),
        message='attribution comparison does not satisfy its schema')
    _validate_host_record(candidate, error=lambda message: CommandError(
        'BAD_ARGUMENTS', message))
    return candidate


def create_comparison_locked(run_dir, finding_id, first_id, second_id,
                             record_id=None, actor=None, created_at=None,
                             public_difference=None):
    """Append one COMPARISON; the caller already holds the workspace lock."""
    run_dir = Path(run_dir)
    candidate = _comparison_candidate(
        run_dir, finding_id, first_id, second_id, record_id=record_id,
        actor=actor, created_at=created_at,
        public_difference=public_difference)
    return _publish_record(run_dir, finding_id, record_id, candidate)


def create_comparison(run_dir, finding_id, first_id, second_id,
                      record_id=None, actor=None, created_at=None,
                      public_difference=None):
    """Append one immutable COMPARISON of two current frozen opinions."""
    run_dir = Path(run_dir)
    with run_store.workspace_lock(_workspace_root(run_dir)):
        return create_comparison_locked(
            run_dir, finding_id, first_id, second_id, record_id=record_id,
            actor=actor, created_at=created_at,
            public_difference=public_difference)


__all__ = [
    'blind_bundle',
    'blind_bundle_bytes',
    'blind_bundle_sha256',
    'create_comparison',
    'create_comparison_locked',
    'current_materials',
    'load_record',
    'record_opinion',
    'record_opinion_locked',
]

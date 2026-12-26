"""Immutable attribution records and the filtered blind-review materials.

This module covers Tasks 2 and 3 of the attribution plan: the read-only
material snapshot, the allowlisted blind bundle, opinion/comparison/
adjudication record creation, record loading and the derived read-only review
status.  The unattended CLI and report projection belong to later tasks.

Public API
----------
``current_materials(run_dir, finding_id)``
    Return the sorted list of ``{"id", "sha256"}`` references for the current
    material snapshot of one finding: every ``evidence/<id>/record.json`` and
    ``evidence/<id>/manifest.json`` whose archive belongs to the finding,
    ``findings/<finding>/finding.json`` and the current ``verdict.json`` when
    it exists.  Digests are over the exact file bytes.  State, reports,
    historical verdicts, logs, attribution records and other findings are
    excluded.  Evidence archive directories with valid record ids must be
    well formed; an empty directory, unreadable directory, corrupt record or
    manifest, or inconsistent finding id raises ``STATE_CONFLICT``.  Only a
    well-parsed archive naming another finding is skipped.  Current or
    historical evidence record ids pinned by ``state.json`` for this finding
    are authoritative: a missing pinned archive fails and a pinned archive
    that names another finding conflicts.

``blind_bundle(run_dir, finding_id)`` / ``blind_bundle_bytes`` /
``blind_bundle_sha256``
    Build the version-1 blind input package with new deterministic anonymous
    identifiers: an anonymous finding token, ``material-####`` material ids,
    ``evidence-####`` evidence ids, ``ref-####`` reference tokens,
    ``entry-####`` static entry ids and ``source-####`` provenance source
    tokens.  The material map contains anonymous material ids and digests
    only, never run-relative material paths.  It contains an allowlisted
    objective subset of the finding and allowlisted static/dynamic evidence
    records only, validated against the canonical finding/evidence schemas
    first.  Review/limitation archives remain in the material map (anonymous
    id and digest only) but their content is never included.  No reports,
    verdict history, state, logs, attribution opinions, reviews,
    adjudications, run id, absolute workspace path, original finding/
    evidence/material id or structured reference is included.  The
    allowlist is constructed field by field; raw objects are never
    deep-copied and then pruned by deletion.

``blind_bundle_record(run_dir, finding_id)`` / ``blind_mapping(run_dir,
finding_id)``
    Host-only helpers returning the separate record-layer mapping from the
    anonymous bundle tokens back to the original finding id, material ids,
    evidence ids, references, static entry ids and provenance sources.  The
    mapping is never part of the bundle and must never be given to the blind
    reviewer.  Objective free text (titles, descriptions, statements,
    reasons, function names, stack frames) is still passed through and may
    itself reveal identity or a conclusion; the host must treat that as a
    material that cannot be blind-reviewed.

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

``create_adjudication(run_dir, finding_id, comparison, record_id, actor,
created_at, decision, rationale, evidence_refs, supersedes=None, *,
review_refs=None, dependencies=None)`` /
``create_adjudication_locked``
    Append one explicit human ADJUDICATION.  ``decision`` is an owner
    (including the explicit conclusion ``UNDETERMINED``); ``rationale`` is
    required and non-empty; ``created_at`` must be a real UTC ISO timestamp
    ending in ``Z``.  ``comparison`` is a comparison record id or its exact
    ``{id, sha256}`` reference.  ``evidence_refs`` must be a non-empty list
    of exact references whose ids are a subset of the current material
    snapshot and whose digests match those materials.  The host derives both
    frozen opinion references from the validated current comparison (an
    optional ``review_refs`` argument must match them), ignores any submitted
    ``dependencies`` and recomputes the complete dependency map: current
    materials, both EXECUTOR/BLIND opinions, the comparison and, when
    non-null, the predecessor adjudication.  No decision is auto-filled.

    A first adjudication is accepted only when no chain head exists and
    ``supersedes`` is null.  Every later adjudication must name the exact
    current head as ``{id, sha256}``.  The head is determined only by the
    structural ``supersedes`` links (never by timestamps); forks, cycles,
    multiple heads, self references and cross-finding references are
    rejected.  A stale head may be superseded after a fresh review and
    comparison, but the new adjudication must bind that current context.
    Old records are never rewritten.  An identical retry returns the stored
    record; the same id with different content or a now-stale binding is a
    ``STATE_CONFLICT``.

``attribution_status(run_dir, finding_id)``
    Return a complete, stable, read-only status mapping without acquiring a
    lock or writing anything: ``finding_id``, ``review_state`` (one of
    ``PENDING``, ``AGREED``, ``UNDETERMINED``, ``ATTRIBUTION_CONFLICT``,
    ``ADJUDICATED``, ``STALE``), ``current_owner``, ``confidence``,
    ``public_basis``, ``comparison_ref``, ``adjudication_ref``,
    ``public_difference``, ``disagreement_fields``, ``human_pending``,
    ``needs_review``, ``unresolved`` and ``stale_reason_codes``.  Hidden or
    unsettled ownership is ``None``; an explicit conclusion may be
    ``UNDETERMINED``.  ``human_pending`` marks only an unresolved
    adjudication conflict, ``needs_review`` marks ``PENDING`` or ``STALE``,
    and ``unresolved`` marks two agreeing ``UNDETERMINED`` opinions.

    Every stored record under the finding is re-validated; corrupt records
    or material snapshots raise ``CommandError`` instead of being skipped.
    Without an adjudication, stale opinions/comparison are ``PENDING``.
    With an adjudication, its chain head is current only while the exact
    derived map (materials + both frozen opinions + comparison + optional
    predecessor) still matches its dependencies; otherwise the state is
    ``STALE`` with no owner, confidence or public basis and no fallback to a
    prior opinion or adjudication.  Safe reason codes include
    ``MATERIALS_CHANGED``, ``REVIEW_REF_MISSING``,
    ``REVIEW_REF_DIGEST_MISMATCH``, ``REVIEW_REF_KIND``,
    ``REVIEW_ROLES_INVALID``, ``COMPARISON_MISSING``,
    ``COMPARISON_DIGEST_MISMATCH``, ``COMPARISON_KIND``,
    ``COMPARISON_OPINIONS_MISMATCH``, ``COMPARISON_STALE``,
    ``SUPERSEDES_MISSING``, ``SUPERSEDES_DIGEST_MISMATCH``,
    ``SUPERSEDES_KIND``, ``DEPENDENCIES_CHANGED`` and
    ``INDEXED_RECORD_MISSING``.

    For ``AGREED`` and the two-opinion ``UNDETERMINED`` state the public
    summary is deterministic: confidence is the lower opinion confidence
    (``LOW`` < ``MEDIUM`` < ``HIGH``), ties list the EXECUTOR opinion first,
    and the public basis is the first supplied ``public_basis`` in that
    order (never a private field).  An ``ADJUDICATED`` status exposes the
    human decision, uses its rationale as the public basis, and has no
    confidence field.  Conflicts hide the owner and expose the comparison's
    optional ``public_difference``.

``load_record(run_dir, finding_id, record_id)``
    Load and re-validate one stored record.  Identity fields must match the
    run directory and requested finding/record; the schema plus host rules
    (unique dependency ids, unique comparison opinion ids) must hold and the
    raw bytes must equal the canonical serialization of the parsed record.  A
    stored record may be stale with respect to the current material snapshot;
    loading never re-anchors it.

Durable index
-------------
Every finding with attribution records also has an ``index.json`` in its
attribution directory, containing only ``version: 1`` and a sorted
``records`` list of exact ``{id, kind, sha256}`` entries.  The index is
authoritative for which records exist: after each successful record publish
(and on an identical retry) it is atomically replaced under the same
workspace lock using a flushed, fsynced temporary file and a directory
fsync.  A successful publish or identical retry also repairs a missing or
incomplete index from the valid record files.  Missing indexed records make
``attribution_status`` return ``STALE`` with no fallback, including a
deleted adjudication head or sole adjudication.  Indexed raw digest/kind
mismatches and corrupt, non-canonical or invalid index documents fail
closed with ``CommandError``.  A workspace with neither an index nor any
records is the legacy empty state and remains ``PENDING``.  ``load_record``
verifies the requested record's index entry, digest and kind.

Every ``supersedes`` link in the stored adjudication history is validated,
not only the head's direct predecessor: deletion, replacement, digest/kind
mismatch or a missing predecessor at any older chain member makes a
coherent status ``STALE``.  Cycles, forks and multiple structural heads
remain hard ``STATE_CONFLICT`` failures, and head selection never uses
timestamps.

Locking and durability
----------------------
Only the public write operations ``record_opinion``,
``create_comparison`` and ``create_adjudication`` acquire
``run_store.workspace_lock(workspace_root)``.  Reads, including
``attribution_status``, and the ``*_locked`` helpers never acquire the lock.
Inside the lock
the host validates everything, writes deterministic canonical JSON to a
unique temporary file in the destination directory, flushes and fsyncs it,
publishes it with the no-clobber primitive ``os.link`` and removes the
temporary entry.  Newly created attribution directories and their parents
are fsynced, and a retry removes leftover temporary files before publishing.
An identical retry re-fsyncs the record and attribution directories before
returning the stored record; the same id with different bytes is a
``STATE_CONFLICT``.  A failure before publication leaves no temporary file.
A failure after ``os.link`` (for example the directory fsync or index
replacement) leaves the complete published record in place, so an identical
retry recovers it and repairs the index.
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
from datetime import datetime
from pathlib import Path

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

import attribution
import intake
import run_store
import state
from rtc import CommandError


SCHEMA_PATH = (Path(__file__).resolve().parent.parent / 'schemas'
               / 'attribution.schema.json')

RECORD_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
FINDING_RECORD_RE = re.compile(r'FIND-[0-9]{3,}\Z')
HEX64_RE = re.compile(r'[0-9a-f]{64}\Z')
UTC_TIMESTAMP_RE = re.compile(
    r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}'
    r'(?:\.[0-9]{1,6})?Z\Z')

ATTRIBUTION_DIRNAME = 'attribution'
EVIDENCE_DIRNAME = 'evidence'
FINDINGS_DIRNAME = 'findings'
RECORD_FILENAME = 'record.json'
MANIFEST_FILENAME = 'manifest.json'
FINDING_FILENAME = 'finding.json'
VERDICT_FILENAME = 'verdict.json'
INDEX_FILENAME = 'index.json'

VERSION = 1
INDEX_VERSION = 1
ANONYMOUS_FINDING_ID = 'anonymous-finding-0001'
CONFIDENCE_VALUES = frozenset(('LOW', 'MEDIUM', 'HIGH'))
OPINION_KINDS = frozenset(('EXECUTOR', 'BLIND'))
RECORD_KINDS = frozenset(
    ('EXECUTOR', 'BLIND', 'COMPARISON', 'ADJUDICATION'))
REVIEW_STATES = attribution.REVIEW_STATES
INDEX_FIELDS = frozenset(('version', 'records'))
INDEX_ENTRY_FIELDS = frozenset(('id', 'kind', 'sha256'))
RESERVED_RECORD_IDS = frozenset(('index',))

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
    'level', 'help_uri', 'run_index',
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
_EVIDENCE_VARIANTS = (
    'static', 'dynamic', 'independent_review', 'limitation',
)
_BRANCH_KINDS = frozenset(('static', 'dynamic'))
_PROVENANCE_FIELDS = ('kind', 'source')
_STATIC_FIELDS = (
    'verdict', 'confidence', 'reason', 'supporting', 'counter', 'unknown',
    'levels',
)
_STATIC_ENTRY_FIELDS = (
    'id', 'kind', 'statement', 'refs',
)
_OBSERVATION_FIELDS = (
    'collection_status', 'process_exit_code', 'target_status', 'covered',
    'related', 'dynamic_verdict', 'evidence_conflict', 'coverage',
)
_DYNAMIC_FIELDS = _OBSERVATION_FIELDS + (
    'log_refs', 'duration_ms', 'stop_reason', 'crash_stack', 'observations',
)
_COVERAGE_FIELDS = ('level', 'refs')
_CRASH_STACK_FIELDS = (
    'sanitizer', 'error_text', 'summary_text', 'head_frames', 'tail_frames',
    'total_frames', 'omitted_frames', 'source_log_ref', 'source_spans',
    'layout', 'error_type', 'source_annotations', 'symbolization',
)
_CRASH_SPAN_FIELDS = ('part', 'start_line', 'end_line')
_CRASH_ANNOTATION_FIELDS = (
    'frame_number', 'module', 'offset', 'function', 'path', 'line',
)
_CRASH_SYMBOLIZATION_FIELDS = (
    'tool', 'tool_version', 'binary_sha256', 'source_prefix', 'output_ref',
)
_REFERENCE_KEYS = frozenset(('path', 'refs', 'log_refs', 'source_log_ref'))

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
            or RECORD_ID_RE.fullmatch(record_id) is None
            or record_id in RESERVED_RECORD_IDS):
        _bad('attribution record id is invalid')


def _check_run_id(run_id):
    try:
        state.validate_run_id(run_id)
    except (TypeError, ValueError):
        _bad('run id is invalid')


def _check_nonempty_text(value, name):
    if not isinstance(value, str) or not value:
        _bad('{} must be a non-empty string'.format(name))
    try:
        value.encode('utf-8')
    except UnicodeEncodeError:
        _bad('{} must be valid UTF-8 text'.format(name))


def _is_utc_timestamp(value):
    """Return True for a real UTC ISO-8601 timestamp ending in ``Z``."""
    if not isinstance(value, str) or UTC_TIMESTAMP_RE.fullmatch(value) is None:
        return False
    try:
        parsed = datetime.fromisoformat(value[:-1] + '+00:00')
    except ValueError:
        return False
    offset = parsed.utcoffset()
    return offset is not None and offset.total_seconds() == 0


def _check_utc_timestamp(value, name='created_at'):
    if not _is_utc_timestamp(value):
        _bad('{} must be a UTC ISO timestamp ending in Z'.format(name))


def _parse_reference_input(value, name):
    """Validate one caller-supplied ``{id, sha256}`` reference."""
    if (not isinstance(value, Mapping)
            or set(value) != {'id', 'sha256'}):
        _bad('{} must be an id and sha256 reference'.format(name))
    reference_id = value.get('id')
    digest = value.get('sha256')
    if not isinstance(reference_id, str) or not reference_id:
        _bad('{} has an invalid id'.format(name))
    if not isinstance(digest, str) or HEX64_RE.fullmatch(digest) is None:
        _bad('{} has an invalid sha256 digest'.format(name))
    return reference_id, digest


def _reference_or_id(value, name):
    """Accept either an attribution record id or a full reference."""
    if isinstance(value, str):
        _check_record_id(value)
        return value, None
    reference_id, digest = _parse_reference_input(value, name)
    _check_record_id(reference_id)
    return reference_id, digest


def _dependency_map(references):
    """Return the normalized ID -> digest map for a validated reference list."""
    return {item['id']: item['sha256'] for item in references}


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

def _scandir_sorted(path, message):
    try:
        with os.scandir(path) as iterator:
            return sorted(list(iterator), key=lambda item: item.name)
    except OSError:
        _conflict(message)


def _read_archive_optional(path):
    """Read an optional evidence archive member, fail closed on unreadable."""
    try:
        return _optional_regular_file(path)
    except CommandError:
        raise
    except OSError:
        _conflict('an evidence archive file is unreadable')


def _lost_evidence_index(document):
    """Index exact ``archive_missing`` tombstones for lost history pins."""
    index = {}
    entries = document.get('lost_evidence')
    if not isinstance(entries, list):
        return index
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        if set(entry) != {
                'finding_id', 'stage', 'record_id', 'record_sha256',
                'manifest_sha256', 'reason'}:
            continue
        if entry.get('stage') not in ('static', 'dynamic'):
            continue
        if entry.get('reason') != 'archive_missing':
            continue
        if any(not isinstance(entry.get(field), str) or not entry[field]
               for field in ('finding_id', 'record_id', 'record_sha256',
                             'manifest_sha256')):
            continue
        index[(entry['finding_id'], entry['stage'],
               entry['record_id'])] = entry
    return index


def _state_archive_pins(run_dir, finding_id):
    """Return state-pinned evidence record ids and optional digests.

    ``state.json`` is the authority for archived evidence.  A minimal or
    legacy state document without per-finding evidence pins simply yields an
    empty mapping; a malformed state document or invalid pin fails closed.
    The state bytes themselves never enter the material snapshot.
    """
    state_path = Path(run_dir) / 'state.json'
    raw = _read_archive_optional(state_path)
    if raw is None:
        return {}
    try:
        document = _parse_json(raw)
    except ValueError:
        _conflict('run state is malformed')
    if not isinstance(document, Mapping):
        _conflict('run state is malformed')
    findings = document.get('findings')
    if findings is None:
        return {}
    if not isinstance(findings, Mapping):
        _conflict('run state is malformed')
    entry = findings.get(finding_id)
    if entry is None:
        return {}
    if not isinstance(entry, Mapping):
        _conflict('run state is malformed')
    stages = entry.get('stages')
    if stages is None:
        return {}
    if not isinstance(stages, Mapping):
        _conflict('run state is malformed')

    pins = {}
    lost_evidence = _lost_evidence_index(document)

    def add_pin(record_id, evidence):
        if (not isinstance(record_id, str)
                or RECORD_ID_RE.fullmatch(record_id) is None):
            _conflict('run state names an invalid evidence record id')
        pin = pins.setdefault(record_id, {})
        if not isinstance(evidence, Mapping):
            return
        for key in ('record_sha256', 'manifest_sha256'):
            if key not in evidence or evidence[key] is None:
                continue
            value = evidence[key]
            if (not isinstance(value, str)
                    or HEX64_RE.fullmatch(value) is None):
                _conflict('run state has an invalid evidence digest')
            if key in pin and pin[key] != value:
                _conflict('run state has conflicting evidence pins')
            pin[key] = value

    def add_evidence(evidence, *, history=False):
        if evidence is None:
            return
        if not isinstance(evidence, Mapping):
            _conflict('run state has an invalid evidence pin')
        if 'record_id' in evidence and evidence['record_id'] is not None:
            add_pin(evidence['record_id'], evidence)
        evidence_ids = evidence.get('evidence_record_ids')
        if evidence_ids is not None:
            if isinstance(evidence_ids, list):
                # Legacy list form.
                for record_id in evidence_ids:
                    add_pin(record_id, None)
            elif isinstance(evidence_ids, Mapping):
                # Real judge evidence shape from cli_review._record_ids_for:
                # {"static": id|null, "dynamic": id|null,
                #  "reviews": [id, ...]}.
                if set(evidence_ids) - {'static', 'dynamic', 'reviews'}:
                    _conflict('run state has an invalid evidence pin')
                for key in ('static', 'dynamic'):
                    record_id = evidence_ids.get(key)
                    if record_id is not None:
                        if (history and key in ('static', 'dynamic')
                                and (finding_id, key, record_id)
                                in lost_evidence):
                            continue
                        add_pin(record_id, None)
                reviews = evidence_ids.get('reviews')
                if reviews is not None:
                    if not isinstance(reviews, list):
                        _conflict('run state has an invalid evidence pin')
                    for record_id in reviews:
                        add_pin(record_id, None)
            else:
                _conflict('run state has an invalid evidence pin')
        review_ids = evidence.get('review_record_ids')
        if review_ids is not None:
            if not isinstance(review_ids, list):
                _conflict('run state has an invalid evidence pin')
            for record_id in review_ids:
                add_pin(record_id, None)

    for stage_name, stage in stages.items():
        if not isinstance(stage, Mapping):
            _conflict('run state is malformed')
        add_evidence(stage.get('evidence'))
        history = stage.get('history')
        if history is None:
            continue
        if not isinstance(history, list):
            _conflict('run state is malformed')
        for evidence in history:
            if (stage_name in ('static', 'dynamic')
                    and isinstance(evidence, Mapping)):
                record_id = evidence.get('record_id')
                if isinstance(record_id, str):
                    tombstone = lost_evidence.get(
                        (finding_id, stage_name, record_id))
                    if (tombstone is not None
                            and tombstone['record_sha256']
                            == evidence.get('record_sha256')
                            and tombstone['manifest_sha256']
                            == evidence.get('manifest_sha256')):
                        continue
            add_evidence(evidence, history=True)
    return pins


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

    pins = _state_archive_pins(run_dir, finding_id)
    seen_archives = {}
    evidence_root = run_dir / EVIDENCE_DIRNAME
    if _dir_is_safe(evidence_root):
        entries = _scandir_sorted(
            evidence_root, 'the evidence archive directory is unreadable')
        for entry in entries:
            # Invalid, hidden and staging directory names are not evidence
            # archives.  A symlink at any name stays suspicious.
            if entry.is_symlink():
                _conflict('evidence archive is a symlink')
            if RECORD_ID_RE.fullmatch(entry.name) is None:
                continue
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                _conflict('an evidence archive is unreadable')
            if not stat.S_ISDIR(info.st_mode):
                _conflict('evidence archive must be a directory')
            archive = Path(entry.path)
            record_path = archive / RECORD_FILENAME
            manifest_path = archive / MANIFEST_FILENAME
            record_raw = _read_archive_optional(record_path)
            manifest_raw = _read_archive_optional(manifest_path)
            if record_raw is None and manifest_raw is None:
                # A directory with a valid archive id but no archive members
                # must never silently disappear from the snapshot.
                _conflict('an evidence archive is empty or malformed')
            if record_raw is None or manifest_raw is None:
                _missing(
                    'an evidence archive referenced by the snapshot is '
                    'incomplete')
            try:
                record_document = _parse_json(record_raw)
                manifest_document = _parse_json(manifest_raw)
            except ValueError:
                _conflict('an evidence archive contains corrupt JSON')
            if (not isinstance(record_document, Mapping)
                    or not isinstance(manifest_document, Mapping)):
                _conflict('an evidence archive is malformed')
            record_finding = record_document.get('finding_id')
            manifest_finding = manifest_document.get('finding_id')
            if (not isinstance(record_finding, str)
                    or not isinstance(manifest_finding, str)):
                _conflict('an evidence archive is malformed')
            if record_finding != manifest_finding:
                _conflict('an evidence archive is inconsistent')
            if record_finding != finding_id:
                # Only a well-parsed archive for another finding may be
                # skipped; unparseable or malformed archives already failed.
                continue
            prefix = '{}/{}/'.format(EVIDENCE_DIRNAME, entry.name)
            files[prefix + RECORD_FILENAME] = record_raw
            files[prefix + MANIFEST_FILENAME] = manifest_raw
            seen_archives[entry.name] = (record_raw, manifest_raw)

    for record_id in sorted(pins):
        if record_id not in seen_archives:
            archive_path = evidence_root / record_id
            if not os.path.lexists(archive_path):
                _missing('a pinned evidence archive is missing')
            _conflict('a pinned evidence archive does not match this finding')
        record_raw, manifest_raw = seen_archives[record_id]
        digest = pins[record_id].get('record_sha256')
        if digest is not None and hashlib.sha256(record_raw).hexdigest() != digest:
            _conflict('a pinned evidence record digest does not match')
        digest = pins[record_id].get('manifest_sha256')
        if digest is not None and hashlib.sha256(manifest_raw).hexdigest() != digest:
            _conflict('a pinned evidence manifest digest does not match')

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
    if 'source_annotations' in stack:
        annotations = value['source_annotations']
        if not isinstance(annotations, list):
            _conflict('crash stack annotations have an unexpected shape')
        stack['source_annotations'] = [
            _pick(item, _CRASH_ANNOTATION_FIELDS) for item in annotations
        ]
    if 'symbolization' in stack:
        if not isinstance(value['symbolization'], Mapping):
            _conflict('crash stack symbolization has an unexpected shape')
        stack['symbolization'] = _pick(
            value['symbolization'], _CRASH_SYMBOLIZATION_FIELDS)
    return stack


def _blind_observation(value):
    observation = _pick(value, _OBSERVATION_FIELDS)
    if 'coverage' in observation:
        observation['coverage'] = _blind_coverage(value['coverage'])
    return observation


def _evidence_kind(record):
    """Infer an omitted kind from the one present evidence variant."""
    if not isinstance(record, Mapping):
        raise ValueError('record must be a mapping')
    shapes = [name for name in _EVIDENCE_VARIANTS if name in record]
    kind = record.get('kind')
    if kind is None:
        if len(shapes) == 1 and shapes[0] in _BRANCH_KINDS:
            return shapes[0]
        raise ValueError('record kind is missing or ambiguous')
    if kind not in _BRANCH_KINDS | {'independent_review', 'limitation'}:
        raise ValueError('record kind is invalid')
    if shapes != [kind]:
        raise ValueError('record kind does not match its variant')
    return kind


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


def _validate_canonical(kind, document):
    """Validate a finding or evidence document against its canonical schema."""
    try:
        intake.validate_document(kind, document)
    except (ValidationError, ValueError, TypeError, KeyError):
        _conflict('{} material does not satisfy its canonical schema'.format(
            kind))


def _validate_material_documents(run_dir, finding_id):
    """Validate the finding and relevant evidence before an attribution write."""
    files = _snapshot_bytes(Path(run_dir), finding_id)
    finding_name = '{}/{}/{}'.format(
        FINDINGS_DIRNAME, finding_id, FINDING_FILENAME)
    try:
        finding = _parse_json(files[finding_name])
    except (KeyError, ValueError):
        _conflict('the finding material is not valid JSON')
    if (not isinstance(finding, Mapping)
            or finding.get('id') != finding_id):
        _conflict('the finding material does not match the requested finding')
    _validate_canonical('finding', finding)
    for name in sorted(files):
        if not name.startswith(EVIDENCE_DIRNAME + '/'):
            continue
        if not name.endswith('/' + RECORD_FILENAME):
            continue
        try:
            record = _parse_json(files[name])
        except ValueError:
            _conflict('an evidence record is not valid JSON')
        if (not isinstance(record, Mapping)
                or record.get('finding_id') != finding_id):
            _conflict('an evidence record does not match the requested '
                      'finding')
        _validate_canonical('evidence', record)
        try:
            _evidence_kind(record)
        except ValueError:
            _conflict('an evidence record must have one unambiguous kind or '
                      'variant')


def _token_map(values, prefix):
    """Return deterministic sorted value -> token mappings."""
    return {
        value: '{}-{:04d}'.format(prefix, index + 1)
        for index, value in enumerate(sorted(values))
    }


def _collect_reference_strings(value, out):
    if isinstance(value, Mapping):
        for key, item in value.items():
            if key in _REFERENCE_KEYS:
                if isinstance(item, str):
                    out.add(item)
                elif isinstance(item, list):
                    for reference in item:
                        if not isinstance(reference, str):
                            _conflict('a reference field has an unexpected '
                                      'shape')
                        out.add(reference)
                else:
                    _conflict('a reference field has an unexpected shape')
            else:
                _collect_reference_strings(item, out)
    elif isinstance(value, list):
        for item in value:
            _collect_reference_strings(item, out)


def _render_reference_value(value, tokens):
    if isinstance(value, str):
        try:
            return tokens[value]
        except KeyError:
            _conflict('a reference is missing from the anonymous mapping')
    if isinstance(value, list):
        return [_render_reference_value(item, tokens) for item in value]
    _conflict('a reference field has an unexpected shape')


def _render_references(value, tokens):
    if isinstance(value, Mapping):
        result = {}
        for key, item in value.items():
            if key in _REFERENCE_KEYS:
                result[key] = _render_reference_value(item, tokens)
            else:
                result[key] = _render_references(item, tokens)
        return result
    if isinstance(value, list):
        return [_render_references(item, tokens) for item in value]
    return value


def _collect_entry_ids(projections):
    ids = set()
    for projection in projections:
        static = projection.get('static')
        if not isinstance(static, Mapping):
            continue
        for group in ('supporting', 'counter', 'unknown'):
            entries = static.get(group)
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if (isinstance(entry, Mapping)
                        and isinstance(entry.get('id'), str)):
                    ids.add(entry['id'])
    return ids


def _collect_sources(projections):
    sources = set()
    for projection in projections:
        provenance = projection.get('provenance')
        if (isinstance(provenance, Mapping)
                and isinstance(provenance.get('source'), str)):
            sources.add(provenance['source'])
    return sources


def _render_finding(projection, finding_token, reference_tokens):
    rendered = _render_references(projection, reference_tokens)
    rendered['id'] = finding_token
    return rendered


def _render_evidence(projection, evidence_token, finding_token,
                     reference_tokens, entry_tokens, source_tokens):
    rendered = _render_references(projection, reference_tokens)
    rendered['id'] = evidence_token
    rendered['finding_id'] = finding_token
    provenance = rendered.get('provenance')
    if isinstance(provenance, Mapping) and 'source' in provenance:
        provenance['source'] = source_tokens[projection['provenance']['source']]
    static = rendered.get('static')
    if isinstance(static, Mapping):
        for group in ('supporting', 'counter', 'unknown'):
            entries = static.get(group)
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if isinstance(entry, Mapping) and 'id' in entry:
                    entry['id'] = entry_tokens[entry['id']]
    return rendered


def _blind_bundle_and_mapping(run_dir, finding_id):
    """Build the anonymous bundle and its separate host-only mapping."""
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
    _validate_canonical('finding', finding)
    finding_projection = _blind_finding(finding)

    projected = []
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
        _validate_canonical('evidence', record)
        try:
            kind = _evidence_kind(record)
        except ValueError:
            _conflict('an evidence record must have one unambiguous kind or '
                      'variant')
        if kind in _BRANCH_KINDS:
            record_id = record.get('id')
            if (not isinstance(record_id, str)
                    or RECORD_ID_RE.fullmatch(record_id) is None):
                _conflict('an evidence record id is invalid')
            projection = (
                _blind_static(record) if kind == 'static'
                else _blind_dynamic(record))
            projection['kind'] = kind
            projected.append((record_id, name, projection))
        # independent_review, limitation and unknown kinds stay excluded:
        # their anonymous material ids/digests remain in the material map only.
    projected.sort(key=lambda item: item[0])
    if len({item[0] for item in projected}) != len(projected):
        _conflict('two evidence records share a record id')

    reference_strings = set()
    _collect_reference_strings(finding_projection, reference_strings)
    for _, _, projection in projected:
        _collect_reference_strings(projection, reference_strings)
    reference_tokens = _token_map(reference_strings, 'ref')
    entry_tokens = _token_map(
        _collect_entry_ids([item[2] for item in projected]), 'entry')
    source_tokens = _token_map(
        _collect_sources([item[2] for item in projected]), 'source')
    material_tokens = _token_map(files, 'material')
    evidence_tokens = _token_map(
        [item[0] for item in projected], 'evidence')

    materials = [
        {'id': material_tokens[name],
         'sha256': hashlib.sha256(files[name]).hexdigest()}
        for name in sorted(files, key=lambda name: material_tokens[name])
    ]
    evidence = [
        _render_evidence(
            projection, evidence_tokens[record_id],
            ANONYMOUS_FINDING_ID, reference_tokens, entry_tokens,
            source_tokens)
        for record_id, _, projection in projected
    ]
    evidence.sort(key=lambda item: item['id'])
    bundle = {
        'version': VERSION,
        'finding_id': ANONYMOUS_FINDING_ID,
        'materials': materials,
        'finding': _render_finding(
            finding_projection, ANONYMOUS_FINDING_ID, reference_tokens),
        'evidence': evidence,
    }
    mapping = {
        'version': VERSION,
        'finding': {
            'anonymous_id': ANONYMOUS_FINDING_ID,
            'original_id': finding_id,
        },
        'materials': {
            material_tokens[name]: {
                'original_id': name,
                'sha256': hashlib.sha256(files[name]).hexdigest(),
            }
            for name in sorted(files,
                               key=lambda name: material_tokens[name])
        },
        'evidence': {
            evidence_tokens[record_id]: {
                'original_id': record_id,
                'material_id': material_tokens[record_name],
                'record_sha256': hashlib.sha256(
                    files[record_name]).hexdigest(),
            }
            for record_id, record_name, _ in projected
        },
        'references': {
            token: original
            for original, token in sorted(
                reference_tokens.items(), key=lambda item: item[1])
        },
        'entries': {
            token: original
            for original, token in sorted(
                entry_tokens.items(), key=lambda item: item[1])
        },
        'sources': {
            token: original
            for original, token in sorted(
                source_tokens.items(), key=lambda item: item[1])
        },
    }
    return bundle, mapping


def blind_bundle(run_dir, finding_id):
    """Build the anonymous, allowlisted, objective-only blind bundle."""
    return _blind_bundle_and_mapping(run_dir, finding_id)[0]


def blind_bundle_record(run_dir, finding_id):
    """Return the bundle and the separate host-only record-layer mapping."""
    bundle, mapping = _blind_bundle_and_mapping(run_dir, finding_id)
    return {'bundle': bundle, 'mapping': mapping}


def blind_mapping(run_dir, finding_id):
    """Return only the host-only anonymous-to-original mapping."""
    return _blind_bundle_and_mapping(run_dir, finding_id)[1]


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
    kind = record.get('kind')
    if kind == 'COMPARISON':
        opinions = record.get('opinions')
        if isinstance(opinions, list):
            ids = [item.get('id') for item in opinions
                   if isinstance(item, Mapping)]
            if len(ids) != len(set(ids)):
                raise error('comparison references repeat an opinion id')
    elif kind == 'ADJUDICATION':
        _validate_adjudication_host_record(record, error)


def _validate_adjudication_host_record(record, error):
    """Validate adjudication-only constraints that the closed schema omits."""
    if not _is_utc_timestamp(record.get('created_at')):
        raise error('adjudication created_at must be a UTC ISO timestamp '
                    'ending in Z')
    evidence_refs = record.get('evidence_refs')
    review_refs = record.get('review_refs')
    comparison = record.get('comparison')
    supersedes = record.get('supersedes')
    if (not isinstance(evidence_refs, list) or not evidence_refs
            or not isinstance(review_refs, list)
            or len(review_refs) != 2
            or not isinstance(comparison, Mapping)
            or (supersedes is not None
                and not isinstance(supersedes, Mapping))):
        raise error('adjudication references have an invalid shape')
    for refs, label in ((evidence_refs, 'evidence_refs'),
                        (review_refs, 'review_refs')):
        ids = [item.get('id') for item in refs
               if isinstance(item, Mapping)]
        if len(ids) != len(refs) or len(ids) != len(set(ids)):
            raise error('adjudication {} repeat an id'.format(label))
    for ref in review_refs + [comparison] + (
            [supersedes] if supersedes is not None else []):
        if (not isinstance(ref, Mapping)
                or not isinstance(ref.get('id'), str)
                or RECORD_ID_RE.fullmatch(ref['id']) is None):
            raise error('adjudication references an invalid record id')
    if supersedes is not None and supersedes.get('id') == record.get('id'):
        raise error('an adjudication cannot supersede itself')
    # Evidence references must be exact dependency members.  Record
    # references are also dependency members so a submitter cannot narrow or
    # forge the effective scope by editing only one list.
    dependency_ids = {}
    for item in record.get('dependencies', []):
        if isinstance(item, Mapping):
            dependency_ids[item.get('id')] = item.get('sha256')
    referenced = list(evidence_refs) + list(review_refs) + [comparison]
    if supersedes is not None:
        referenced.append(supersedes)
    referenced_ids = []
    for ref in referenced:
        referenced_ids.append(ref['id'])
        if dependency_ids.get(ref['id']) != ref['sha256']:
            raise error('adjudication dependencies do not bind every '
                        'referenced record')
    if len(referenced_ids) != len(set(referenced_ids)):
        raise error('adjudication references one id in more than one role')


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
        _ensure_attribution_directory(attribution_root, Path(run_dir))
        _ensure_attribution_directory(finding_dir, attribution_root)
    else:
        if not _dir_is_safe(attribution_root):
            _missing('attribution directory is missing')
        if not _dir_is_safe(finding_dir):
            _missing('attribution finding directory is missing')
    _reject_unsafe_entries(finding_dir)
    return finding_dir


def _ensure_attribution_directory(directory, parent):
    """Create one attribution directory and fsync its parent when new."""
    created = False
    try:
        os.mkdir(directory)
        created = True
    except FileExistsError:
        pass
    except FileNotFoundError:
        _missing('run directory is missing')
    except NotADirectoryError:
        _conflict('attribution storage path is unsafe')
    except OSError:
        _conflict('attribution storage directory could not be created')
    info = _lstat_or_none(directory)
    if info is None:
        _missing('attribution directory could not be created')
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        _conflict('attribution storage path is a symlink or not a directory')
    if created:
        _fsync_directory(parent)


def _reject_unsafe_entries(directory):
    """Reject symlinks and unexpected non-file entries in one storage dir."""
    for entry in _scandir_sorted(
            directory, 'attribution storage directory is unreadable'):
        if entry.is_symlink():
            _conflict('attribution storage contains a symlink')
        try:
            info = entry.stat(follow_symlinks=False)
        except FileNotFoundError:
            continue
        except OSError:
            _conflict('attribution storage entry is unreadable')
        if not stat.S_ISREG(info.st_mode):
            _conflict('attribution storage contains an unsafe entry')


def _cleanup_stale_temps(finding_dir):
    """Remove leftover temporary record files from interrupted publishers."""
    for entry in _scandir_sorted(
            finding_dir, 'attribution storage directory is unreadable'):
        if not (entry.name.startswith('.')
                and entry.name.endswith('.tmp')):
            continue
        if entry.is_symlink():
            _conflict('attribution storage contains a symlink')
        try:
            os.unlink(entry.path)
        except FileNotFoundError:
            pass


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
    try:
        canonical = state._serialize(record)
    except (TypeError, ValueError, UnicodeError, RecursionError):
        _conflict('stored attribution record is not canonical JSON')
    if canonical != raw:
        _conflict('stored attribution record bytes are not canonical')
    _validate_stored_record(record, run_dir=run_dir,
                            finding_id=finding_id, record_id=record_id)
    return record, raw


# -- durable per-finding index ------------------------------------------------

def _index_path(finding_dir):
    return Path(finding_dir) / INDEX_FILENAME


def _validate_index_document(document):
    """Return the ID -> entry map for a well-formed index document."""
    if (not isinstance(document, Mapping)
            or set(document) != set(INDEX_FIELDS)):
        _conflict('attribution index has an invalid shape')
    if (type(document.get('version')) is not int
            or document['version'] != INDEX_VERSION):
        _conflict('attribution index has an unsupported version')
    records = document.get('records')
    if not isinstance(records, list):
        _conflict('attribution index records are not a list')
    entries = {}
    last_id = None
    for entry in records:
        if (not isinstance(entry, Mapping)
                or set(entry) != set(INDEX_ENTRY_FIELDS)):
            _conflict('attribution index contains a malformed record entry')
        record_id = entry.get('id')
        kind = entry.get('kind')
        digest = entry.get('sha256')
        if (not isinstance(record_id, str)
                or RECORD_ID_RE.fullmatch(record_id) is None
                or record_id in RESERVED_RECORD_IDS):
            _conflict('attribution index contains an invalid record id')
        if last_id is not None and record_id <= last_id:
            _conflict('attribution index records are not sorted unique ids')
        last_id = record_id
        if not isinstance(kind, str) or kind not in RECORD_KINDS:
            _conflict('attribution index contains an unknown record kind')
        if not isinstance(digest, str) or HEX64_RE.fullmatch(digest) is None:
            _conflict('attribution index contains an invalid record digest')
        entries[record_id] = {
            'id': record_id,
            'kind': kind,
            'sha256': digest,
        }
    return entries


def _read_index(finding_dir):
    """Return indexed entries, None when absent, or fail closed when corrupt."""
    raw = _optional_regular_file(_index_path(finding_dir))
    if raw is None:
        return None
    try:
        document = _parse_json(raw)
        canonical = state._serialize(document)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        _conflict('attribution index is not canonical JSON')
    if canonical != raw:
        _conflict('attribution index bytes are not canonical')
    return _validate_index_document(document)


def _record_file_ids(finding_dir):
    """Return stored record ids, excluding the index and hidden temp files."""
    record_ids = []
    for entry in _scandir_sorted(
            finding_dir, 'attribution storage directory is unreadable'):
        if entry.name == INDEX_FILENAME:
            continue
        if entry.name.startswith('.') and entry.name.endswith('.tmp'):
            continue
        if entry.name.startswith('.') or not entry.name.endswith('.json'):
            _conflict('attribution storage contains an unexpected file')
        record_id = entry.name[:-len('.json')]
        if (RECORD_ID_RE.fullmatch(record_id) is None
                or record_id in RESERVED_RECORD_IDS):
            _conflict('attribution storage contains an invalid record file')
        record_ids.append(record_id)
    return record_ids


def _write_index(finding_dir, entries):
    """Atomically replace one finding's canonical durable index."""
    document = {
        'version': INDEX_VERSION,
        'records': [entries[key] for key in sorted(entries)],
    }
    raw = state._serialize(document)
    path = _index_path(finding_dir)
    info = _lstat_or_none(path)
    if info is not None and (
            stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)):
        _conflict('attribution index path is not a regular file')
    descriptor, temp_name = tempfile.mkstemp(
        prefix='.index.', suffix='.tmp', dir=str(finding_dir))
    temp_path = Path(temp_name)
    try:
        with os.fdopen(descriptor, 'wb') as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(temp_path), str(path))
        _fsync_directory(finding_dir)
    finally:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass


def _index_entries_for_records(records):
    entries = {}
    for record_id in sorted(records):
        record, raw = records[record_id]
        entries[record_id] = {
            'id': record_id,
            'kind': record['kind'],
            'sha256': hashlib.sha256(raw).hexdigest(),
        }
    return entries


def _check_existing_index(existing, entries):
    if existing is not None:
        for record_id, entry in existing.items():
            actual = entries.get(record_id)
            if actual is None:
                _conflict('an indexed attribution record is missing')
            if (actual['sha256'] != entry['sha256']
                    or actual['kind'] != entry['kind']):
                _conflict('an indexed attribution record does not match '
                          'the durable index')


def _update_index_after_publish(run_dir, finding_id, finding_dir):
    """Rewrite the index after a successful publish, repairing partial state."""
    records = _load_attribution_records(run_dir, finding_id)
    entries = _index_entries_for_records(records)
    existing = _read_index(finding_dir)
    _check_existing_index(existing, entries)
    _write_index(finding_dir, entries)


def _load_indexed_records(run_dir, finding_id):
    """Return ``(records, missing_ids)`` from the authoritative durable index."""
    run_dir = Path(run_dir)
    _check_finding_id(finding_id)
    attribution_root = run_dir / ATTRIBUTION_DIRNAME
    if not _dir_is_safe(attribution_root):
        return {}, []
    finding_dir = attribution_root / finding_id
    if not _dir_is_safe(finding_dir):
        return {}, []
    _reject_unsafe_entries(finding_dir)
    file_ids = set(_record_file_ids(finding_dir))
    entries = _read_index(finding_dir)
    if entries is None:
        if not file_ids:
            # Old workspace with no attribution records and no index.
            return {}, []
        _conflict('attribution index is missing for existing records')
    missing = [record_id for record_id in sorted(entries)
               if record_id not in file_ids]
    records = {}
    for record_id in sorted(entries):
        if record_id not in file_ids:
            continue
        entry = entries[record_id]
        path = Path(finding_dir) / (record_id + '.json')
        raw = _read_regular_file(path, 'attribution record is missing')
        if hashlib.sha256(raw).hexdigest() != entry['sha256']:
            _conflict('an indexed attribution record digest does not match '
                      'the durable index')
        record, checked_raw = _load_record_bytes(
            run_dir, finding_id, record_id)
        if hashlib.sha256(checked_raw).hexdigest() != entry['sha256']:
            _conflict('an indexed attribution record digest does not match '
                      'the durable index')
        if record.get('kind') != entry['kind']:
            _conflict('an indexed attribution record kind does not match '
                      'the durable index')
        records[record_id] = (record, checked_raw)
    extras = file_ids - set(entries)
    if extras:
        _conflict('attribution index is missing a stored record')
    return records, missing


def load_record(run_dir, finding_id, record_id):
    """Load and re-validate one immutable attribution record."""
    record, raw = _load_record_bytes(run_dir, finding_id, record_id)
    finding_dir = _attribution_finding_dir(
        Path(run_dir), finding_id, create=False)
    entries = _read_index(finding_dir)
    if entries is None:
        _conflict('attribution index is missing for existing records')
    entry = entries.get(record_id)
    if entry is None:
        _conflict('attribution record is not listed in the durable index')
    if (entry['sha256'] != hashlib.sha256(raw).hexdigest()
            or entry['kind'] != record.get('kind')):
        _conflict('attribution record does not match its durable index entry')
    _, missing = _load_indexed_records(Path(run_dir), finding_id)
    if missing:
        _conflict('an indexed attribution record is missing')
    return record


# -- derived status and structural chain ------------------------------------

def _load_attribution_records(run_dir, finding_id):
    """Load every stored attribution record for one finding, fail closed."""
    run_dir = Path(run_dir)
    _check_finding_id(finding_id)
    attribution_root = run_dir / ATTRIBUTION_DIRNAME
    if not _dir_is_safe(attribution_root):
        return {}
    finding_dir = attribution_root / finding_id
    if not _dir_is_safe(finding_dir):
        return {}
    _reject_unsafe_entries(finding_dir)
    records = {}
    for record_id in _record_file_ids(finding_dir):
        records[record_id] = _load_record_bytes(
            run_dir, finding_id, record_id)
    return records


def _adjudication_chain_link_reasons(records):
    """Validate every ``supersedes`` link, not only the head's direct link."""
    reasons = set()
    for record_id in sorted(records):
        record, _ = records[record_id]
        if record.get('kind') != 'ADJUDICATION':
            continue
        supersedes = record.get('supersedes')
        if supersedes is None:
            continue
        entry = records.get(supersedes.get('id'))
        if entry is None:
            reasons.add('SUPERSEDES_MISSING')
            continue
        predecessor, predecessor_raw = entry
        if (hashlib.sha256(predecessor_raw).hexdigest()
                != supersedes.get('sha256')):
            reasons.add('SUPERSEDES_DIGEST_MISMATCH')
        if predecessor.get('kind') != 'ADJUDICATION':
            reasons.add('SUPERSEDES_KIND')
    return reasons


def _adjudication_head(records, *, allow_broken=False):
    """Return the unique structural chain head as ``(id, record, raw)``.

    A supersedes link names its predecessor.  Missing predecessors are left
    for freshness validation to classify as STALE (deletion or cross-finding
    is never treated as valid history); cycles and forks are structural
    corruption and fail closed.  With ``allow_broken`` a split chain arising
    from a missing/digest/kind-broken link returns ``None`` for the caller to
    report ``STALE``.  File timestamps never participate in head selection.
    """
    adjudications = {
        record_id: value for record_id, value in records.items()
        if value[0].get('kind') == 'ADJUDICATION'
    }
    if not adjudications:
        return None
    parents = {}
    children = {record_id: [] for record_id in adjudications}
    for record_id, (record, _) in adjudications.items():
        supersedes = record.get('supersedes')
        if supersedes is None:
            parents[record_id] = None
            continue
        predecessor = supersedes.get('id')
        if predecessor == record_id:
            _conflict('an adjudication supersedes itself')
        if predecessor in adjudications:
            parents[record_id] = predecessor
            children[predecessor].append(record_id)
        else:
            # The referenced predecessor is absent.  Keep the node as a
            # structural root and let dependency freshness mark it STALE.
            parents[record_id] = None
    for predecessor, successors in children.items():
        if len(successors) > 1:
            _conflict('the adjudication chain forks at one predecessor')
    for start in adjudications:
        seen = set()
        node = start
        while node is not None:
            if node in seen:
                _conflict('the adjudication chain contains a cycle')
            seen.add(node)
            node = parents.get(node)
    superseded = {
        predecessor for predecessor, successors in children.items()
        if successors
    }
    heads = [record_id for record_id in adjudications
             if record_id not in superseded]
    if (len(heads) > 1 and allow_broken
            and _adjudication_chain_link_reasons(records)):
        # A broken earlier link can split one historical chain into several
        # apparent roots.  That is STALE history, not a fork to pick from.
        return None
    if len(heads) != 1:
        _conflict('attribution has more than one adjudication chain head')
    head_id = heads[0]
    record, raw = adjudications[head_id]
    return head_id, record, raw


def _comparison_opinions_if_current(comparison, records, materials_map):
    """Return the EXECUTOR/BLIND record pairs iff the comparison is current."""
    opinion_refs = comparison.get('opinions')
    if not isinstance(opinion_refs, list) or len(opinion_refs) != 2:
        return None
    if len({item.get('id') for item in opinion_refs}) != 2:
        return None
    opinions = {}
    actual_refs = {}
    for reference in opinion_refs:
        entry = records.get(reference['id'])
        if entry is None:
            return None
        record, raw = entry
        actual_digest = hashlib.sha256(raw).hexdigest()
        if actual_digest != reference['sha256']:
            return None
        kind = record.get('kind')
        if kind not in OPINION_KINDS or kind in opinions:
            return None
        if _dependency_map(record.get('dependencies', [])) != materials_map:
            return None
        opinions[kind] = (record, raw)
        actual_refs[reference['id']] = actual_digest
    if set(opinions) != OPINION_KINDS:
        return None
    expected = dict(materials_map)
    expected.update(actual_refs)
    if not attribution.is_current(
            _dependency_map(comparison.get('dependencies', [])), expected):
        return None
    expected_disagreement = {
        'fields': attribution.disagreement_fields(
            opinions['EXECUTOR'][0], opinions['BLIND'][0]),
    }
    if comparison.get('disagreement') != expected_disagreement:
        return None
    return opinions


def _adjudication_stale_reasons(head, records, materials_map):
    """Return safe reason codes when a head no longer binds current context."""
    reasons = set()
    # Walk every historical link as well as the head's direct predecessor.
    # A deleted/replaced older member must never leave the head looking fresh.
    reasons.update(_adjudication_chain_link_reasons(records))
    bound = _dependency_map(head.get('dependencies', []))
    bound_material_ids = {
        key for key in bound if '/' in key
    }
    if (bound_material_ids != set(materials_map)
            or any(bound.get(key) != digest
                   for key, digest in materials_map.items())):
        reasons.add('MATERIALS_CHANGED')
    expected = dict(materials_map)

    review_kinds = []
    for reference in head.get('review_refs', []):
        entry = records.get(reference['id'])
        if entry is None:
            reasons.add('REVIEW_REF_MISSING')
            continue
        record, raw = entry
        actual_digest = hashlib.sha256(raw).hexdigest()
        expected[reference['id']] = actual_digest
        if actual_digest != reference['sha256']:
            reasons.add('REVIEW_REF_DIGEST_MISMATCH')
        kind = record.get('kind')
        if kind not in OPINION_KINDS:
            reasons.add('REVIEW_REF_KIND')
        else:
            review_kinds.append(kind)
    if len(review_kinds) == 2 and set(review_kinds) != OPINION_KINDS:
        reasons.add('REVIEW_ROLES_INVALID')

    comparison_reference = head.get('comparison')
    entry = records.get(comparison_reference['id'])
    if entry is None:
        reasons.add('COMPARISON_MISSING')
    else:
        comparison_record, comparison_raw = entry
        actual_digest = hashlib.sha256(comparison_raw).hexdigest()
        expected[comparison_reference['id']] = actual_digest
        if actual_digest != comparison_reference['sha256']:
            reasons.add('COMPARISON_DIGEST_MISMATCH')
        if comparison_record.get('kind') != 'COMPARISON':
            reasons.add('COMPARISON_KIND')
        else:
            recorded_opinions = _dependency_map(
                comparison_record.get('opinions', []))
            adjudicated_opinions = _dependency_map(
                head.get('review_refs', []))
            if recorded_opinions != adjudicated_opinions:
                reasons.add('COMPARISON_OPINIONS_MISMATCH')
            if _comparison_opinions_if_current(
                    comparison_record, records, materials_map) is None:
                reasons.add('COMPARISON_STALE')

    supersedes = head.get('supersedes')
    if supersedes is not None:
        entry = records.get(supersedes['id'])
        if entry is not None:
            expected[supersedes['id']] = hashlib.sha256(
                entry[1]).hexdigest()
    if not attribution.is_current(bound, expected):
        reasons.add('DEPENDENCIES_CHANGED')
    return sorted(reasons)


def _status_result(finding_id, review_state, **fields):
    """Return one stable, complete derived status mapping."""
    if review_state not in REVIEW_STATES:
        raise ValueError('unknown attribution review state')
    result = {
        'finding_id': finding_id,
        'review_state': review_state,
        'current_owner': None,
        'confidence': None,
        'public_basis': None,
        'comparison_ref': None,
        'adjudication_ref': None,
        'public_difference': None,
        'disagreement_fields': [],
        'human_pending': False,
        'needs_review': False,
        'unresolved': False,
        'stale_reason_codes': [],
    }
    for key, value in fields.items():
        if key not in result:
            raise ValueError('unknown attribution status field')
        result[key] = copy.deepcopy(value)
    return result


def attribution_status(run_dir, finding_id):
    """Return the derived, read-only attribution status for one finding.

    No lock is acquired and no file is written.  The durable index is
    authoritative: a missing indexed record yields ``STALE`` with no owner or
    public basis and never falls back; index-digest/kind mismatches, corrupt
    records or material snapshots raise ``CommandError``.  Every stored
    record and every historical supersedes link is re-validated, and a stale
    adjudication never falls back to a predecessor or the original opinions.
    """
    run_dir = Path(run_dir)
    _check_finding_id(finding_id)
    _validate_material_documents(run_dir, finding_id)
    materials = current_materials(run_dir, finding_id)
    materials_map = _dependency_map(materials)
    records, missing = _load_indexed_records(run_dir, finding_id)
    if missing:
        return _status_result(
            finding_id, 'STALE',
            current_owner=None,
            confidence=None,
            public_basis=None,
            comparison_ref=None,
            adjudication_ref=None,
            public_difference=None,
            disagreement_fields=[],
            human_pending=False,
            needs_review=True,
            unresolved=False,
            stale_reason_codes=['INDEXED_RECORD_MISSING'],
        )
    link_reasons = _adjudication_chain_link_reasons(records)
    head = _adjudication_head(records, allow_broken=True)
    if head is None and link_reasons:
        return _status_result(
            finding_id, 'STALE',
            current_owner=None,
            confidence=None,
            public_basis=None,
            comparison_ref=None,
            adjudication_ref=None,
            public_difference=None,
            disagreement_fields=[],
            human_pending=False,
            needs_review=True,
            unresolved=False,
            stale_reason_codes=sorted(link_reasons),
        )

    if head is not None:
        head_id, head_record, head_raw = head
        adjudication_ref = {
            'id': head_id,
            'sha256': hashlib.sha256(head_raw).hexdigest(),
        }
        reasons = _adjudication_stale_reasons(
            head_record, records, materials_map)
        if reasons:
            return _status_result(
                finding_id, 'STALE',
                current_owner=None,
                confidence=None,
                public_basis=None,
                comparison_ref=head_record.get('comparison'),
                adjudication_ref=adjudication_ref,
                public_difference=None,
                disagreement_fields=[],
                human_pending=False,
                needs_review=True,
                unresolved=False,
                stale_reason_codes=reasons,
            )
        comparison_record = records[head_record['comparison']['id']][0]
        opinions = _comparison_opinions_if_current(
            comparison_record, records, materials_map)
        return _status_result(
            finding_id, 'ADJUDICATED',
            current_owner=head_record['decision'],
            confidence=None,
            public_basis=head_record['rationale'],
            comparison_ref=head_record['comparison'],
            adjudication_ref=adjudication_ref,
            public_difference=comparison_record.get('public_difference'),
            disagreement_fields=attribution.disagreement_fields(
                opinions['EXECUTOR'][0], opinions['BLIND'][0]),
            human_pending=False,
            needs_review=False,
            unresolved=False,
            stale_reason_codes=[],
        )

    candidates = []
    for record_id in sorted(records):
        record, raw = records[record_id]
        if record.get('kind') != 'COMPARISON':
            continue
        opinions = _comparison_opinions_if_current(
            record, records, materials_map)
        if opinions is not None:
            candidates.append((record_id, record, raw, opinions))
    if not candidates:
        return _status_result(
            finding_id, 'PENDING',
            needs_review=True,
        )
    signatures = {
        (opinions['EXECUTOR'][0].get('owner'),
         opinions['BLIND'][0].get('owner'))
        for _, _, _, opinions in candidates
    }
    if len(signatures) > 1:
        _conflict('current comparisons disagree about the recorded owners')
    record_id, comparison_record, comparison_raw, opinions = min(
        candidates, key=lambda item: item[0])
    executor, blind = (opinions['EXECUTOR'][0], opinions['BLIND'][0])
    review_state = attribution.compare(
        executor.get('owner'), blind.get('owner'))
    comparison_ref = {
        'id': record_id,
        'sha256': hashlib.sha256(comparison_raw).hexdigest(),
    }
    disagreement = attribution.disagreement_fields(executor, blind)
    public_difference = comparison_record.get('public_difference')
    if review_state == 'ATTRIBUTION_CONFLICT':
        return _status_result(
            finding_id, 'ATTRIBUTION_CONFLICT',
            current_owner=None,
            confidence=None,
            public_basis=None,
            comparison_ref=comparison_ref,
            adjudication_ref=None,
            public_difference=public_difference,
            disagreement_fields=disagreement,
            human_pending=True,
            needs_review=False,
            unresolved=False,
            stale_reason_codes=[],
        )
    summary = attribution.agreeing_summary(executor, blind)
    return _status_result(
        finding_id, review_state,
        current_owner=executor.get('owner'),
        confidence=summary['confidence'],
        public_basis=summary['public_basis'],
        comparison_ref=comparison_ref,
        adjudication_ref=None,
        public_difference=public_difference,
        disagreement_fields=disagreement,
        human_pending=False,
        needs_review=False,
        unresolved=review_state == 'UNDETERMINED',
        stale_reason_codes=[],
    )


# -- immutable publishing ----------------------------------------------------

def _fsync_directory(path):
    """Flush a directory entry update to durable storage."""
    descriptor = os.open(str(path), os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _sync_published_record(run_dir, finding_dir):
    """Re-establish durability for a record and its attribution directories."""
    _fsync_directory(finding_dir)
    _fsync_directory(Path(finding_dir).parent)
    _fsync_directory(Path(run_dir))


def _publish_record(run_dir, finding_id, record_id, candidate):
    """Publish canonical record bytes without ever replacing an existing id."""
    raw = state._serialize(candidate)
    finding_dir = _attribution_finding_dir(run_dir, finding_id, create=True)
    _cleanup_stale_temps(finding_dir)
    target = _record_path(finding_dir, record_id)
    info = _lstat_or_none(target)
    if info is not None:
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            _conflict('attribution record path is not a regular file')
        existing = _read_regular_file(target, 'attribution record is missing')
        if existing == raw:
            # An identical retry must re-establish directory durability rather
            # than returning before any fsync.
            _sync_published_record(run_dir, finding_dir)
            _update_index_after_publish(run_dir, finding_id, finding_dir)
            return candidate
        _conflict('an attribution record with this id already has different '
                  'content')

    existing_index = _read_index(finding_dir)
    if existing_index is not None:
        existing_records = _load_attribution_records(run_dir, finding_id)
        _check_existing_index(
            existing_index, _index_entries_for_records(existing_records))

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
            temp_path.unlink(missing_ok=True)
            _sync_published_record(run_dir, finding_dir)
            _update_index_after_publish(run_dir, finding_id, finding_dir)
            return candidate
        temp_path.unlink()
        _sync_published_record(run_dir, finding_dir)
        _update_index_after_publish(run_dir, finding_id, finding_dir)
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

    _validate_material_documents(run_dir, finding_id)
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

    _validate_material_documents(run_dir, finding_id)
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


# -- adjudications -----------------------------------------------------------

def _review_refs_input(review_refs):
    """Validate an optional caller-supplied pair of review references."""
    if not isinstance(review_refs, list) or len(review_refs) != 2:
        _bad('adjudication review_refs must contain exactly two references')
    result = {}
    for reference in review_refs:
        record_id, digest = _parse_reference_input(
            reference, 'review_refs')
        _check_record_id(record_id)
        if record_id in result:
            _bad('adjudication review_refs repeat an opinion id')
        result[record_id] = digest
    return result


def _adjudication_candidate(run_dir, finding_id, comparison, record_id,
                            actor, created_at, decision, rationale,
                            evidence_refs, supersedes=None, *,
                            review_refs=None, dependencies=None):
    """Validate explicit human input and build the host-bound adjudication.

    ``dependencies`` is accepted for payload convenience but is always
    recomputed: a submitter cannot narrow or forge the bound scope.
    """
    del dependencies
    run_dir = Path(run_dir)
    _check_record_id(record_id)
    _check_finding_record_id(finding_id)
    _check_nonempty_text(actor, 'actor')
    _check_utc_timestamp(created_at)
    if not isinstance(decision, str) or decision not in attribution.OWNERS:
        _bad('adjudication decision must be a known owner')
    _check_nonempty_text(rationale, 'rationale')
    comparison_id, comparison_input_digest = _reference_or_id(
        comparison, 'comparison')

    supersedes_ref = None
    if supersedes is not None:
        supersedes_id, supersedes_digest = _parse_reference_input(
            supersedes, 'supersedes')
        _check_record_id(supersedes_id)
        if supersedes_id == record_id:
            _bad('an adjudication cannot supersede itself')
        supersedes_ref = {
            'id': supersedes_id,
            'sha256': supersedes_digest,
        }

    if not isinstance(evidence_refs, list) or not evidence_refs:
        _bad('adjudication evidence_refs must be a non-empty list')
    evidence = []
    evidence_ids = set()
    for reference in evidence_refs:
        reference_id, digest = _parse_reference_input(
            reference, 'evidence_refs')
        if reference_id in evidence_ids:
            _bad('adjudication evidence_refs repeat an id')
        evidence_ids.add(reference_id)
        evidence.append({'id': reference_id, 'sha256': digest})
    supplied_review = (
        _review_refs_input(review_refs) if review_refs is not None else None)

    _validate_material_documents(run_dir, finding_id)
    materials = current_materials(run_dir, finding_id)
    materials_map = _dependency_map(materials)
    for reference in evidence:
        if reference['id'] not in materials_map:
            _bad('adjudication evidence reference is not a current material')
        if materials_map[reference['id']] != reference['sha256']:
            _bad('adjudication evidence reference digest does not match '
                 'the current material')

    records = _load_attribution_records(run_dir, finding_id)
    if _adjudication_chain_link_reasons(records):
        _conflict('the adjudication chain is broken or no longer current')
    entry = records.get(comparison_id)
    if entry is None:
        _missing('attribution record is missing')
    comparison_record, comparison_raw = entry
    comparison_digest = hashlib.sha256(comparison_raw).hexdigest()
    if (comparison_input_digest is not None
            and comparison_input_digest != comparison_digest):
        _bad('adjudication comparison digest does not match the recorded '
             'comparison')
    if comparison_record.get('kind') != 'COMPARISON':
        _bad('adjudication must reference a COMPARISON record')
    opinions = _comparison_opinions_if_current(
        comparison_record, records, materials_map)
    if opinions is None:
        _conflict('adjudication requires a current EXECUTOR/BLIND '
                  'comparison for the current materials')
    review_refs_final = copy.deepcopy(comparison_record['opinions'])
    if (supplied_review is not None
            and supplied_review != _dependency_map(review_refs_final)):
        _bad('adjudication review_refs do not match the comparison opinions')
    comparison_ref = {
        'id': comparison_id,
        'sha256': comparison_digest,
    }

    existing = records.get(record_id)
    if existing is not None:
        existing_record, _ = existing
        if existing_record.get('kind') != 'ADJUDICATION':
            _conflict('an attribution record with this id already exists '
                      'with another kind')
        same_request = (
            existing_record.get('actor') == actor
            and existing_record.get('created_at') == created_at
            and existing_record.get('decision') == decision
            and existing_record.get('rationale') == rationale
            and existing_record.get('evidence_refs') == evidence
            and existing_record.get('review_refs') == review_refs_final
            and existing_record.get('comparison') == comparison_ref
            and existing_record.get('supersedes') == supersedes_ref
        )
        if not same_request:
            _conflict('an attribution record with this id already has '
                      'different content')
        if _adjudication_stale_reasons(
                existing_record, records, materials_map):
            _conflict('the existing adjudication is stale for current '
                      'context')
        return existing_record

    head = _adjudication_head(records)
    if head is None:
        if supersedes_ref is not None:
            _conflict('no adjudication chain head exists to supersede')
        supersedes_actual = None
    else:
        head_id, _, head_raw = head
        if supersedes_ref is None:
            _conflict('a new adjudication must supersede the current '
                      'adjudication head')
        head_digest = hashlib.sha256(head_raw).hexdigest()
        expected_head = {'id': head_id, 'sha256': head_digest}
        if supersedes_ref != expected_head:
            _conflict('supersedes must name the exact current adjudication '
                      'head')
        supersedes_actual = expected_head

    references = {}
    for reference in materials:
        references[reference['id']] = copy.deepcopy(reference)
    for reference in review_refs_final:
        references[reference['id']] = copy.deepcopy(reference)
    references[comparison_ref['id']] = comparison_ref
    if supersedes_actual is not None:
        references[supersedes_actual['id']] = supersedes_actual
    dependencies_out = [
        references[key] for key in sorted(references)
    ]
    candidate = {
        'version': VERSION,
        'id': record_id,
        'run_id': run_dir.name,
        'finding_id': finding_id,
        'kind': 'ADJUDICATION',
        'created_at': created_at,
        'actor': actor,
        'dependencies': dependencies_out,
        'decision': decision,
        'rationale': rationale,
        'evidence_refs': evidence,
        'review_refs': review_refs_final,
        'comparison': comparison_ref,
        'supersedes': supersedes_actual,
    }
    _validate_schema(
        candidate,
        error=lambda message: CommandError('BAD_ARGUMENTS', message),
        message='attribution adjudication does not satisfy its schema')
    _validate_host_record(
        candidate,
        error=lambda message: CommandError('BAD_ARGUMENTS', message))
    return candidate


def create_adjudication_locked(
        run_dir, finding_id, comparison=None, record_id=None, actor=None,
        created_at=None, decision=None, rationale=None, evidence_refs=None,
        supersedes=None, *,
        review_refs=None, dependencies=None):
    """Append one explicit human ADJUDICATION under a held workspace lock."""
    run_dir = Path(run_dir)
    candidate = _adjudication_candidate(
        run_dir, finding_id, comparison, record_id, actor, created_at,
        decision, rationale, evidence_refs, supersedes,
        review_refs=review_refs, dependencies=dependencies)
    return _publish_record(
        run_dir, finding_id, record_id, candidate)


def create_adjudication(
        run_dir, finding_id, comparison=None, record_id=None, actor=None,
        created_at=None, decision=None, rationale=None, evidence_refs=None,
        supersedes=None, *,
        review_refs=None, dependencies=None):
    """Append one immutable explicit human ADJUDICATION under the lock."""
    run_dir = Path(run_dir)
    with run_store.workspace_lock(_workspace_root(run_dir)):
        return create_adjudication_locked(
            run_dir, finding_id, comparison, record_id, actor, created_at,
            decision, rationale, evidence_refs, supersedes,
            review_refs=review_refs, dependencies=dependencies)


__all__ = [
    'ANONYMOUS_FINDING_ID',
    'INDEX_FILENAME',
    'INDEX_VERSION',
    'REVIEW_STATES',
    'attribution_status',
    'blind_bundle',
    'blind_bundle_bytes',
    'blind_bundle_record',
    'blind_bundle_sha256',
    'blind_mapping',
    'create_adjudication',
    'create_adjudication_locked',
    'create_comparison',
    'create_comparison_locked',
    'current_materials',
    'load_record',
    'record_opinion',
    'record_opinion_locked',
]

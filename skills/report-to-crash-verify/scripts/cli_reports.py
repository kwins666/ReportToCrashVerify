"""Task 5 of the v0.2 CLI: resume, validate and render offline runs.

Public API for Tasks 6 and 7
----------------------------
``cli_readiness(state_doc, run_dir, *, finding_docs=None, metadata=None) -> dict``
    Pure, read-only readiness analysis for one loaded state.  It works for
    *both* bound and deliberately unbound CLI runs.  In an unbound run
    (``state.fingerprint is None``) the ordinary ``state.stage_is_current`` /
    ``stage_is_reusable`` / ``branch_resolved`` helpers are always false by
    design; this function instead validates the pinned evidence archive,
    manifest/blob digests, verdict bytes and bindings, and then reports:
    ``findings`` (per-stage resolved/trusted booleans), ``pending`` (actual
    outstanding work) and ``ready`` (PENDING/INTERRUPTED work whose upstream
    dependencies are satisfied).  It never invents a source revision, never
    changes state and never treats an unvalidated archive as evidence.
``validate_run(project=None, output=None, run_id=None, *, cwd=None,
environ=None) -> dict``
    Strictly read-only integrity report: state/metadata/manifest/config/
    environment, import snapshots and hashes, findings vs import/state,
    evidence archives and state pins, verdict schema/bindings, reference
    containment/regularity and report freshness.  Returns
    ``{'run_id','valid','checks','errors','counts','readiness'}``.  Every
    error has a stable ``code`` plus optional ``finding_id``, ``stage``,
    ``record_id`` and run-relative ``path``.  It never repairs anything.
    For a bound run it re-collects the current baseline with
    :func:`cli_fingerprints.collect` (local git only) and reports the stable
    ``STATE_BASELINE_STALE`` error on ``state.fingerprint`` when the current
    baseline differs from the stored one.  ``readiness.fingerprint_mode`` is
    ``bound``/``unbound``/``invalid`` (the same field ``cli_readiness``
    returns at its top level).
``resume_run(...) -> dict``
    Explicit recovery under the workspace lock.  Converts RUNNING stages to
    INTERRUPTED via ``state.recover``, repairs a journaled interrupted import,
    adopts validated orphan evidence/verdict/report artifacts, sweeps only
    owner-marked staging directories, refreshes a stale bound baseline
    (``cli_fingerprints.refresh_in_place``, the same core as ``refresh``),
    invalidates stale stages and retracts the stale verdict body, and resets
    only a branch whose current archive directory was lost while recording an
    explicit ``lost_evidence`` tombstone.  A stale orphan archive/verdict is
    never adopted or re-stamped.  The second call is a deterministic no-op
    with identical ``pending``.  ``readiness.fingerprint_mode`` is disclosed
    like ``validate``.
``report_run(...) -> dict``
    Rebuild ``reports/summary.{json,md,html}`` and ``reports/manifest.json``
    from the validated trusted state only, then checkpoint each report stage
    last (one atomic state save).  Rows are an allowlisted public projection:
    a trusted verdict's ``verdict`` becomes ``final_verdict`` and its
    ``basis`` becomes ``confirmation_type`` (no fallback from ``basis``).
    Findings without a trusted final verdict are truthful incomplete rows
    (missing ``final_verdict``/``confirmation_type``), never CONFIRMED.
    Evidence is referenced by archive ref/record id, never embedded.  The
    sole raw-log exception is the optional structured ``crash_stack`` field,
    copied only from the current trusted ``CONFIRMED`` verdict's bound,
    resolved primary dynamic archive and only when that archive is valid.
    Raw report text, original snapshots, all other logs, and review prose are
    not projected; titles (required by the renderer) and paths are the
    caller's redaction responsibility.  ``--include-description`` opts a
    caller-attested safe description into the public rows.  Failed writes roll
    back previous report bytes and state.  Re-rendering never changes
    evidence/judge versions or imported findings.  ``report_run`` validates
    first, so it refuses a bound run whose current baseline no longer matches
    the stored one (``STATE_BASELINE_STALE`` is a non-report integrity
    error).

Unbound trust model
-------------------
An unbound run (``state.fingerprint is None``) authenticates evidence by
content-addressed archive digests and state pins.  Such a review may be
complete, but it does not prove that the reviewed source is the current
source: unbound content-addressed review is not source-freshness verified.
A bound baseline (``fingerprint bind``) is required for source-freshness
verification and for reuse decisions across source changes.  See
``docs/usage.md`` and ``docs/design-v0.2.md``.

Callers remain responsible for redaction: the renderer's raw-log key guard is
not a sanitizer.  A reviewer proposing ``crash_stack`` attests the selected
source lines are publication-safe; source-line/count validation and renderer
escaping are not redaction.  This module deliberately projects only the
public fields listed in :data:`PUBLIC_ROW_FIELDS`; unknown finding/evidence
fields are dropped.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import stat
import re
import tempfile
from collections.abc import Mapping
from pathlib import Path

from jsonschema.exceptions import ValidationError

import attribution as attribution_module
import attribution_store
import cli_intake
import cli_fingerprints
import cli_review
import crash_stack
import intake
import policy
import report as report_module
import run_store
import scheduler
import state
from rtc import CommandError

REPORT_VERSION = 1
REPORT_MANIFEST_VERSION = 1
REPORT_JSON_REF = 'reports/summary.json'
REPORT_MD_REF = 'reports/summary.md'
REPORT_HTML_REF = 'reports/summary.html'
REPORT_MANIFEST_REF = 'reports/manifest.json'
REPORT_ARTIFACT_REFS = (REPORT_JSON_REF, REPORT_MD_REF, REPORT_HTML_REF)
REPORT_EVIDENCE_REFS = REPORT_ARTIFACT_REFS + (REPORT_MANIFEST_REF,)

#: The complete allowlist of fields projected from persisted findings.  Titles
#: are required by the renderer but originate in the report and are therefore
#: explicitly the caller's redaction responsibility.  Description is *not* in
#: the default projection; see the opt-in ``include_description`` argument.
PUBLIC_ROW_FIELDS = (
    'id', 'title', 'type', 'cwe', 'severity', 'rule_id', 'version',
    'readiness', 'duplicate_of', 'locations', 'source', 'source_ref',
    'stage_status', 'final_verdict', 'confirmation_type', 'confidence',
    'static_verdict', 'dynamic_verdict', 'static_status', 'dynamic_status',
    'review_reasons', 'evidence_record_ids', 'review_record_ids',
    'evidence_refs', 'verdict_ref', 'verdict_sha256', 'description',
    'crash_stack', 'attribution', 'quality',
)
_LOCATION_FIELDS = ('path', 'function', 'start_line', 'start_column',
                    'end_line', 'end_column', 'role')
_VERDICT_FIELDS_FOR_COLUMNS = (
    'final_verdict', 'confirmation_type', 'confidence', 'static_verdict',
    'dynamic_verdict', 'static_status', 'dynamic_status',
)

_CHECK_IDS = (
    'state.schema', 'state.identity', 'state.fingerprint', 'state.findings',
    'metadata.schema', 'metadata.manifest', 'metadata.config',
    'metadata.environment', 'metadata.identity', 'metadata.versions',
    'import.record', 'import.artifacts', 'import.state',
    'findings.schema', 'findings.duplicates',
    'evidence.archives', 'evidence.branches', 'evidence.references',
    'evidence.history', 'evidence.fingerprint',
    'verdict.schema', 'verdict.bindings', 'verdict.fingerprint',
    'attribution.status',
    'report.manifest', 'report.artifacts', 'report.freshness',
)
_CHECK_ORDER = {name: index for index, name in enumerate(_CHECK_IDS)}

_REPORT_MANIFEST_KEYS = frozenset({
    'version', 'report_version', 'run_id', 'complete', 'incomplete',
    'row_count', 'row_ids', 'rows_sha256', 'judge_verdict_sha256',
    'artifacts', 'include_description',
})
_REPORT_V2_KEYS = _REPORT_MANIFEST_KEYS | {'locale', 'template_version', 'localized_artifacts'}
_REPORT_ARTIFACT_ENTRY_KEYS = frozenset({'ref', 'sha256', 'size'})
_SHA256_RE = re.compile(r'[0-9a-f]{64}\Z')
_RECORD_ID_RE = cli_review.RECORD_ID_RE


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def _issue(check, code, message, *, finding_id=None, stage=None,
           record_id=None, path=None):
    return {
        'code': code,
        'message': message,
        'check': check,
        'finding_id': finding_id,
        'stage': stage,
        'record_id': record_id,
        'path': path,
    }


def _canonical_rows_bytes(rows):
    return json.dumps(
        rows, ensure_ascii=False, allow_nan=False, sort_keys=True,
        separators=(',', ':')).encode('utf-8')


def _rows_sha256(rows):
    return _sha256_hex(_canonical_rows_bytes(rows))


def _unbound_report_fingerprint(manifest_sha256):
    return state.digest_value({
        'kind': 'report-to-crash-verify/report-manifest',
        'report_manifest_sha256': manifest_sha256,
    })


def _fingerprint_state(state_doc):
    """Return (mode, fingerprint).

    mode is ``'bound'`` (valid fingerprint), ``'unbound'`` (None) or
    ``'invalid'`` (a non-None mapping that failed validation).
    """
    value = state_doc.get('fingerprint')
    if value is None:
        return 'unbound', None
    try:
        return 'bound', state.validate_fingerprint(value)
    except (ValueError, TypeError, KeyError):
        return 'invalid', None


def _safe_read_regular(path, *, limit=8 * 1024 * 1024):
    """Read a regular non-symlink file; return bytes or None."""
    try:
        info = os.lstat(path)
    except (OSError, ValueError):
        return None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return None
    if info.st_size > limit:
        return None
    try:
        return Path(path).read_bytes()
    except OSError:
        return None


def _reference_problem(run_dir, ref):
    """Return a stable code for an unusable reference, or None when good."""
    if not isinstance(ref, str):
        return 'REFERENCE_NOT_STRING'
    try:
        target = state.workspace_path(run_dir, ref, must_exist=True)
    except FileNotFoundError:
        return 'REFERENCE_MISSING'
    except (ValueError, OSError):
        return 'REFERENCE_UNSAFE'
    try:
        info = os.stat(target)
    except OSError:
        return 'REFERENCE_MISSING'
    if not stat.S_ISREG(info.st_mode):
        return 'REFERENCE_NOT_REGULAR'
    if info.st_size <= 0:
        return 'REFERENCE_EMPTY'
    return None


def _ordered_ids(state_doc):
    return cli_intake._ordered_finding_ids(state_doc['findings'])


# ---------------------------------------------------------------------------
# Public, allowlisted report row projection
# ---------------------------------------------------------------------------

def _public_locations(locations):
    result = []
    if not isinstance(locations, (list, tuple)):
        return result
    for location in locations:
        if not isinstance(location, Mapping):
            continue
        projected = {}
        for key in _LOCATION_FIELDS:
            value = location.get(key)
            if isinstance(value, (str, int, type(None))) and not isinstance(
                    value, bool):
                projected[key] = value
        if projected:
            result.append(projected)
    return result


def _stage_statuses(finding_state):
    # The report stage itself is intentionally excluded: completing it must
    # not change the projected rows it just rendered.
    return {
        stage: finding_state['stages'][stage]['status']
        for stage in ('static', 'dynamic', 'judge')
    }


def public_stack(stack):
    """Return the bounded public crash-stack view without touching archives.

    Legacy records keep the old public ``head20-v1`` shape (first 20 head
    frames only).  New ``head10-tail10-v1`` records keep their first ten and
    last ten frames plus the reviewed source annotations, under a distinct
    public layout name that is not accepted as evidence input.  The source
    object and all raw evidence archives remain unchanged.
    """
    out = copy.deepcopy(stack)
    if stack.get('layout') == crash_stack.HEAD10_TAIL10_LAYOUT:
        out['layout'] = 'head10-tail10-public-v1'
        return out
    out['head_frames'] = out['head_frames'][:20]
    out['tail_frames'] = []
    out['omitted_frames'] = out['total_frames'] - len(out['head_frames'])
    out['source_spans'] = [
        span for span in out['source_spans'] if span.get('part') != 'tail']
    out['layout'] = 'head20-v1'
    return out


def _project_row(finding, finding_state, verdict, *, verdict_sha256=None,
                 include_description=False, crash_stack=None,
                 attribution=None):
    """Project only allowlisted public fields from finding + trusted verdict.

    ``verdict`` must be the validated, byte-pinned final verdict document or
    ``None`` for an incomplete row.  Nothing in this function falls back from
    ``basis`` to ``confirmation_type``: when there is no trusted verdict both
    count columns stay absent so ``report.render`` counts the primary as
    incomplete.  ``crash_stack`` is supplied by the caller from the current
    verdict-bound evidence archive and is projected only for a trusted
    ``CONFIRMED`` verdict; it is never derived from other fields.  It is a
    bounded ``head20-v1`` public view.  ``attribution`` is an optional derived
    attribution status that is copied only through the public allowlist.
    """
    classification = finding.get('classification')
    if not isinstance(classification, Mapping):
        classification = {}
    cwe = classification.get('cwe')
    row = {
        'id': finding['id'],
        'title': finding['title'],
        'type': classification.get('type'),
        'cwe': list(cwe) if isinstance(cwe, (list, tuple)) else [],
        'severity': classification.get('severity'),
        'rule_id': classification.get('rule_id'),
        'version': finding.get('version'),
        'readiness': finding.get('readiness'),
        'duplicate_of': finding.get('duplicate_of'),
        'locations': _public_locations(finding.get('locations')),
        'source': finding.get('source'),
        'source_ref': finding.get('source_ref'),
        'stage_status': _stage_statuses(finding_state),
    }
    if include_description:
        description = finding.get('description')
        if isinstance(description, str) and description:
            row['description'] = description
    if verdict is not None:
        extensions = verdict.get('extensions')
        if not isinstance(extensions, Mapping):
            extensions = {}
        evidence_ids = extensions.get('evidence_record_ids')
        review_ids = extensions.get('review_record_ids')
        row.update({
            'final_verdict': verdict.get('verdict'),
            'confirmation_type': verdict.get('basis'),
            'confidence': verdict.get('confidence'),
            'static_verdict': verdict.get('static_verdict'),
            'dynamic_verdict': verdict.get('dynamic_verdict'),
            'static_status': verdict.get('static_status'),
            'dynamic_status': verdict.get('dynamic_status'),
            'review_reasons': list(verdict.get('review_reasons', []))
            if isinstance(verdict.get('review_reasons'), list) else [],
            'evidence_record_ids': copy.deepcopy(evidence_ids)
            if isinstance(evidence_ids, Mapping) else {},
            'review_record_ids': list(review_ids)
            if isinstance(review_ids, (list, tuple)) else [],
            'evidence_refs': list(verdict.get('refs', []))
            if isinstance(verdict.get('refs'), list) else [],
            'verdict_ref': cli_review._verdict_ref(finding['id']),
            'verdict_sha256': verdict_sha256,
        })
        if (isinstance(verdict, Mapping)
                and verdict.get('verdict') == 'CONFIRMED'
                and crash_stack is not None):
            row['crash_stack'] = public_stack(crash_stack)
        quality = extensions.get('quality')
        if isinstance(quality, Mapping):
            reasons = quality.get('reasons')
            binding = quality.get('binding_sha256')
            row['quality'] = {
                'policy': quality.get('policy')
                if quality.get('policy') in ('dqm-v1',) else None,
                'profile': quality.get('profile')
                if quality.get('profile') in (
                    'QUALIFIED', 'LIMITED', 'UNQUALIFIED',
                    'INSUFFICIENT_EVIDENCE') else None,
                'eligibility': quality.get('eligibility')
                if quality.get('eligibility') in (
                    'ELIGIBLE', 'REVIEW_REQUIRED', 'EXCLUDED',
                    'UNAVAILABLE') else None,
                'reasons': [code for code in reasons
                            if isinstance(code, str)
                            and len(code) <= 80
                            and code.replace('_', '').isalnum()
                            and code.upper() == code][:64]
                if isinstance(reasons, list) else [],
                'binding_sha256': (binding
                    if isinstance(binding, str) and len(binding) == 64
                    and all(c in '0123456789abcdef' for c in binding)
                    else None),
            }
    if attribution is not None:
        row['attribution'] = attribution_module.public_status(attribution)
    return row


def _build_rows(state_doc, finding_docs, trusted_verdicts,
                include_description=False, trusted_crash_stacks=None,
                attribution_statuses=None):
    rows = []
    for finding_id in _ordered_ids(state_doc):
        finding = finding_docs.get(finding_id)
        if finding is None:
            return None
        verdict_info = trusted_verdicts.get(finding_id)
        verdict = verdict_info['doc'] if verdict_info is not None else None
        sha = verdict_info['sha256'] if verdict_info is not None else None
        crash_stack = (trusted_crash_stacks.get(finding_id)
                       if trusted_crash_stacks is not None else None)
        attribution = (attribution_statuses.get(finding_id)
                       if attribution_statuses is not None else None)
        rows.append(_project_row(
            finding, state_doc['findings'][finding_id], verdict,
            verdict_sha256=sha,
            include_description=include_description,
            crash_stack=crash_stack,
            attribution=attribution))
    return rows


def _report_metadata(state_doc, metadata):
    versions = metadata.get('versions', {}) if isinstance(
        metadata, Mapping) else {}
    source = metadata.get('source', {}) if isinstance(
        metadata, Mapping) else {}
    revision = source.get('revision') if isinstance(source, Mapping) else None
    return {
        'report_version': REPORT_VERSION,
        'run_id': state_doc.get('run_id'),
        'skill_version': versions.get('skill'),
        'rtc_version': versions.get('rtc'),
        'source_revision': revision if isinstance(revision, str) else 'unknown',
    }


# ---------------------------------------------------------------------------
# Core read-only analysis: archives, branches, judge, report
# ---------------------------------------------------------------------------

def _inspect_archives(run_dir, add):
    archive_map = {}
    root = Path(run_dir) / cli_review.EVIDENCE_DIRNAME
    try:
        info = os.lstat(root)
    except FileNotFoundError:
        return archive_map
    except NotADirectoryError:
        add('evidence.archives', 'EVIDENCE_ARCHIVE_ROOT_UNSAFE',
            'the evidence root is unsafe', path='evidence')
        return archive_map
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        add('evidence.archives', 'EVIDENCE_ARCHIVE_ROOT_UNSAFE',
            'the evidence root is unsafe', path='evidence')
        return archive_map
    try:
        entries = sorted(os.scandir(root), key=lambda item: item.name)
    except OSError:
        add('evidence.archives', 'EVIDENCE_ARCHIVE_ROOT_UNSAFE',
            'the evidence root cannot be read', path='evidence')
        return archive_map
    for entry in entries:
        name = entry.name
        if name.startswith('.'):
            continue
        if _RECORD_ID_RE.fullmatch(name) is None:
            continue
        try:
            directory = entry.is_dir(follow_symlinks=False) and not entry.is_symlink()
        except OSError:
            directory = False
        if not directory:
            add('evidence.archives', 'EVIDENCE_ARCHIVE_INVALID',
                'an evidence archive is not a safe directory', record_id=name)
            archive_map[name] = {'id': name, 'valid': False, 'record': None,
                                 'manifest': None, 'kind': None,
                                 'record_sha256': None,
                                 'manifest_sha256': None,
                                 'record_ref': None, 'manifest_ref': None}
            continue
        archive = cli_review._inspect_archive(run_dir, name)
        archive_map[name] = archive
        if not archive.get('valid'):
            add('evidence.archives', 'EVIDENCE_ARCHIVE_INVALID',
                'an evidence archive failed manifest/blob digest validation',
                record_id=name)
    return archive_map


def _lost_evidence_index(state_doc):
    """Index explicit lost-archive tombstones by finding/stage/record id.

    A tombstone is created only by ``resume`` after it reset a branch whose
    current pinned archive directory was missing.  ``validate`` suppresses
    exactly the missing-archive and missing record/manifest-reference errors
    for that superseded history entry (matched by both pinned digests).  Any
    other missing or mismatched history pin still fails validation.
    """
    index = {}
    entries = state_doc.get('lost_evidence')
    if not isinstance(entries, list):
        return index
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        if set(entry) != {'finding_id', 'stage', 'record_id',
                          'record_sha256', 'manifest_sha256', 'reason'}:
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


def _attribution_present(run_dir, finding_id):
    """Return whether this finding has attribution storage to project.

    Strictly read-only: no directory is created and no lock is taken.  An
    absent root/finding directory, an empty directory or one containing only
    regular non-symlink interrupted-publisher temp files means no attribution
    status exists.  Any other entry, including a symlink or directory merely
    named like a temp file, is reported as present so the store's validation
    turns it into a stable ``attribution.status`` issue rather than silently
    omitting corrupt attribution.
    """
    run_dir = Path(run_dir)
    root = run_dir / attribution_store.ATTRIBUTION_DIRNAME
    finding_dir = root / finding_id
    for directory in (root, finding_dir):
        try:
            info = os.lstat(directory)
        except FileNotFoundError:
            return False
        except OSError:
            return True
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            return True
    try:
        with os.scandir(finding_dir) as entries:
            for entry in entries:
                if not (entry.name.startswith('.')
                        and entry.name.endswith('.tmp')):
                    return True
                try:
                    if entry.is_symlink():
                        return True
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    return True
                if not stat.S_ISREG(info.st_mode):
                    return True
    except OSError:
        return True
    return False


def _analyse(state_doc, run_dir, *, finding_docs=None, metadata=None,
             include_description=False, use_manifest_projection=True):
    """Return ``{'by_finding', 'issues', 'rows', ...}`` for one state."""
    run_dir = Path(run_dir)
    issues = []
    if use_manifest_projection and not include_description:
        stored_manifest, _problem = _read_report_artifact(
            run_dir, REPORT_MANIFEST_REF)
        if stored_manifest is not None:
            try:
                stored_value = json.loads(
                    stored_manifest.decode('utf-8'),
                    parse_constant=state._reject_json_constant)
            except (ValueError, TypeError, UnicodeError, RecursionError):
                stored_value = None
            if (isinstance(stored_value, Mapping)
                    and stored_value.get('include_description') is True):
                include_description = True

    def add(check, code, message, **fields):
        issues.append(_issue(check, code, message, **fields))

    fp_mode, fp = _fingerprint_state(state_doc)
    if fp_mode == 'invalid':
        add('state.fingerprint', 'STATE_FINGERPRINT_INVALID',
            'the stored baseline fingerprint is invalid', path='state.json')

    archive_map = _inspect_archives(run_dir, add)
    by_finding = {}
    trusted_verdicts = {}
    trusted_crash_stacks = {}
    report_invalid = set()

    def check_branch(finding_id, finding, stage, record):
        result = {
            'resolved': False, 'mode': None, 'record_id': None,
            'kind': None, 'record_version': None, 'limitation': None,
            'record_sha256': None, 'manifest_sha256': None,
        }
        before = len(issues)
        status = record.get('status')
        evidence = record.get('evidence')
        if status not in ('COMPLETED', 'FAILED', 'SKIPPED', 'BLOCKED'):
            return result
        if not isinstance(evidence, Mapping):
            add('evidence.branches', 'EVIDENCE_PIN_MISSING',
                'a terminal branch has no pinned evidence record',
                finding_id=finding_id, stage=stage)
            return result
        record_id = evidence.get('record_id')
        if not isinstance(record_id, str) or not record_id:
            add('evidence.branches', 'EVIDENCE_PIN_MISSING',
                'a terminal branch has no pinned evidence record id',
                finding_id=finding_id, stage=stage)
            return result
        result['record_id'] = record_id
        archive = archive_map.get(record_id)
        if archive is None:
            add('evidence.branches', 'EVIDENCE_ARCHIVE_MISSING',
                'the pinned evidence archive does not exist',
                finding_id=finding_id, stage=stage, record_id=record_id)
            return result
        doc = archive.get('record')
        kind = archive.get('kind')
        result['kind'] = kind
        if doc is None or not archive.get('valid'):
            add('evidence.branches', 'EVIDENCE_ARCHIVE_INVALID',
                'the pinned evidence archive failed validation',
                finding_id=finding_id, stage=stage, record_id=record_id)
            return result
        if not cli_review._state_pin_matches(evidence, archive, finding_id):
            add('evidence.branches', 'EVIDENCE_PIN_MISMATCH',
                'the archive does not match the state-pinned digests/ids',
                finding_id=finding_id, stage=stage, record_id=record_id)
            return result
        manifest = archive.get('manifest')
        if (isinstance(manifest, Mapping)
                and 'fingerprint_mode' in manifest
                and not cli_review._archive_baseline_matches(
                    state_doc, archive)):
            add('evidence.fingerprint', 'EVIDENCE_BASELINE_MISMATCH',
                'the archive baseline does not match the run baseline',
                finding_id=finding_id, stage=stage, record_id=record_id)
            return result
        result['record_version'] = doc.get('version')
        result['record_sha256'] = archive.get('record_sha256')
        result['manifest_sha256'] = archive.get('manifest_sha256')

        mode = None
        if status == 'COMPLETED':
            if kind != stage:
                add('evidence.branches', 'EVIDENCE_KIND_MISMATCH',
                    'the archived record kind does not match its branch',
                    finding_id=finding_id, stage=stage, record_id=record_id)
            else:
                mode = 'evidence'
        else:
            limitation = doc.get('limitation')
            if (kind != 'limitation' or not isinstance(limitation, Mapping)
                    or limitation.get('branch') != stage):
                add('evidence.branches', 'EVIDENCE_KIND_MISMATCH',
                    'the limitation record does not target this branch',
                    finding_id=finding_id, stage=stage, record_id=record_id)
            else:
                if limitation.get('status') != status:
                    add('evidence.branches', 'EVIDENCE_STATUS_MISMATCH',
                        'the limitation status does not match the stage',
                        finding_id=finding_id, stage=stage,
                        record_id=record_id)
                if state._recorded_limitation(record) is None:
                    add('evidence.branches', 'LIMITATION_REASON_MISSING',
                        'the terminal branch has no recorded limitation',
                        finding_id=finding_id, stage=stage,
                        record_id=record_id)
                reason = limitation.get('reason')
                result['limitation'] = reason if isinstance(reason, str) else None
                mode = 'limitation'
        result['mode'] = mode

        if finding is not None and doc.get('version') != finding.get('version'):
            add('evidence.branches', 'EVIDENCE_VERSION_MISMATCH',
                'the archived record version does not match the finding',
                finding_id=finding_id, stage=stage, record_id=record_id)
        refs = evidence.get('refs')
        required = (archive.get('record_ref'), archive.get('manifest_ref'))
        if not isinstance(refs, list) or any(
                item not in refs for item in required if item is not None):
            add('evidence.branches', 'EVIDENCE_REFS_INCOMPLETE',
                'terminal evidence does not reference its record and manifest',
                finding_id=finding_id, stage=stage, record_id=record_id)
        if isinstance(refs, list):
            for ref in refs:
                problem = _reference_problem(run_dir, ref)
                if problem is not None:
                    add('evidence.references', problem,
                        'an evidence reference is missing or unsafe',
                        finding_id=finding_id, stage=stage,
                        record_id=record_id, path=ref if isinstance(ref, str)
                        else None)

        expected = None
        if fp_mode == 'bound':
            expected = state.stage_fingerprint(fp, stage)
        elif fp_mode == 'unbound':
            expected = cli_review._unbound_evidence_fingerprint(
                kind, record_id, archive.get('record_sha256'),
                archive.get('manifest_sha256'))
        if expected is not None and (
                record.get('fingerprint') != expected
                or evidence.get('fingerprint') != expected):
            add('evidence.fingerprint', 'EVIDENCE_FINGERPRINT_MISMATCH',
                'the evidence fingerprint does not match its baseline',
                finding_id=finding_id, stage=stage, record_id=record_id)
        result['resolved'] = (mode is not None and len(issues) == before)
        return result

    def check_judge(finding_id, finding, finding_state):
        record = finding_state['stages']['judge']
        evidence = record.get('evidence')
        before = len(issues)
        result = {'trusted': False, 'verdict_sha256': None,
                  'verdict_ref': None, 'record': None}
        if record.get('status') != 'COMPLETED':
            verdict_path = run_dir / cli_review._verdict_ref(finding_id)
            if os.path.lexists(verdict_path):
                add('verdict.bindings', 'VERDICT_UNCOMMITTED',
                    'a verdict body exists without a completed judge stage',
                    finding_id=finding_id, stage='judge',
                    path=cli_review._verdict_ref(finding_id))
            return result, None
        if not isinstance(evidence, Mapping):
            add('verdict.bindings', 'VERDICT_PIN_MISSING',
                'the judge stage has no pinned verdict evidence',
                finding_id=finding_id, stage='judge')
            return result, None
        verdict_ref = cli_review._verdict_ref(finding_id)
        result['verdict_ref'] = verdict_ref
        sha = evidence.get('verdict_sha256')
        result['verdict_sha256'] = sha
        if evidence.get('verdict_ref') != verdict_ref:
            add('verdict.bindings', 'VERDICT_PIN_MISMATCH',
                'the judge verdict reference is not the canonical path',
                finding_id=finding_id, stage='judge')
        refs = evidence.get('refs')
        if not isinstance(refs, list) or verdict_ref not in refs:
            add('verdict.bindings', 'VERDICT_PIN_MISMATCH',
                'the judge evidence does not reference the verdict file',
                finding_id=finding_id, stage='judge', path=verdict_ref)
        if not isinstance(sha, str) or _SHA256_RE.fullmatch(sha) is None:
            add('verdict.bindings', 'VERDICT_DIGEST_MISSING',
                'the judge stage has no verdict digest',
                finding_id=finding_id, stage='judge')
            return result, None
        verdict_bytes = _safe_read_regular(run_dir / verdict_ref,
                                           limit=cli_review.MAX_RECORD_BYTES)
        if verdict_bytes is None:
            add('verdict.bindings', 'VERDICT_MISSING',
                'the pinned verdict file is missing or unsafe',
                finding_id=finding_id, stage='judge', path=verdict_ref)
            return result, None
        if _sha256_hex(verdict_bytes) != sha:
            add('verdict.bindings', 'VERDICT_DIGEST_MISMATCH',
                'the verdict bytes do not match the judge digest',
                finding_id=finding_id, stage='judge', path=verdict_ref)
            return result, None
        if isinstance(refs, list):
            for ref in refs:
                problem = _reference_problem(run_dir, ref)
                if problem is not None:
                    add('evidence.references', problem,
                        'a verdict reference is missing or unsafe',
                        finding_id=finding_id, stage='judge',
                        path=ref if isinstance(ref, str) else None)
        try:
            doc = json.loads(
                verdict_bytes.decode('utf-8'),
                parse_constant=state._reject_json_constant)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            add('verdict.schema', 'VERDICT_SCHEMA_INVALID',
                'the verdict is not valid JSON', finding_id=finding_id,
                stage='judge', path=verdict_ref)
            return result, None
        if not isinstance(doc, dict):
            add('verdict.schema', 'VERDICT_SCHEMA_INVALID',
                'the verdict is not a JSON object', finding_id=finding_id,
                stage='judge', path=verdict_ref)
            return result, None
        try:
            intake.validate_verdict(doc)
        except (ValidationError, ValueError, TypeError, KeyError):
            add('verdict.schema', 'VERDICT_SCHEMA_INVALID',
                'the verdict does not satisfy verdict.schema.json',
                finding_id=finding_id, stage='judge', path=verdict_ref)
            return result, None
        if doc.get('finding_id') != finding_id:
            add('verdict.bindings', 'VERDICT_BINDING_MISMATCH',
                'the verdict belongs to another finding',
                finding_id=finding_id, stage='judge', path=verdict_ref)
        if finding is not None and doc.get('version') != finding.get('version'):
            add('verdict.bindings', 'VERDICT_VERSION_MISMATCH',
                'the verdict version does not match the finding',
                finding_id=finding_id, stage='judge', path=verdict_ref)

        branches = by_finding[finding_id]
        expected_ids = {
            'static': branches['static'].get('record_id'),
            'dynamic': branches['dynamic'].get('record_id'),
        }
        extensions = doc.get('extensions')
        if not isinstance(extensions, Mapping):
            extensions = {}
        try:
            import cli_history
            history_binding = cli_history.verdict_history_binding(
                run_dir, finding_id, finding.get('version') if finding else None)
        except Exception:
            add('verdict.bindings', 'HISTORY_BINDING_INVALID',
                'historical evidence dependency binding is invalid',
                finding_id=finding_id, stage='judge')
            history_binding = None
        if history_binding is not None and extensions.get('history_binding') != history_binding:
            legacy_empty = (
                'history_binding' not in extensions
                and history_binding == {'history_digest': None, 'record_ids': []})
            if not legacy_empty:
                add('verdict.bindings', 'VERDICT_HISTORY_CHANGED',
                    'historical evidence changed after this verdict; re-run verdict',
                    finding_id=finding_id, stage='judge')
        if extensions.get('evidence_record_ids') != expected_ids:
            add('verdict.bindings', 'VERDICT_BINDING_MISMATCH',
                'the verdict evidence record ids do not match the branches',
                finding_id=finding_id, stage='judge')
        review_ids = evidence.get('review_record_ids')
        if not isinstance(review_ids, list) or any(
                not isinstance(item, str) for item in review_ids):
            add('verdict.bindings', 'VERDICT_BINDING_MISMATCH',
                'the judge review ids are invalid',
                finding_id=finding_id, stage='judge')
            review_ids = []
        state_record_ids = dict(expected_ids)
        state_record_ids['reviews'] = list(review_ids)
        if evidence.get('evidence_record_ids') != state_record_ids:
            add('verdict.bindings', 'VERDICT_BINDING_MISMATCH',
                'the judge evidence record ids do not match the branches',
                finding_id=finding_id, stage='judge')
        if extensions.get('review_record_ids') != review_ids:
            add('verdict.bindings', 'VERDICT_BINDING_MISMATCH',
                'the verdict review ids do not match the judge evidence',
                finding_id=finding_id, stage='judge')
        if extensions.get('reviews') != len(review_ids):
            add('verdict.bindings', 'VERDICT_BINDING_MISMATCH',
                'the verdict review count does not match its review ids',
                finding_id=finding_id, stage='judge')
        for review_id in review_ids:
            review = archive_map.get(review_id)
            if (review is None or not review.get('valid')
                    or review.get('kind') != 'independent_review'
                    or review['record'].get('finding_id') != finding_id
                    or (finding is not None
                        and review['record'].get('version')
                        != finding.get('version'))):
                add('verdict.bindings', 'VERDICT_BINDING_MISMATCH',
                    'a verdict review id does not resolve to a valid review',
                    finding_id=finding_id, stage='judge', record_id=review_id)

        expected = None
        if fp_mode == 'bound':
            expected = state.stage_fingerprint(fp, 'judge')
        elif fp_mode == 'unbound':
            expected = cli_review._unbound_judge_fingerprint(finding_id, sha)
        if expected is not None and (
                record.get('fingerprint') != expected
                or evidence.get('fingerprint') != expected):
            add('verdict.fingerprint', 'VERDICT_FINGERPRINT_MISMATCH',
                'the judge fingerprint does not match its baseline',
                finding_id=finding_id, stage='judge')

        result['doc'] = doc
        branches_resolved = bool(
            branches['static'].get('resolved')
            and branches['dynamic'].get('resolved'))
        if len(issues) == before and finding is not None and branches_resolved:
            # Strong freshness check: rebuild the exact final document from
            # the validated archives and compare it with the stored body.
            try:
                extensions = doc.get('extensions')
                expected_doc = _recompute_final(
                    run_dir, state_doc, finding, finding_id,
                    preserve_missing_history_binding=(
                        isinstance(extensions, Mapping)
                        and 'history_binding' not in extensions))
            except Exception:
                expected_doc = None
            if expected_doc is None:
                add('verdict.bindings', 'VERDICT_NOT_FINAL',
                    'the archived inputs no longer route to a final verdict',
                    finding_id=finding_id, stage='judge')
            elif expected_doc != doc:
                add('verdict.bindings', 'VERDICT_RECOMPUTED_MISMATCH',
                    'the stored verdict does not match recomputed evidence',
                    finding_id=finding_id, stage='judge')
        result['trusted'] = (len(issues) == before
                             and finding is not None
                             and branches_resolved)
        return result, (doc if result['trusted'] else None)

    loaded_findings = {}
    for finding_id, finding_state in state_doc['findings'].items():
        finding = None
        if finding_docs is None:
            try:
                finding = cli_intake.load_finding(run_dir, finding_id)
            except CommandError:
                add('findings.schema', 'FINDING_INVALID',
                    'the stored finding is missing or invalid',
                    finding_id=finding_id,
                    path=f'findings/{finding_id}/finding.json')
        else:
            finding = finding_docs.get(finding_id)
            if finding is None:
                add('findings.schema', 'FINDING_INVALID',
                    'the stored finding is missing or invalid',
                    finding_id=finding_id,
                    path=f'findings/{finding_id}/finding.json')
        loaded_findings[finding_id] = finding
        if finding is not None and finding.get('id') != finding_id:
            add('findings.schema', 'FINDING_ID_MISMATCH',
                'the stored finding id does not match its directory',
                finding_id=finding_id)
            finding = None
        branches = {}
        for stage in ('static', 'dynamic'):
            branches[stage] = check_branch(
                finding_id, finding, stage,
                finding_state['stages'][stage])
        by_finding[finding_id] = branches
        judge_info, verdict_doc = check_judge(
            finding_id, finding, finding_state)
        branches['judge'] = judge_info
        if verdict_doc is not None:
            trusted_verdicts[finding_id] = {
                'doc': verdict_doc, 'sha256': judge_info['verdict_sha256'],
            }
            if verdict_doc.get('verdict') == 'CONFIRMED':
                extensions = verdict_doc.get('extensions')
                evidence_ids = (extensions.get('evidence_record_ids')
                                if isinstance(extensions, Mapping) else None)
                bound_id = (evidence_ids.get('dynamic')
                            if isinstance(evidence_ids, Mapping) else None)
                dynamic_branch = branches.get('dynamic')
                archive = (archive_map.get(bound_id)
                           if isinstance(bound_id, str) else None)
                if (isinstance(bound_id, str)
                        and isinstance(dynamic_branch, Mapping)
                        and dynamic_branch.get('resolved') is True
                        and dynamic_branch.get('record_id') == bound_id
                        and isinstance(archive, Mapping)
                        and archive.get('valid') is True
                        and archive.get('kind') == 'dynamic'):
                    record_doc = archive.get('record')
                    dynamic_doc = (record_doc.get('dynamic')
                                   if isinstance(record_doc, Mapping) else None)
                    candidate = (dynamic_doc.get('crash_stack')
                                 if isinstance(dynamic_doc, Mapping)
                                 else None)
                    if isinstance(candidate, Mapping):
                        trusted_crash_stacks[finding_id] = candidate

    # Derived attribution status is read once per finding that actually has
    # attribution storage.  No records means no field (and never a fabricated
    # PENDING entry); corrupt storage is one isolated validation issue and
    # does not discard other findings' public rows.
    attribution_statuses = {}
    for finding_id in state_doc['findings']:
        if not _attribution_present(run_dir, finding_id):
            continue
        try:
            attribution_statuses[finding_id] = (
                attribution_store.attribution_status(run_dir, finding_id))
        except CommandError as exc:
            add('attribution.status', exc.code, exc.message,
                finding_id=finding_id,
                path=f'attribution/{finding_id}')
        except OSError:
            add('attribution.status', 'IO_ERROR',
                'attribution status could not be read',
                finding_id=finding_id,
                path=f'attribution/{finding_id}')
        except (ValueError, KeyError, TypeError):
            add('attribution.status', 'STATE_CONFLICT',
                'attribution status could not be derived',
                finding_id=finding_id,
                path=f'attribution/{finding_id}')

    # History must stay confined; branch history pins must still match valid
    # archives and judge history points at content-addressed verdict bodies.
    lost_evidence = _lost_evidence_index(state_doc)
    for finding_id, finding_state in state_doc['findings'].items():
        for stage in state.STAGES:
            record = finding_state['stages'][stage]
            history = record.get('history')
            if not isinstance(history, list):
                continue
            for old in history:
                if not isinstance(old, Mapping):
                    add('evidence.history', 'HISTORY_ENTRY_INVALID',
                        'a stage history entry is not a mapping',
                        finding_id=finding_id, stage=stage)
                    continue
                tombstone = None
                if stage in ('static', 'dynamic'):
                    record_id = old.get('record_id')
                    if isinstance(record_id, str):
                        candidate = lost_evidence.get(
                            (finding_id, stage, record_id))
                        if (candidate is not None
                                and candidate['record_sha256']
                                == old.get('record_sha256')
                                and candidate['manifest_sha256']
                                == old.get('manifest_sha256')):
                            tombstone = candidate
                covered_refs = set()
                if tombstone is not None and stage in ('static', 'dynamic') \
                        and old.get('record_id') not in archive_map:
                    record_id = tombstone['record_id']
                    covered_refs = {
                        f'evidence/{record_id}/{cli_review.RECORD_FILENAME}',
                        f'evidence/{record_id}/{cli_review.MANIFEST_FILENAME}',
                    }
                refs = old.get('refs')
                if isinstance(refs, list):
                    for ref in refs:
                        problem = _reference_problem(run_dir, ref)
                        if problem is not None and not (
                                stage == 'judge'
                                and ref == cli_review._verdict_ref(finding_id)):
                            if ref in covered_refs:
                                continue
                            add('evidence.history', problem,
                                'a historical reference is missing or unsafe',
                                finding_id=finding_id, stage=stage,
                                path=ref if isinstance(ref, str) else None)
                if stage in ('static', 'dynamic'):
                    record_id = old.get('record_id')
                    if isinstance(record_id, str):
                        archive = archive_map.get(record_id)
                        if archive is None:
                            if tombstone is not None:
                                # An explicit lost-archive tombstone accepts
                                # this historical missing pin; the branch
                                # was reset and must be re-evidenced with a
                                # new record id to become valid again.
                                continue
                            add('evidence.history', 'EVIDENCE_ARCHIVE_MISSING',
                                'a historical evidence archive does not exist',
                                finding_id=finding_id, stage=stage,
                                record_id=record_id)
                        elif not cli_review._state_pin_matches(
                                old, archive, finding_id):
                            add('evidence.history', 'EVIDENCE_PIN_MISMATCH',
                                'a historical evidence pin no longer matches',
                                finding_id=finding_id, stage=stage,
                                record_id=record_id)
                if stage == 'judge':
                    history_sha = old.get('verdict_sha256')
                    if isinstance(history_sha, str):
                        history_ref = cli_review._verdict_history_ref(
                            finding_id, history_sha)
                        data = _safe_read_regular(
                            run_dir / history_ref,
                            limit=cli_review.MAX_RECORD_BYTES)
                        if data is None or _sha256_hex(data) != history_sha:
                            add('evidence.history',
                                'VERDICT_HISTORY_MISSING',
                                'a retracted verdict body is missing or unsafe',
                                finding_id=finding_id, stage=stage,
                                path=history_ref)
                        else:
                            try:
                                value = json.loads(
                                    data.decode('utf-8'),
                                    parse_constant=state._reject_json_constant)
                                intake.validate_verdict(value)
                            except (ValidationError, ValueError, TypeError,
                                    UnicodeError, RecursionError, KeyError):
                                add('evidence.history',
                                    'VERDICT_HISTORY_INVALID',
                                    'a retracted verdict body is invalid',
                                    finding_id=finding_id, stage=stage,
                                    path=history_ref)

    # Public projection and report freshness.
    rows = None
    if all(loaded_findings.get(fid) is not None
           for fid in state_doc['findings']):
        rows = _build_rows(
            state_doc, loaded_findings, trusted_verdicts,
            include_description=include_description,
            trusted_crash_stacks=trusted_crash_stacks,
            attribution_statuses=attribution_statuses)
    verdict_sha_map = {
        fid: (trusted_verdicts[fid]['sha256']
              if fid in trusted_verdicts else None)
        for fid in state_doc['findings']
    }
    report_info = _check_report(
        run_dir, state_doc, rows, verdict_sha_map, metadata, add, issues,
        archive_map=archive_map, fp_mode=fp_mode, fp=fp)

    for finding_id in state_doc['findings']:
        info = by_finding.get(finding_id, {})
        report_record = state_doc['findings'][finding_id]['stages']['report']
        if report_record.get('status') == 'COMPLETED':
            valid = (report_info.get('fresh', False)
                     and finding_id not in report_info.get('invalid', set()))
        else:
            valid = False
        info['report'] = {'valid': valid}
        by_finding[finding_id] = info

    # Latest report rows & verdict map (used by report_run/validate).
    return {
        'issues': issues,
        'by_finding': by_finding,
        'archives': archive_map,
        'rows': rows,
        'verdict_sha256': verdict_sha_map,
        'trusted_verdicts': trusted_verdicts,
        'report': report_info,
        'fingerprint_mode': fp_mode,
    }


def _recompute_final(run_dir, state_doc, finding, finding_id, *,
                     preserve_missing_history_binding=False):
    """Recompute the final verdict document from validated archives.

    Mirrors the pure decision path of ``cli_review.resolve_verdict`` without
    writing anything.  Returns the expected document or ``None`` when the
    inputs route to a pending/review result (so a stored final verdict is not
    justified).
    """
    inputs = cli_review._collect_verdict_inputs(
        run_dir, state_doc, finding, finding_id)
    branches = inputs['branches']
    if any(branches[stage]['mode'] == 'missing'
           for stage in ('static', 'dynamic')):
        return None
    decision = cli_review._decision_inputs(inputs)
    if (decision.get('quality_excluded')
            and decision['reasons'] and inputs['reviews'] == 0):
        return None
    result = scheduler.final_decision(
        decision['static_verdict'], decision['assessment'],
        reviews=inputs['reviews'], missing_info=decision['gaps'],
        limitations=decision['limitations'],
        branch_statuses=decision['statuses'])
    if result['verdict'] == 'REVIEW' or result['review_required']:
        return None
    expected_doc = cli_review._build_final_document(
        finding, finding_id, branches, result, inputs['reason_set'],
        inputs['reviews'], inputs['review_records'],
        baseline=cli_review._state_baseline_snapshot(state_doc))
    try:
        import cli_history
        history_binding = cli_history.verdict_history_binding(
            run_dir, finding_id, finding.get('version'))
    except Exception:
        return None
    if (preserve_missing_history_binding
            and history_binding == {'history_digest': None,
                                    'record_ids': []}):
        expected_doc['extensions'].pop('history_binding', None)
    else:
        expected_doc['extensions']['history_binding'] = history_binding
    return expected_doc


def _read_report_artifact(run_dir, ref):
    """Return ``(bytes, problem)`` for one report ref below the run."""
    try:
        target = state.workspace_path(run_dir, ref, must_exist=True)
    except FileNotFoundError:
        return None, 'MISSING'
    except (ValueError, OSError):
        return None, 'UNSAFE'
    try:
        info = os.stat(target)
    except OSError:
        return None, 'MISSING'
    if not stat.S_ISREG(info.st_mode):
        return None, 'NOT_REGULAR'
    try:
        return target.read_bytes(), None
    except OSError:
        return None, 'UNSAFE'


def _manifest_shape_ok(manifest, run_id):
    if not isinstance(manifest, Mapping) or set(manifest) != _REPORT_MANIFEST_KEYS:
        if not isinstance(manifest, Mapping) or set(manifest) != _REPORT_V2_KEYS:
            return False
        if manifest.get('locale') != 'zh-CN' or manifest.get('template_version') != 2:
            return False
    if (type(manifest.get('version')) is not int
            or manifest['version'] != REPORT_MANIFEST_VERSION):
        return False
    if (type(manifest.get('report_version')) is not int
            or manifest['report_version'] != REPORT_VERSION):
        return False
    if manifest.get('run_id') != run_id:
        return False
    if type(manifest.get('complete')) is not bool:
        return False
    if type(manifest.get('include_description')) is not bool:
        return False
    if type(manifest.get('incomplete')) is not int or manifest['incomplete'] < 0:
        return False
    if type(manifest.get('row_count')) is not int or manifest['row_count'] < 0:
        return False
    row_ids = manifest.get('row_ids')
    if (not isinstance(row_ids, list)
            or any(not isinstance(item, str) for item in row_ids)
            or len(set(row_ids)) != len(row_ids)):
        return False
    if (not isinstance(manifest.get('rows_sha256'), str)
            or _SHA256_RE.fullmatch(manifest['rows_sha256']) is None):
        return False
    verdict_map = manifest.get('judge_verdict_sha256')
    if not isinstance(verdict_map, Mapping):
        return False
    for key, value in verdict_map.items():
        if not isinstance(key, str):
            return False
        if value is not None and (
                not isinstance(value, str)
                or _SHA256_RE.fullmatch(value) is None):
            return False
    artifacts = manifest.get('artifacts')
    if not isinstance(artifacts, list) or len(artifacts) != 3:
        return False
    seen = []
    for entry in artifacts:
        if not isinstance(entry, Mapping) or set(entry) != _REPORT_ARTIFACT_ENTRY_KEYS:
            return False
        if (not isinstance(entry.get('ref'), str)
                or not isinstance(entry.get('sha256'), str)
                or _SHA256_RE.fullmatch(entry['sha256']) is None
                or type(entry.get('size')) is not int or entry['size'] < 0):
            return False
        seen.append(entry['ref'])
    return tuple(seen) == REPORT_ARTIFACT_REFS


def _check_report(run_dir, state_doc, rows, verdict_sha_map, metadata, add, issues, *,
                  archive_map, fp_mode, fp):
    """Validate report files, manifest, state report pins and freshness."""
    run_dir = Path(run_dir)
    result = {'fresh': False, 'invalid': set(), 'manifest': None,
              'manifest_sha256': None, 'artifacts': None, 'complete': None,
              'incomplete': None}
    completed = [
        fid for fid, finding in state_doc['findings'].items()
        if finding['stages']['report'].get('status') == 'COMPLETED']
    present = {ref: os.path.lexists(run_dir / ref)
               for ref in REPORT_EVIDENCE_REFS}
    if not any(present.values()) and not completed:
        return result
    manifest_bytes, problem = _read_report_artifact(
        run_dir, REPORT_MANIFEST_REF)
    if manifest_bytes is None:
        if completed:
            add('report.manifest', 'REPORT_MISSING',
                'a completed report stage has no report manifest',
                path=REPORT_MANIFEST_REF)
            result['invalid'].update(completed)
        elif any(present.values()):
            add('report.manifest', 'REPORT_MANIFEST_INVALID',
                'report files exist without a report manifest',
                path=REPORT_MANIFEST_REF)
        return result
    result['manifest_sha256'] = _sha256_hex(manifest_bytes)
    try:
        manifest = json.loads(
            manifest_bytes.decode('utf-8'),
            parse_constant=state._reject_json_constant)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        manifest = None
    if not _manifest_shape_ok(manifest, state_doc.get('run_id')):
        add('report.manifest', 'REPORT_MANIFEST_INVALID',
            'the report manifest is malformed', path=REPORT_MANIFEST_REF)
        result['invalid'].update(completed)
        return result
    result['manifest'] = manifest
    result['artifacts'] = manifest['artifacts']
    files = {}
    artifact_ok = True
    if manifest.get('localized_artifacts') is not None:
        localized = manifest['localized_artifacts']
        if not isinstance(localized, Mapping):
            add('report.artifacts', 'REPORT_LOCALIZED_INVALID',
                'localized report manifest is malformed')
            artifact_ok = False
        else:
            for ref, entry in localized.items():
                if (not isinstance(ref, str)
                        or not ref.startswith(('reports/findings/', 'reports/summary.zh-CN'))
                        or not isinstance(entry, Mapping)
                        or set(entry) != {'sha256', 'size'}
                        or not isinstance(entry.get('sha256'), str)
                        or not _SHA256_RE.fullmatch(entry['sha256'])
                        or type(entry.get('size')) is not int):
                    add('report.artifacts', 'REPORT_LOCALIZED_INVALID',
                        'localized report entry is malformed', path=ref if isinstance(ref, str) else None)
                    artifact_ok = False
                    continue
                data, problem = _read_report_artifact(run_dir, ref)
                if data is None:
                    artifact_ok = False
                    add('report.artifacts', 'REPORT_MISSING',
                        'a localized report artifact is missing', path=ref)
                else:
                    files[ref] = data
                    if (len(data) != entry['size']
                            or _sha256_hex(data) != entry['sha256']):
                        artifact_ok = False
                        add('report.artifacts', 'REPORT_ARTIFACT_MISMATCH',
                            'a localized report artifact does not match its digest', path=ref)
    result['complete'] = manifest['complete']
    result['incomplete'] = manifest['incomplete']

    for entry in manifest['artifacts']:
        data, problem = _read_report_artifact(run_dir, entry['ref'])
        if data is None:
            artifact_ok = False
            if problem == 'MISSING':
                add('report.artifacts', 'REPORT_MISSING',
                    'a report artifact is missing', path=entry['ref'])
            else:
                add('report.artifacts', 'REPORT_ARTIFACT_UNSAFE',
                    'a report artifact is unsafe', path=entry['ref'])
            continue
        files[entry['ref']] = data
        if (len(data) != entry['size']
                or _sha256_hex(data) != entry['sha256']):
            artifact_ok = False
            add('report.artifacts', 'REPORT_ARTIFACT_MISMATCH',
                'a report artifact does not match its recorded digest',
                path=entry['ref'])

    fresh = True
    if rows is not None:
        render_metadata = (_report_metadata(state_doc, metadata)
                           if metadata is not None else None)
        try:
            rendered = report_module.render(rows, metadata=render_metadata)
            expected_summary = json.loads(rendered['json'])['summary']
        except (ValueError, TypeError, KeyError, RecursionError,
                OverflowError):
            rendered = None
            expected_summary = None
            fresh = False
            add('report.freshness', 'REPORT_UNRENDERABLE',
                'the current validated state cannot be projected as report rows',
                path=REPORT_MANIFEST_REF)
        expected_ids = [row['id'] for row in rows]
        if manifest['row_ids'] != expected_ids:
            fresh = False
            add('report.freshness', 'REPORT_STALE',
                'the report row ids do not match the current findings',
                path=REPORT_MANIFEST_REF)
        if manifest['rows_sha256'] != _rows_sha256(rows):
            fresh = False
            add('report.freshness', 'REPORT_STALE',
                'the report rows digest does not match the current state',
                path=REPORT_MANIFEST_REF)
        if dict(manifest['judge_verdict_sha256']) != dict(verdict_sha_map):
            fresh = False
            add('report.freshness', 'REPORT_STALE',
                'the report verdict bindings no longer match the current state',
                path=REPORT_MANIFEST_REF)
        if manifest['row_count'] != len(rows):
            fresh = False
            add('report.freshness', 'REPORT_STALE',
                'the report row count does not match the current state',
                path=REPORT_MANIFEST_REF)
        if expected_summary is not None:
            if (manifest['incomplete'] != expected_summary['incomplete']
                    or manifest['complete']
                    != (expected_summary['incomplete'] == 0)):
                fresh = False
                add('report.freshness', 'REPORT_STALE',
                    'the report completeness no longer matches the current state',
                    path=REPORT_MANIFEST_REF)
        json_bytes = files.get(REPORT_JSON_REF)
        if json_bytes is not None:
            try:
                actual_doc = json.loads(
                    json_bytes.decode('utf-8'),
                    parse_constant=state._reject_json_constant)
            except (ValueError, TypeError, UnicodeError, RecursionError):
                actual_doc = None
            if not isinstance(actual_doc, dict):
                fresh = False
                add('report.freshness', 'REPORT_STALE',
                    'the stored report JSON cannot be parsed',
                    path=REPORT_JSON_REF)
            else:
                if (actual_doc.get('rows') != rows
                        or actual_doc.get('summary') != expected_summary):
                    fresh = False
                    add('report.freshness', 'REPORT_STALE',
                        'the stored report rows/summary are stale',
                        path=REPORT_JSON_REF)
                if metadata is not None and rendered is not None:
                    if json_bytes != rendered['json'].encode('utf-8'):
                        fresh = False
                        add('report.freshness', 'REPORT_STALE',
                            'the stored report JSON is not the fresh render',
                            path=REPORT_JSON_REF)
        if metadata is not None and rendered is not None:
            for ref, key in ((REPORT_MD_REF, 'md'),
                             (REPORT_HTML_REF, 'html')):
                data = files.get(ref)
                if data is not None and data != rendered[key].encode('utf-8'):
                    fresh = False
                    add('report.freshness', 'REPORT_STALE',
                        'a stored report artifact is not the fresh render',
                        path=ref)
        if manifest.get('locale') == 'zh-CN' and expected_summary is not None:
            try:
                import report_zh as _report_zh
                try:
                    dim_map = _localized_dimensions(run_dir, rows)
                except Exception:
                    dim_map = {}
                    add('report.freshness', 'REPORT_UNRENDERABLE',
                        'localized history dimensions cannot be rendered',
                        path='reports/summary.zh-CN.html')
                rendered_zh = _report_zh.render_summary(
                    rows, expected_summary, metadata=render_metadata, dimensions=dim_map)
                saved_zh = files.get('reports/summary.zh-CN.html')
                if saved_zh is not None and saved_zh != rendered_zh.encode('utf-8'):
                    fresh = False
                    add('report.freshness', 'REPORT_STALE',
                        'the localized summary is not the fresh render',
                        path='reports/summary.zh-CN.html')
                for row in rows:
                    ref = 'reports/findings/' + row['id'] + '.html'
                    saved = files.get(ref)
                    expected_html = _report_zh.render_finding(row, dim_map[row['id']])
                    if saved is None or saved != expected_html.encode('utf-8'):
                        fresh = False
                        add('report.freshness', 'REPORT_STALE',
                            'a localized finding detail is missing or stale', path=ref)
                expected_refs = {'reports/summary.zh-CN.html'} | {
                    'reports/findings/' + row['id'] + '.html' for row in rows}
                localized = manifest.get('localized_artifacts') or {}
                if not isinstance(localized, dict) or set(localized) != expected_refs:
                    fresh = False
                    add('report.freshness', 'REPORT_STALE',
                        'the localized artifact set does not match the report rows',
                        path=REPORT_MANIFEST_REF)
            except Exception:
                fresh = False
                add('report.freshness', 'REPORT_UNRENDERABLE',
                    'localized report freshness could not be recomputed')
    else:
        fresh = False

    for fid in completed:
        block = len(issues)
        record = state_doc['findings'][fid]['stages']['report']
        evidence = record.get('evidence')
        if not isinstance(evidence, Mapping):
            add('report.manifest', 'REPORT_PIN_MISSING',
                'a completed report stage has no pinned report evidence',
                finding_id=fid, stage='report')
            result['invalid'].add(fid)
            continue
        refs = evidence.get('refs')
        if not isinstance(refs, list) or any(
                item not in refs for item in REPORT_EVIDENCE_REFS):
            add('report.manifest', 'REPORT_PIN_MISMATCH',
                'the report stage does not reference its report artifacts',
                finding_id=fid, stage='report')
        if evidence.get('report_manifest_ref') != REPORT_MANIFEST_REF:
            add('report.manifest', 'REPORT_PIN_MISMATCH',
                'the report stage manifest reference is not canonical',
                finding_id=fid, stage='report')
        if evidence.get('report_manifest_sha256') != result['manifest_sha256']:
            add('report.manifest', 'REPORT_PIN_MISMATCH',
                'the report stage manifest digest does not match',
                finding_id=fid, stage='report')
        for key in ('rows_sha256', 'judge_verdict_sha256', 'complete',
                    'incomplete', 'artifacts'):
            if evidence.get(key) != manifest.get(key):
                add('report.manifest', 'REPORT_PIN_MISMATCH',
                    'the report stage evidence does not match its manifest',
                    finding_id=fid, stage='report')
        expected = None
        if fp_mode == 'bound':
            expected = state.stage_fingerprint(fp, 'report')
        elif fp_mode == 'unbound':
            expected = _unbound_report_fingerprint(result['manifest_sha256'])
        if expected is not None and (
                record.get('fingerprint') != expected
                or evidence.get('fingerprint') != expected):
            add('report.manifest', 'REPORT_FINGERPRINT_MISMATCH',
                'the report fingerprint does not match its baseline',
                finding_id=fid, stage='report')
        if verdict_sha_map.get(fid) is None:
            add('report.freshness', 'REPORT_STALE',
                'a report stage is complete without a trusted final verdict',
                finding_id=fid, stage='report')
        if refs is not None and isinstance(refs, list):
            for ref in refs:
                problem = _reference_problem(run_dir, ref)
                if problem is not None:
                    add('report.manifest', problem,
                        'a report reference is missing or unsafe',
                        finding_id=fid, stage='report',
                        path=ref if isinstance(ref, str) else None)
        if (not fresh or not artifact_ok
                or len(issues) != block):
            result['invalid'].add(fid)

    result['fresh'] = bool(fresh and artifact_ok)
    if result['invalid'] and not completed:
        result['invalid'] = set()
    return result



# ---------------------------------------------------------------------------
# Readiness
# ---------------------------------------------------------------------------

def _can_run(stage, info):
    if stage in ('static', 'dynamic'):
        return True
    if stage == 'judge':
        return bool(info['static'].get('resolved')
                    and info['dynamic'].get('resolved'))
    if stage == 'report':
        return bool(info.get('judge', {}).get('trusted'))
    return False


def _resolved_flags(info):
    return {
        'static': bool(info['static'].get('resolved')),
        'dynamic': bool(info['dynamic'].get('resolved')),
        'judge': bool(info.get('judge', {}).get('trusted')),
        'report': bool(info.get('report', {}).get('valid')),
    }


def _readiness_summary(state_doc, analysis):
    by_finding = analysis['by_finding']
    pending = []
    ready = []
    needs_recovery = []
    needs_rerun = []
    findings = {}

    def item(finding_id, stage):
        return {'finding_id': finding_id, 'stage': stage}

    for finding_id in _ordered_ids(state_doc):
        info = by_finding.get(finding_id)
        if info is None:
            continue
        stages = state_doc['findings'][finding_id]['stages']
        flags = _resolved_flags(info)
        findings[finding_id] = flags
        for stage in state.STAGES:
            status = stages[stage]['status']
            resolved = flags[stage]
            if status in ('PENDING', 'RUNNING', 'INTERRUPTED'):
                pending.append(item(finding_id, stage))
                if status == 'RUNNING':
                    needs_recovery.append(item(finding_id, stage))
                if status in ('PENDING', 'INTERRUPTED') and _can_run(stage, info):
                    ready.append(item(finding_id, stage))
            elif stage in ('static', 'dynamic'):
                if status in state.LIMITATION_STATUSES and not resolved:
                    pending.append(item(finding_id, stage))
                    needs_rerun.append(item(finding_id, stage))
                elif status == 'COMPLETED' and not resolved:
                    pending.append(item(finding_id, stage))
                    needs_rerun.append(item(finding_id, stage))
            elif status == 'COMPLETED' and not resolved:
                pending.append(item(finding_id, stage))
                needs_rerun.append(item(finding_id, stage))
    return {'pending': pending, 'ready': ready, 'findings': findings,
            'needs_recovery': needs_recovery, 'needs_rerun': needs_rerun}


def cli_readiness(state_doc, run_dir, *, finding_docs=None, metadata=None):
    """Read-only CLI readiness for bound *or* unbound runs.

    Returns ``{'findings': {id: {static,dynamic,judge,report: bool}},
    'pending': [...], 'ready': [...], 'issues': [...], 'valid': bool,
    'fingerprint_mode': 'bound'|'unbound'|'invalid'}``.  See the module
    docstring for the conservative artifact checks behind each boolean.
    """
    analysis = _analyse(state_doc, run_dir, finding_docs=finding_docs,
                        metadata=metadata)
    summary = _readiness_summary(state_doc, analysis)
    summary.update({
        'issues': analysis['issues'],
        'valid': not analysis['issues'],
        'fingerprint_mode': analysis['fingerprint_mode'],
    })
    return summary


# ---------------------------------------------------------------------------
# Strictly read-only validation
# ---------------------------------------------------------------------------

def _load_json_file(path):
    """Return ``(value, problem)`` where problem is None, MISSING, UNSAFE or INVALID."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None, 'MISSING'
    except NotADirectoryError:
        return None, 'UNSAFE'
    except OSError:
        return None, 'UNSAFE'
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return None, 'UNSAFE'
    try:
        return state.load(path), None
    except (ValueError, OSError, UnicodeError):
        return None, 'INVALID'


def _validation_target(project, output, run_id, cwd):
    paths = run_store.resolve_workspace(project, output, cwd=cwd)
    issues = []

    def add(check, code, message, **fields):
        issues.append(_issue(check, code, message, **fields))

    workspace = Path(paths['workspace_root'])
    resolved_id = run_id
    if run_id is None:
        try:
            latest = run_store._load_latest_document(workspace)
        except CommandError:
            add('state.identity', 'LATEST_INVALID',
                'the project latest pointer is invalid', path='latest.json')
            return paths, None, None, issues
        pointer = latest['projects'].get(paths['project_id'])
        if pointer is None:
            add('state.identity', 'RUN_NOT_FOUND',
                'no run has been initialized for this project')
            return paths, None, None, issues
        if (pointer['project_root'] != paths['project_root']
                or pointer['project_id'] != paths['project_id']):
            add('state.identity', 'RUN_IDENTITY_MISMATCH',
                'the latest pointer belongs to another project',
                path='latest.json')
            return paths, None, None, issues
        resolved_id = pointer['run_id']
    else:
        try:
            state.validate_run_id(run_id)
        except ValueError:
            raise CommandError('BAD_ARGUMENTS', 'invalid run id') from None
    try:
        runs_root = run_store._safe_runs_root(workspace)
        run_dir = run_store._resolve_run_dir(runs_root, resolved_id)
    except CommandError:
        add('state.identity', 'RUN_UNSAFE', 'the run path is unsafe')
        return paths, resolved_id, None, issues
    try:
        exists = run_dir.exists()
        is_dir = run_dir.is_dir()
    except OSError:
        exists = is_dir = False
    if not exists:
        add('state.identity', 'RUN_NOT_FOUND',
            'the requested run was not found')
        return paths, resolved_id, None, issues
    if not is_dir:
        add('state.identity', 'RUN_NOT_DIRECTORY',
            'the requested run is not a directory')
        return paths, resolved_id, None, issues
    return paths, resolved_id, run_dir, issues


def _checks_from_issues(issues):
    counts = {}
    for issue in issues:
        counts[issue.get('check')] = counts.get(issue.get('check'), 0) + 1
    checks = []
    for name in _CHECK_IDS:
        count = counts.get(name, 0)
        checks.append({'id': name, 'ok': count == 0, 'errors': count})
    for name in sorted(set(counts) - set(_CHECK_IDS)):
        checks.append({'id': name, 'ok': False, 'errors': counts[name]})
    return checks


def _localized_dimensions(run_dir, rows):
    """Build localized dimensions with the same bound history as verdicts."""
    import cli_history
    import dimensions as _dimensions
    result = {}
    for row in rows:
        history = ()
        version = row.get('version')
        finding_id = row.get('id')
        if isinstance(finding_id, str) and isinstance(version, str):
            history = cli_history.bound_history_records(
                run_dir, finding_id, version)
        result[finding_id] = _dimensions.build_dimensions(row, history)
    return result


def validate_run(project=None, output=None, run_id=None, *, cwd=None,
                 environ=None):
    """Return a structured, strictly read-only validation report."""
    paths, resolved_id, run_dir, issues = _validation_target(
        project, output, run_id, cwd)

    def add(check, code, message, **fields):
        issues.append(_issue(check, code, message, **fields))

    data = {'run_id': resolved_id, 'valid': False, 'checks': [],
            'errors': issues, 'counts': {}, 'readiness': None,
            'warnings': []}
    if run_dir is None:
        data['checks'] = _checks_from_issues(issues)
        data['counts'] = {'findings': 0, 'archives': 0, 'import': None}
        return data

    run_dir = Path(run_dir)
    try:
        import cli_history
        cli_history.validate_history(run_dir, add)
    except Exception:
        add('history.integrity', 'HISTORY_INDEX_UNSAFE',
            'historical evidence could not be validated')
    state_value, problem = _load_json_file(run_dir / 'state.json')
    state_doc = None
    if problem is not None:
        add('state.schema', 'STATE_' + problem,
            'the run state is missing or invalid', path='state.json')
    elif not isinstance(state_value, Mapping):
        add('state.schema', 'STATE_SCHEMA_INVALID',
            'the run state is not a JSON object', path='state.json')
    elif (type(state_value.get('version')) is not int
          or state_value.get('version') != state.STATE_VERSION):
        add('state.schema', 'STATE_VERSION_UNSUPPORTED',
            'the run state version is unsupported', path='state.json')
    else:
        try:
            state.validate_state(state_value)
        except (ValueError, TypeError, KeyError):
            add('state.schema', 'STATE_SCHEMA_INVALID',
                'the run state does not satisfy the state schema',
                path='state.json')
        else:
            state_doc = state_value
            if state_doc.get('run_id') != resolved_id:
                add('state.identity', 'STATE_RUN_ID_MISMATCH',
                    'the run state identifies another run', path='state.json')

    metadata_value = None
    metadata_ok = False
    metadata_value, problem = _load_json_file(run_dir / 'metadata.json')
    if problem is not None:
        add('metadata.schema', 'METADATA_' + problem,
            'run metadata is missing or invalid', path='metadata.json')
    else:
        try:
            run_store._validate_metadata(metadata_value)
            metadata_ok = True
        except (ValueError, TypeError, KeyError):
            add('metadata.schema', 'METADATA_INVALID',
                'run metadata does not satisfy its schema',
                path='metadata.json')

    manifest_value, problem = _load_json_file(run_dir / 'manifest.json')
    if problem is not None:
        add('metadata.manifest', 'MANIFEST_' + problem,
            'run manifest is missing or invalid', path='manifest.json')
    elif metadata_ok and manifest_value != metadata_value:
        add('metadata.manifest', 'MANIFEST_MISMATCH',
            'run manifest does not match run metadata', path='manifest.json')

    config_problem = None
    try:
        info = os.lstat(run_dir / 'config.yaml')
    except OSError:
        info = None
        config_problem = 'CONFIG_MISSING'
    if info is not None:
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            config_problem = 'CONFIG_UNSAFE'
        else:
            try:
                config_value = policy.load_config(run_dir / 'config.yaml')
            except (ValueError, UnicodeError, OSError):
                config_problem = 'CONFIG_INVALID'
            else:
                if metadata_ok and config_value != metadata_value['config']:
                    config_problem = 'CONFIG_SNAPSHOT_MISMATCH'
    if config_problem is not None:
        add('metadata.config', config_problem,
            'the run config snapshot is missing or does not match metadata',
            path='config.yaml')

    environment_value, problem = _load_json_file(
        run_dir / 'environment.json')
    if problem is not None:
        add('metadata.environment', 'ENVIRONMENT_' + problem,
            'the run environment record is missing or invalid',
            path='environment.json')
    else:
        try:
            run_store._validate_environment(environment_value)
        except (ValueError, TypeError, KeyError):
            add('metadata.environment', 'ENVIRONMENT_INVALID',
                'the run environment record does not satisfy its schema',
                path='environment.json')
        else:
            if metadata_ok:
                if (environment_value.get('rtc')
                        != metadata_value['versions'].get('rtc')):
                    add('metadata.versions', 'ENVIRONMENT_VERSION_MISMATCH',
                        'the environment rtc version does not match metadata',
                        path='environment.json')
                if (environment_value.get('state_version')
                        != metadata_value['versions'].get('state')):
                    add('metadata.versions', 'ENVIRONMENT_VERSION_MISMATCH',
                        'the environment state version does not match metadata',
                        path='environment.json')

    if metadata_ok:
        if metadata_value['run_id'] != resolved_id:
            add('metadata.identity', 'METADATA_IDENTITY_MISMATCH',
                'metadata identifies another run', path='metadata.json')
        if (metadata_value['project']['id'] != paths['project_id']
                or metadata_value['source_root'] != paths['project_root']
                or metadata_value['project']['root'] != paths['project_root']):
            add('metadata.identity', 'METADATA_IDENTITY_MISMATCH',
                'metadata belongs to another project', path='metadata.json')
        if metadata_value['workspace_root'] != paths['workspace_root']:
            add('metadata.identity', 'METADATA_IDENTITY_MISMATCH',
                'metadata belongs to another workspace', path='metadata.json')
        versions = metadata_value['versions']
        expected_versions = {
            'state': state.STATE_VERSION,
            'config': run_store.CONFIG_VERSION,
            'metadata': run_store.METADATA_VERSION,
            'environment': run_store.ENVIRONMENT_VERSION,
        }
        for key, expected in expected_versions.items():
            if versions.get(key) != expected:
                add('metadata.versions', 'METADATA_VERSION_MISMATCH',
                    'a recorded metadata version is not supported',
                    path='metadata.json')

    if state_doc is None:
        data['errors'] = issues
        data['checks'] = _checks_from_issues(issues)
        data['counts'] = {'findings': 0, 'archives': 0, 'import': None}
        return data

    # A bound baseline is a claim about the current source.  Read-only
    # validation re-collects it from the local git checkout and reports a
    # stable stale-baseline error instead of trusting the stored mapping.
    if metadata_ok:
        fp_mode, stored_fp = _fingerprint_state(state_doc)
        if fp_mode == 'bound':
            current_fp = cli_fingerprints.collect({
                'state': state_doc,
                'run_dir': str(run_dir),
                'metadata': metadata_value,
                'source_root': paths['source_root'],
                'workspace_root': paths['workspace_root'],
            })
            if current_fp is not None and current_fp != stored_fp:
                add('state.fingerprint', 'STATE_BASELINE_STALE',
                    'the bound source baseline no longer matches the current '
                    'source', path='state.json')

    import_record = None
    import_value, problem = _load_json_file(run_dir / 'import.json')
    if problem is None:
        try:
            cli_intake._validate_import_record(import_value)
        except CommandError:
            add('import.record', 'IMPORT_RECORD_INVALID',
                'the import record is invalid', path='import.json')
        else:
            import_record = import_value
    elif problem == 'MISSING':
        if state_doc['findings']:
            add('import.record', 'IMPORT_RECORD_MISSING',
                'findings exist without an import record', path='import.json')
    else:
        add('import.record', 'IMPORT_RECORD_' + problem,
            'the import record is missing or invalid', path='import.json')

    if import_record is not None:
        for issue in cli_intake.check_import_artifacts(run_dir, import_record):
            issue_path = issue.get('path')
            match = re.fullmatch(
                r'findings/([^/]+)/finding\.json', issue_path or '')
            add('import.artifacts', issue['code'],
                'an import snapshot, diagnostic or finding digest does not match',
                path=issue_path,
                finding_id=match.group(1) if match else None)
        record_ids = {entry['id'] for entry in import_record['findings']}
        if set(state_doc['findings']) != record_ids:
            add('import.state', 'IMPORT_STATE_MISMATCH',
                'state findings do not match the import record',
                path='import.json')
    elif not state_doc['findings']:
        # A pristine run may have leftover import artifacts only after a crash.
        input_dir = run_dir / 'input'
        findings_dir = run_dir / 'findings'
        leftovers = []
        for directory in (input_dir, findings_dir):
            try:
                with os.scandir(directory) as entries:
                    if next(entries, None) is not None:
                        leftovers.append(directory.name)
            except OSError:
                leftovers.append(directory.name)
        if leftovers:
            add('import.artifacts', 'IMPORT_ARTIFACTS_UNCOMMITTED',
                'import artifacts exist without an import record',
                path=leftovers[0])

    finding_docs = {}
    for finding_id in state_doc['findings']:
        try:
            finding_docs[finding_id] = cli_intake.load_finding(
                run_dir, finding_id)
        except CommandError:
            add('findings.schema', 'FINDING_INVALID',
                'the stored finding is missing or invalid',
                finding_id=finding_id,
                path=f'findings/{finding_id}/finding.json')
    try:
        with os.scandir(run_dir / 'findings') as entries:
            entries = list(entries)
    except OSError:
        entries = []
    for entry in entries:
        if entry.name in state_doc['findings']:
            continue
        add('findings.schema', 'FINDING_UNREFERENCED',
            'a finding directory is not referenced by state',
            finding_id=entry.name,
            path=f'findings/{entry.name}')

    for finding_id, finding in finding_docs.items():
        duplicate_of = finding.get('duplicate_of')
        if duplicate_of is None:
            continue
        target = finding_docs.get(duplicate_of)
        if (not isinstance(duplicate_of, str)
                or duplicate_of == finding_id
                or target is None
                or target.get('duplicate_of') is not None):
            add('findings.duplicates', 'FINDING_DUPLICATE_INVALID',
                'a duplicate reference must name an existing primary',
                finding_id=finding_id)

    try:
        analysis = _analyse(
            state_doc, run_dir, finding_docs=finding_docs,
            metadata=metadata_value if metadata_ok else None)
    except Exception:
        add('state.schema', 'VALIDATION_ANALYSIS_FAILED',
            'the run could not be analysed safely', path='state.json')
        analysis = None
    if analysis is not None:
        issues.extend(analysis['issues'])
        readiness = _readiness_summary(state_doc, analysis)
        readiness['valid'] = not analysis['issues']
        readiness['fingerprint_mode'] = analysis['fingerprint_mode']
        data['readiness'] = readiness
        data['counts'] = {
            'findings': len(state_doc['findings']),
            'archives': len(analysis['archives']),
            'import': ('record' if import_record is not None
                       else ('absent' if not state_doc['findings']
                             else 'invalid')),
        }
    else:
        data['counts'] = {
            'findings': len(state_doc['findings']), 'archives': 0,
            'import': ('record' if import_record is not None else None),
        }
    data['errors'] = issues
    data['checks'] = _checks_from_issues(issues)
    data['valid'] = not issues
    return data


# ---------------------------------------------------------------------------
# Resume / explicit recovery
# ---------------------------------------------------------------------------

def _running_stages(state_doc):
    return [
        (finding_id, stage)
        for finding_id in _ordered_ids(state_doc)
        for stage in state.STAGES
        if state_doc['findings'][finding_id]['stages'][stage]['status']
        == 'RUNNING'
    ]


def _existing_staging(run_dir):
    names = []
    try:
        entries = list(os.scandir(run_dir))
    except OSError:
        return names
    for entry in entries:
        if entry.name.startswith('.evidence-'):
            names.append(entry.name)
        elif entry.name.startswith('.import-'):
            names.append(entry.name)
    return sorted(names)


def _adopt_orphan_judgement(run_dir, state_doc, analysis):
    """Adopt a valid verdict body left by a crash on a pristine judge stage."""
    repairs = []
    fp_mode, fp = _fingerprint_state(state_doc)
    for finding_id in _ordered_ids(state_doc):
        record = state_doc['findings'][finding_id]['stages']['judge']
        if (record.get('status') != 'PENDING'
                or record.get('evidence') is not None
                or record.get('evidence_version') != 0
                or record.get('history')):
            continue
        info = analysis['by_finding'].get(finding_id, {})
        if not (info.get('static', {}).get('resolved')
                and info.get('dynamic', {}).get('resolved')):
            continue
        verdict_ref = cli_review._verdict_ref(finding_id)
        data = _safe_read_regular(run_dir / verdict_ref,
                                  limit=cli_review.MAX_RECORD_BYTES)
        if data is None:
            continue
        try:
            doc = json.loads(data.decode('utf-8'),
                             parse_constant=state._reject_json_constant)
            intake.validate_verdict(doc)
            finding = cli_intake.load_finding(run_dir, finding_id)
        except (ValidationError, ValueError, TypeError, UnicodeError,
                RecursionError, KeyError, CommandError):
            continue
        if doc.get('finding_id') != finding_id or doc.get(
                'version') != finding.get('version'):
            continue
        extensions = doc.get('extensions')
        if not isinstance(extensions, Mapping):
            continue
        evidence_ids = extensions.get('evidence_record_ids')
        review_ids = extensions.get('review_record_ids')
        expected_ids = {
            'static': info['static'].get('record_id'),
            'dynamic': info['dynamic'].get('record_id'),
        }
        if evidence_ids != expected_ids:
            continue
        if not isinstance(review_ids, list):
            continue
        valid_reviews = True
        for review_id in review_ids:
            archive = analysis['archives'].get(review_id)
            if (archive is None or not archive.get('valid')
                    or archive.get('kind') != 'independent_review'
                    or archive['record'].get('finding_id') != finding_id
                    or archive['record'].get('version')
                    != finding.get('version')):
                valid_reviews = False
                break
        if not valid_reviews or extensions.get('reviews') != len(review_ids):
            continue
        try:
            expected = _recompute_final(
                run_dir, state_doc, finding, finding_id,
                preserve_missing_history_binding=(
                    'history_binding' not in extensions))
        except Exception:
            expected = None
        if expected != doc:
            continue
        sha = _sha256_hex(data)
        state_record_ids = copy.deepcopy(expected_ids)
        state_record_ids['reviews'] = list(review_ids)
        evidence = {
            'refs': [verdict_ref],
            'verdict_ref': verdict_ref,
            'verdict_sha256': sha,
            'evidence_record_ids': state_record_ids,
            'review_record_ids': list(review_ids),
        }
        if fp_mode == 'unbound':
            evidence['fingerprint'] = cli_review._unbound_judge_fingerprint(
                finding_id, sha)
        try:
            state.checkpoint(
                state_doc, finding_id, 'judge', 'COMPLETED',
                evidence=evidence, allow_unbound_fingerprint=True)
            state.validate_state(state_doc)
        except (ValueError, TypeError, KeyError):
            continue
        repairs.append({
            'kind': 'judge_adopt', 'finding_id': finding_id,
            'stage': 'judge', 'verdict_sha256': sha,
        })
    return repairs


def _recover_lost_branch_archives(run_dir, state_doc, undos):
    """Reset a terminal branch only when its pinned archive directory is gone.

    The unaffected branch is preserved.  ``state.rerun`` archives the lost
    stage evidence in history and resets judge/report downstream.  An explicit
    ``lost_evidence`` tombstone records the superseded pin (record id and both
    pinned digests) so validation accepts exactly that historical loss until a
    new record id re-evidences the branch.  Returns repair entries.
    """
    repairs = []
    run_dir = Path(run_dir)
    for finding_id in _ordered_ids(state_doc):
        stages = state_doc['findings'][finding_id]['stages']
        for stage in ('static', 'dynamic'):
            record = stages[stage]
            if record.get('status') not in (
                    ('COMPLETED',) + tuple(state.LIMITATION_STATUSES)):
                continue
            evidence = record.get('evidence')
            if not isinstance(evidence, Mapping):
                continue
            record_id = evidence.get('record_id')
            record_sha = evidence.get('record_sha256')
            manifest_sha = evidence.get('manifest_sha256')
            if (not isinstance(record_id, str)
                    or cli_review.RECORD_ID_RE.fullmatch(record_id) is None
                    or not isinstance(record_sha, str)
                    or not isinstance(manifest_sha, str)):
                continue
            archive_dir = (run_dir / cli_review.EVIDENCE_DIRNAME / record_id)
            if os.path.lexists(archive_dir):
                # Present archives are validated (or flagged) normally; this
                # recovery is only for a fully lost archive directory.
                continue
            state.rerun(state_doc, finding_id, stage)
            tombstone = {
                'finding_id': finding_id,
                'stage': stage,
                'record_id': record_id,
                'record_sha256': record_sha,
                'manifest_sha256': manifest_sha,
                'reason': 'archive_missing',
            }
            entries = state_doc.get('lost_evidence')
            if not isinstance(entries, list):
                entries = []
                state_doc['lost_evidence'] = entries
            if tombstone not in entries:
                entries.append(tombstone)
            undo = cli_review._retract_verdict(
                run_dir, finding_id, state_doc=state_doc, force=True)
            if undo is not None:
                undos.append(undo)
            repairs.append({
                'kind': 'evidence_lost',
                'finding_id': finding_id,
                'stage': stage,
                'record_id': record_id,
            })
    return repairs


def resume_run(project=None, output=None, run_id=None, *, cwd=None,
               environ=None):
    """Explicit, idempotent recovery under the workspace lock."""
    context = run_store.locate_run(
        project=project, output=output, run_id=run_id, cwd=cwd, environ=environ)
    workspace = Path(context['workspace_root'])
    repairs = []
    recovered = []
    changed = False
    with run_store.workspace_lock(workspace):
        context = run_store.locate_run(
            project=project, output=output, run_id=run_id, cwd=cwd,
            environ=environ)
        state_doc = context['state']
        state_path = Path(context['state_path'])
        run_dir = Path(context['run_dir'])
        old_state_bytes = state_path.read_bytes()
        old_state = copy.deepcopy(state_doc)
        verdict_undos = []
        import_marker = cli_intake._transaction_path(run_dir)
        import_marker_before = None
        if os.path.lexists(import_marker):
            try:
                import_marker_before = import_marker.read_bytes()
            except OSError:
                import_marker_before = None
        try:
            staging = _existing_staging(run_dir)
            if staging:
                removed_import = cli_intake.cleanup_import_staging(run_dir)
                if removed_import:
                    repairs.append({
                        'kind': 'import_staging_cleanup',
                        'directories': removed_import,
                    })
                before_evidence = set(_existing_staging(run_dir))
                cli_review._cleanup_stale_staging(run_dir)
                after_evidence = set(_existing_staging(run_dir))
                removed_evidence = sorted(
                    name for name in before_evidence - after_evidence
                    if name.startswith('.evidence-'))
                if removed_evidence:
                    repairs.append({
                        'kind': 'evidence_staging_cleanup',
                        'directories': removed_evidence,
                    })
            # Import journal: rollback a partial install or adopt a complete
            # record whose state save never happened.
            import_recovery = cli_intake.recover_import_transaction(
                run_dir, state_doc)
            if import_recovery['status'] != 'none':
                entry = {'kind': 'import_' + import_recovery['status']}
                if import_recovery.get('removed'):
                    entry['removed'] = list(import_recovery['removed'])
                if import_recovery.get('adopted'):
                    entry['adopted'] = list(import_recovery['adopted'])
                repairs.append(entry)
                if import_recovery.get('changed'):
                    changed = True
            # RUNNING -> INTERRUPTED (idempotent; only a genuine interruption
            # changes state here).
            running = _running_stages(state_doc)
            if running:
                state.recover(state_doc)
                for finding_id, stage in running:
                    recovered.append({
                        'finding_id': finding_id, 'stage': stage,
                        'from': 'RUNNING', 'to': 'INTERRUPTED',
                    })
                changed = True
            # A deleted current branch archive cannot be validated or reused.
            # Reset exactly that branch (+ judge/report) and tombstone the
            # superseded pin; the other branch stays intact.
            lost = _recover_lost_branch_archives(
                run_dir, state_doc, verdict_undos)
            if lost:
                repairs.extend(lost)
                changed = True
            # Refresh a stale bound baseline under this same workspace lock,
            # before adopting orphan artifacts.  Old-baseline artifacts must
            # never be re-stamped with the new baseline by adoption.
            fp_mode, fp = _fingerprint_state(state_doc)
            if fp_mode == 'bound':
                refresh_result, refresh_undos = (
                    cli_fingerprints.refresh_in_place(
                        {**context, 'state': state_doc}, state_doc))
                verdict_undos.extend(refresh_undos)
                if refresh_result['changed']:
                    changed = True
                    repairs.append({
                        'kind': 'baseline_refresh',
                        'previous': refresh_result['previous'],
                        'fingerprint': refresh_result['fingerprint'],
                    })
            # Adopt validated orphan evidence archives only on pristine stages.
            adopted = cli_review.adopt_orphan_archives(run_dir, state_doc)
            if adopted:
                repairs.extend(adopted)
                changed = True
            if changed:
                state.validate_state(state_doc)

            analysis = _analyse(
                state_doc, run_dir,
                metadata=context.get('metadata'))
            judge_adopted = _adopt_orphan_judgement(
                run_dir, state_doc, analysis)
            if judge_adopted:
                repairs.extend(judge_adopted)
                changed = True
                analysis = _analyse(
                    state_doc, run_dir, metadata=context.get('metadata'))

            if changed:
                state.validate_state(state_doc)
                state.save(state_path, state_doc)
        except BaseException:
            for undo in reversed(verdict_undos):
                cli_review._undo_retraction(undo)
            state_doc.clear()
            state_doc.update(old_state)
            try:
                if state_path.read_bytes() != old_state_bytes:
                    _write_regular(state_path, old_state_bytes)
            except OSError:
                pass
            if import_marker_before is not None and not os.path.lexists(
                    import_marker):
                try:
                    import_marker.write_bytes(import_marker_before)
                except OSError:
                    pass
            raise
        # The adopted state is durable now.  Only at this point may an
        # import journal that recovery left in place be finalized/removed.
        if os.path.lexists(import_marker):
            cli_intake.finalize_import_transaction(run_dir, state_doc)

    validation = validate_run(
        project=context['project_root'], output=context['workspace_root'],
        run_id=context['run_id'], cwd=cwd, environ=environ)
    report_only = [issue for issue in validation['errors']
                   if str(issue.get('check', '')).startswith('report.')]
    critical = [issue for issue in validation['errors']
                if not str(issue.get('check', '')).startswith('report.')]
    readiness = validation.get('readiness') or {
        'pending': [], 'ready': [], 'findings': {}}
    result = {
        'run_id': context['run_id'],
        'status': run_store._overall_status(
            state.load_state(context['state_path'])),
        'recovered': recovered,
        'repairs': repairs,
        'pending': readiness.get('pending', []),
        'ready': readiness.get('ready', []),
        'changed': changed,
        'valid': not critical,
        'errors': critical,
        'warnings': report_only,
        'readiness': readiness,
        'validation': {
            'valid': validation['valid'],
            'counts': validation['counts'],
        },
    }
    try:
        import execution_journal
        recovery = execution_journal.reconcile_after_restart(context['run_dir'])
        if (recovery.get('pending') or recovery.get('errors')
                or recovery.get('valid') is False):
            result['execution_recovery'] = recovery
            warnings = list(report_only)
            if recovery.get('pending'):
                warnings.append({
                    'code': 'EXECUTION_RECOVERY_REQUIRED',
                    'message': 'an interrupted engineering job requires explicit reconciliation; it was not re-run'})
            if recovery.get('errors') or recovery.get('valid') is False:
                errors = recovery.get('errors') or [{
                    'code': 'RECOVERY_JOURNAL_INVALID'}]
                for issue in errors:
                    if not isinstance(issue, Mapping):
                        issue = {'code': 'RECOVERY_JOURNAL_INVALID'}
                    code = issue.get('code')
                    if (not isinstance(code, str)
                            or re.fullmatch(r'[A-Z][A-Z0-9_]*', code) is None):
                        code = 'RECOVERY_JOURNAL_INVALID'
                    item = {
                        'check': 'execution.recovery',
                        'code': code,
                        'message': 'execution recovery journal requires explicit inspection',
                    }
                    if isinstance(issue.get('job_id'), str):
                        item['job_id'] = issue['job_id']
                    result['errors'].append(item)
                result['valid'] = False
                warnings.append({
                    'code': 'EXECUTION_RECOVERY_INVALID',
                    'message': 'an execution recovery journal is invalid or unsafe and was not trusted'})
            result['warnings'] = warnings
    except Exception as exc:
        # A missing execution journal is legacy/offline compatible; a present
        # journal that cannot be inspected is an explicit recovery error.
        code = getattr(exc, 'code', 'RECOVERY_JOURNAL_INVALID')
        if (not isinstance(code, str)
                or re.fullmatch(r'[A-Z][A-Z0-9_]*', code) is None):
            code = 'RECOVERY_JOURNAL_INVALID'
        result['execution_recovery'] = {
            'valid': False, 'pending': [], 'recovered': [],
            'errors': [{'code': code}],
        }
        result['valid'] = False
        result['errors'].append({
            'check': 'execution.recovery', 'code': code,
            'message': 'execution recovery journal requires explicit inspection',
        })
        result['warnings'] = list(report_only) + [{
            'code': 'EXECUTION_RECOVERY_INVALID',
            'message': 'an execution recovery journal is invalid or unsafe and was not trusted'}]
    return result

# ---------------------------------------------------------------------------
# Report export
# ---------------------------------------------------------------------------

def _report_evidence(manifest, manifest_sha256, fp_mode, fp):
    evidence = {
        'refs': list(REPORT_EVIDENCE_REFS),
        'report_manifest_ref': REPORT_MANIFEST_REF,
        'report_manifest_sha256': manifest_sha256,
        'report_version': REPORT_VERSION,
        'artifacts': copy.deepcopy(manifest['artifacts']),
        'rows_sha256': manifest['rows_sha256'],
        'judge_verdict_sha256': copy.deepcopy(manifest['judge_verdict_sha256']),
        'complete': manifest['complete'],
        'incomplete': manifest['incomplete'],
    }
    if fp_mode == 'unbound':
        evidence['fingerprint'] = _unbound_report_fingerprint(manifest_sha256)
    return evidence


def _report_evidence_matches(record, evidence):
    if record.get('status') != 'COMPLETED':
        return False
    current = record.get('evidence')
    if not isinstance(current, Mapping):
        return False
    for key, value in evidence.items():
        if current.get(key) != value:
            return False
    return True


def _report_target(run_dir, ref):
    """Resolve one report target, refusing any symlink component."""
    run_root = Path(run_dir).resolve(strict=True)
    try:
        target = state.workspace_path(run_root, ref)
    except (ValueError, OSError):
        raise CommandError('STATE_CONFLICT', 'a report path is unsafe') from None
    parts = state.relative_parts(ref)
    current = run_root
    for index, part in enumerate(parts):
        current = current / part
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            break
        except OSError:
            raise CommandError(
                'STATE_CONFLICT', 'a report path is unsafe') from None
        if stat.S_ISLNK(info.st_mode):
            raise CommandError('STATE_CONFLICT', 'a report path is unsafe')
        if index < len(parts) - 1:
            if not stat.S_ISDIR(info.st_mode):
                raise CommandError(
                    'STATE_CONFLICT', 'a report path is unsafe')
        elif not stat.S_ISREG(info.st_mode):
            raise CommandError('STATE_CONFLICT', 'a report path is unsafe')
    try:
        if not target.resolve(strict=False).is_relative_to(run_root):
            raise CommandError('STATE_CONFLICT', 'a report path is unsafe')
    except (OSError, RuntimeError):
        raise CommandError('STATE_CONFLICT', 'a report path is unsafe') from None
    return target


def _managed_localized_refs(manifest):
    """Return valid localized page refs confirmed by a validated manifest."""
    if not isinstance(manifest, Mapping):
        return set()
    localized = manifest.get('localized_artifacts')
    if not isinstance(localized, Mapping):
        return set()
    result = set()
    for ref, entry in localized.items():
        if not isinstance(ref, str) or not isinstance(entry, Mapping):
            continue
        if ref != 'reports/summary.zh-CN.html' and re.fullmatch(
                r'reports/findings/[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.html',
                ref) is None:
            continue
        if (set(entry) != {'sha256', 'size'}
                or not isinstance(entry.get('sha256'), str)
                or _SHA256_RE.fullmatch(entry['sha256']) is None
                or type(entry.get('size')) is not int or entry['size'] < 0):
            continue
        result.add(ref)
    return result


def _write_regular(path, data):
    """Atomically replace one regular file in its own directory."""
    path = Path(path)
    parent = path.parent
    if parent.exists() and not parent.is_dir():
        raise ValueError('report path parent is not a directory')
    parent.mkdir(parents=True, exist_ok=True)
    descriptor, temp_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=str(parent))
    temp_path = Path(temp_name)
    try:
        with os.fdopen(descriptor, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), 0o600)
        os.replace(temp_path, path)
    except BaseException:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _report_artifacts(rendered):
    mapping = {
        REPORT_JSON_REF: rendered['json'].encode('utf-8'),
        REPORT_MD_REF: rendered['md'].encode('utf-8'),
        REPORT_HTML_REF: rendered['html'].encode('utf-8'),
    }
    entries = []
    for ref in REPORT_ARTIFACT_REFS:
        data = mapping[ref]
        entries.append({'ref': ref, 'sha256': _sha256_hex(data),
                        'size': len(data)})
    return mapping, entries


def report_run(project=None, output=None, run_id=None, *, cwd=None,
               environ=None, include_description=False, locale='en'):
    """Regenerate the three offline report views from trusted validated state."""
    context = run_store.locate_run(
        project=project, output=output, run_id=run_id, cwd=cwd, environ=environ)
    workspace = Path(context['workspace_root'])
    with run_store.workspace_lock(workspace):
        context = run_store.locate_run(
            project=project, output=output, run_id=run_id, cwd=cwd,
            environ=environ)
        run_dir = Path(context['run_dir'])
        state_doc = context['state']
        state_path = Path(context['state_path'])
        validation = validate_run(
            project=context['project_root'],
            output=context['workspace_root'], run_id=context['run_id'],
            cwd=cwd, environ=environ)
        critical = [issue for issue in validation['errors']
                    if not str(issue.get('check', '')).startswith('report.')]
        if critical:
            raise CommandError('STATE_CONFLICT',
                               'the run is not valid for report export')
        metadata = context['metadata']
        analysis = _analyse(
            state_doc, run_dir, metadata=metadata,
            include_description=include_description,
            use_manifest_projection=False)
        rows = analysis['rows']
        if rows is None:
            raise CommandError('STATE_CONFLICT',
                               'the run findings cannot be projected safely')
        trusted = analysis['trusted_verdicts']
        report_metadata = _report_metadata(state_doc, metadata)
        rendered = report_module.render(rows, metadata=report_metadata)
        try:
            summary = json.loads(rendered['json'])['summary']
            files, artifact_entries = _report_artifacts(rendered)
        except (ValueError, TypeError, KeyError):
            raise CommandError('STATE_CONFLICT',
                               'the report could not be rendered') from None
        verdict_sha_map = analysis['verdict_sha256']
        manifest = {
            'version': REPORT_MANIFEST_VERSION,
            'report_version': REPORT_VERSION,
            'run_id': context['run_id'],
            'complete': summary['incomplete'] == 0,
            'incomplete': summary['incomplete'],
            'row_count': len(rows),
            'row_ids': [row['id'] for row in rows],
            'rows_sha256': _rows_sha256(rows),
            'judge_verdict_sha256': dict(verdict_sha_map),
            'artifacts': artifact_entries,
            'include_description': bool(include_description),
        }
        extras = {}
        if locale == 'zh-CN':
            import report_zh as _report_zh
            dimension_map = _localized_dimensions(run_dir, rows)
            zh_summary = _report_zh.render_summary(rows, summary, metadata=report_metadata,
                                                    dimensions=dimension_map)
            files['reports/summary.zh-CN.html'] = zh_summary.encode('utf-8')
            extras['reports/summary.zh-CN.html'] = {'sha256': _sha256_hex(zh_summary.encode('utf-8')),
                                                     'size': len(zh_summary.encode('utf-8'))}
            for row in rows:
                detail = _report_zh.render_finding(row, dimension_map[row['id']])
                ref = 'reports/findings/' + row['id'] + '.html'
                files[ref] = detail.encode('utf-8')
                extras[ref] = {'sha256': _sha256_hex(detail.encode('utf-8')), 'size': len(detail.encode('utf-8'))}
            manifest['locale'] = locale
            manifest['template_version'] = 2
            manifest['localized_artifacts'] = extras
        manifest_bytes = state._serialize(manifest)
        manifest_sha = _sha256_hex(manifest_bytes)
        files[REPORT_MANIFEST_REF] = manifest_bytes
        fp_mode, fp = _fingerprint_state(state_doc)
        evidence = _report_evidence(manifest, manifest_sha, fp_mode, fp)

        # Snapshot every file this transaction may touch: base report files,
        # newly generated localized pages, and pages previously declared by a
        # valid localized manifest (even when switching back to English).
        old_managed_refs = set()
        try:
            old_manifest_target = _report_target(run_dir, REPORT_MANIFEST_REF)
            old_manifest_bytes = old_manifest_target.read_bytes()
        except FileNotFoundError:
            old_manifest_bytes = None
        except OSError:
            raise CommandError(
                'STATE_CONFLICT', 'a report artifact is unavailable') from None
        old_manifest = None
        if old_manifest_bytes is not None:
            try:
                old_manifest = json.loads(
                    old_manifest_bytes.decode('utf-8'),
                    parse_constant=state._reject_json_constant)
            except (ValueError, TypeError, UnicodeError, RecursionError):
                old_manifest = None
        report_errors = [
            issue for issue in validation['errors']
            if str(issue.get('check', '')).startswith('report.')]
        if not report_errors and _manifest_shape_ok(old_manifest, context['run_id']):
            old_managed_refs = _managed_localized_refs(old_manifest)
        delete_refs = old_managed_refs - set(extras)
        snapshot_refs = list(REPORT_EVIDENCE_REFS)
        for ref in extras:
            if ref not in snapshot_refs:
                snapshot_refs.append(ref)
        for ref in sorted(delete_refs):
            if ref not in snapshot_refs:
                snapshot_refs.append(ref)
        old_files = {}
        targets = {}
        preexisting_dirs = set()
        snapshot_root = Path(run_dir).resolve(strict=True)
        for ref in snapshot_refs:
            current = (snapshot_root / ref).parent
            while (current != snapshot_root
                   and current.is_relative_to(snapshot_root)):
                if current.is_dir():
                    preexisting_dirs.add(current)
                current = current.parent
        for ref in snapshot_refs:
            target = _report_target(run_dir, ref)
            targets[ref] = target
            try:
                old_files[ref] = target.read_bytes()
            except FileNotFoundError:
                old_files[ref] = None
            except OSError:
                raise CommandError(
                    'STATE_CONFLICT', 'a report artifact is unavailable') \
                    from None
        old_state_bytes = state_path.read_bytes()
        old_state = copy.deepcopy(state_doc)
        changed = False
        stage_updates = []
        try:
            files_changed = False
            for ref in REPORT_ARTIFACT_REFS:
                if old_files.get(ref) != files[ref]:
                    files_changed = True
                _write_regular(targets[ref], files[ref])
            for ref in extras:
                if old_files.get(ref) != files[ref]:
                    files_changed = True
                _write_regular(targets[ref], files[ref])
            for ref in sorted(delete_refs):
                if old_files.get(ref) is not None:
                    files_changed = True
                try:
                    targets[ref].unlink()
                except FileNotFoundError:
                    pass
            if old_files.get(REPORT_MANIFEST_REF) != files[REPORT_MANIFEST_REF]:
                files_changed = True
            # The manifest is committed last among artifacts so it never
            # describes a half-written report.
            _write_regular(targets[REPORT_MANIFEST_REF],
                           files[REPORT_MANIFEST_REF])
            for finding_id in _ordered_ids(state_doc):
                record = state_doc['findings'][finding_id]['stages']['report']
                if finding_id in trusted:
                    if _report_evidence_matches(record, evidence):
                        continue
                    state.checkpoint(
                        state_doc, finding_id, 'report', 'COMPLETED',
                        evidence=copy.deepcopy(evidence),
                        allow_unbound_fingerprint=True)
                    changed = True
                    stage_updates.append({
                        'finding_id': finding_id, 'stage': 'report',
                        'action': 'completed'})
                else:
                    if (record.get('status') == 'COMPLETED'
                            or record.get('evidence') is not None):
                        state.rerun(state_doc, finding_id, 'report')
                        changed = True
                        stage_updates.append({
                            'finding_id': finding_id, 'stage': 'report',
                            'action': 'reset_incomplete'})
            if changed:
                state.validate_state(state_doc)
                state.save(state_path, state_doc)
        except BaseException:
            state_doc.clear()
            state_doc.update(old_state)
            try:
                if state_path.read_bytes() != old_state_bytes:
                    _write_regular(state_path, old_state_bytes)
            except (OSError, ValueError):
                pass
            for ref in snapshot_refs:
                try:
                    old = old_files.get(ref)
                    if old is None:
                        targets[ref].unlink(missing_ok=True)
                    else:
                        _write_regular(targets[ref], old)
                except OSError:
                    pass
            for target in sorted(targets.values(),
                                 key=lambda item: len(item.parts), reverse=True):
                current = target.parent
                while (current != snapshot_root
                       and current.is_relative_to(snapshot_root)
                       and current not in preexisting_dirs):
                    try:
                        current.rmdir()
                    except OSError:
                        break
                    current = current.parent
            raise
        try:
            after_analysis = _analyse(
                state_doc, run_dir, metadata=metadata,
                include_description=include_description,
                use_manifest_projection=False)
            after_readiness = _readiness_summary(state_doc, after_analysis)
        except Exception:
            after_readiness = {
                'pending': (validation.get('readiness') or {}).get(
                    'pending', []),
                'ready': (validation.get('readiness') or {}).get(
                    'ready', []),
            }
        result = {
            'run_id': context['run_id'],
            'report_version': REPORT_VERSION,
            'complete': manifest['complete'],
            'incomplete': manifest['incomplete'],
            'row_count': len(rows),
            'row_ids': manifest['row_ids'],
            'summary': summary,
            'verdict_distribution': summary['verdict_distribution'],
            'confirmation_types': summary['confirmation_types'],
            'rows_sha256': manifest['rows_sha256'],
            'judge_verdict_sha256': manifest['judge_verdict_sha256'],
            'artifacts': manifest['artifacts'],
            'manifest_ref': REPORT_MANIFEST_REF,
            'manifest_sha256': manifest_sha,
            'changed': bool(changed or files_changed),
            'state_changed': changed,
            'stage_updates': stage_updates,
            'pending': after_readiness['pending'],
            'ready': after_readiness['ready'],
            'locale': locale,
            'report_locale': locale,
            'localized_artifacts': list(extras),
        }
        return result


__all__ = [
    'REPORT_VERSION',
    'PUBLIC_ROW_FIELDS',
    'cli_readiness',
    'validate_run',
    'resume_run',
    'report_run',
]

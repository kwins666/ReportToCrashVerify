"""Task 4 of the v0.2 CLI: archive reviewed evidence and resolve verdicts.

This module only validates and archives caller-supplied engineering records.
It never executes a build, target or test and never turns a citation into a
claim of execution.  Reports, source text, logs and evidence prose are data,
not instructions or authorization.

Public API for Tasks 5 and 7
----------------------------
``archive_evidence(finding_id, *, file_path, base_dir=None, project=None,
output=None, run_id=None, cwd=None, environ=None) -> dict``
    Validate one JSON evidence/review record and its artifact files, then
    archive it below ``run/evidence/<record-id>/`` and checkpoint state last.
    An identical resubmission is a byte-for-byte no-op.  The same record id
    with different canonical content or different artifact bytes raises
    ``STATE_CONFLICT``.  Only one valid persisted independent review record
    per finding+version is accepted.  A retry after process death between
    the archive rename and state.save adopts the already-valid archive when
    state is still the untouched PENDING/evidence_version 0 shape (see
    "Crash recovery and verdict history").  The returned public data includes
    record/manifest paths and SHA-256 digests and never includes raw record
    or log text.
``resolve_verdict(finding_id, *, project=None, output=None, run_id=None,
cwd=None, environ=None) -> dict``
    Read the archived branch records and independent reviews, call
    :func:`scheduler.final_decision`, and write a schema-valid
    ``findings/<id>/verdict.json`` only for a final decision.  A normal
    pending decision is a successful (exit 0) business result with
    ``status`` equal to ``PENDING`` (a branch has no record yet) or
    ``REVIEW_REQUIRED`` (one independent review is needed).  Pending results
    never persist REVIEW as a final verdict.  If an old final verdict body
    survives a version change or invalidation, pending resolution resets the
    stale judge/report stages and moves that body to verdict history; a
    matching current verdict is left untouched by an idempotent rerun.
``load_archived_record(run_dir, record_id) -> dict``
    Fully re-validate one archive (record canonical bytes, manifest, every
    referenced blob digest) and return copies of its record and manifest.
    Any missing, malformed, non-regular, escaping or tampered component
    raises ``ValueError``.
``list_archived_records(run_dir, finding_id=None) -> list[dict]``
    Return the fully validated archives in record-id order, optionally
    filtered to one finding.  This is the low-level read API Task 5 validation
    and Task 7 reporting should use rather than guessing at archive layout.

Record contract
---------------
Every input is one UTF-8 JSON object conforming to
``schemas/evidence.schema.json`` (the schema was extended with the explicit
``kind``, ``independent_review`` and ``limitation`` variants).  Common
required fields are ``id``, ``finding_id``, ``version``, ``provenance`` and
``refs``.  ``version`` must equal the finding's source version string and
``finding_id`` must equal the FIND-ID argument.  Record ids use
``[A-Za-z0-9][A-Za-z0-9._-]{0,127}`` so they are one safe archive directory
component.  The record file is at most 1 MiB.

``kind`` may be omitted for the two ordinary evidence variants, in which
case the single present branch selects it.  Otherwise it must agree with the
single present variant:

``static``
    ``static`` is the exact static-review shape in the evidence schema:
    verdict, confidence, reason, supporting/counter/unknown entries and
    their citations.  ``static.verdict`` is one of the five final categories.
``dynamic``
    ``dynamic`` contains the output fields of
    ``observations.record_observation`` (collection_status,
    process_exit_code, target_status, covered, related, dynamic_verdict and
    evidence_conflict), plus mandatory nonempty ``log_refs`` and optional
    ``coverage``, duration, configuration, observations and limitations.
    ``log_refs`` must name actual non-empty log artifacts that are copied
    into the archive.  ``coverage`` is an object ``{level, refs}`` whose
    nonempty ``refs`` name actual coverage artifacts; it is required whenever
    ``covered`` is a boolean (a reliable coverage or non-coverage claim) and
    may be omitted only when ``covered`` is ``null`` (unknown coverage).  If
    a coverage level is present, ``observations.coverage_flag(level)`` must
    equal ``covered``.  The CLI recomputes ``record_observation`` from the
    five input fields and rejects any mismatch of dynamic_verdict or
    evidence_conflict.  Every nested observation is checked the same way;
    nested coverage claims also need a coverage object with nonempty refs.
``independent_review``
    Requires ``kind == "independent_review"`` and an ``independent_review``
    object with ``role == "INDEPENDENT_REVIEWER"``, nonempty ``identity``,
    ``reason``, a unique-string ``gaps`` list and
    ``"context_isolation": "HOST_CONFIRMED"``.  That last value is an
    explicit declaration by the invoking host; the CLI cannot verify the
    host's context boundary and records the declaration rather than
    pretending to test it.  Only a persisted, schema-valid record matching
    the finding's version with intact refs counts as the one permitted
    independent review.  The review lock is scoped to finding+version, so a
    bumped v2 finding may archive one new review after a v1 review while a
    second valid v2 review is still a conflict.  Damaged/partial review
    archives are not counted and do not hold the lock; the returned
    ``review_count`` is the actual version-valid count (0 or 1).  A report's
    prose or a CLI claim is never counted.
``limitation``
    Requires ``kind == "limitation"`` and a ``limitation`` object with
    ``branch`` (static/dynamic), ``status`` (FAILED/SKIPPED/BLOCKED), a
    nonempty ``reason`` and a unique-string ``gaps`` list.  It marks that
    branch unavailable and never supplies an invented branch verdict.  The
    checkpoint records the limitation ``reason`` in the stage's ``error``
    field so ``state.branch_resolved`` recognises a terminal limitation when
    a real baseline fingerprint is bound.  In the unbound CLI run the stage
    content fingerprint is recorded, but ``state.stage_is_current`` and
    ``state.stage_is_reusable`` remain false (Task 5 handles unbound
    readiness with CLI-specific checks).

Record boundary: one record per branch
--------------------------------------
The Draft 2020-12 evidence schema remains backward compatible and can
validate a legacy *combined* record that holds both ``static`` and
``dynamic`` variants.  The CLI deliberately accepts exactly one kind or
variant per record and rejects such a combined document as
``BAD_ARGUMENTS`` with the stable short message that records must use
exactly one kind or variant (one record per branch).  Submit separate static
and dynamic records; a record's ``kind`` must agree with its single variant.

All ``refs`` are actual artifact files, not free prose citations.  Every
top-level ref, static-entry ref, dynamic log/coverage ref and nested
observation coverage ref is resolved beneath the record's own directory or
an explicit ``--base-dir``.  References must be nonempty relative paths;
absolute, URL/scheme, backslash, separator-lookalike, percent-encoded
traversal, ``..`` traversal, symlinked and non-regular paths are rejected.
Zero-byte artifacts are rejected: every declared ref, including every
``dynamic.log_refs`` and coverage ref, must resolve to a nonempty regular
file.  Each artifact is at most 1 MiB, at most 128 unique refs are accepted
and the total is at most 8 MiB.  Only files named by the record are read:
there is no directory-wide scanning of the input tree.  Artifacts are copied
into content-addressed ``blobs/<sha256>`` files and recorded with their
original ref, size and digest in the manifest.  Archive re-validation rejects
any manifest entry or blob whose size is zero, including manifests written by
older versions that admitted empty artifacts.

``--base-dir`` is a directory path resolved relative to the CLI invocation
directory (an absolute path is used as given).  Without it, refs resolve
relative to the directory containing ``--file``.  No source-root or current
directory fallback is silently attempted.

Optional ``extensions.review_reasons`` on a static or dynamic evidence record
is an explicit list of distinct ``verdict.REVIEW_REASONS`` codes already
found by the host (for example ``MISSING_COUNTER_EVIDENCE_REVIEW``).  The CLI
also detects evidence conflict, version mismatch and invalid archive
references itself.  It does not infer a missing counter-evidence review from
empty prose or from an empty counter list.

Archive layout and fingerprints
-------------------------------
::

    run/evidence/<record-id>/record.json
    run/evidence/<record-id>/manifest.json
    run/evidence/<record-id>/blobs/<sha256-hex>
    run/findings/<finding-id>/verdict.json              # current final only
    run/findings/<finding-id>/history/verdict-<sha256>.json  # retracted

``record.json`` and ``manifest.json`` are canonical deterministic UTF-8 JSON
bytes (``state._serialize``).  Manifest version 1 is::

    {"version": 1, "record_id": "...", "finding_id": "FIND-001",
     "kind": "static|dynamic|independent_review|limitation",
     "record_version": "<source version>",
     "record_ref": "evidence/<id>/record.json",
     "record_sha256": "<hex>", "record_size": <int>,
     "refs": [{"ref": "relative/input/path", "sha256": "<hex>",
               "size": <int>,
               "blob_ref": "evidence/<id>/blobs/<hex>"}, ...],
     "fingerprint_mode": "bound|unbound|invalid",
     "fingerprint": <complete baseline mapping or null>}

The manifest refs are sorted by the original ref.  State evidence for a
completed static/dynamic branch lists both ``record.json`` and
``manifest.json`` in ``refs`` and stores ``record_id``, ``record_kind``,
``record_version``, ``record_sha256`` and ``manifest_sha256`` as extra
versioned metadata.  A limitation record stores the same metadata on its
unavailable branch, sets that branch's status to the limitation status and
puts the limitation reason in the stage ``error``.

``fingerprint_mode``/``fingerprint`` persist the baseline the archive was
created under (``unbound`` with null, or ``bound`` with the complete validated
state fingerprint).  Orphan adoption requires exact equality with the current
state baseline: unbound null matches only unbound null, and a bound baseline
must equal the archive's recorded mapping.  A mismatch refuses adoption
without deleting or rewriting the archive; archive a new record id under the
current baseline.  Final verdict documents carry the same baseline pair under
``extensions`` so an orphan judge verdict is only adopted at the baseline it
was computed under.  Legacy archives without the baseline fields still
validate structurally but are never adopted.

Trust binding
-------------
Verdict collection trusts state, not the archive directory listing.  For
each static/dynamic branch it compares the archive's ``record_sha256`` and
``manifest_sha256`` with the digests in the state stage's ``evidence``
mapping, and requires state ``record_kind``/``record_version`` to agree with
the archive kind/record version and the record's ``finding_id`` to equal the
finding being resolved.  A self-consistent rewrite of ``record.json`` plus
``manifest.json`` (with recomputed record size/digest and unchanged blobs)
therefore no longer matches state and is routed as invalid evidence with
``INVALID_EVIDENCE_REFERENCE``: the unpinned record is not used for either
branch field, no final confirmation can result, and the reason is preserved
in pending results (including after a review archive is added).  Archiving a
new record id for the branch recovers the finding.

Review binding order and trust limit
------------------------------------
Verdict collection resolves each branch from its state ``record_id`` first,
then validates the state pin before any branch field or explicit review
reason is read.  Independent reviews are not a state branch field: they are
bound by scanning archives in record-id order for ``independent_review``
records whose ``finding_id`` and ``version`` equal the current finding and
whose full archive validation passed.  A wrong-version review adds
``VERSION_MISMATCH`` and is not counted; a damaged review adds
``INVALID_EVIDENCE_REFERENCE`` and is not counted; the accepted review is at
most one per finding+version.  Archiving a new review performs the same
valid, version-scoped lock check before staging anything, so a locked second
review is a ``STATE_CONFLICT`` with no write.  The lock is derived from
archives, not from a report claim or a client counter.  Trust limit:
``independent_review.context_isolation == "HOST_CONFIRMED"`` is only the
invoking host's declaration; the CLI cannot verify the host's context
boundary and must not present that declaration as a tested property.

The initialized CLI run has no source/build/environment baseline fingerprint.
The CLI never fabricates one.  This is the documented content-addressed trust
model: archive digests and state pins authenticate evidence content, so an
unbound review can reach a complete verdict and report, but they do NOT prove
that the reviewed source is the current source.  Only a run with an explicitly
bound baseline (``fingerprint bind``) supports source-freshness verification
and reuse across source changes; a bound run re-collects that baseline and
invalidates stale stages when it changes.  In an unbound run state uses a
stage fingerprint derived from the archive content through
``state.checkpoint(..., allow_unbound_fingerprint=True)``; local version and
evidence/fingerprint equality still hold, while ``state.stage_is_current``
is deliberately false so Task 5 never treats an unknown baseline as
reusable.  The same is true for ``state.stage_is_reusable``.  A limitation
branch has ``state.branch_resolved`` true only once a real fingerprint
baseline is bound and its stage carries the limitation reason in ``error``;
in an unbound CLI run Task 5 must use CLI-specific readiness.  Evidence
updates still archive the old stage evidence in history and reset
judge/report through the existing state dependency semantics.

Crash recovery and verdict history
----------------------------------
The commit protocol is: validate and stage every byte, atomically rename the
staged archive directory into place, update and save state last, then move
any superseded final verdict body into history.  If the process dies after
the archive rename but before state.save, retry finds an exact, fully valid
archive for a record id that state never saw.  When the target stage is
still pristine (``PENDING``, no evidence, ``evidence_version`` 0, empty
history) and no current or historical state evidence anywhere references
that record id or its archive refs, the retry adopts the archive without
rewriting it and commits state exactly once (``changed=True``,
``idempotent=False``).  A later identical retry is an idempotent no-op.  If
state references the same record id with identical digests/kind/version it
is an idempotent no-op; if state references a different/superseded id or is
otherwise past its pre-commit shape, the retry is ``STATE_CONFLICT``.  A
normal exception (including an injected state.save failure) still rolls
back the archive this call installed; a failed adoption never deletes the
pre-existing archive.  Review archives have no state commit and are simply
idempotent on retry.

Staging directories carry an exact owner marker.  Cleanup removes only
``.evidence-*`` directories with that marker; a foreign directory that merely
uses the prefix (even with allowed archive file names) is preserved.  Import
staging uses the same owner-marker rule in ``cli_intake``.

When a branch checkpoint resets judge (new evidence, replacement record or
limitation), the previous ``findings/<id>/verdict.json`` body is moved
atomically after the state commit to the content-addressed history path
``findings/<id>/history/verdict-<sha256>.json`` and the current
``verdict.json`` is absent while judge is pending.  The old state evidence
mapping is already archived in ``judge.history`` by ``state.checkpoint`` and
retains the old ``verdict_ref``/``verdict_sha256``; Task 5 can validate the
body by mapping that ``verdict_sha256`` to the history file.  If moving the
body fails, state and the newly installed archive are rolled back and the
old verdict is restored.  A pending/review ``resolve_verdict`` also
retracts any verdict body (resetting a stale COMPLETED judge and report via
``state.rerun`` when needed, with rollback) so pending cannot leave a file
claiming the old CONFIRMED.  Idempotent reruns with a current judge keep
the matching verdict untouched.

Atomicity
---------
All record, semantic, reference and size checks happen before any write.  A
new archive is fully staged and then renamed into place; state is saved
last.  On any exception (including an injected state write failure before or
after replacement) the previous state bytes are restored, the new archive is
removed and the stage is not advanced.  Verdict files follow the same
validate-first, write-file, state-last protocol with rollback of both the
previous verdict bytes and state bytes.  ``_read_bounded_regular`` opens
the final component with ``O_NOFOLLOW`` where available and applies the size
and regular-file checks to the opened descriptor via ``fstat``.

The final verdict's ``confidence`` copies the archived static review's
confidence when that branch exists and uses ``LOW`` when it does not; the CLI
does not compute a probability, score or new confidence value.  Review
reasons come from the validated archive/host declarations and the final
``missing_info`` preserves the independent reviewer's gaps and limitation
gaps as JSON-safe unique-string lists.
"""

from __future__ import annotations

import copy
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
from collections.abc import Mapping
from pathlib import Path

from jsonschema.exceptions import ValidationError

import crash_stack
import driver_quality
import intake
import observations
import run_store
import scheduler
import state
from rtc import CommandError
from verdict import REVIEW_REASONS


ARCHIVE_VERSION = 1
EVIDENCE_DIRNAME = 'evidence'
RECORD_FILENAME = 'record.json'
MANIFEST_FILENAME = 'manifest.json'
EVIDENCE_STAGING_OWNER_FILENAME = '.rtc-staging-owner.json'
EVIDENCE_STAGING_OWNER_VERSION = 1
EVIDENCE_STAGING_PURPOSE = 'report-to-crash-verify/evidence-staging'

MAX_RECORD_BYTES = 1024 * 1024
MAX_ARTIFACT_BYTES = 1024 * 1024
MAX_TOTAL_ARTIFACT_BYTES = 8 * 1024 * 1024
MAX_ARTIFACT_REFS = 128

RECORD_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
FINDING_ID_RE = re.compile(r'FIND-[0-9]{3,}\Z')
HEX64_RE = re.compile(r'[0-9a-f]{64}\Z')
FINGERPRINT_RE = re.compile(r'sha256:[0-9a-f]{64}\Z')
_SCHEME_RE = re.compile(r'[A-Za-z][A-Za-z0-9+.-]*:')
_REVIEW_REASON_SET = frozenset(REVIEW_REASONS)
_BRANCH_KINDS = frozenset({'static', 'dynamic'})
_LEGACY_MANIFEST_KEYS = frozenset({
    'version', 'record_id', 'finding_id', 'kind', 'record_version',
    'record_ref', 'record_sha256', 'record_size', 'refs',
})
_MANIFEST_KEYS = frozenset(set(_LEGACY_MANIFEST_KEYS) | {
    'fingerprint_mode', 'fingerprint',
})
_MANIFEST_REF_KEYS = frozenset({'ref', 'sha256', 'size', 'blob_ref'})


def _bad(message):
    raise CommandError('BAD_ARGUMENTS', message)


def _conflict(message):
    raise CommandError('STATE_CONFLICT', message)


def _missing(message):
    raise CommandError('MISSING_MATERIAL', message)


def _sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def _state_baseline_snapshot(state_doc):
    """Return the archive/verdict baseline pair for one state mapping.

    ``fingerprint_mode`` is ``bound`` with the complete validated fingerprint
    mapping, ``unbound`` with ``None`` or ``invalid`` with ``None``.  The
    snapshot is recorded in archive manifests and final verdict extensions so
    an orphan adoption can require exact equality with the current state.
    """
    value = state_doc.get('fingerprint') if isinstance(
        state_doc, Mapping) else None
    if value is None:
        return {'fingerprint_mode': 'unbound', 'fingerprint': None}
    try:
        valid = state.validate_fingerprint(value)
    except (ValueError, TypeError, KeyError):
        return {'fingerprint_mode': 'invalid', 'fingerprint': None}
    return {'fingerprint_mode': 'bound',
            'fingerprint': copy.deepcopy(valid)}


def _archive_baseline_matches(state_doc, archive):
    """Whether an archive's recorded baseline equals the current state one.

    Legacy archives without a recorded baseline never match.  Unbound (None)
    matches only unbound; a bound state requires the exact same complete
    fingerprint mapping the archive was created under.
    """
    manifest = archive.get('manifest') if isinstance(archive, Mapping) else None
    if not isinstance(manifest, Mapping):
        return False
    if 'fingerprint_mode' not in manifest or 'fingerprint' not in manifest:
        return False
    current = _state_baseline_snapshot(state_doc)
    return (manifest.get('fingerprint_mode') == current['fingerprint_mode']
            and manifest.get('fingerprint') == current['fingerprint'])


def _is_hex_digest(value):
    return isinstance(value, str) and HEX64_RE.fullmatch(value) is not None


def _reject_json_constant(token):
    raise ValueError('non-finite JSON constant')


def _parse_json_bytes(raw):
    try:
        return json.loads(
            raw.decode('utf-8'), parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError):
        raise ValueError('invalid UTF-8 JSON') from None


def _serialize_bytes(value):
    return state._serialize(value)


def _reference_problem(ref):
    """Return True when a citation is not a safe existing-file candidate."""
    if not isinstance(ref, str) or not ref.strip() or ref != ref.strip():
        return True
    if _SCHEME_RE.match(ref) or ref.startswith('//'):
        return True
    try:
        parts = state.relative_parts(ref)
    except ValueError:
        return True
    return not parts


def _kind_from_record(record):
    """Return the one canonical evidence variant, or raise ValueError."""
    if not isinstance(record, Mapping):
        raise ValueError('record must be a mapping')
    shapes = [name for name in (
        'static', 'dynamic', 'independent_review', 'limitation')
        if name in record]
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


def _all_reference_values(record, kind):
    """Yield every artifact reference required by the known record shapes."""
    for ref in record.get('refs', []):
        yield ref
    if kind == 'static':
        static = record.get('static', {})
        for section in ('supporting', 'counter', 'unknown'):
            for entry in static.get(section, []):
                for ref in entry.get('refs', []):
                    yield ref
    elif kind == 'dynamic':
        dynamic = record.get('dynamic', {})
        for ref in dynamic.get('log_refs', []):
            yield ref
        coverage = dynamic.get('coverage')
        if isinstance(coverage, Mapping):
            for ref in coverage.get('refs', []):
                yield ref
        for item in dynamic.get('observations', []):
            if not isinstance(item, Mapping):
                continue
            for ref in item.get('log_refs', []):
                yield ref
            item_coverage = item.get('coverage')
            if isinstance(item_coverage, Mapping):
                for ref in item_coverage.get('refs', []):
                    yield ref


def _normalized_refs(record, kind):
    values = list(_all_reference_values(record, kind))
    if not values:
        _bad('evidence record has no artifact references')
    if len(set(values)) > MAX_ARTIFACT_REFS:
        _bad('evidence record has too many artifact references')
    for ref in values:
        if _reference_problem(ref):
            _bad('evidence references must be safe relative file paths')
    return sorted(set(values))


def _record_review_reasons(record):
    """Return explicit host-recorded review reasons, validating their shape."""
    extensions = record.get('extensions')
    if not isinstance(extensions, Mapping):
        return ()
    reasons = extensions.get('review_reasons')
    if reasons is None:
        return ()
    if (not isinstance(reasons, list)
            or any(not isinstance(reason, str)
                   or reason not in _REVIEW_REASON_SET
                   for reason in reasons)
            or len(set(reasons)) != len(reasons)):
        _bad('evidence review_reasons are invalid')
    return tuple(reasons)


def _validate_dynamic_observation(record):
    dynamic = record.get('dynamic')
    if not isinstance(dynamic, Mapping):
        _bad('dynamic evidence is invalid')
    log_refs = dynamic.get('log_refs')
    if (not isinstance(log_refs, list) or not log_refs
            or any(not isinstance(ref, str) or not ref
                   for ref in log_refs)):
        _bad('dynamic evidence requires nonempty log_refs')
    try:
        expected = observations.record_observation(
            dynamic['collection_status'], dynamic['process_exit_code'],
            dynamic['target_status'], dynamic['covered'],
            dynamic['related'])
    except (KeyError, TypeError, ValueError):
        _bad('dynamic observation inputs are invalid')
    if (dynamic.get('dynamic_verdict') != expected['dynamic_verdict']
            or dynamic.get('evidence_conflict')
            != expected['evidence_conflict']):
        _bad('dynamic verdict or conflict does not match its observation')
    entries = [dynamic]
    nested = dynamic.get('observations', [])
    if not isinstance(nested, list):
        _bad('dynamic observations are invalid')
    entries.extend(nested)
    for entry in entries:
        if not isinstance(entry, Mapping):
            _bad('dynamic observations are invalid')
        entry_log_refs = entry.get('log_refs')
        if entry_log_refs is not None and (
                not isinstance(entry_log_refs, list)
                or any(not isinstance(ref, str) or not ref
                       for ref in entry_log_refs)):
            _bad('dynamic observation log_refs are invalid')
        try:
            expected_entry = observations.record_observation(
                entry['collection_status'], entry['process_exit_code'],
                entry['target_status'], entry['covered'], entry['related'])
        except (KeyError, TypeError, ValueError):
            _bad('dynamic observation inputs are invalid')
        if (entry.get('dynamic_verdict') != expected_entry['dynamic_verdict']
                or entry.get('evidence_conflict')
                != expected_entry['evidence_conflict']):
            _bad('dynamic verdict or conflict does not match its observation')
        coverage = entry.get('coverage')
        if coverage is None:
            if type(entry.get('covered')) is bool:
                _bad('dynamic coverage is required for a coverage claim')
            continue
        if not isinstance(coverage, Mapping):
            _bad('dynamic coverage is invalid')
        refs = coverage.get('refs')
        if (not isinstance(refs, list) or not refs
                or any(not isinstance(ref, str) or not ref
                       for ref in refs)):
            _bad('dynamic coverage requires nonempty refs')
        try:
            flag = observations.coverage_flag(coverage.get('level'))
        except ValueError:
            _bad('dynamic coverage level is invalid')
        if entry.get('covered') is not flag:
            _bad('dynamic coverage does not match its covered flag')


def _validate_record(record, finding, expected_finding_id):
    """Validate schema, kind, identity, version and observation consistency."""
    try:
        intake.validate_document('evidence', record)
    except (ValidationError, ValueError, TypeError, KeyError):
        _bad('evidence record does not satisfy its schema')
    try:
        kind = _kind_from_record(record)
    except ValueError:
        _bad('evidence records must use exactly one kind or variant '
             '(one record per branch)')
    record_id = record.get('id')
    if (not isinstance(record_id, str)
            or RECORD_ID_RE.fullmatch(record_id) is None):
        _bad('evidence record id is invalid')
    if (record.get('finding_id') != expected_finding_id
            or finding.get('id') != expected_finding_id):
        _bad('evidence belongs to another finding')
    finding_version = finding.get('version')
    if not isinstance(finding_version, str) or not finding_version.strip():
        _bad('the finding has no source version for evidence')
    if record.get('version') != finding_version:
        _bad('evidence version does not match the finding version')
    if kind == 'dynamic':
        _validate_dynamic_observation(record)
        extensions = record.get('extensions')
        if isinstance(extensions, Mapping) and 'rtc_execution' in extensions:
            import execution_results
            try:
                execution_results.validate_record_binding(record, expected_finding_id, finding_version)
            except execution_results.ResultEvidenceError:
                _bad('execution evidence binding does not match this finding')
    _record_review_reasons(record)
    _normalized_refs(record, kind)
    return kind


def _absolute_argument(value, cwd):
    string = os.fspath(value)
    path = Path(string)
    if not path.is_absolute():
        path = Path(cwd) / path
    return path


def _read_record_input(file_path, cwd):
    if isinstance(file_path, (bytes, bytearray)):
        _bad('evidence record path is invalid')
    try:
        path = _absolute_argument(file_path, cwd)
    except (TypeError, ValueError):
        _bad('evidence record path is invalid')
    if not str(path).strip():
        _bad('evidence record path is invalid')
    try:
        info = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        _missing('the evidence record was not found')
    except OSError:
        raise
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _bad('evidence record must be a regular file')
    if info.st_size > MAX_RECORD_BYTES:
        _bad('evidence record exceeds the size limit')
    try:
        raw = _read_bounded_regular(path, MAX_RECORD_BYTES)
    except (FileNotFoundError, NotADirectoryError):
        _missing('the evidence record was not found')
    except ValueError:
        _bad('evidence record must be a regular file within the size limit')
    try:
        record = _parse_json_bytes(raw)
    except ValueError:
        _bad('evidence record is not valid UTF-8 JSON')
    return path, record


def _resolve_base_dir(record_path, base_dir, cwd):
    if base_dir is None:
        try:
            return record_path.parent.resolve(strict=True)
        except (OSError, RuntimeError):
            _bad('evidence base directory is invalid')
    try:
        path = _absolute_argument(base_dir, cwd)
        path = path.resolve(strict=True)
    except (TypeError, ValueError, OSError, RuntimeError):
        _bad('evidence base directory is invalid')
    if not path.is_dir():
        _bad('evidence base directory is invalid')
    return path


def _read_artifacts(base, refs):
    artifacts = []
    total = 0
    for ref in refs:
        try:
            parts = state.relative_parts(ref)
        except ValueError:
            _bad('evidence references must be safe relative file paths')
        probe = base
        info = None
        for index, part in enumerate(parts):
            probe = probe / part
            try:
                info = os.lstat(probe)
            except (FileNotFoundError, NotADirectoryError):
                _bad('an evidence reference file is missing')
            except OSError:
                raise
            if stat.S_ISLNK(info.st_mode):
                _bad('evidence references must not traverse symlinks')
            if index < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
                _bad('an evidence reference path is not a directory chain')
        if info is None or not stat.S_ISREG(info.st_mode):
            _bad('evidence references must name regular files')
        if info.st_size > MAX_ARTIFACT_BYTES:
            _bad('an evidence artifact exceeds the size limit')
        try:
            data = _read_bounded_regular(probe, MAX_ARTIFACT_BYTES)
        except (FileNotFoundError, NotADirectoryError):
            _bad('an evidence reference file is missing')
        except ValueError:
            _bad('an evidence artifact must be a regular file within the '
                 'size limit')
        if not data:
            _bad('evidence artifacts must not be empty')
        total += len(data)
        if total > MAX_TOTAL_ARTIFACT_BYTES:
            _bad('evidence artifacts exceed the total size limit')
        artifacts.append((ref, data))
    return artifacts


def _record_paths(record_id):
    record_ref = f'{EVIDENCE_DIRNAME}/{record_id}/{RECORD_FILENAME}'
    manifest_ref = f'{EVIDENCE_DIRNAME}/{record_id}/{MANIFEST_FILENAME}'
    return record_ref, manifest_ref


def _build_manifest(record_id, kind, record, record_bytes, artifacts,
                    baseline):
    record_ref, _manifest_ref = _record_paths(record_id)
    refs = []
    for ref, data in artifacts:
        digest = _sha256_hex(data)
        refs.append({
            'ref': ref,
            'sha256': digest,
            'size': len(data),
            'blob_ref': f'{EVIDENCE_DIRNAME}/{record_id}/blobs/{digest}',
        })
    refs.sort(key=lambda item: item['ref'])
    manifest = {
        'version': ARCHIVE_VERSION,
        'record_id': record_id,
        'finding_id': record['finding_id'],
        'kind': kind,
        'record_version': record['version'],
        'record_ref': record_ref,
        'record_sha256': _sha256_hex(record_bytes),
        'record_size': len(record_bytes),
        'refs': refs,
        'fingerprint_mode': baseline['fingerprint_mode'],
        'fingerprint': copy.deepcopy(baseline['fingerprint']),
    }
    if kind == 'dynamic' and isinstance(record.get('extensions'), Mapping) and 'rtc_execution' in record['extensions']:
        binding = record['extensions']['rtc_execution']
        ref_to_digest = {ref: _sha256_hex(data) for ref, data in artifacts}
        expected = binding.get('artifact_sha256') if isinstance(binding, Mapping) else None
        if not isinstance(expected, Mapping) or any(ref not in ref_to_digest or ref_to_digest[ref] != digest
                                                    for ref, digest in expected.items()):
            _bad('execution evidence artifacts do not match their binding')
        manifest['execution_provenance'] = copy.deepcopy(binding)
    try:
        manifest_bytes = _serialize_bytes(manifest)
    except (TypeError, ValueError, UnicodeError, RecursionError):
        _bad('the evidence manifest cannot be serialized')
    return manifest, manifest_bytes


def _read_bounded_regular(path, limit):
    """Read a regular non-symlink file, raising ValueError for any bad shape.

    The final component is opened with ``O_NOFOLLOW`` where available and the
    opened descriptor is checked with ``fstat`` before any bytes are read, so
    the size/type decision applies to the same inode that produced the data.
    Missing paths still raise ``FileNotFoundError`` for callers that
    distinguish them from unsafe content.
    """
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError('not a regular file') from None
        raise
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('not a regular file')
        if info.st_size > limit:
            raise ValueError('file is too large')
        with os.fdopen(descriptor, 'rb') as handle:
            descriptor = None
            raw = handle.read(limit + 1)
    finally:
        if descriptor is not None:
            os.close(descriptor)
    if len(raw) > limit:
        raise ValueError('file is too large')
    return raw


def _archive_root(run_dir):
    root = Path(run_dir) / EVIDENCE_DIRNAME
    try:
        info = os.lstat(root)
    except FileNotFoundError:
        return root, False
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ValueError('evidence root is unsafe')
    return root, True


def _inspect_archive(run_dir, record_id):
    """Leniently inspect one archive for verdict routing and public loading.

    ``valid`` is true only when the canonical record bytes, manifest and every
    blob digest/size agree.  A schema-valid record is still returned when
    only an artifact or manifest check failed so verdict can route the
    explicit INVALID_EVIDENCE_REFERENCE trigger instead of guessing.
    """
    result = {
        'id': record_id,
        'record': None,
        'manifest': None,
        'kind': None,
        'valid': False,
        'record_sha256': None,
        'manifest_sha256': None,
        'record_ref': None,
        'manifest_ref': None,
    }
    if RECORD_ID_RE.fullmatch(record_id) is None:
        return result
    record_ref, manifest_ref = _record_paths(record_id)
    result['record_ref'] = record_ref
    result['manifest_ref'] = manifest_ref
    try:
        root, exists = _archive_root(run_dir)
        if not exists:
            return result
        archive = root / record_id
        info = os.lstat(archive)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            return result
        record_bytes = _read_bounded_regular(
            archive / RECORD_FILENAME, MAX_RECORD_BYTES)
    except (OSError, ValueError):
        return result
    result['record_sha256'] = _sha256_hex(record_bytes)
    try:
        record = _parse_json_bytes(record_bytes)
    except ValueError:
        return result
    if not isinstance(record, dict):
        return result
    try:
        intake.validate_document('evidence', record)
        kind = _kind_from_record(record)
    except (ValidationError, ValueError, TypeError, KeyError):
        return result
    if (record.get('id') != record_id
            or record.get('finding_id') is None
            or record.get('version') is None):
        return result
    result['record'] = record
    result['kind'] = kind

    valid = True
    try:
        if _serialize_bytes(record) != record_bytes:
            valid = False
    except (TypeError, ValueError, UnicodeError, RecursionError):
        valid = False

    try:
        manifest_bytes = _read_bounded_regular(
            archive / MANIFEST_FILENAME, MAX_RECORD_BYTES)
    except (OSError, ValueError):
        manifest_bytes = None
    if manifest_bytes is None:
        valid = False
    else:
        result['manifest_sha256'] = _sha256_hex(manifest_bytes)
        try:
            manifest = _parse_json_bytes(manifest_bytes)
        except ValueError:
            manifest = None
            valid = False
        if not isinstance(manifest, dict):
            valid = False
        else:
            result['manifest'] = manifest
            valid = _manifest_matches(
                run_dir, record_id, kind, record, record_bytes,
                manifest, manifest_bytes) and valid
            if valid and kind == 'dynamic' and isinstance(
                    record.get('extensions'), Mapping) and (
                    'driver_quality_v1' in record['extensions']):
                try:
                    blobs = {
                        entry['ref']: _read_bounded_regular(
                            archive / 'blobs' / entry['sha256'],
                            MAX_ARTIFACT_BYTES)
                        for entry in manifest['refs']
                    }
                    result['quality'] = driver_quality.validate_extension(
                        record, blobs)
                except (ValueError, TypeError, KeyError, OSError):
                    valid = False
    result['valid'] = valid
    return result


def _manifest_matches(run_dir, record_id, kind, record, record_bytes,
                      manifest, manifest_bytes):
    keys = set(manifest)
    execution_provenance = manifest.get('execution_provenance')
    if execution_provenance is not None:
        if set(manifest) != set(_MANIFEST_KEYS) | {'execution_provenance'}:
            return False
        if kind != 'dynamic' or not isinstance(record.get('extensions'), Mapping) or record['extensions'].get('rtc_execution') != execution_provenance:
            return False
        keys = set(_MANIFEST_KEYS)
    if keys not in (_LEGACY_MANIFEST_KEYS, _MANIFEST_KEYS):
        return False
    if keys == _MANIFEST_KEYS:
        mode = manifest.get('fingerprint_mode')
        stored = manifest.get('fingerprint')
        if mode == 'bound':
            if not isinstance(stored, Mapping):
                return False
            try:
                state.validate_fingerprint(stored)
            except (ValueError, TypeError, KeyError):
                return False
        elif mode in ('unbound', 'invalid'):
            if stored is not None:
                return False
        else:
            return False
    if (type(manifest.get('version')) is not int
            or manifest['version'] != ARCHIVE_VERSION):
        return False
    record_ref, _manifest_ref = _record_paths(record_id)
    if (manifest.get('record_id') != record_id
            or manifest.get('finding_id') != record.get('finding_id')
            or manifest.get('kind') != kind
            or manifest.get('record_version') != record.get('version')
            or manifest.get('record_ref') != record_ref
            or manifest.get('record_sha256') != _sha256_hex(record_bytes)
            or manifest.get('record_size') != len(record_bytes)):
        return False
    try:
        if _serialize_bytes(manifest) != manifest_bytes:
            return False
    except (TypeError, ValueError, UnicodeError, RecursionError):
        return False

    refs = manifest.get('refs')
    if not isinstance(refs, list) or len(refs) > MAX_ARTIFACT_REFS:
        return False
    try:
        expected_refs = sorted(set(_all_reference_values(record, kind)))
    except TypeError:
        return False
    if [item.get('ref') if isinstance(item, dict) else None
            for item in refs] != expected_refs:
        return False
    if any(_reference_problem(ref) for ref in expected_refs):
        return False

    archive = Path(run_dir) / EVIDENCE_DIRNAME / record_id
    blobs_dir = archive / 'blobs'
    try:
        blob_info = os.lstat(blobs_dir)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(blob_info.st_mode) or not stat.S_ISDIR(blob_info.st_mode):
        return False
    total = 0
    artifacts = {}
    for entry in refs:
        if not isinstance(entry, dict) or set(entry) != _MANIFEST_REF_KEYS:
            return False
        if (not _is_hex_digest(entry.get('sha256'))
                or type(entry.get('size')) is not int or entry['size'] <= 0):
            return False
        if entry.get('blob_ref') != (
                f'{EVIDENCE_DIRNAME}/{record_id}/blobs/{entry["sha256"]}'):
            return False
        if entry['size'] > MAX_ARTIFACT_BYTES:
            return False
        total += entry['size']
        if total > MAX_TOTAL_ARTIFACT_BYTES:
            return False
        try:
            blob = _read_bounded_regular(
                blobs_dir / entry['sha256'], MAX_ARTIFACT_BYTES)
        except (OSError, ValueError):
            return False
        if (not blob or len(blob) != entry['size']
                or _sha256_hex(blob) != entry['sha256']):
            return False
        artifacts[entry['ref']] = blob
    if kind == 'dynamic':
        try:
            crash_stack.validate_record_crash_stack(record, artifacts)
        except (ValueError, TypeError, KeyError, UnicodeError):
            return False
        if isinstance(record.get('extensions'), Mapping) and 'driver_quality_v1' in record['extensions']:
            try:
                driver_quality.validate_extension(record, artifacts)
            except (ValueError, TypeError, KeyError, UnicodeError):
                return False
    if execution_provenance is not None:
        try:
            import execution_results
            execution_results.validate_execution_extension(
                run_dir, record,
                artifacts={entry['ref']: _read_bounded_regular(
                    blobs_dir / entry['sha256'], MAX_ARTIFACT_BYTES)
                    for entry in refs})
        except Exception:
            return False
    return True


def _archive_public(archive):
    return {
        'id': archive['id'],
        'kind': archive['kind'],
        'finding_id': archive['record']['finding_id'],
        'version': archive['record']['version'],
        'record_ref': archive['record_ref'],
        'manifest_ref': archive['manifest_ref'],
        'record_sha256': archive['record_sha256'],
        'manifest_sha256': archive['manifest_sha256'],
        'artifacts': copy.deepcopy(archive['manifest']['refs']),
        'record': copy.deepcopy(archive['record']),
        'manifest': copy.deepcopy(archive['manifest']),
    }


def load_archived_record(run_dir, record_id):
    """Return copies of one fully re-validated record and its manifest."""
    if (not isinstance(record_id, str)
            or RECORD_ID_RE.fullmatch(record_id) is None):
        raise ValueError('invalid evidence record id')
    archive = _inspect_archive(run_dir, record_id)
    if not archive['valid']:
        raise ValueError('archived evidence record is invalid')
    return _archive_public(archive)


def _iter_archive_ids(run_dir):
    root = Path(run_dir) / EVIDENCE_DIRNAME
    try:
        info = os.lstat(root)
    except (FileNotFoundError, NotADirectoryError):
        return
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        return
    try:
        entries = list(os.scandir(root))
    except OSError:
        return
    for entry in sorted(entries, key=lambda item: item.name):
        if RECORD_ID_RE.fullmatch(entry.name) is None:
            continue
        try:
            if not entry.is_dir(follow_symlinks=False):
                continue
        except OSError:
            continue
        yield entry.name


def list_archived_records(run_dir, finding_id=None):
    """Return fully valid archives, optionally for one finding, sorted by id."""
    records = []
    for record_id in _iter_archive_ids(run_dir):
        archive = _inspect_archive(run_dir, record_id)
        if not archive['valid']:
            continue
        if finding_id is not None and (
                archive['record'].get('finding_id') != finding_id):
            continue
        records.append(_archive_public(archive))
    return records


def _write_new_file(path, data):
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


def _replace_regular_file(path, data):
    """Atomically replace a regular file, refusing links and special files."""
    path = Path(path)
    try:
        old = os.lstat(path)
    except FileNotFoundError:
        old = None
    except NotADirectoryError:
        raise ValueError('file parent is not a directory') from None
    if old is not None:
        if stat.S_ISLNK(old.st_mode) or not stat.S_ISREG(old.st_mode):
            raise ValueError('refusing to replace a non-regular file')
        mode = stat.S_IMODE(old.st_mode)
    else:
        mode = 0o600
    descriptor, temp_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=str(path.parent))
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


def _restore_file_bytes(path, old_bytes):
    path = Path(path)
    if old_bytes is None:
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return
        if stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode):
            try:
                path.unlink()
            except OSError:
                pass
        return
    try:
        _replace_regular_file(path, old_bytes)
    except (OSError, ValueError):
        pass


def _ensure_evidence_root(run_dir):
    run_dir = Path(run_dir).resolve(strict=True)
    root = run_dir / EVIDENCE_DIRNAME
    try:
        info = os.lstat(root)
    except FileNotFoundError:
        os.mkdir(root, 0o700)
        return root, True
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        _conflict('managed evidence directory is unsafe')
    return root, False


def _write_evidence_staging_owner(staging):
    owner = {'version': EVIDENCE_STAGING_OWNER_VERSION,
             'purpose': EVIDENCE_STAGING_PURPOSE}
    try:
        _write_new_file(
            Path(staging) / EVIDENCE_STAGING_OWNER_FILENAME,
            _serialize_bytes(owner))
    except OSError:
        pass


def _evidence_staging_owner_valid(path):
    owner = Path(path) / EVIDENCE_STAGING_OWNER_FILENAME
    try:
        info = os.lstat(owner)
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return False
    try:
        value = state.load(owner)
    except (ValueError, OSError, UnicodeError):
        return False
    return value == {'version': EVIDENCE_STAGING_OWNER_VERSION,
                     'purpose': EVIDENCE_STAGING_PURPOSE}


def _cleanup_stale_staging(run_dir):
    """Best-effort removal of *owned* abandoned ``.evidence-*`` staging dirs.

    Only a real directory with our exact temporary prefix AND our exact
    staging-owner record is removed.  A foreign directory that merely uses
    the prefix (even with an allowed-looking archive layout) is preserved.
    """
    try:
        entries = list(os.scandir(run_dir))
    except OSError:
        return
    for entry in entries:
        if not entry.name.startswith('.evidence-'):
            continue
        try:
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                continue
            if not _evidence_staging_owner_valid(Path(entry.path)):
                continue
            shutil.rmtree(entry.path, ignore_errors=True)
        except OSError:
            continue


def _state_stage(state_doc, finding_id, stage):
    return state_doc['findings'][finding_id]['stages'][stage]


def _stage_has_record(state_doc, finding_id, stage, record_id,
                      record_sha256, manifest_sha256, kind, record_version):
    evidence = _state_stage(state_doc, finding_id, stage).get('evidence')
    return (isinstance(evidence, Mapping)
            and evidence.get('record_id') == record_id
            and evidence.get('record_sha256') == record_sha256
            and evidence.get('manifest_sha256') == manifest_sha256
            and evidence.get('record_kind') == kind
            and evidence.get('record_version') == record_version)


def _state_pin_matches(evidence, archive, finding_id):
    """Check that an archive is the exact document the state pinned.

    The state-written digests, kind, version and record identity are the
    authority.  A self-consistent archive with rewritten record.json and
    manifest.json is still invalid evidence when it no longer matches these
    fields.  ``finding_id`` is the finding currently being resolved; a
    record claimed for another finding is never accepted through a crafted
    archive id.
    """
    record = archive.get('record')
    if not isinstance(evidence, Mapping) or not isinstance(record, Mapping):
        return False
    return (
        evidence.get('record_id') == archive.get('id')
        and evidence.get('record_kind') == archive.get('kind')
        and evidence.get('record_version') == record.get('version')
        and evidence.get('record_sha256') == archive.get('record_sha256')
        and evidence.get('manifest_sha256') == archive.get('manifest_sha256')
        and record.get('id') == archive.get('id')
        and record.get('finding_id') == finding_id
    )


def _review_binding_for_state(state_doc, finding_id):
    """Return the evidence identities an independent review is currently for."""
    binding = {}
    finding = state_doc.get('findings', {}).get(finding_id, {})
    for stage in ('static', 'dynamic'):
        evidence = finding.get('stages', {}).get(stage, {}).get('evidence')
        if isinstance(evidence, Mapping):
            binding[stage] = {
                key: evidence.get(key)
                for key in ('record_id', 'record_sha256', 'manifest_sha256')
            }
        else:
            binding[stage] = None
    return binding


def _review_is_current(record, state_doc, finding_id, policy):
    """Legacy reviews keep their old meaning; new DQM reviews bind evidence."""
    if policy is None:
        return True
    binding = (record.get('extensions') or {}).get('review_binding')
    if binding is None:
        # Compatibility for reviews recorded before the binding field existed.
        return True
    return binding == _review_binding_for_state(state_doc, finding_id)


def _review_state(run_dir):
    try:
        return state.load(Path(run_dir) / 'state.json')
    except (OSError, ValueError, TypeError, KeyError):
        return None


def _other_review_record(run_dir, finding_id, record_id, version,
                         *, state_doc=None):
    """Return another *valid* review archive locked to finding+version.

    Damaged archives never consume the one independent review.  Review locks
    are version-scoped so a v2 finding may record one new review after a v1
    review; a second valid v2 review is still a conflict.
    """
    policy = run_store.quality_policy(run_dir)
    if state_doc is None:
        state_doc = _review_state(run_dir)
    for other_id in _iter_archive_ids(run_dir):
        if other_id == record_id:
            continue
        archive = _inspect_archive(run_dir, other_id)
        record = archive.get('record')
        if (archive['valid'] and archive.get('kind') == 'independent_review'
                and record.get('finding_id') == finding_id
                and record.get('version') == version
                and state_doc is not None
                and _review_is_current(record, state_doc, finding_id, policy)):
            return other_id
    return None


def _review_count_for(run_dir, finding_id, version, *, state_doc=None):
    count = 0
    policy = run_store.quality_policy(run_dir)
    if state_doc is None:
        state_doc = _review_state(run_dir)
    for record_id in _iter_archive_ids(run_dir):
        archive = _inspect_archive(run_dir, record_id)
        if (archive['valid'] and archive['kind'] == 'independent_review'
                and archive['record'].get('finding_id') == finding_id
                and archive['record'].get('version') == version
                and state_doc is not None
                and _review_is_current(
                    archive['record'], state_doc, finding_id, policy)):
            count = 1
            break
    return count


def _unbound_evidence_fingerprint(kind, record_id, record_sha256,
                                  manifest_sha256):
    return state.digest_value({
        'kind': 'report-to-crash-verify/evidence-record',
        'record_kind': kind,
        'record_id': record_id,
        'record_sha256': record_sha256,
        'manifest_sha256': manifest_sha256,
    })


def _unbound_judge_fingerprint(finding_id, verdict_sha256):
    return state.digest_value({
        'kind': 'report-to-crash-verify/judge-verdict',
        'finding_id': finding_id,
        'verdict_sha256': verdict_sha256,
    })


def _stage_unbound(state_doc, stage):
    try:
        state.stage_fingerprint(state_doc.get('fingerprint'), stage)
    except (ValueError, TypeError, KeyError):
        return True
    return False


def _evidence_state_values(record, kind, record_sha256, manifest_sha256):
    record_ref, manifest_ref = _record_paths(record['id'])
    return {
        'refs': [record_ref, manifest_ref],
        'record_id': record['id'],
        'record_kind': kind,
        'record_version': record['version'],
        'record_sha256': record_sha256,
        'manifest_sha256': manifest_sha256,
    }


def _update_branch_state(state_doc, finding_id, record, kind,
                         record_sha256, manifest_sha256):
    limitation = None
    if kind == 'limitation':
        limitation = record['limitation']
        stage = limitation['branch']
        status = limitation['status']
    else:
        stage = kind
        status = 'COMPLETED'
    evidence = _evidence_state_values(
        record, kind, record_sha256, manifest_sha256)
    if _stage_unbound(state_doc, stage):
        evidence['fingerprint'] = _unbound_evidence_fingerprint(
            kind, record['id'], record_sha256, manifest_sha256)
    checkpoint_args = {}
    if limitation is not None:
        # state.branch_resolved requires a terminal FAILED/SKIPPED/BLOCKED
        # branch to carry a nonblank limitation in ``error``.  The evidence
        # mapping alone is not enough for readiness.
        checkpoint_args['error'] = limitation['reason']
    state.checkpoint(
        state_doc, finding_id, stage, status, evidence=evidence,
        allow_unbound_fingerprint=True, **checkpoint_args)
    stage_record = _state_stage(state_doc, finding_id, stage)
    return stage, stage_record['status'], stage_record['evidence_version']


def _state_record_references(state_doc, record_id):
    """True when any current or historical state evidence names record_id."""
    record_ref, manifest_ref = _record_paths(record_id)
    for finding in state_doc.get('findings', {}).values():
        for stage in finding.get('stages', {}).values():
            candidates = [stage.get('evidence')]
            history = stage.get('history')
            if isinstance(history, list):
                candidates.extend(history)
            for item in candidates:
                if not isinstance(item, Mapping):
                    continue
                if item.get('record_id') == record_id:
                    return True
                refs = item.get('refs')
                if isinstance(refs, list) and (
                        record_ref in refs or manifest_ref in refs):
                    return True
    return False


def _can_adopt_existing_archive(state_doc, finding_id, stage, record_id):
    """Whether state is still the pristine pre-commit shape for adoption.

    A process death between the archive rename and state.save leaves a fully
    valid final archive for a record id that state never saw.  Only the
    untouched stage shape (PENDING, no evidence, evidence_version 0, empty
    history) and a state that nowhere references the id is safe to adopt.
    Any other shape, including a superseded old id, is a conflict.

    Adoption is intentionally limited to the evidence commit; review archives
    have no state commit and are an ordinary idempotent archive hit.
    """
    stage_record = _state_stage(state_doc, finding_id, stage)
    if stage_record.get('status') != 'PENDING':
        return False
    if stage_record.get('evidence') is not None:
        return False
    if stage_record.get('evidence_version') != 0:
        return False
    if stage_record.get('history'):
        return False
    return not _state_record_references(state_doc, record_id)


def _evidence_data(run_id, finding_id, record, kind, archive,
                   manifest_bytes, stage, stage_status, evidence_version,
                   review_count, *, changed, idempotent):
    return {
        'run_id': run_id,
        'finding_id': finding_id,
        'id': record['id'],
        'kind': kind,
        'version': record['version'],
        'record_ref': archive['record_ref'],
        'manifest_ref': archive['manifest_ref'],
        'record_sha256': archive['record_sha256'],
        'manifest_sha256': _sha256_hex(manifest_bytes),
        'refs': [item['ref'] for item in archive['manifest']['refs']],
        'artifacts': copy.deepcopy(archive['manifest']['refs']),
        'stage': stage,
        'stage_status': stage_status,
        'evidence_version': evidence_version,
        'review_count': review_count,
        'changed': changed,
        'idempotent': idempotent,
    }


def _existing_archive_for_evidence(run_dir, record_id, expected_record,
                                   expected_record_bytes, expected_manifest,
                                   expected_manifest_bytes):
    archive = _inspect_archive(run_dir, record_id)
    if not archive['valid']:
        return None
    if (archive['record'] != expected_record
            or archive['manifest'] != expected_manifest):
        return None
    # Compare canonical bytes explicitly as well as parsed mappings; a
    # different but semantically equal byte representation is still tamper.
    try:
        actual_record = _read_bounded_regular(
            Path(run_dir) / archive['record_ref'], MAX_RECORD_BYTES)
        actual_manifest = _read_bounded_regular(
            Path(run_dir) / archive['manifest_ref'], MAX_RECORD_BYTES)
    except (OSError, ValueError):
        return None
    if (actual_record != expected_record_bytes
            or actual_manifest != expected_manifest_bytes):
        return None
    return archive


def _verdict_ref(finding_id):
    return f'findings/{finding_id}/verdict.json'


def _verdict_history_ref(finding_id, verdict_sha256):
    """Content-addressed path for a retracted final verdict body."""
    return (f'findings/{finding_id}/history/'
            f'verdict-{verdict_sha256}.json')


def _verdict_is_current(state_doc, finding_id, verdict_sha256):
    """True only when the current judge evidence pins these verdict bytes."""
    judge = _state_stage(state_doc, finding_id, 'judge')
    if judge.get('status') != 'COMPLETED':
        return False
    evidence = judge.get('evidence')
    return (isinstance(evidence, Mapping)
            and evidence.get('verdict_sha256') == verdict_sha256
            and evidence.get('verdict_ref') == _verdict_ref(finding_id))


def _undo_retraction(undo):
    """Best-effort rollback of a successful retraction move."""
    if not undo or not undo.get('moved'):
        return
    restored = False
    try:
        _replace_regular_file(undo['verdict_path'], undo['old_bytes'])
        restored = True
    except (OSError, ValueError):
        restored = False
    if restored and undo.get('created_history'):
        try:
            undo['history_path'].unlink(missing_ok=True)
        except OSError:
            pass
    if undo.get('created_dir'):
        try:
            undo['history_path'].parent.rmdir()
        except OSError:
            pass


def _retract_verdict(run_dir, finding_id, *, state_doc=None, force=False):
    """Move a stale final verdict body into the documented history path.

    ``state_doc`` authorises the current verdict body via the judge stage
    digest; when it does not match, or ``force`` is true because verdict
    resolution just routed to a pending decision, the body is atomically
    renamed below ``findings/<id>/history/``.  Returns rollback information
    for the caller (``None`` when there was nothing to retract).  Missing
    verdict files are not errors; unsafe shapes are STATE_CONFLICT.
    """
    verdict_path = Path(run_dir) / _verdict_ref(finding_id)
    try:
        old_bytes = _read_bounded_regular(verdict_path, MAX_RECORD_BYTES)
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        _conflict('the stored verdict path is unsafe')
    digest = _sha256_hex(old_bytes)
    if (not force and state_doc is not None
            and _verdict_is_current(state_doc, finding_id, digest)):
        return None
    history_path = (Path(run_dir)
                    / _verdict_history_ref(finding_id, digest))
    history_dir = history_path.parent
    undo = {
        'moved': False,
        'old_bytes': old_bytes,
        'verdict_path': verdict_path,
        'history_path': history_path,
        'created_history': False,
        'created_dir': False,
    }
    try:
        try:
            info = os.lstat(history_dir)
        except FileNotFoundError:
            info = None
        except NotADirectoryError:
            _conflict('the verdict history path is unsafe')
        if info is not None and (stat.S_ISLNK(info.st_mode)
                                 or not stat.S_ISDIR(info.st_mode)):
            _conflict('the verdict history path is unsafe')
        existing = None
        try:
            existing = _read_bounded_regular(history_path, MAX_RECORD_BYTES)
        except FileNotFoundError:
            existing = None
        except (OSError, ValueError):
            _conflict('the verdict history path is unsafe')
        if existing is not None and existing != old_bytes:
            _conflict('the verdict history path is unsafe')
        try:
            current = os.lstat(verdict_path)
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(current.st_mode) or not stat.S_ISREG(current.st_mode):
            _conflict('the stored verdict path is unsafe')
        if info is None:
            os.mkdir(history_dir, 0o700)
            undo['created_dir'] = True
        if existing is None:
            os.replace(verdict_path, history_path)
            undo['moved'] = True
            undo['created_history'] = True
        else:
            os.unlink(verdict_path)
            undo['moved'] = True
    except BaseException:
        _undo_retraction(undo)
        raise
    return undo


def archive_evidence(finding_id, *, file_path, base_dir=None, project=None,
                     output=None, run_id=None, cwd=None, environ=None):
    """Validate and archive one static, dynamic, review or limitation record."""
    if (not isinstance(finding_id, str)
            or FINDING_ID_RE.fullmatch(finding_id) is None):
        _bad('invalid finding id')
    work_cwd = Path.cwd() if cwd is None else Path(cwd)
    record_path, record = _read_record_input(file_path, work_cwd)
    if not isinstance(record, Mapping):
        _bad('evidence record must be a JSON object')
    base = _resolve_base_dir(record_path, base_dir, work_cwd)

    context = run_store.locate_run(
        project=project, output=output, run_id=run_id, cwd=cwd,
        environ=environ)
    workspace = Path(context['workspace_root'])
    with run_store.workspace_lock(workspace):
        context = run_store.locate_run(
            project=project, output=output, run_id=run_id, cwd=cwd,
            environ=environ)
        state_doc = context['state']
        run_dir = Path(context['run_dir'])
        if finding_id not in state_doc['findings']:
            _missing('the requested finding was not found')
        from cli_intake import load_finding
        finding = load_finding(run_dir, finding_id)
        _cleanup_stale_staging(run_dir)
        kind = _validate_record(record, finding, finding_id)
        if (kind == 'independent_review'
                and run_store.quality_policy(run_dir) is not None):
            record = copy.deepcopy(record)
            extensions = dict(record.get('extensions') or {})
            extensions['review_binding'] = _review_binding_for_state(
                state_doc, finding_id)
            record['extensions'] = extensions
            try:
                intake.validate_document('evidence', record)
            except (ValidationError, ValueError, TypeError, KeyError):
                _bad('evidence record does not satisfy its schema')
        extensions = record.get('extensions')
        if (isinstance(extensions, Mapping)
                and 'driver_quality_v1' in extensions
                and run_store.quality_policy(run_dir) != 'dqm-v1'):
            _bad('quality evidence requires the dqm-v1 run policy')
        record_id = record['id']
        refs = _normalized_refs(record, kind)
        artifacts = _read_artifacts(base, refs)
        try:
            driver_quality.validate_extension(record, dict(artifacts))
        except (ValueError, TypeError, KeyError, UnicodeError):
            _bad('driver quality evidence does not match its frozen inputs')
        try:
            crash_stack.validate_record_crash_stack(
                record, dict(artifacts))
        except ValueError as exc:
            _bad(str(exc))
        try:
            record_bytes = _serialize_bytes(record)
        except (TypeError, ValueError, UnicodeError, RecursionError):
            _bad('evidence record cannot be serialized')
        manifest, manifest_bytes = _build_manifest(
            record_id, kind, record, record_bytes, artifacts,
            _state_baseline_snapshot(state_doc))
        archive = (
            Path(run_dir) / EVIDENCE_DIRNAME / record_id)
        exists = os.path.lexists(archive)

        if exists:
            existing = _existing_archive_for_evidence(
                run_dir, record_id, record, record_bytes, manifest,
                manifest_bytes)
            if existing is None:
                _conflict(
                    'evidence record id already exists with different content')
            if kind == 'independent_review':
                other = _other_review_record(
                    run_dir, finding_id, record_id, finding['version'])
                if other is not None:
                    _conflict(
                        'another independent review record is already archived')
                retraction = _retract_verdict(
                    run_dir, finding_id, state_doc=state_doc)
                review_count = _review_count_for(
                    run_dir, finding_id, finding['version'],
                    state_doc=state_doc)
                return _evidence_data(
                    context['run_id'], finding_id, record, kind, existing,
                    manifest_bytes, None, None, None, review_count,
                    changed=retraction is not None,
                    idempotent=retraction is None)
            stage = (record['limitation']['branch']
                     if kind == 'limitation' else kind)
            if _stage_has_record(
                    state_doc, finding_id, stage, record_id,
                    existing['record_sha256'], existing['manifest_sha256'],
                    kind, record['version']):
                # State already references this exact archive.  The only
                # possible repair is a verdict body left behind by a death
                # between state.save and retraction.
                retraction = _retract_verdict(
                    run_dir, finding_id, state_doc=state_doc)
                stage_record = _state_stage(state_doc, finding_id, stage)
                stage_status = stage_record['status']
                evidence_version = stage_record['evidence_version']
                review_count = _review_count_for(
                    run_dir, finding_id, finding['version'],
                    state_doc=state_doc)
                return _evidence_data(
                    context['run_id'], finding_id, record, kind, existing,
                    manifest_bytes, stage, stage_status, evidence_version,
                    review_count, changed=retraction is not None,
                    idempotent=retraction is None)
            if not _can_adopt_existing_archive(
                    state_doc, finding_id, stage, record_id):
                _conflict('the archived evidence record is not current')

            # A crash between the archive rename and state.save leaves a
            # fully valid final archive for an untouched stage.  Adopt that
            # archive (do not rewrite it) and commit the state once.  Never
            # delete an archive this call did not install during rollback.
            state_path = Path(context['state_path'])
            try:
                old_state_bytes = state_path.read_bytes()
            except FileNotFoundError:
                _conflict('run state is missing or invalid')
            old_state = copy.deepcopy(state_doc)
            retraction = None
            try:
                stage, stage_status, evidence_version = (
                    _update_branch_state(
                        state_doc, finding_id, record, kind,
                        existing['record_sha256'],
                        existing['manifest_sha256']))
                review_count = _review_count_for(
                    run_dir, finding_id, finding['version'],
                    state_doc=state_doc)
                state.validate_state(state_doc)
                state.save(state_path, state_doc)
                retraction = _retract_verdict(
                    run_dir, finding_id, state_doc=state_doc)
            except BaseException:
                _undo_retraction(retraction)
                state_doc.clear()
                state_doc.update(old_state)
                try:
                    if state_path.read_bytes() != old_state_bytes:
                        _replace_regular_file(state_path, old_state_bytes)
                except (OSError, ValueError):
                    pass
                raise
            return _evidence_data(
                context['run_id'], finding_id, record, kind, existing,
                manifest_bytes, stage, stage_status, evidence_version,
                review_count, changed=True, idempotent=False)

        if kind == 'independent_review':
            other = _other_review_record(
                run_dir, finding_id, record_id, finding['version'])
            if other is not None:
                _conflict('an independent review record is already archived')

        state_path = Path(context['state_path'])
        try:
            old_state_bytes = state_path.read_bytes()
        except FileNotFoundError:
            _conflict('run state is missing or invalid')
        old_state = copy.deepcopy(state_doc)
        evidence_root, created_root = _ensure_evidence_root(run_dir)
        staging = None
        installed = False
        retraction = None
        try:
            staging = Path(tempfile.mkdtemp(
                prefix='.evidence-', dir=str(run_dir)))
            _write_evidence_staging_owner(staging)
            _write_new_file(staging / RECORD_FILENAME, record_bytes)
            _write_new_file(staging / MANIFEST_FILENAME, manifest_bytes)
            blobs = staging / 'blobs'
            blobs.mkdir(mode=0o700)
            written = set()
            for _ref, data in artifacts:
                digest = _sha256_hex(data)
                if digest in written:
                    continue
                written.add(digest)
                _write_new_file(blobs / digest, data)
            final_archive = evidence_root / record_id
            if os.path.lexists(final_archive):
                _conflict('evidence archive appeared during validation')
            # The ownership marker belongs to the staging lifetime only; the
            # final content-addressed archive keeps its documented layout.
            try:
                (staging / EVIDENCE_STAGING_OWNER_FILENAME).unlink()
            except FileNotFoundError:
                pass
            os.replace(staging, final_archive)
            staging = None
            installed = True
            if kind == 'independent_review':
                stage = None
                stage_status = None
                evidence_version = None
                review_count = _review_count_for(
                    run_dir, finding_id, finding['version'],
                    state_doc=state_doc)
            else:
                stage, stage_status, evidence_version = (
                    _update_branch_state(
                        state_doc, finding_id, record, kind,
                        manifest['record_sha256'],
                        _sha256_hex(manifest_bytes)))
                review_count = _review_count_for(
                    run_dir, finding_id, finding['version'],
                    state_doc=state_doc)
            state.validate_state(state_doc)
            state.save(state_path, state_doc)
            # Retraction happens after the state commit: a death before this
            # leaves only a stale body that retry or pending resolution moves.
            retraction = _retract_verdict(
                run_dir, finding_id, state_doc=state_doc)
        except BaseException:
            _undo_retraction(retraction)
            state_doc.clear()
            state_doc.update(old_state)
            try:
                if state_path.read_bytes() != old_state_bytes:
                    _replace_regular_file(state_path, old_state_bytes)
            except (OSError, ValueError):
                pass
            if installed:
                shutil.rmtree(evidence_root / record_id, ignore_errors=True)
            if staging is not None:
                shutil.rmtree(staging, ignore_errors=True)
            if created_root:
                try:
                    evidence_root.rmdir()
                except OSError:
                    pass
            raise

        installed_archive = _inspect_archive(run_dir, record_id)
        # The just-installed archive was validated in memory.  Return data
        # built directly from those bytes without re-exposing the record.
        return _evidence_data(
            context['run_id'], finding_id, record, kind, installed_archive,
            manifest_bytes, stage, stage_status, evidence_version,
            review_count, changed=True, idempotent=False)


# ---------------------------------------------------------------------------
# Final verdict resolution
# ---------------------------------------------------------------------------


def _reason_set_to_list(reasons):
    return [reason for reason in REVIEW_REASONS if reason in reasons]


def _add_gap(gaps, text):
    if isinstance(text, str) and text.strip() and text not in gaps:
        gaps.append(text)


def _collect_verdict_inputs(run_dir, state_doc, finding, finding_id):
    run_dir = Path(run_dir)
    archives = {}
    for record_id in _iter_archive_ids(run_dir):
        archives[record_id] = _inspect_archive(run_dir, record_id)

    reasons = set()
    gaps = []
    branches = {}
    for stage in ('static', 'dynamic'):
        stage_record = _state_stage(state_doc, finding_id, stage)
        evidence = stage_record.get('evidence')
        record_id = (
            evidence.get('record_id') if isinstance(evidence, Mapping)
            else None)
        if (not isinstance(record_id, str)
                or RECORD_ID_RE.fullmatch(record_id) is None):
            branches[stage] = {
                'mode': 'missing', 'stage': stage, 'record_id': None,
                'archive': None, 'invalid': False, 'record': None,
            }
            continue
        archive = archives.get(record_id)
        if archive is None:
            archive = _inspect_archive(run_dir, record_id)
        record = archive.get('record')
        if record is None:
            reasons.add('INVALID_EVIDENCE_REFERENCE')
            branches[stage] = {
                'mode': 'missing', 'stage': stage, 'record_id': record_id,
                'archive': archive, 'invalid': True, 'record': None,
            }
            continue
        if not _state_pin_matches(evidence, archive, finding_id):
            # The archive may be self-consistent after rewriting record.json
            # and manifest.json, but state is the authority for this branch.
            # Do not use the unpinned record (not even for branch fields).
            reasons.add('INVALID_EVIDENCE_REFERENCE')
            if record.get('version') != finding.get('version'):
                reasons.add('VERSION_MISMATCH')
            branches[stage] = {
                'mode': 'missing', 'stage': stage, 'record_id': record_id,
                'archive': archive, 'invalid': True, 'record': None,
            }
            continue
        kind = archive.get('kind')
        if kind == stage:
            mode = 'evidence'
        elif (kind == 'limitation'
              and record.get('limitation', {}).get('branch') == stage):
            mode = 'limitation'
        else:
            reasons.add('INVALID_EVIDENCE_REFERENCE')
            branches[stage] = {
                'mode': 'missing', 'stage': stage, 'record_id': record_id,
                'archive': archive, 'invalid': True, 'record': None,
            }
            continue
        invalid = not archive.get('valid', False)
        if invalid:
            reasons.add('INVALID_EVIDENCE_REFERENCE')
        if record.get('version') != finding.get('version'):
            reasons.add('VERSION_MISMATCH')
        if mode == 'evidence':
            try:
                explicit = _record_review_reasons(record)
            except CommandError:
                explicit = ()
                invalid = True
                reasons.add('INVALID_EVIDENCE_REFERENCE')
            reasons.update(explicit)
            branch_verdict = record[stage]['verdict' if stage == 'static'
                                     else 'dynamic_verdict']
        else:
            limitation = record['limitation']
            branch_verdict = None
            for gap in limitation.get('gaps', []):
                _add_gap(gaps, gap)
        if invalid:
            reasons.add('INVALID_EVIDENCE_REFERENCE')
        branches[stage] = {
            'mode': mode,
            'stage': stage,
            'record_id': record_id,
            'archive': archive,
            'invalid': invalid,
            'record': record,
            'verdict': branch_verdict,
        }

    if branches['dynamic']['mode'] == 'evidence':
        dynamic = branches['dynamic']['record']['dynamic']
        if dynamic.get('evidence_conflict') is True:
            reasons.add('EVIDENCE_CONFLICT')
        if (branches['static']['mode'] == 'evidence'
                and branches['static']['verdict'] in {
                    'LIKELY_FALSE', 'FALSE_POSITIVE'}
                and branches['dynamic']['verdict'] == 'REPRODUCED'):
            reasons.add('EVIDENCE_CONFLICT')

    policy = run_store.quality_policy(run_dir)
    reviews = 0
    review_records = []
    for record_id in sorted(archives):
        archive = archives[record_id]
        record = archive.get('record')
        if (record is None or archive.get('kind') != 'independent_review'
                or record.get('finding_id') != finding_id):
            continue
        if not archive.get('valid', False):
            reasons.add('INVALID_EVIDENCE_REFERENCE')
            continue
        if record.get('version') != finding.get('version'):
            reasons.add('VERSION_MISMATCH')
            continue
        if not _review_is_current(record, state_doc, finding_id, policy):
            continue
        if reviews == 0:
            reviews = 1
            review_records.append(archive)
            for gap in record['independent_review'].get('gaps', []):
                _add_gap(gaps, gap)

    if policy is not None:
        dynamic_branch = branches['dynamic']
        if dynamic_branch['mode'] == 'evidence':
            archive = dynamic_branch['archive'] or {}
            quality = archive.get('quality') if archive.get('valid') else None
            if quality is None:
                quality = {
                    'policy': policy, 'profile': 'INSUFFICIENT_EVIDENCE',
                    'eligibility': 'REVIEW_REQUIRED',
                    'reasons': ['QUALITY_EVIDENCE_MISSING'],
                    'binding_sha256': None, 'role': 'UNKNOWN',
                }
            if quality.get('policy') != policy:
                quality = dict(quality, eligibility='REVIEW_REQUIRED',
                               reasons=['QUALITY_REVIEW_REQUIRED'])
            dynamic_branch['quality'] = quality
        elif dynamic_branch['mode'] == 'limitation':
            # A pinned run with an explicitly unavailable dynamic branch has
            # no profile to invent. Preserve policy identity so reports do
            # not mistake it for a legacy or unconfigured run.
            dynamic_branch['quality'] = {
                'policy': policy, 'profile': None,
                'eligibility': 'UNAVAILABLE', 'reasons': [],
                'binding_sha256': None, 'role': 'UNKNOWN',
            }

    return {
        'branches': branches,
        'reasons': _reason_set_to_list(reasons),
        'reason_set': reasons,
        'reviews': reviews,
        'review_records': review_records,
        'gaps': gaps,
        'quality_policy': policy,
    }


def _record_ids_for(branches, review_records):
    return {
        'static': branches['static'].get('record_id'),
        'dynamic': branches['dynamic'].get('record_id'),
        'reviews': [archive['id'] for archive in review_records],
    }


def _verdict_refs(branches, review_records):
    refs = set()
    for stage in ('static', 'dynamic'):
        branch = branches[stage]
        archive = branch.get('archive')
        if archive is not None:
            if archive.get('record_ref'):
                refs.add(archive['record_ref'])
            if archive.get('manifest_ref'):
                refs.add(archive['manifest_ref'])
    for archive in review_records:
        refs.add(archive['record_ref'])
        refs.add(archive['manifest_ref'])
    return sorted(refs)


def _branch_status(branches):
    status = {}
    limitations = {}
    for stage in ('static', 'dynamic'):
        branch = branches[stage]
        quality = branch.get('quality')
        if (branch['mode'] == 'evidence' and isinstance(quality, Mapping)
                and quality.get('eligibility') == 'EXCLUDED'):
            status[stage] = 'BLOCKED'
            limitations[stage] = (
                'Dynamic evidence was excluded by the quality policy.')
        elif branch['mode'] == 'evidence':
            status[stage] = 'COMPLETED'
        elif branch['mode'] == 'limitation':
            limitation = branch['record']['limitation']
            status[stage] = limitation['status']
            limitations[stage] = limitation['reason']
    return status, limitations


def _decision_inputs(inputs):
    """Build scheduler inputs once for writing and read-only recomputation."""
    branches = inputs['branches']
    statuses, limitations = _branch_status(branches)
    static_verdict = (
        branches['static']['record']['static']['verdict']
        if branches['static']['mode'] == 'evidence' else None)
    reasons = list(inputs['reasons'])
    quality = branches['dynamic'].get('quality')
    excluded = (isinstance(quality, Mapping)
                and quality.get('eligibility') == 'EXCLUDED')
    if branches['dynamic']['mode'] == 'evidence':
        dynamic_record = branches['dynamic']['record']
        if (isinstance(quality, Mapping)
                and quality.get('eligibility') == 'REVIEW_REQUIRED'):
            code = ('QUALITY_EVIDENCE_MISSING'
                    if 'QUALITY_EVIDENCE_MISSING'
                    in quality.get('reasons', ())
                    else 'QUALITY_REVIEW_REQUIRED')
            if code not in reasons:
                reasons.append(code)
        assessment = {
            'verdict': None if excluded else
                dynamic_record['dynamic']['dynamic_verdict'],
            'evidence_conflict': (False if excluded else
                bool(dynamic_record['dynamic']['evidence_conflict'])),
            'review_reasons': reasons,
        }
    else:
        assessment = {
            'verdict': None, 'evidence_conflict': False,
            'review_reasons': reasons,
        }
    if 'EVIDENCE_CONFLICT' in inputs['reason_set']:
        assessment['evidence_conflict'] = True
    gaps = list(dict.fromkeys(inputs['gaps']))
    if isinstance(quality, Mapping):
        for reason in quality.get('reasons', ()):
            if not isinstance(reason, str):
                continue
            code = (reason if reason.startswith('QUALITY_')
                    else 'QUALITY_' + reason)
            if code not in gaps:
                gaps.append(code)
    return {
        'static_verdict': static_verdict,
        'assessment': assessment,
        'statuses': statuses,
        'limitations': limitations,
        'reasons': reasons,
        'gaps': gaps,
        'quality_excluded': excluded,
    }


def _pending_result(run_id, finding_id, status, *, branches, reasons, gaps,
                    reviews, pending, verdict=None):
    data = {
        'run_id': run_id,
        'finding_id': finding_id,
        'status': status,
        'verdict': verdict,
        'basis': 'NONE' if verdict == 'REVIEW' else None,
        'review_required': status == 'REVIEW_REQUIRED',
        'review_reasons': list(reasons),
        'missing_info': list(gaps),
        'reviews': reviews,
        'verdict_ref': None,
        'verdict_sha256': None,
        'changed': False,
        'idempotent': False,
        'persisted': False,
        'pending': list(pending),
        'record_ids': _record_ids_for(branches, []),
    }
    if branches['static']['mode'] == 'evidence':
        data['static_verdict'] = branches['static'].get('verdict')
        data['static_status'] = 'COMPLETED'
    elif branches['static']['mode'] == 'limitation':
        data['static_verdict'] = None
        data['static_status'] = branches['static']['record'][
            'limitation']['status']
        data['static_limitation'] = branches['static']['record'][
            'limitation']['reason']
    if branches['dynamic']['mode'] == 'evidence':
        quality = branches['dynamic'].get('quality')
        excluded = (isinstance(quality, Mapping)
                    and quality.get('eligibility') == 'EXCLUDED')
        data['dynamic_verdict'] = (None if excluded else
                                   branches['dynamic'].get('verdict'))
        data['dynamic_status'] = 'BLOCKED' if excluded else 'COMPLETED'
        if excluded:
            data['dynamic_limitation'] = (
                'Dynamic evidence was excluded by the quality policy.')
    elif branches['dynamic']['mode'] == 'limitation':
        data['dynamic_verdict'] = None
        data['dynamic_status'] = branches['dynamic']['record'][
            'limitation']['status']
        data['dynamic_limitation'] = branches['dynamic']['record'][
            'limitation']['reason']
    return data


def _final_data(run_id, finding_id, doc, *, changed, idempotent,
                record_ids, verdict_sha256):
    data = {
        'run_id': run_id,
        'finding_id': finding_id,
        'status': 'FINAL',
        'verdict': doc['verdict'],
        'basis': doc['basis'],
        'review_required': False,
        'review_reasons': list(doc.get('review_reasons', [])),
        'missing_info': list(doc.get('missing_info', [])),
        'reviews': doc['extensions']['reviews'],
        'evidence_conflict': doc['evidence_conflict'],
        'confidence': doc['confidence'],
        'verdict_ref': f'findings/{finding_id}/verdict.json',
        'verdict_sha256': verdict_sha256,
        'changed': changed,
        'idempotent': idempotent,
        'persisted': True,
        'pending': [],
        'record_ids': copy.deepcopy(record_ids),
        'static_verdict': doc.get('static_verdict'),
        'dynamic_verdict': doc.get('dynamic_verdict'),
        'static_status': doc.get('static_status'),
        'dynamic_status': doc.get('dynamic_status'),
    }
    if 'static_limitation' in doc:
        data['static_limitation'] = doc['static_limitation']
    if 'dynamic_limitation' in doc:
        data['dynamic_limitation'] = doc['dynamic_limitation']
    return data


def _build_final_document(finding, finding_id, branches, result,
                          reason_set, reviews, review_records, baseline=None):
    if baseline is None:
        baseline = {'fingerprint_mode': 'unbound', 'fingerprint': None}
    statuses, limitations = _branch_status(branches)
    static_branch = branches['static']
    dynamic_branch = branches['dynamic']
    if static_branch['mode'] == 'evidence':
        static_verdict = static_branch['record']['static']['verdict']
        static_confidence = static_branch['record']['static']['confidence']
    else:
        static_verdict = None
        static_confidence = 'LOW'
    dynamic_quality = dynamic_branch.get('quality')
    if (dynamic_branch['mode'] == 'evidence'
            and not (isinstance(dynamic_quality, Mapping)
                     and dynamic_quality.get('eligibility') == 'EXCLUDED')):
        dynamic_verdict = dynamic_branch['record']['dynamic'][
            'dynamic_verdict']
    else:
        dynamic_verdict = None
    evidence_conflict = 'EVIDENCE_CONFLICT' in reason_set
    doc = {
        'finding_id': finding_id,
        'version': finding['version'],
        'verdict': result['verdict'],
        'basis': result['basis'],
        'confidence': static_confidence,
        'static_verdict': static_verdict,
        'dynamic_verdict': dynamic_verdict,
        'static_status': statuses.get('static', 'COMPLETED'),
        'dynamic_status': statuses.get('dynamic', 'COMPLETED'),
        'evidence_conflict': evidence_conflict,
        'review_required': False,
        'review_reasons': list(result['review_reasons']),
        'missing_info': list(result['missing_info']),
        'refs': _verdict_refs(branches, review_records),
        'extensions': {
            'reviews': reviews,
            'evidence_record_ids': {
                'static': branches['static'].get('record_id'),
                'dynamic': branches['dynamic'].get('record_id'),
            },
            'review_record_ids': [
                archive['id'] for archive in review_records],
            'fingerprint_mode': baseline['fingerprint_mode'],
            'fingerprint': copy.deepcopy(baseline['fingerprint']),
        },
    }
    quality = branches['dynamic'].get('quality')
    if isinstance(quality, Mapping):
        doc['extensions']['quality'] = copy.deepcopy(quality)
    if 'static' in limitations:
        doc['static_limitation'] = limitations['static']
    if 'dynamic' in limitations:
        doc['dynamic_limitation'] = limitations['dynamic']
    return doc


def _judge_matches(stage_record, verdict_sha256, record_ids, review_ids):
    if stage_record.get('status') != 'COMPLETED':
        return False
    evidence = stage_record.get('evidence')
    return (isinstance(evidence, Mapping)
            and evidence.get('verdict_sha256') == verdict_sha256
            and evidence.get('evidence_record_ids') == record_ids
            and evidence.get('review_record_ids') == review_ids)


def _save_final_verdict(context, state_doc, finding_id, doc, record_ids,
                        review_ids, result):
    run_dir = Path(context['run_dir'])
    verdict_ref = f'findings/{finding_id}/verdict.json'
    verdict_path = run_dir / verdict_ref
    try:
        verdict_bytes = _serialize_bytes(doc)
    except (TypeError, ValueError, UnicodeError, RecursionError):
        _conflict('the final verdict cannot be serialized')
    verdict_sha256 = _sha256_hex(verdict_bytes)
    evidence_record_ids = record_ids
    try:
        existing_verdict = _read_bounded_regular(
            verdict_path, MAX_RECORD_BYTES)
    except FileNotFoundError:
        existing_verdict = None
    except (OSError, ValueError):
        _conflict('the stored verdict path is unsafe')
    judge_stage = _state_stage(state_doc, finding_id, 'judge')
    if (existing_verdict == verdict_bytes
            and _judge_matches(judge_stage, verdict_sha256,
                               evidence_record_ids, review_ids)):
        return _final_data(
            context['run_id'], finding_id, doc, changed=False,
            idempotent=True, record_ids=record_ids,
            verdict_sha256=verdict_sha256)

    state_path = Path(context['state_path'])
    try:
        old_state_bytes = state_path.read_bytes()
    except FileNotFoundError:
        _conflict('run state is missing or invalid')
    old_state = copy.deepcopy(state_doc)
    old_verdict = existing_verdict
    retraction = None
    try:
        if existing_verdict is not None:
            # The judge state archives the superseded evidence descriptor and
            # points at the content-addressed verdict body.  Preserve that
            # body before replacing the current verdict so re-resolving after
            # a history binding change does not leave a dangling history pin.
            retraction = _retract_verdict(
                run_dir, finding_id, state_doc=state_doc, force=True)
        _replace_regular_file(verdict_path, verdict_bytes)
        evidence = {
            'refs': [verdict_ref],
            'verdict_ref': verdict_ref,
            'verdict_sha256': verdict_sha256,
            'evidence_record_ids': copy.deepcopy(record_ids),
            'review_record_ids': list(review_ids),
        }
        if _stage_unbound(state_doc, 'judge'):
            evidence['fingerprint'] = _unbound_judge_fingerprint(
                finding_id, verdict_sha256)
        state.checkpoint(
            state_doc, finding_id, 'judge', 'COMPLETED', evidence=evidence,
            allow_unbound_fingerprint=True)
        state.validate_state(state_doc)
        state.save(state_path, state_doc)
    except BaseException:
        state_doc.clear()
        state_doc.update(old_state)
        try:
            if state_path.read_bytes() != old_state_bytes:
                _replace_regular_file(state_path, old_state_bytes)
        except (OSError, ValueError):
            pass
        if retraction is not None:
            _undo_retraction(retraction)
        else:
            _restore_file_bytes(verdict_path, old_verdict)
        raise
    return _final_data(
        context['run_id'], finding_id, doc, changed=True, idempotent=False,
        record_ids=record_ids, verdict_sha256=verdict_sha256)


def _retract_pending_verdict(context, state_doc, finding_id):
    """Make a pending/review route leave no final-looking artifact behind.

    A completed judge from an older version (or an invalid prior final) is
    reset through ``state.rerun`` so its evidence moves to judge history and
    report becomes pending.  The old verdict body is then moved to the
    documented content-addressed history path.  All changes roll back on a
    failure.  Returns True when a verdict body or state was changed.
    """
    run_dir = Path(context['run_dir'])
    state_path = Path(context['state_path'])
    judge = _state_stage(state_doc, finding_id, 'judge')
    reset = (judge.get('status') != 'PENDING'
             or judge.get('evidence') is not None)
    if reset:
        try:
            old_state_bytes = state_path.read_bytes()
        except FileNotFoundError:
            _conflict('run state is missing or invalid')
        old_state = copy.deepcopy(state_doc)
        retraction = None
        try:
            state.rerun(state_doc, finding_id, 'judge')
            state.validate_state(state_doc)
            state.save(state_path, state_doc)
            retraction = _retract_verdict(
                run_dir, finding_id, state_doc=state_doc, force=True)
        except BaseException:
            _undo_retraction(retraction)
            state_doc.clear()
            state_doc.update(old_state)
            try:
                if state_path.read_bytes() != old_state_bytes:
                    _replace_regular_file(state_path, old_state_bytes)
            except (OSError, ValueError):
                pass
            raise
        return True
    return _retract_verdict(
        run_dir, finding_id, state_doc=state_doc, force=True) is not None


def resolve_verdict(finding_id, *, project=None, output=None, run_id=None,
                    cwd=None, environ=None):
    """Read archived evidence and finalize one finding when the gate allows."""
    if (not isinstance(finding_id, str)
            or FINDING_ID_RE.fullmatch(finding_id) is None):
        _bad('invalid finding id')
    context = run_store.locate_run(
        project=project, output=output, run_id=run_id, cwd=cwd,
        environ=environ)
    workspace = Path(context['workspace_root'])
    with run_store.workspace_lock(workspace):
        context = run_store.locate_run(
            project=project, output=output, run_id=run_id, cwd=cwd,
            environ=environ)
        state_doc = context['state']
        run_dir = Path(context['run_dir'])
        if finding_id not in state_doc['findings']:
            _missing('the requested finding was not found')
        from cli_intake import load_finding
        finding = load_finding(run_dir, finding_id)
        inputs = _collect_verdict_inputs(
            run_dir, state_doc, finding, finding_id)
        branches = inputs['branches']
        decision = _decision_inputs(inputs)
        reasons = inputs['reasons']
        gaps = decision['gaps']
        reviews = inputs['reviews']
        review_records = inputs['review_records']
        missing_stages = [
            stage for stage in ('static', 'dynamic')
            if branches[stage]['mode'] == 'missing']

        if missing_stages:
            if reasons and reviews == 0:
                _retract_pending_verdict(context, state_doc, finding_id)
                return _pending_result(
                    context['run_id'], finding_id, 'REVIEW_REQUIRED',
                    branches=branches, reasons=reasons, gaps=gaps,
                    reviews=reviews,
                    pending=[{'stage': stage, 'action': 'independent_review'}
                             for stage in missing_stages],
                    verdict='REVIEW')
            _retract_pending_verdict(context, state_doc, finding_id)
            return _pending_result(
                context['run_id'], finding_id, 'PENDING', branches=branches,
                reasons=reasons, gaps=gaps, reviews=reviews,
                pending=[{'stage': stage,
                          'action': 'archive_evidence_or_limitation'}
                         for stage in missing_stages])

        if (decision.get('quality_excluded')
                and decision['reasons'] and reviews == 0):
            # Excluding dynamic evidence must not erase a conflict or an
            # explicit review trigger already recorded for this finding.
            _retract_pending_verdict(context, state_doc, finding_id)
            return _pending_result(
                context['run_id'], finding_id, 'REVIEW_REQUIRED',
                branches=branches, reasons=decision['reasons'],
                gaps=decision['gaps'], reviews=reviews,
                pending=[{'stage': 'judge',
                          'action': 'independent_review'}],
                verdict='REVIEW')
        result = scheduler.final_decision(
            decision['static_verdict'], decision['assessment'],
            reviews=reviews, missing_info=decision['gaps'],
            limitations=decision['limitations'],
            branch_statuses=decision['statuses'])

        if result['verdict'] == 'REVIEW' or result['review_required']:
            _retract_pending_verdict(context, state_doc, finding_id)
            return _pending_result(
                context['run_id'], finding_id, 'REVIEW_REQUIRED',
                branches=branches, reasons=result['review_reasons'],
                gaps=result['missing_info'], reviews=reviews,
                pending=[{'stage': 'judge',
                          'action': 'independent_review'}],
                verdict='REVIEW')

        doc = _build_final_document(
            finding, finding_id, branches, result, inputs['reason_set'],
            reviews, review_records,
            baseline=_state_baseline_snapshot(state_doc))
        import cli_history
        history_binding = cli_history.verdict_history_binding(
            run_dir, finding_id, finding.get('version'))
        doc['extensions']['history_binding'] = history_binding
        try:
            intake.validate_verdict(doc)
        except (ValidationError, ValueError, TypeError, KeyError):
            _conflict('the final verdict does not satisfy its schema')
        record_ids = _record_ids_for(branches, review_records)
        review_ids = [archive['id'] for archive in review_records]
        return _save_final_verdict(
            context, state_doc, finding_id, doc, record_ids, review_ids, result)


def adopt_orphan_archives(run_dir, state_doc):
    """Adopt finally-valid unreferenced evidence archives on pristine stages.

    A process death between the archive rename and ``state.save`` leaves a
    fully validated archive that state never recorded.  Task 4's retry adopts
    it when the target stage is pristine; ``rtc resume`` uses the same rule
    here.  Only an archive whose record id/kind/version matches the finding
    and whose target stage is still the untouched PENDING shape is adopted.
    Superseded/review archives are untouched, and nothing is deleted.  State
    is mutated in memory only; the caller saves it once.
    """
    import cli_intake

    repairs = []
    for record_id in _iter_archive_ids(run_dir):
        archive = _inspect_archive(run_dir, record_id)
        if not archive.get('valid'):
            continue
        record = archive.get('record')
        kind = archive.get('kind')
        finding_id = record.get('finding_id')
        if finding_id not in state_doc.get('findings', {}):
            continue
        try:
            finding = cli_intake.load_finding(run_dir, finding_id)
        except Exception:
            continue
        if record.get('version') != finding.get('version'):
            continue
        if kind in ('static', 'dynamic'):
            stage = kind
        elif kind == 'limitation':
            limitation = record.get('limitation')
            if not isinstance(limitation, Mapping):
                continue
            stage = limitation.get('branch')
            if stage not in ('static', 'dynamic'):
                continue
            if limitation.get('status') not in state.LIMITATION_STATUSES:
                continue
        else:
            # Independent reviews have no state commit and are dealt with by
            # verdict resolution; they are never "adopted".
            continue
        if not _can_adopt_existing_archive(
                state_doc, finding_id, stage, record_id):
            continue
        # An archive is only adoptable under the exact baseline it was
        # created with.  Refusing leaves the archive untouched; the caller
        # can archive a new record id under the current baseline.
        if not _archive_baseline_matches(state_doc, archive):
            continue
        try:
            _update_branch_state(
                state_doc, finding_id, record, kind,
                archive['record_sha256'], archive['manifest_sha256'])
            state.validate_state(state_doc)
        except (ValueError, TypeError, KeyError):
            continue
        stage_record = _state_stage(state_doc, finding_id, stage)
        repairs.append({
            'kind': 'evidence_adopt',
            'finding_id': finding_id,
            'stage': stage,
            'record_id': record_id,
            'record_kind': kind,
            'status': stage_record['status'],
            'evidence_version': stage_record['evidence_version'],
        })
    return repairs


__all__ = [
    'ARCHIVE_VERSION',
    'MAX_RECORD_BYTES',
    'MAX_ARTIFACT_BYTES',
    'archive_evidence',
    'resolve_verdict',
    'adopt_orphan_archives',
    'load_archived_record',
    'list_archived_records',
]

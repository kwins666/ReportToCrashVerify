"""Durable run workspaces, atomic checkpoints, and evidence cache invalidation.

This module manages JSON data and workspace paths only.  It never starts a
process, reads project source, or writes evidence/report artifacts.  A state
is always a plain JSON-safe mapping.  Every state-changing helper mutates
that mapping, accepts an optional ``path`` and writes the complete checkpoint
atomically when ``path`` is supplied.  Helpers return the same state object.
If validation or ``save`` fails, a mutating helper restores the supplied
state mapping to its pre-call contents and re-raises (references to nested
containers held by the caller are not rewritten in place).

Workspace and path helpers
--------------------------
``create_run(root, timestamp=None, *, fingerprint=None)``
    Create a fresh ``<root>/.report-to-crash-verify/runs/<run-id>/`` with
    ``input/``, ``logs/``, ``findings/`` and ``reports/``, and save its initial
    ``state.json``.  A supplied timestamp is a ``datetime`` or an exact
    ``YYYYMMDD-HHMMSS`` string; collisions never reuse a run and take the
    unique suffixes ``-1``, ``-2``, ...  It returns a JSON-serializable dict
    with absolute string paths ``root``, ``run_dir``, ``state_path``, plus
    ``run_id`` and the already-saved ``state`` mapping.
    If creating the child directories or saving ``state.json`` fails, only
    the directory just created by this call is removed (cleanup errors are
    ignored) before the error is re-raised; the same run ID/suffix remains
    available to the next call and other runs are untouched.

``relative_parts(ref)``, ``workspace_path(root, ref, *, must_exist=False)``
    Use these for source and evidence references.  ``relative_parts`` rejects
    non-strings, absolute/drive/UNC paths, empty segments and ``..``
    traversal (harmless ``.`` segments are normalized out), control
    characters, backslashes and separator look-alikes, and literal or
    (repeatedly) percent-encoded separators/traversal.  Normal Unicode paths
    and spaces work.  ``workspace_path`` joins the literal segments beneath a
    resolved authorized root, resolves symlinks and rejects every result
    outside that root (including symlinks to not-yet-existing outside
    targets).  The target does not need to exist; ``must_exist=True`` checks
    existence.  It returns a resolved absolute ``Path``.  ``evidence_path``
    is a semantic alias.  Links that stay inside the root are allowed.  This
    is a path-checking helper, not a filesystem-race or process-sandbox
    mechanism: use it with the trusted single-writer workspace model.

``finding_dir(run_dir, finding_id, *, create=False)``
    Return ``run_dir/findings/<validated-id>``.  ``create=True`` creates the
    directory safely; an escaping symlink is rejected.  ``validate_finding_id``
    accepts only 1-128 character ``[A-Za-z0-9_-]`` IDs starting alphanumeric.

``save(path, value)`` and ``load(path)`` / ``load_state(path)``
    ``save`` validates JSON safety first (string mapping keys, finite numbers,
    no cycles, UTF-8 strings), then writes deterministic UTF-8 JSON
    (``ensure_ascii=False``, ``allow_nan=False``, sorted keys, final newline).
    It creates missing parents, writes a unique temporary file in the same
    directory, flushes and ``fsync``s it, sets new files to 0o600 (preserving
    an existing regular file's mode), and installs it with ``os.replace``.
    Serialization/write/replace failures keep the old destination and clean
    the temporary file.  A symlink, directory or other special target is
    rejected with ``ValueError``.  ``load_state`` rejects invalid JSON and
    structurally invalid state.

State schema (version 1)
------------------------
::

    {
      "version": 1,
      "run_id": <safe string or null>,
      "fingerprint": <fingerprint mapping or null>,
      "findings": {
        "FIND-001": {
          "stages": {
            "static": <stage>, "dynamic": <stage>,
            "judge": <stage>, "report": <stage>
          }
        }
      }
    }

Each stage mapping has exactly these keys::

    {
      "status": "PENDING" | "RUNNING" | "COMPLETED" | "BLOCKED" |
                "FAILED" | "SKIPPED" | "INTERRUPTED",
      "attempt": 0,                 # RUNNING and direct COMPLETED each count
      "evidence_version": 0,        # last allocated version, monotonic
      "fingerprint": null,          # stage-scoped digest or null
      "evidence": null,             # or versioned evidence mapping below
      "error": null,                # optional JSON-safe error data
      "history": []                 # archived prior evidence mappings
    }

Versioned evidence is ``{"version": <positive int>, "fingerprint":
<"sha256:...">, "refs": [<non-blank strings>], ...extra JSON-safe metadata}``.
Its version must equal the stage's ``evidence_version`` and its fingerprint
must equal the stage-scoped current fingerprint.  ``refs`` are opaque
references here; resolve path-like refs through ``evidence_path`` and do not
guess their base directory.  A COMPLETED stage always has evidence;
``complete_stage``/``checkpoint`` only create COMPLETED evidence with a
non-empty ``refs`` list.  ``validate_state`` still structurally accepts
legacy COMPLETED evidence with empty refs, but ``stage_is_reusable`` never
reuses it.  Archive entries in ``history`` are old evidence mappings,
retained forever when a rerun/invalidation clears a stage.
``evidence_version`` never decreases, so artifacts of different versions
cannot be mistaken for one another.
``validate_state(state)`` checks structure, IDs, statuses, counters, types,
JSON safety and local evidence/version consistency.  A malformed, stale or
unknown-version state fingerprint is not structurally fatal; it simply makes
``stage_is_current`` false so it can never authorize reuse.

Stage and resume API
--------------------
``new_state(*, run_id=None, fingerprint=None)`` creates an empty state.
``add_finding(state, finding_id, *, path=None)`` adds all four PENDING stages.

``checkpoint(state, finding_id, stage, status, *, evidence=<unset>,
error=<unset>, path=None)`` applies a transition.  ``PENDING`` is forbidden
here because resetting must propagate to dependents: use ``rerun``.  Entering
``RUNNING`` increments ``attempt``; every upstream transition archives and
resets its downstream stages, so stale completed dependents never survive.
A direct ``COMPLETED`` transition that did not pass through RUNNING also
increments ``attempt`` once.  ``COMPLETED`` requires versioned evidence with
at least one non-empty ref; supplied evidence without version/fingerprint is
stamped with the next version and current stage fingerprint.  Explicit
versions/fingerprints must match, or ``ValueError`` is raised.  Prior
evidence moves to ``history`` rather than being overwritten.  ``error`` and
all metadata must be JSON-safe.

``begin_stage(state, finding_id, stage, *, path=None)`` is the RUNNING
shortcut.  ``complete_stage(state, finding_id, stage, *, refs=None,
evidence=None, path=None)`` stamps COMPLETED evidence; pass ``refs`` or put
them inside ``evidence``, not both, and at least one non-blank ref is
required.

``recover(state, *, path=None)`` changes every stale RUNNING stage to
INTERRUPTED (idempotently) and saves when given a path.  It does not erase
evidence or reschedule anything; after recovery use ``ready_actions`` to see
which actions are executable.  The explicit rerun helper is
``rerun(state, finding_id, stages, *, path=None)``.  It
accepts one stage name or an iterable.  Its closure is:
static -> static, judge, report; dynamic -> dynamic, judge, report;
judge -> judge, report; report -> report.  Rerunning one branch preserves
the other branch's completed evidence.  ``rerun(state, fid, "report")`` is
the render-only action: static, dynamic and judge remain untouched and tests
are not scheduled or re-run.  ``rerun_stage`` is the one-stage shortcut.

``next_actions(state, finding_id=None)`` returns a list of
``(finding_id, stage)`` pairs in finding insertion and ``STAGES`` order for
stages whose status is PENDING or INTERRUPTED.  Completed stages are never
duplicated.  FAILED/BLOCKED/SKIPPED need an explicit ``rerun`` and are not
silently rescheduled.  This is a work list, not judge/report readiness: the
scheduling helper is ``ready_actions`` (below), which requires both evidence
branches to be resolved before judge and a current completed judge before
report.

``stage_is_current(state, finding_id, stage)`` is the structural/fingerprint
gate, not an artifact reuse gate.  It is true only for COMPLETED,
version-consistent evidence whose stored stage and evidence fingerprints
equal the stage-scoped digest of the state's current valid fingerprint.
Judge additionally requires both static and dynamic branches to be
``branch_resolved``; report additionally requires a current COMPLETED judge.
Any missing/stale/unknown-version or malformed fingerprint returns ``False``.

``branch_resolved(state, finding_id, stage)`` (static/dynamic only) is true
for current COMPLETED evidence or an explicit terminal limitation status
FAILED/SKIPPED/BLOCKED whose stage fingerprint matches the current baseline
and whose ``error`` records a nonblank limitation (a nonblank string, or a
mapping with a nonblank ``message``/``reason``/``limitation``/``detail``/
``details``/``error``/``summary`` string).  PENDING, RUNNING and INTERRUPTED
are unresolved, as is a terminal status without a recorded reason.  A
limitation resolves a branch for judge/report readiness only; it is never
evidence success and is never directly reusable.

``stage_is_reusable(state, run_dir, finding_id, stage, *, validator=None)``
is the artifact-backed reuse gate.  It requires ``stage_is_current`` AND
COMPLETED evidence with a non-empty ``refs`` list, where every ref resolves
through ``workspace_path(run_dir, ref, must_exist=True)`` inside ``run_dir``
to an existing regular non-empty file (symlink escapes are rejected).  The
optional callable is invoked for each such path as
``validator(path, stage, evidence)`` with a JSON-safe copy of the evidence
(version/fingerprint included); a false-y result or exception rejects reuse.
Only current COMPLETED evidence can be reusable.

``ready_actions(state, finding_id=None)`` returns only executable
PENDING/INTERRUPTED ``(finding_id, stage)`` items in the same order/filter
shape as ``next_actions``: static/dynamic always; judge only when both
branches are ``branch_resolved``; report only when judge is current
COMPLETED evidence.  It is structural readiness only; call
``stage_is_reusable`` with ``run_dir`` before actually reusing artifacts.

Cache fingerprints and invalidation
-----------------------------------
``fingerprint(*, input_report_digest, source_revision, working_tree_digest,
build_config_digest, environment_digest, skill_version, config_version,
static_input_digest=None, dynamic_input_digest=None)`` builds a versioned
cache key.  All seven required values must be non-blank strings; sentinel
values such as ``"unknown"``, missing fields and wrong types raise
``ValueError``.  ``working_tree_digest`` must be a digest of the relevant
working-tree diff including relevant untracked files, collected by the
caller without executing commands inside this module.  ``digest_value(value)``
is a canonical JSON SHA-256 helper for such digest inputs.

The returned mapping has ``version``, all fields and ``digest`` (SHA-256 of
canonical JSON).  ``validate_fingerprint`` validates/rejects tampering,
unknown versions, extra/missing fields and sentinel values.
``stage_fingerprint(fp, stage)`` returns the digest stamped on evidence:
static depends on every field except ``dynamic_input_digest``; dynamic
depends on every field except ``static_input_digest``; judge and report
depend on all fields.  Thus only an explicitly scoped one-branch change can
preserve the independent branch's evidence.  Every other required field
(input report, source revision, working-tree diff, build config,
environment, skill/config versions) affects both branches.  Judge/report are
downstream of both.

``invalidate(state, old_fingerprint, new_fingerprint, *, changed_inputs=None,
path=None)`` compares valid v1 keys and the state's current fingerprint.  It
detects changed fields and propagates through the dependency closure,
archiving old evidence and saving if requested.  ``changed_inputs`` may name
affected stages/inputs (a string or iterable): ``"static"`` and ``"dynamic"``
are branch-scoped, ``"report"`` only report; any fingerprint input name such
as ``"source_revision"`` or ``"environment_digest"`` means both branches;
unknown names and unknown impact conservatively mean both.  Explicit
declarations are unioned with fields actually detected as changed, so a
too-narrow declaration cannot preserve stale evidence.  ``"judge"`` resets
judge/report.  Global field changes invalidate both branches.

If the new fingerprint is missing/malformed/unknown-version, or the state
fingerprint differs from both the old and new baselines, all stages go to
PENDING; the state stores a valid new fingerprint or ``None`` if none is
valid.  Replaying a valid old -> new transition once the state already has
the valid new baseline is idempotent: stages already recorded against the new
baseline are preserved, only records stale against it are reset, and the
original ``changed_inputs`` is not applied again.  When ``new`` is already
current and ``old`` is absent/unusable or equal to ``new``, explicit
``changed_inputs`` declarations are honoured (and stale records reset); use
that form for intentional same-baseline invalidation.
``invalidate_stages(state, changed_inputs, *, fingerprint_value=<unset>,
path=None)`` is the explicit-input variant; it always applies explicit
declarations (it does not infer replay) and also resets records stale against
a valid baseline.  With a valid current baseline it applies declared and
detected differences; without one it invalidates everything.  A
missing/invalid supplied new fingerprint clears the state fingerprint.  In
both helpers reset stages keep their ``evidence_version``/``attempt``/
``history``, and resets propagate to downstream dependents.

Recommended Task 8/9 flow: create a run (optionally with a baseline
fingerprint), add findings, call ``finding_dir(..., create=True)`` and
persist artifacts under it, then use ``begin_stage``/``complete_stage`` with
``path=state_path`` for every checkpoint, with explicit non-empty evidence
refs.  After restart call ``load_state`` then
``recover(state, path=state_path)`` and consume ``ready_actions`` for
executable work (``next_actions`` remains the unpruned worklist).  Before
reusing an existing stage check ``stage_is_reusable(state, run_dir,
finding_id, stage, validator=...)``; it verifies refs and artifact files and
lets the per-stage validator confirm content/version/fingerprint.  Treat a
branch as ready for judge when ``branch_resolved`` is true; terminal
limitations with a nonblank reason resolve readiness but are never reusable
as evidence.  After checking new inputs with ``fingerprint`` call
``invalidate`` (old/new); a replay at the new baseline preserves work
completed there and resets only stale records.  For an explicit rerender
only, call ``rerun(..., stages="report")``.  The caller supplies the
validator and executes tests/renders; this module never does either.
"""

import hashlib
import json
import math
import ntpath
import os
import posixpath
import re
import shutil
import stat
import tempfile
import urllib.parse
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path


_MAX_JSON_DEPTH = 256
_STATE_VERSION = 1
_STAGES = ('static', 'dynamic', 'judge', 'report')
_STATUSES = ('PENDING', 'RUNNING', 'COMPLETED', 'BLOCKED', 'FAILED',
             'SKIPPED', 'INTERRUPTED')
_ODD_SEPARATORS = frozenset(
    '\\\u2215\u2044\u29f5\uff0f\uff3c\uff5c\ufe68\u2216')
_RUN_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
_FINDING_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z')
_TIMESTAMP_RE = re.compile(r'\d{8}-\d{6}\Z')

STATE_VERSION = _STATE_VERSION
STAGES = _STAGES
STATUSES = _STATUSES
LIMITATION_STATUSES = ('FAILED', 'SKIPPED', 'BLOCKED')
FINGERPRINT_VERSION = 1
REQUIRED_FINGERPRINT_FIELDS = (
    'input_report_digest', 'source_revision', 'working_tree_digest',
    'build_config_digest', 'environment_digest', 'skill_version',
    'config_version',
)
OPTIONAL_FINGERPRINT_FIELDS = ('static_input_digest', 'dynamic_input_digest')
FINGERPRINT_FIELDS = (REQUIRED_FINGERPRINT_FIELDS
                      + OPTIONAL_FINGERPRINT_FIELDS)
_UNKNOWN_FINGERPRINT_VALUES = frozenset({
    'unknown', 'none', 'null', 'n/a', 'na', 'unavailable', 'not_available',
    'tbd', '?',
})
STAGE_DEPENDENCIES = {
    'static': ('judge', 'report'),
    'dynamic': ('judge', 'report'),
    'judge': ('report',),
    'report': (),
}
STAGE_DEPENDS_ON = {
    'static': (),
    'dynamic': (),
    'judge': ('static', 'dynamic'),
    'report': ('judge',),
}
_UNSET = object()
_LIMITATION_TEXT_KEYS = (
    'message', 'reason', 'limitation', 'detail', 'details', 'error', 'summary',
)


def _check_text(value, label='string'):
    try:
        value.encode('utf-8')
    except UnicodeEncodeError:
        raise ValueError(f'{label} must be valid UTF-8 text') from None


def _json_safe_copy(value, active=None, depth=0):
    """Return a plain JSON-safe copy, rejecting ambiguous or non-finite data."""
    if depth > _MAX_JSON_DEPTH:
        raise ValueError('JSON value is nested too deeply')
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        _check_text(value)
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError('JSON numbers must be finite')
        return value
    if isinstance(value, (list, tuple, Mapping)):
        if active is None:
            active = set()
        marker = id(value)
        if marker in active:
            raise ValueError('JSON value must not contain a cycle')
        active.add(marker)
        try:
            if isinstance(value, Mapping):
                result = {}
                for key, item in value.items():
                    if not isinstance(key, str):
                        raise ValueError('JSON object keys must be strings')
                    _check_text(key, 'JSON object key')
                    result[key] = _json_safe_copy(item, active, depth + 1)
                return result
            return [_json_safe_copy(item, active, depth + 1) for item in value]
        finally:
            active.remove(marker)
    raise ValueError(
        f'value of type {type(value).__name__} is not JSON-safe')


def _serialize(value):
    safe = _json_safe_copy(value)
    try:
        return (json.dumps(safe, ensure_ascii=False, allow_nan=False,
                           sort_keys=True, indent=2) + '\n').encode('utf-8')
    except (TypeError, ValueError, RecursionError, OverflowError,
            UnicodeError) as exc:
        raise ValueError(f'value cannot be serialized as JSON: {exc}') from None


def digest_value(value):
    """Return a stable ``sha256:`` digest of any JSON-safe value.

    Values are copied to canonical compact JSON (sorted keys, UTF-8, no NaN)
    before hashing.  Callers can use this helper to fingerprint an input
    report, build configuration, environment description, or a working-tree
    diff that was collected separately without invoking any process here.
    """
    safe = _json_safe_copy(value)
    try:
        raw = json.dumps(safe, ensure_ascii=False, allow_nan=False,
                         sort_keys=True, separators=(',', ':')).encode('utf-8')
    except (TypeError, ValueError, RecursionError, OverflowError,
            UnicodeError) as exc:
        raise ValueError(f'value cannot be fingerprinted: {exc}') from None
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def _fingerprint_body(values):
    body = {'version': FINGERPRINT_VERSION}
    body.update(values)
    return json.dumps(body, ensure_ascii=False, allow_nan=False,
                      sort_keys=True, separators=(',', ':')).encode('utf-8')


def _check_fingerprint_value(field, value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f'fingerprint field {field} needs a non-blank string')
    if value != value.strip():
        raise ValueError(f'fingerprint field {field} has surrounding whitespace')
    _check_text(value, f'fingerprint field {field}')
    if value.casefold() in _UNKNOWN_FINGERPRINT_VALUES:
        raise ValueError(f'fingerprint field {field} is unknown; no reuse is safe')


def fingerprint(*, input_report_digest=None, source_revision=None,
                working_tree_digest=None, build_config_digest=None,
                environment_digest=None, skill_version=None,
                config_version=None, static_input_digest=None,
                dynamic_input_digest=None):
    """Build a versioned, canonical cache-key record for one input snapshot.

    All seven required fields must be non-blank strings; ``None``, missing
    or sentinel values such as ``"unknown"`` are rejected.  Callers collect
    these values up front (report digest, source revision, digest of the
    working-tree diff including relevant untracked files, build configuration
    digest, environment digest, skill version and configuration version).
    Digests can be produced with :func:`digest_value`.

    The two optional scoped fields let a caller declare that only one
    evidence branch's exclusive input changed; they default to ``None``.
    The returned mapping has ``version``, every field and a ``digest`` that
    is the SHA-256 of canonical JSON over the version and fields.  All
    global fields affect both evidence branches; scoped fields only affect
    their branch.  :func:`stage_fingerprint` turns this into the digest
    stamped on each stage's evidence.
    """
    values = {
        'input_report_digest': input_report_digest,
        'source_revision': source_revision,
        'working_tree_digest': working_tree_digest,
        'build_config_digest': build_config_digest,
        'environment_digest': environment_digest,
        'skill_version': skill_version,
        'config_version': config_version,
        'static_input_digest': static_input_digest,
        'dynamic_input_digest': dynamic_input_digest,
    }
    for field in REQUIRED_FINGERPRINT_FIELDS:
        _check_fingerprint_value(field, values[field])
    for field in OPTIONAL_FINGERPRINT_FIELDS:
        if values[field] is not None:
            _check_fingerprint_value(field, values[field])
    result = {'version': FINGERPRINT_VERSION}
    result.update(values)
    result['digest'] = 'sha256:' + hashlib.sha256(
        _fingerprint_body(values)).hexdigest()
    return result


def validate_fingerprint(value):
    """Validate and return an independent copy of a v1 fingerprint mapping.

    Missing required fields, unknown versions or keys, sentinel values and a
    digest that does not cover the supplied fields raise ``ValueError``.
    This is a structural check of the cache key; whether stored evidence is
    still current is decided structurally by :func:`stage_is_current`, and
    whether its artifacts are reusable by :func:`stage_is_reusable`.
    """
    if not isinstance(value, Mapping):
        raise ValueError('fingerprint must be a mapping')
    allowed = set(FINGERPRINT_FIELDS) | {'version', 'digest'}
    if set(value) - allowed:
        raise ValueError('fingerprint contains unknown fields')
    if set(REQUIRED_FINGERPRINT_FIELDS) - set(value):
        raise ValueError('fingerprint is missing required fields')
    version = value.get('version')
    if (not isinstance(version, int) or isinstance(version, bool)
            or version != FINGERPRINT_VERSION):
        raise ValueError('unknown fingerprint version')
    normalized = {'version': FINGERPRINT_VERSION}
    for field in REQUIRED_FINGERPRINT_FIELDS:
        _check_fingerprint_value(field, value[field])
        normalized[field] = value[field]
    for field in OPTIONAL_FINGERPRINT_FIELDS:
        item = value.get(field)
        if item is not None:
            _check_fingerprint_value(field, item)
        normalized[field] = item
    digest = value.get('digest')
    if not isinstance(digest, str):
        raise ValueError('fingerprint needs a digest string')
    expected = 'sha256:' + hashlib.sha256(
        _fingerprint_body({field: normalized[field]
                           for field in FINGERPRINT_FIELDS})).hexdigest()
    if digest != expected:
        raise ValueError('fingerprint digest does not match its fields')
    normalized['digest'] = digest
    return normalized


_STAGE_FINGERPRINT_FIELDS = {
    'static': tuple(field for field in FINGERPRINT_FIELDS
                    if field != 'dynamic_input_digest'),
    'dynamic': tuple(field for field in FINGERPRINT_FIELDS
                     if field != 'static_input_digest'),
    'judge': FINGERPRINT_FIELDS,
    'report': FINGERPRINT_FIELDS,
}


def stage_fingerprint(value, stage):
    """Return the input-scoped digest stamped on one stage's evidence.

    Static evidence ignores dynamic-only scoped input and dynamic evidence
    ignores static-only scoped input, so an explicitly declared one-branch
    change can preserve the other branch.  Judge and report depend on both
    branches and every global field.  The stage name is part of the hashed
    canonical body, so evidence from different stages cannot be swapped.
    Unknown stages or invalid fingerprints raise ``ValueError``.
    """
    if stage not in _STAGES:
        raise ValueError('unknown stage')
    normalized = validate_fingerprint(value)
    body = {
        'kind': 'report-to-crash-verify/stage-evidence',
        'version': normalized['version'],
        'stage': stage,
    }
    body.update({field: normalized[field]
                 for field in _STAGE_FINGERPRINT_FIELDS[stage]})
    raw = json.dumps(body, ensure_ascii=False, allow_nan=False,
                     sort_keys=True, separators=(',', ':')).encode('utf-8')
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def save(path, value):
    """Atomically write ``value`` as deterministic UTF-8 JSON to ``path``.

    The target must be a regular file or not exist; a symlink, directory or
    other special file at ``path`` is rejected with ``ValueError``.  Missing
    parent directories are created.  Serialization and validation happen
    before touching the destination, and a unique temporary file in the same
    directory is written, flushed, ``fsync``'d and installed with
    ``os.replace``.  A failure before the replace leaves the old file
    unchanged and removes the temporary file.  New files have mode 0o600;
    an existing file's permission bits are preserved.
    """
    path = Path(path)
    payload = _serialize(value)

    try:
        old = os.lstat(path)
    except FileNotFoundError:
        old = None
    except NotADirectoryError:
        raise ValueError('state path has a non-directory parent') from None
    if old is not None:
        if stat.S_ISLNK(old.st_mode):
            raise ValueError('refusing to save through a symlink')
        if not stat.S_ISREG(old.st_mode):
            raise ValueError('state path must be a regular file')
        mode = stat.S_IMODE(old.st_mode)
    else:
        mode = 0o600

    parent = path.parent
    if parent.exists() and not parent.is_dir():
        raise ValueError('state path parent is not a directory')
    parent.mkdir(parents=True, exist_ok=True)

    fd, temp_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=str(parent))
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(payload)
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


def _check_plain_ref(ref):
    if not isinstance(ref, str):
        raise ValueError('path reference must be a string')
    if not ref.strip() or ref != ref.strip():
        raise ValueError('path reference must be a non-blank relative path')
    _check_text(ref)
    if any(ord(char) < 32 or ord(char) == 127 or char in _ODD_SEPARATORS
           for char in ref):
        raise ValueError('path reference contains a control or odd separator')
    if (posixpath.isabs(ref) or ntpath.isabs(ref)
            or ntpath.splitdrive(ref)[0]):
        raise ValueError('path reference must be relative')


def _ref_segments(ref):
    parts = []
    for part in ref.split('/'):
        if not part:
            raise ValueError('path reference has an empty segment')
        if part == '..':
            raise ValueError('path reference must not contain parent traversal')
        if part == '.':
            continue
        parts.append(part)
    return tuple(parts)


def relative_parts(ref):
    """Validate a project-relative reference and return its literal segments.

    Absolute paths, drive/UNC names, empty segments, ``..`` traversal
    (harmless ``.`` segments are normalized out), backslashes, control
    characters, Unicode separator look-alikes, and
    percent-encoded separators or traversal (including repeated encoding) are
    rejected with ``ValueError``.  Ordinary Unicode and spaces are accepted.
    The returned segments are the literal path components, not a percent
    decoding, so the caller can safely join them below an authorized root.
    """
    _check_plain_ref(ref)
    original_segments = _ref_segments(ref)
    current = ref
    for _ in range(8):
        if '%' not in current:
            break
        try:
            decoded = urllib.parse.unquote(current, errors='strict')
        except UnicodeDecodeError:
            raise ValueError('path reference has invalid percent encoding') from None
        if decoded == current:
            break
        if (decoded.count('/') != ref.count('/') or '\\' in decoded
                or any(char in _ODD_SEPARATORS for char in decoded)):
            raise ValueError('path reference contains an encoded separator')
        _check_plain_ref(decoded)
        _ref_segments(decoded)
        current = decoded
    else:
        raise ValueError('path reference has ambiguous nested encoding')
    return original_segments


def workspace_path(root, ref, *, must_exist=False):
    """Resolve a project-relative reference inside an authorized root.

    The target need not exist.  Existing symlinks and symlinked parents are
    followed and the final resolved path must stay inside ``root``; symlinks
    that escape it raise ``ValueError`` even when their target is missing.
    With ``must_exist=True`` a missing target raises ``FileNotFoundError``.
    The returned path is absolute and resolved.  Use this helper for source
    and evidence references; never join an untrusted reference directly.
    """
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError('authorized root must be a directory')
    parts = relative_parts(ref)
    candidate = root.joinpath(*parts)
    try:
        resolved = candidate.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise ValueError(f'cannot safely resolve path reference: {exc}') from None
    if not resolved.is_relative_to(root):
        raise ValueError('path reference escapes the authorized root')
    if must_exist and not resolved.exists():
        raise FileNotFoundError(ref)
    return resolved


# The semantic alias used when the reference points at a saved evidence file.
evidence_path = workspace_path


def _ensure_directory(root, ref):
    target = workspace_path(root, ref)
    if target.exists():
        if not target.is_dir():
            raise ValueError('workspace path exists and is not a directory')
        return target
    # Path-safety problems are ValueErrors raised by workspace_path or the
    # post-check below.  Actual I/O failures (permission denied, read-only or
    # full filesystem) keep their OSError type so callers can report IO_ERROR
    # instead of misclassifying them as an unsafe workspace.
    target.mkdir(parents=True, exist_ok=True)
    if not target.is_dir() or not target.resolve().is_relative_to(root):
        raise ValueError('workspace directory escaped the authorized root')
    return target.resolve()


def validate_finding_id(finding_id):
    """Return a valid stable finding ID or raise ``ValueError``."""
    if (not isinstance(finding_id, str)
            or _FINDING_ID_RE.fullmatch(finding_id) is None):
        raise ValueError('invalid finding id')
    return finding_id


def validate_run_id(run_id):
    """Return a safe single-segment run ID or raise ``ValueError``.

    The accepted form is the one used by :func:`new_state` and
    :func:`create_run`: one path segment, beginning with an alphanumeric
    character and at most 128 characters of letters, digits, dots, dashes
    and underscores.  It can never contain a path separator or traverse to
    a parent directory.
    """
    if (not isinstance(run_id, str)
            or _RUN_ID_RE.fullmatch(run_id) is None):
        raise ValueError('invalid run id')
    return run_id


def finding_dir(run_dir, finding_id, *, create=False):
    """Return ``<run>/findings/<id>`` after containment and ID validation.

    The directory is not required to exist unless ``create=True``.  Existing
    symlinks are checked against the run directory root; an escaping link is
    rejected and is never followed for directory creation.
    """
    validate_finding_id(finding_id)
    run_root = Path(run_dir).resolve(strict=True)
    if not run_root.is_dir():
        raise ValueError('run directory must be a directory')
    target = workspace_path(run_root, f'findings/{finding_id}')
    if not create:
        return target
    return _ensure_directory(run_root, f'findings/{finding_id}')


def _timestamp_base(timestamp):
    if timestamp is None:
        return datetime.now().strftime('%Y%m%d-%H%M%S')
    if isinstance(timestamp, datetime):
        return timestamp.strftime('%Y%m%d-%H%M%S')
    if not isinstance(timestamp, str) or _TIMESTAMP_RE.fullmatch(timestamp) is None:
        raise ValueError('timestamp must be YYYYMMDD-HHMMSS')
    try:
        datetime.strptime(timestamp, '%Y%m%d-%H%M%S')
    except ValueError:
        raise ValueError('timestamp is not a valid date and time') from None
    return timestamp


def _new_stage():
    return {
        'status': 'PENDING',
        'attempt': 0,
        'evidence_version': 0,
        'fingerprint': None,
        'evidence': None,
        'error': None,
        'history': [],
    }


def new_state(*, run_id=None, fingerprint=None):
    """Return an empty versioned state mapping (JSON-serializable)."""
    if run_id is not None and (not isinstance(run_id, str)
                               or _RUN_ID_RE.fullmatch(run_id) is None):
        raise ValueError('invalid run id')
    if fingerprint is not None:
        fingerprint = _json_safe_copy(validate_fingerprint(fingerprint))
    return {
        'version': _STATE_VERSION,
        'run_id': run_id,
        'fingerprint': fingerprint,
        'findings': {},
    }


def validate_state(state):
    """Validate the documented state structure without changing it.

    Structural checks include finding IDs, stage names, statuses, integer
    counters and local evidence version/fingerprint consistency.  Whether a
    stage's fingerprint is still current is deliberately a separate question
    answered conservatively by :func:`stage_is_current`; readiness and
    artifact reuse are separate questions for :func:`branch_resolved`,
    :func:`ready_actions` and :func:`stage_is_reusable`.
    """
    if not isinstance(state, Mapping):
        raise ValueError('state must be a mapping')
    if {'version', 'run_id', 'fingerprint', 'findings'} - set(state):
        raise ValueError('state is missing required fields')
    if state.get('version') != _STATE_VERSION or isinstance(
            state.get('version'), bool):
        raise ValueError('unsupported state version')
    if ('quality_policy' in state
            and state['quality_policy'] not in ('dqm-v1',)):
        raise ValueError('unsupported state quality policy')
    run_id = state.get('run_id')
    if run_id is not None and (not isinstance(run_id, str)
                               or _RUN_ID_RE.fullmatch(run_id) is None):
        raise ValueError('invalid run id')
    if 'fingerprint' in state and state['fingerprint'] is not None:
        _json_safe_copy(state['fingerprint'])
    findings = state.get('findings')
    if not isinstance(findings, Mapping):
        raise ValueError('state findings must be a mapping')
    for finding_id, finding in findings.items():
        validate_finding_id(finding_id)
        if not isinstance(finding, Mapping) or not isinstance(
                finding.get('stages'), Mapping):
            raise ValueError('finding needs a stages mapping')
        stages = finding['stages']
        if set(stages) != set(_STAGES):
            raise ValueError('finding must contain exactly the four stages')
        for stage_name in _STAGES:
            stage = stages[stage_name]
            if not isinstance(stage, Mapping):
                raise ValueError('stage must be a mapping')
            if set(stage) != {'status', 'attempt', 'evidence_version',
                              'fingerprint', 'evidence', 'error', 'history'}:
                raise ValueError('stage has missing or unknown fields')
            if stage.get('status') not in _STATUSES:
                raise ValueError('invalid stage status')
            for counter in ('attempt', 'evidence_version'):
                value = stage.get(counter)
                if (not isinstance(value, int) or isinstance(value, bool)
                        or value < 0):
                    raise ValueError(f'{counter} must be a non-negative integer')
            fingerprint = stage.get('fingerprint')
            if fingerprint is not None and (
                    not isinstance(fingerprint, str)
                    or re.fullmatch(r'sha256:[0-9a-f]{64}', fingerprint) is None):
                raise ValueError('invalid stage fingerprint')
            evidence = stage.get('evidence')
            if evidence is not None:
                if not isinstance(evidence, Mapping):
                    raise ValueError('stage evidence must be a mapping')
                copied_evidence = _json_safe_copy(evidence)
                if (not isinstance(copied_evidence.get('version'), int)
                        or isinstance(copied_evidence['version'], bool)
                        or copied_evidence['version'] <= 0):
                    raise ValueError('evidence needs a positive integer version')
                if (not isinstance(copied_evidence.get('fingerprint'), str)
                        or re.fullmatch(r'sha256:[0-9a-f]{64}',
                                        copied_evidence['fingerprint']) is None):
                    raise ValueError('evidence needs a valid fingerprint')
                refs = copied_evidence.get('refs')
                if not isinstance(refs, list):
                    raise ValueError('evidence refs must be a list')
                for ref in refs:
                    if not isinstance(ref, str) or not ref.strip():
                        raise ValueError('evidence refs must be non-blank strings')
                if evidence.get('fingerprint') != fingerprint:
                    raise ValueError('evidence fingerprint does not match its stage')
                if evidence.get('version') != stage.get('evidence_version'):
                    raise ValueError('evidence version does not match its stage')
            if stage.get('status') == 'COMPLETED' and evidence is None:
                raise ValueError('completed stages require versioned evidence')
            _json_safe_copy(stage.get('error'))
            history = stage.get('history')
            if not isinstance(history, list):
                raise ValueError('stage history must be a list')
            _json_safe_copy(history)
    return None


def _allocate_run(workspace_root, base, fingerprint, project_root):
    """Allocate and checkpoint one run directory under ``workspace_root``.

    ``base`` is an already validated ``%Y%m%d-%H%M%S`` timestamp and the
    workspace root is an existing, caller-authorized directory.  The unique
    run ID comes from an atomic ``mkdir`` race: an existing same-second run
    is never reused.  A failure while creating the children or saving the
    initial state removes only the directory created by this call.
    """
    if fingerprint is not None:
        fingerprint = _json_safe_copy(validate_fingerprint(fingerprint))
    runs = _ensure_directory(workspace_root, 'runs')
    run_id = run_dir = None
    for suffix in range(0, 100000):
        candidate = base if suffix == 0 else f'{base}-{suffix}'
        path = runs / candidate
        try:
            os.mkdir(path)
        except FileExistsError:
            continue
        run_id, run_dir = candidate, path
        break
    if run_dir is None:
        raise RuntimeError('could not allocate a unique run directory')
    try:
        for name in ('input', 'logs', 'findings', 'reports'):
            (run_dir / name).mkdir()
        state_value = new_state(run_id=run_id, fingerprint=fingerprint)
        state_path = run_dir / 'state.json'
        save(state_path, state_value)
    except BaseException:
        # Only this call created ``run_dir``: remove it completely so the
        # same run ID (or suffix) is reused rather than permanently skipped.
        shutil.rmtree(run_dir, ignore_errors=True)
        raise
    return {
        'root': str(project_root),
        'workspace_root': str(workspace_root),
        'run_id': run_id,
        'run_dir': str(run_dir),
        'state_path': str(state_path),
        'state': state_value,
    }


def create_run_in_workspace(workspace_root, timestamp=None, *, fingerprint=None):
    """Create a unique run below an explicit workspace root.

    Unlike :func:`create_run`, no project-local hidden-directory component is
    appended: the run lives at ``<workspace_root>/runs/<run-id>/``.  This is
    the allocation helper used by the v0.2 CLI for both the default
    ``<project>/.report-to-crash-verify`` workspace and a caller-selected
    ``--output`` workspace.  The workspace root must already exist as a
    directory; the caller is responsible for choosing and authorizing it.
    The ``runs`` directory can never resolve outside that root (symlinked
    escape raises ``ValueError``).  The returned mapping has the same shape
    as :func:`create_run`; ``root`` is the explicit workspace root.
    """
    if fingerprint is not None:
        fingerprint = _json_safe_copy(validate_fingerprint(fingerprint))
    base = _timestamp_base(timestamp)
    try:
        workspace_root = Path(workspace_root).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError(f'workspace root is not available: {exc}') from None
    if not workspace_root.is_dir():
        raise ValueError('workspace root must be a directory')
    return _allocate_run(workspace_root, base, fingerprint, workspace_root)


def create_run(root, timestamp=None, *, fingerprint=None):
    """Create a unique run workspace below ``root`` and checkpoint its state.

    ``root`` is the authorized project root.  The run ID is local time in
    ``%Y%m%d-%H%M%S`` form (or a supplied ``datetime``/matching string); an
    existing run with the same second is never reused and gets ``-1``, ``-2``
    and subsequent unique suffixes.  The returned mapping contains the
    absolute string paths ``root``, ``workspace_root``, ``run_dir`` and
    ``state_path`` plus the ``run_id`` and the JSON state already saved at
    ``state.json``.  Standard ``input/``, ``logs/``, ``findings/`` and
    ``reports/`` directories are created.  A symlinked workspace that escapes
    ``root`` is rejected.
    A validated baseline ``fingerprint`` may be supplied for the initial
    checkpoint; it is copied so later caller mutation cannot alter state.
    """
    if fingerprint is not None:
        fingerprint = _json_safe_copy(validate_fingerprint(fingerprint))
    base = _timestamp_base(timestamp)
    try:
        root = Path(root).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError(f'authorized root is not available: {exc}') from None
    if not root.is_dir():
        raise ValueError('authorized root must be a directory')
    workspace_root = _ensure_directory(root, '.report-to-crash-verify')
    return _allocate_run(workspace_root, base, fingerprint, root)


def _finding_record(state, finding_id):
    validate_finding_id(finding_id)
    findings = state['findings']
    if finding_id not in findings:
        raise KeyError(finding_id)
    return findings[finding_id]


def _stage_record(state, finding_id, stage):
    if stage not in _STAGES:
        raise ValueError('unknown stage')
    return _finding_record(state, finding_id)['stages'][stage]


def _downstream(stage):
    seen = set()
    pending = list(STAGE_DEPENDENCIES[stage])
    while pending:
        item = pending.pop()
        if item in seen:
            continue
        seen.add(item)
        pending.extend(STAGE_DEPENDENCIES[item])
    return seen


def _reset_stage(stage):
    """Archive current evidence, then reset a stage for another attempt."""
    if stage['evidence'] is not None:
        stage['history'].append(_json_safe_copy(stage['evidence']))
    stage['status'] = 'PENDING'
    stage['evidence'] = None
    stage['fingerprint'] = None
    stage['error'] = None


def _restore_state(state, snapshot):
    """Restore a mapping in place after a failed mutation or checkpoint."""
    state.clear()
    state.update(snapshot)


def _commit_change(state, path, before):
    """Validate and save a mutation, restoring ``before`` on any failure."""
    try:
        validate_state(state)
        if path is not None:
            save(path, state)
    except BaseException:
        _restore_state(state, before)
        raise
    return state


def _current_stage_fingerprint(state, stage):
    value = state.get('fingerprint')
    if value is None:
        return None
    try:
        return stage_fingerprint(value, stage)
    except (TypeError, ValueError, KeyError):
        return None


def add_finding(state, finding_id, *, path=None):
    """Add a finding with four PENDING stages, optionally saving immediately."""
    validate_state(state)
    validate_finding_id(finding_id)
    if finding_id in state['findings']:
        raise ValueError('finding already exists')
    before = _json_safe_copy(state)
    state['findings'][finding_id] = {
        'stages': {stage: _new_stage() for stage in _STAGES},
    }
    return _commit_change(state, path, before)


def checkpoint(state, finding_id, stage, status, *, evidence=_UNSET,
               error=_UNSET, path=None,
               allow_unbound_fingerprint=False):
    """Update one stage and atomically checkpoint when ``path`` is supplied.

    ``status`` is an exact uppercase value from ``STATUSES`` except
    ``PENDING`` (use :func:`rerun` so dependency invalidation cannot be
    skipped).  Moving a stage to ``RUNNING`` increments its attempt counter;
    a direct transition to ``COMPLETED`` from a status other than ``RUNNING``
    also increments it once.  Any change to an upstream stage archives and
    resets all downstream stages to ``PENDING`` so completed dependents never
    survive new source evidence.

    ``COMPLETED`` requires an evidence mapping with a non-empty ``refs`` list;
    an empty list or missing refs raises ``ValueError`` (there is no implicit
    no-artifact completion).  Supplying evidence with any status allocates the
    next evidence version and stamps the stage-scoped current fingerprint
    unless the mapping already carries a matching ``version`` and
    ``fingerprint`` (a mismatch raises ``ValueError``).  Refs are non-blank
    strings and additional evidence metadata must be JSON-safe.  Older
    evidence is never overwritten in state history: it is copied to
    ``history`` first.  If validation or ``save`` fails, the in-memory state
    is restored to its state before this call and the error is re-raised.

    A state created without a baseline fingerprint can still record an
    externally archived evidence document by passing the exact boolean
    ``allow_unbound_fingerprint=True`` with an explicit valid ``sha256:``
    content fingerprint in the evidence mapping.  The stage keeps that
    content fingerprint, but ``stage_is_current`` remains false because there
    is no run fingerprint to compare against.  This is deliberate: an
    unknown source/build/environment baseline is never treated as reusable.
    The default is false, so ordinary callers retain the strict baseline
    requirement.
    """
    validate_state(state)
    if type(allow_unbound_fingerprint) is not bool:
        raise ValueError('allow_unbound_fingerprint must be a boolean')
    record = _stage_record(state, finding_id, stage)
    if not isinstance(status, str) or status not in _STATUSES:
        raise ValueError('unknown stage status; status must be exact uppercase')
    if status == 'PENDING':
        raise ValueError('use rerun() to reset stages with dependents')

    expected_fingerprint = _current_stage_fingerprint(state, stage)
    new_evidence = None
    new_version = record['evidence_version']
    if evidence is not _UNSET and evidence is not None:
        if not isinstance(evidence, Mapping):
            raise ValueError('stage evidence must be a mapping')
        try:
            new_evidence = _json_safe_copy(dict(evidence))
        except (TypeError, ValueError) as exc:
            raise ValueError(f'invalid stage evidence: {exc}') from None
        next_version = record['evidence_version'] + 1
        if 'version' in new_evidence:
            if (not isinstance(new_evidence['version'], int)
                    or isinstance(new_evidence['version'], bool)
                    or new_evidence['version'] != next_version):
                raise ValueError('evidence version must be the next version')
        else:
            new_evidence['version'] = next_version
        if expected_fingerprint is None:
            if not allow_unbound_fingerprint:
                raise ValueError(
                    'a valid current fingerprint is required for evidence')
            supplied_fingerprint = new_evidence.get('fingerprint')
            if (not isinstance(supplied_fingerprint, str)
                    or re.fullmatch(r'sha256:[0-9a-f]{64}',
                                    supplied_fingerprint) is None):
                raise ValueError(
                    'unbound evidence needs an explicit content fingerprint')
            expected_fingerprint = supplied_fingerprint
        if 'fingerprint' in new_evidence:
            if new_evidence['fingerprint'] != expected_fingerprint:
                raise ValueError('evidence fingerprint does not match current inputs')
        else:
            new_evidence['fingerprint'] = expected_fingerprint
        new_evidence.setdefault('refs', [])
        if not isinstance(new_evidence['refs'], list):
            raise ValueError('evidence refs must be a list')
        for ref in new_evidence['refs']:
            if not isinstance(ref, str) or not ref.strip():
                raise ValueError('evidence refs must be non-blank strings')
        if status == 'COMPLETED' and not new_evidence['refs']:
            raise ValueError(
                'completed stages require at least one non-empty evidence ref')
        new_version = new_evidence['version']
    elif status == 'COMPLETED':
        raise ValueError('completed stages require versioned evidence')

    if new_evidence is not None:
        if (not isinstance(new_evidence.get('version'), int)
                or isinstance(new_evidence['version'], bool)
                or new_evidence['version'] <= 0
                or not isinstance(new_evidence.get('fingerprint'), str)):
            raise ValueError('evidence version and fingerprint are invalid')
    before = _json_safe_copy(state)
    try:
        new_error = None if error is _UNSET else _json_safe_copy(error)
        old_evidence = record.get('evidence')
        if old_evidence is not None and old_evidence != new_evidence:
            record['history'].append(_json_safe_copy(old_evidence))

        previous_status = record['status']
        if status == 'RUNNING' or (
                status == 'COMPLETED' and previous_status != 'RUNNING'):
            record['attempt'] += 1
        record['status'] = status
        record['evidence'] = new_evidence
        if new_evidence is not None:
            record['evidence_version'] = new_version
            record['fingerprint'] = new_evidence['fingerprint']
        else:
            record['fingerprint'] = expected_fingerprint
        record['error'] = new_error

        finding = _finding_record(state, finding_id)
        for dependent in _downstream(stage):
            _reset_stage(finding['stages'][dependent])
    except BaseException:
        _restore_state(state, before)
        raise
    return _commit_change(state, path, before)


def begin_stage(state, finding_id, stage, *, path=None):
    """Mark a stage RUNNING (incrementing its attempt) and checkpoint."""
    return checkpoint(state, finding_id, stage, 'RUNNING', path=path)


def complete_stage(state, finding_id, stage, *, refs=None, evidence=None,
                   path=None):
    """Record COMPLETED evidence with an automatic next version and fingerprint.

    ``evidence`` is an optional mapping of extra JSON-safe metadata and may
    itself contain ``refs``.  ``refs`` is an alternative convenience list;
    supplying both is ambiguous and raises ``ValueError``.  At least one
    non-blank ref is required for COMPLETED, whether passed as ``refs`` or
    inside ``evidence``.  Version and fingerprint are normally stamped
    automatically and must match the next version/current inputs if supplied.
    """
    validate_state(state)
    if evidence is None:
        value = {}
    elif isinstance(evidence, Mapping):
        value = dict(evidence)
    else:
        raise ValueError('stage evidence must be a mapping')
    if refs is not None:
        if 'refs' in value:
            raise ValueError('provide refs either in evidence or as an argument')
        if (not isinstance(refs, (list, tuple))
                or isinstance(refs, (str, bytes))):
            raise ValueError('evidence refs must be a list or tuple')
        value['refs'] = list(refs)
    return checkpoint(state, finding_id, stage, 'COMPLETED',
                      evidence=value, path=path)


def recover(state, *, path=None):
    """Turn every stale ``RUNNING`` stage into ``INTERRUPTED``; save if asked.

    Other statuses and all evidence references are left untouched.  The
    operation is idempotent, so reopening the same checkpoint is safe.  If
    ``path`` is supplied the recovered state is written atomically at once.
    """
    validate_state(state)
    before = _json_safe_copy(state)
    try:
        for finding in state['findings'].values():
            for stage in _STAGES:
                record = finding['stages'][stage]
                if record['status'] == 'RUNNING':
                    record['status'] = 'INTERRUPTED'
    except BaseException:
        _restore_state(state, before)
        raise
    return _commit_change(state, path, before)


def _normalise_stages(stages):
    if isinstance(stages, str):
        requested = [stages]
    else:
        try:
            requested = list(stages)
        except TypeError:
            raise ValueError('stages must be stage names') from None
    if not requested:
        raise ValueError('at least one stage must be requested for rerun')
    for stage in requested:
        if not isinstance(stage, str) or stage not in _STAGES:
            raise ValueError('unknown stage to rerun')
    return requested


def rerun(state, finding_id, stages, *, path=None):
    """Reset requested stages and their downstream dependents for one finding.

    Resetting ``static`` or ``dynamic`` invalidates that branch, ``judge``
    and ``report`` while preserving the independent branch.  Resetting
    ``judge`` invalidates judge/report.  Resetting only ``report`` is the
    render-only action: static, dynamic and judge evidence stay complete and
    tests are never marked pending.  Prior evidence is archived in each
    reset stage's ``history`` and evidence version counters never decrease.
    """
    validate_state(state)
    finding = _finding_record(state, finding_id)
    requested = _normalise_stages(stages)
    impacted = set()
    for stage in requested:
        impacted.add(stage)
        impacted.update(_downstream(stage))
    before = _json_safe_copy(state)
    try:
        for stage in _STAGES:
            if stage in impacted:
                _reset_stage(finding['stages'][stage])
    except BaseException:
        _restore_state(state, before)
        raise
    return _commit_change(state, path, before)


def rerun_stage(state, finding_id, stage, *, path=None):
    """Convenience wrapper for a single-stage :func:`rerun`."""
    return rerun(state, finding_id, stage, path=path)


def next_actions(state, finding_id=None):
    """Return the unpruned ``(finding_id, stage)`` PENDING/INTERRUPTED worklist.

    Completed work is never included, so resuming does not duplicate it.
    Findings follow state insertion order and stages follow ``STAGES`` order.
    Failed/blocked/skipped stages need an explicit ``rerun`` decision and are
    not silently rescheduled.  Pending downstream stages are included in the
    work list even when upstream inputs are unresolved.  This helper is a
    worklist, not a readiness decision: use :func:`ready_actions` to obtain
    only currently executable actions.
    """
    validate_state(state)
    if finding_id is None:
        items = list(state['findings'].items())
    else:
        validate_finding_id(finding_id)
        if finding_id not in state['findings']:
            raise KeyError(finding_id)
        items = [(finding_id, state['findings'][finding_id])]
    actions = []
    for current_id, finding in items:
        stages = finding['stages']
        for stage in _STAGES:
            if stages[stage]['status'] in ('PENDING', 'INTERRUPTED'):
                actions.append((current_id, stage))
    return actions


def _expected_stage_fingerprint(state, stage):
    current = state.get('fingerprint')
    if current is None:
        return None
    try:
        validate_fingerprint(current)
        return stage_fingerprint(current, stage)
    except (TypeError, ValueError, KeyError):
        return None


def stage_is_current(state, finding_id, stage):
    """Return whether a stage has current COMPLETED structural evidence.

    The stage must be COMPLETED with version-consistent evidence whose
    fingerprint equals the stage-scoped digest of the state's current valid
    fingerprint.  Judge additionally requires both static and dynamic branches
    to be ``branch_resolved`` (current COMPLETED evidence or an explicit
    terminal limitation); report additionally requires a current COMPLETED
    judge.  Missing, unknown-version, malformed or stale fingerprints return
    ``False`` conservatively.  Structural state corruption and invalid IDs
    still raise ``ValueError``; a valid but unknown finding ID raises
    ``KeyError``.

    This is the structural and fingerprint gate, not the artifact reuse gate.
    It does not inspect refs or files and does not treat a terminal limitation
    as evidence success.  Use :func:`branch_resolved` for readiness and
    :func:`stage_is_reusable` before directly reusing a stage's artifacts.
    """
    validate_state(state)
    if stage not in _STAGES:
        raise ValueError('unknown stage')
    record = _stage_record(state, finding_id, stage)
    expected = _expected_stage_fingerprint(state, stage)
    if expected is None:
        return False
    if record.get('status') != 'COMPLETED':
        return False
    evidence = record.get('evidence')
    if not isinstance(evidence, Mapping):
        return False
    if (record.get('fingerprint') != expected
            or evidence.get('fingerprint') != expected):
        return False
    if evidence.get('version') != record.get('evidence_version'):
        return False
    for dependency in STAGE_DEPENDS_ON[stage]:
        if dependency in ('static', 'dynamic'):
            if not branch_resolved(state, finding_id, dependency):
                return False
        elif not stage_is_current(state, finding_id, dependency):
            return False
    return True


def _recorded_limitation(record):
    """Return the nonblank limitation text recorded in a stage's error field."""
    error = record.get('error')
    if isinstance(error, str):
        return error.strip() or None
    if isinstance(error, Mapping):
        for key in _LIMITATION_TEXT_KEYS:
            value = error.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return None


def branch_resolved(state, finding_id, stage):
    """Return whether a static/dynamic branch is resolved for readiness.

    A branch is resolved when it has current COMPLETED evidence (see
    :func:`stage_is_current`) or the explicit terminal limitation status
    ``FAILED``, ``SKIPPED`` or ``BLOCKED`` whose stage fingerprint matches the
    current baseline and whose ``error`` records a nonblank limitation.  The
    error may be a nonblank string or a mapping with a nonblank ``message``,
    ``reason``, ``limitation``, ``detail``, ``details``, ``error`` or
    ``summary`` string.  PENDING, RUNNING and INTERRUPTED are never resolved,
    and a terminal status without a recorded reason is not resolved.

    Resolution only permits judge/report readiness.  It never turns a failure
    into successful evidence: :func:`stage_is_current` and
    :func:`stage_is_reusable` still require current COMPLETED evidence.
    This helper is defined for the static and dynamic branches only.
    """
    validate_state(state)
    if stage not in ('static', 'dynamic'):
        raise ValueError('branch_resolved applies only to static and dynamic')
    if stage_is_current(state, finding_id, stage):
        return True
    record = _stage_record(state, finding_id, stage)
    if record.get('status') not in LIMITATION_STATUSES:
        return False
    expected = _expected_stage_fingerprint(state, stage)
    if expected is None or record.get('fingerprint') != expected:
        return False
    return _recorded_limitation(record) is not None


def stage_is_reusable(state, run_dir, finding_id, stage, *, validator=None):
    """Return whether a stage's artifacts may be directly reused.

    This is the artifact-backed reuse gate.  It requires current COMPLETED
    evidence (:func:`stage_is_current`), a non-empty evidence ``refs`` list,
    and every ref resolving through ``workspace_path(run_dir, ref,
    must_exist=True)`` inside ``run_dir`` to an existing regular non-empty
    file.  Missing, deleted, empty, directory, escaping-symlink and otherwise
    unresolvable refs return ``False``; links that stay inside ``run_dir``
    are allowed by :func:`workspace_path`.

    ``validator``, when supplied, must be callable and is called once for
    each resolved ref as ``validator(path, stage, evidence)``.  ``path`` is
    the resolved file path and ``evidence`` is an independent JSON-safe copy
    of the stage's evidence mapping (including version and fingerprint), so
    the callback can confirm content, version and fingerprint.  Any false-y
    return or exception from the callback rejects reuse (returns ``False``).
    Terminal limitation statuses are never reusable; only current COMPLETED
    evidence passes this gate.
    """
    if not stage_is_current(state, finding_id, stage):
        return False
    record = _stage_record(state, finding_id, stage)
    evidence = record.get('evidence')
    if not isinstance(evidence, Mapping):
        return False
    refs = evidence.get('refs')
    if not isinstance(refs, list) or not refs:
        return False
    if validator is not None and not callable(validator):
        raise TypeError('validator must be callable')
    for ref in refs:
        try:
            path = workspace_path(run_dir, ref, must_exist=True)
        except (OSError, ValueError):
            return False
        try:
            info = os.stat(path)
        except OSError:
            return False
        if not stat.S_ISREG(info.st_mode) or info.st_size <= 0:
            return False
        if validator is not None:
            try:
                confirmed = validator(
                    path, stage, _json_safe_copy(evidence))
            except Exception:
                return False
            if not confirmed:
                return False
    return True


def ready_actions(state, finding_id=None):
    """Return only executable PENDING/INTERRUPTED ``(finding_id, stage)`` items.

    Static and dynamic are always executable when PENDING or INTERRUPTED.
    Judge is executable only when both branches are ``branch_resolved``; report
    is executable only when judge is current COMPLETED evidence.  Therefore a
    judge/report stage is not returned prematurely while an upstream branch is
    PENDING, RUNNING, INTERRUPTED or a terminal status without a recorded
    reason.  One terminal limitation plus a current COMPLETED other branch
    makes judge ready; completing judge then makes report ready when pending.
    Ordering and the optional finding filter match :func:`next_actions`.
    This is structural readiness only; before reusing existing artifacts call
    :func:`stage_is_reusable` with the run directory.
    """
    validate_state(state)
    if finding_id is None:
        items = list(state['findings'].items())
    else:
        validate_finding_id(finding_id)
        if finding_id not in state['findings']:
            raise KeyError(finding_id)
        items = [(finding_id, state['findings'][finding_id])]
    actions = []
    for current_id, finding in items:
        stages = finding['stages']
        for stage in _STAGES:
            if stages[stage]['status'] not in ('PENDING', 'INTERRUPTED'):
                continue
            if stage in ('static', 'dynamic'):
                actions.append((current_id, stage))
            elif stage == 'judge':
                if (branch_resolved(state, current_id, 'static')
                        and branch_resolved(state, current_id, 'dynamic')):
                    actions.append((current_id, stage))
            elif stage_is_current(state, current_id, 'judge'):
                actions.append((current_id, stage))
    return actions


def _reject_json_constant(token):
    raise ValueError(f'non-finite JSON constant: {token}')


def load(path):
    """Read strict UTF-8 JSON from ``path`` and return its plain data value.

    Non-finite JSON constants, invalid UTF-8/JSON and non-JSON-safe values
    raise ``ValueError``.  This helper never executes or interprets content.
    """
    try:
        text = Path(path).read_text('utf-8')
        value = json.loads(text, parse_constant=_reject_json_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f'invalid JSON: {exc}') from None
    return _json_safe_copy(value)


def load_state(path):
    """Load and structurally validate a saved state mapping."""
    value = load(path)
    validate_state(value)
    return value


def _validated_or_none(value):
    try:
        return validate_fingerprint(value)
    except (TypeError, ValueError, KeyError):
        return None


def _input_stage_roots(changed_inputs):
    if changed_inputs is None:
        raise ValueError('changed_inputs must be an iterable of input names')
    if isinstance(changed_inputs, str):
        categories = [changed_inputs]
    else:
        try:
            categories = list(changed_inputs)
        except TypeError:
            raise ValueError('changed_inputs must be an iterable of input names') from None
    roots = set()
    for category in categories:
        if not isinstance(category, str):
            raise ValueError('changed input names must be strings')
        if category == 'static':
            roots.add('static')
        elif category == 'dynamic':
            roots.add('dynamic')
        elif category == 'judge':
            roots.add('judge')
        elif category == 'report':
            roots.add('report')
        elif category == 'static_input_digest':
            roots.add('static')
        elif category == 'dynamic_input_digest':
            roots.add('dynamic')
        elif category in (
                'input_report_digest', 'source_revision', 'working_tree_digest',
                'build_config_digest', 'environment_digest', 'skill_version',
                'config_version', 'input_report', 'report_input',
                'report_digest', 'source', 'working_tree',
                'working_tree_diff', 'build_config', 'environment',
                'environment_info', 'config'):
            roots.update(('static', 'dynamic'))
        else:
            # Unknown names include the explicit "unknown" sentinel and any
            # future input whose dependency impact has not been classified.
            roots.update(('static', 'dynamic'))
    return roots


def _fingerprint_diff_roots(old, new):
    roots = set()
    for field in FINGERPRINT_FIELDS:
        if old[field] == new[field]:
            continue
        if field == 'static_input_digest':
            roots.add('static')
        elif field == 'dynamic_input_digest':
            roots.add('dynamic')
        else:
            roots.update(('static', 'dynamic'))
    if old['digest'] != new['digest'] and not roots:
        # A valid digest is derived from its fields, so this is only possible
        # for corruption or an unknown future algorithm.  Never reuse.
        roots.update(('static', 'dynamic'))
    return roots


def _impact_closure(stages):
    impacted = set()
    for stage in stages:
        impacted.add(stage)
        impacted.update(_downstream(stage))
    return impacted


def _reset_global_roots(state, roots):
    impacted = _impact_closure(roots)
    for finding in state['findings'].values():
        for stage in _STAGES:
            if stage in impacted:
                _reset_stage(finding['stages'][stage])


def _reset_stale_against(state, fingerprint_value):
    """Reset only records in each finding stamped with another baseline."""
    for finding in state['findings'].values():
        stages = finding['stages']
        roots = set()
        for stage in _STAGES:
            record = stages[stage]
            expected = stage_fingerprint(fingerprint_value, stage)
            if (record.get('fingerprint') is not None
                    and record.get('fingerprint') != expected):
                roots.add(stage)
        if roots:
            impacted = _impact_closure(roots)
            for stage in _STAGES:
                if stage in impacted:
                    _reset_stage(stages[stage])


def _apply_invalidation(state, roots=None, path=None, *, before=None,
                        stale_for=None):
    if before is None:
        before = _json_safe_copy(state)
    try:
        if roots:
            _reset_global_roots(state, roots)
        if stale_for is not None:
            _reset_stale_against(state, stale_for)
        validate_state(state)
        if path is not None:
            save(path, state)
    except BaseException:
        _restore_state(state, before)
        raise
    return state


def invalidate(state, old_fingerprint, new_fingerprint, *, changed_inputs=None,
               path=None):
    """Invalidate evidence not safely reusable after an input snapshot change.

    ``old_fingerprint`` and ``new_fingerprint`` are mappings produced by
    :func:`fingerprint`.  When both and the state's current fingerprint are
    valid v1 keys and the state is at ``old_fingerprint``, changed global
    fields invalidate both evidence branches and their judge/report
    dependents.  A change only to ``static_input_digest`` resets static,
    judge and report while preserving current dynamic evidence; a change only
    to ``dynamic_input_digest`` is symmetric.  Judge depends on both
    branches and report on judge.

    ``changed_inputs`` optionally declares the affected input names/stages
    (a string or iterable).  ``"static"`` and ``"dynamic"`` are branch-scoped;
    ``"report"`` invalidates only report; input names such as
    ``"source_revision"`` or ``"environment_digest"`` mean both branches.
    Declarations are combined with the fields actually detected as changed,
    so an incorrect narrower declaration can never preserve stale evidence.
    Unknown input names or impact default to both branches.

    A missing, malformed or unknown-version new fingerprint, or a state
    fingerprint differing from both the old and new baselines, makes every
    stage PENDING.  A valid new fingerprint is stored; otherwise the state
    fingerprint becomes ``None`` so no evidence can be reused.  Old evidence
    is archived in stage ``history`` and never overwritten.  With ``path`` the
    resulting state is checkpointed atomically; if validation or saving
    fails, the in-memory state is restored and the error is re-raised.

    Replaying a valid ``old`` -> ``new`` transition when the state already
    carries the valid ``new`` baseline is idempotent: stages whose recorded
    fingerprint matches the new baseline (including evidence completed after
    the first invalidation) are preserved, while records still stamped with
    another baseline are reset.  In such a replay the original
    ``changed_inputs`` declaration is not applied again.  When ``new`` is
    already current and ``old`` is absent/unusable or equal to ``new``,
    explicit ``changed_inputs`` declarations are still honoured (and stale
    records are reset); use that form, or :func:`invalidate_stages`, for an
    intentional same-baseline invalidation.
    """
    validate_state(state)
    before = _json_safe_copy(state)
    old = _validated_or_none(old_fingerprint)
    new = _validated_or_none(new_fingerprint)
    current = _validated_or_none(state.get('fingerprint'))
    if new is None:
        state['fingerprint'] = None
        return _apply_invalidation(
            state, {'static', 'dynamic'}, path=path, before=before)
    declared = (_input_stage_roots(changed_inputs)
                if changed_inputs is not None else set())
    if current == new:
        state['fingerprint'] = _json_safe_copy(new)
        if old is not None and old != new:
            return _apply_invalidation(
                state, None, path=path, before=before, stale_for=new)
        return _apply_invalidation(
            state, declared, path=path, before=before, stale_for=new)
    if old is not None and current is not None and current == old:
        roots = _fingerprint_diff_roots(old, new)
        roots.update(declared)
    else:
        roots = {'static', 'dynamic'}
    state['fingerprint'] = _json_safe_copy(new)
    return _apply_invalidation(state, roots, path=path, before=before)


def invalidate_stages(state, changed_inputs, *, fingerprint_value=_UNSET,
                      path=None):
    """Explicit-input invalidation without requiring an old fingerprint.

    This is the direct ``changed_inputs`` variant of :func:`invalidate`.
    The current state fingerprint is the baseline when valid; an optional
    valid ``fingerprint_value`` becomes the new baseline and its detected
    field differences are also applied.  A missing/invalid baseline or an
    invalid/``None`` supplied fingerprint forces all stages to PENDING.
    Unknown input names and unknown impacts invalidate both branches.  The
    same dependency propagation, evidence archiving and optional atomic
    ``path`` checkpoint apply.  Explicit declarations are always applied (this
    helper does not infer that a baseline transition was replayed); records
    stale against a valid current/new baseline are also reset.  On failure the
    in-memory state is restored and the error is re-raised.
    """
    validate_state(state)
    before = _json_safe_copy(state)
    declared = _input_stage_roots(changed_inputs)
    current = _validated_or_none(state.get('fingerprint'))
    if fingerprint_value is _UNSET:
        if current is None:
            state['fingerprint'] = None
            return _apply_invalidation(
                state, {'static', 'dynamic'}, path=path, before=before)
        return _apply_invalidation(
            state, declared, path=path, before=before, stale_for=current)

    new = (_validated_or_none(fingerprint_value)
           if fingerprint_value is not None else None)
    if new is None:
        state['fingerprint'] = None
        return _apply_invalidation(
            state, {'static', 'dynamic'}, path=path, before=before)
    if current is None:
        state['fingerprint'] = _json_safe_copy(new)
        return _apply_invalidation(
            state, {'static', 'dynamic'}, path=path, before=before)
    roots = set(declared)
    roots.update(_fingerprint_diff_roots(current, new))
    state['fingerprint'] = _json_safe_copy(new)
    return _apply_invalidation(
        state, roots, path=path, before=before, stale_for=new)

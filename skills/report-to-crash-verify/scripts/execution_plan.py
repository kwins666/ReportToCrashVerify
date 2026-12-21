"""Data-only immutable engineering test plans (v0.3 Task 1).

This module only validates, normalizes, derives identifiers for and persists
*data*.  It never starts a process, imports a container/Docker client, uses
the network, reads a target's HOME or grants approval.  In particular it runs
no build, probe, test or ``git`` command: a plan is a proposal, not evidence
of execution.  The only files it writes are new immutable plan JSON documents
below ``<run>/execution/plans/`` when explicitly asked to persist an already
validated plan.

Trusted inputs
--------------
``rtc plan`` reads two strict UTF-8 JSON documents from the run's workspace
(never from the project source tree and never from HOME):

``<workspace>/execution/config.json``
    Required keys, no others::

        {"schema_version": 1,
         "policy_version": "rtc-execution-policy-v1",
         "catalog": "catalog.json"}

    ``catalog`` is one plain project-relative file name directly inside
    ``execution/``.  It cannot be absolute, contain traversal, links or
    nested directories.  Its name is not part of any plan or plan ID.

``<workspace>/execution/<catalog>`` (normally ``catalog.json``)
    Required keys, no others::

        {"schema_version": 1,
         "source_sha256": "sha256:<64 hex>",
         "image_digest": "sha256:<64 hex>",
         "platform": {"os": "linux", "architecture": "amd64"|"arm64"},
         "recipe_id": "ctest-approved-v1",
         "tests": [{"id": "example-unit",
                    "path": "tests/approved/unit_test.cpp"}, ...],
         "profiles": {
           "quick":    {"test_ids": [...], "limits": {...}},
           "standard": {"test_ids": [...], "limits": {...}},
           "deep":     {"test_ids": [...], "limits": {...}}
         }}

    Test IDs and recipe/policy identifiers match
    ``[a-z0-9][a-z0-9._-]{0,127}``.  Each test's ``path`` is a canonical,
    normalized ``/``-separated project-relative regular-file path below the
    project root (no absolute path, backslash, empty/``.``/``..`` segment,
    escaping link, special file, or path outside the project).  Paths are
    catalog metadata only: they are never copied into a plan, passed to a
    backend or opened for writing.  A test is an ``id`` plus its approved
    path; commands, build rules and CI snippets are data outside this
    catalog and are never accepted here.

    ``limits`` has exactly the positive integers ``cpu_count``,
    ``memory_bytes`` and ``max_duration_seconds`` plus the non-negative
    integers ``build_retries`` and ``test_retries``.  Booleans, floats and
    strings are not integers here.  The three profiles are required and
    fixed: quick 2 CPU / 4 GiB / 15 min / 1,1; standard 4 / 8 GiB / 60 min /
    2,2; deep 8 / 16 GiB / 180 min / 3,3.  This module records those proposed
    profile limits (memory in bytes, time in seconds); capping against
    user/host/policy budgets belongs to the later budget tasks and is not
    fabricated here.  A plan has exactly one
    selected profile and its limits may be equal to or tighter than that
    tier's fixed maxima (never larger).  The config's ``policy_version`` must
    be the policy implemented by this CLI version (:data:`POLICY_VERSION`); a
    structurally valid plan may record another policy identifier so policy
    changes remain distinguishable by ID.  Both input documents are closed
    at every object level, reject duplicate keys and non-finite JSON
    constants and are bounded to 1 MiB.

Public API
----------
``PlanError(ValueError)``
    A stable ``code`` plus a short fixed ``message``.  Raw input, paths and
    parser/validator details are never embedded in the message.
``parse_plan_json(document) -> dict``
    Strictly decode UTF-8 bytes or str with duplicate-key and NaN/Infinity
    rejection, then return :func:`validate_plan`.
``validate_plan(value) -> dict``
    Validate the schema contract and cross-field rules, return a fresh plain
    copy without mutating its argument.  Required fields are
    ``schema_version, project_id, run_id, source_sha256, image_digest,
    platform, recipe_id, test_ids, profiles, limits, policy_version``.  All
    objects reject unknown fields (including ``command``, ``argv``,
    ``script``, ``path`` and ``plan_id``).  Arrays are normalized to a fixed
    order: unique test IDs sorted lexically; ``profiles`` is exactly one
    canonical name.  Duplicate test/profile items are rejected, not silently
    collapsed.  Limits are bounded integers no greater than the selected
    profile's tier maxima.  A closed Draft 2020-12 schema is shipped at
    ``schemas/execution-plan.schema.json``; call :func:`load_schema` to
    obtain it for generic JSON Schema consumers such as Task 4-6.  The
    schema mirrors the structural rules (closed objects at every level,
    per-profile conditional limits maxima, and newline-proof patterns
    bounded by ``maxLength``) but it is not authoritative for numeric
    lexical form: JSON Schema's ``integer`` type is mathematical, so
    integral floats such as ``1.0`` or ``1e0`` pass the schema while this
    module accepts only instances of Python ``int``.  Duplicate JSON keys,
    non-finite constants and malformed UTF-8 are likewise observable only
    to the strict parser.  Consumers must call :func:`parse_plan_json` or
    :func:`validate_plan` for authoritative validation; a generic schema
    result alone does not establish strict integer parity.
``plan_id(validated) -> str``
    Validated, canonical integer ID: 64 lowercase hex characters of SHA-256
    over compact UTF-8 canonical JSON (sorted keys, no whitespace,
    ``ensure_ascii=False``, ``allow_nan=False``).  The ID is not included in
    the hashed body.  JSON key order, whitespace, file location/name, catalog
    filename and the order in which approved IDs were selected do not affect
    the ID.  Any field change does.
``plan_ref(identifier) -> str`` / ``plan_path(run_dir, identifier) -> Path``
    Run-relative ``execution/plans/<id>.json`` and its resolved path inside
    one run; arbitrary IDs/paths are not accepted.
``validate_catalog(value, *, project_root=None) -> dict``
    Validate the trusted catalog and return a canonical independent copy.
    With ``project_root`` each test path must resolve (without following
    escaping links) to an existing regular file inside that root.
``validate_config(value) -> dict``
    Validate the closed execution config for the currently implemented
    policy version; the catalog reference is one plain ``.json`` file name.
``build_plan(catalog, config, *, profile, project_id, run_id,
test_ids=None) -> dict``
    Assemble a validated plan from a trusted catalog and config.  ``profile``
    is exactly ``quick``, ``standard`` or ``deep``.  With ``test_ids=None``
    the profile's complete approved selection is used.  An explicit iterable
    is a deduplicated subset of that selection (only string IDs that exist in
    the catalog); anything outside it, empty or wrongly typed raises
    :class:`PlanError`.  Only catalog selection IDs are copied into the plan,
    never paths or any source-provided command.
``load_plan(path) -> dict``
    Read a bounded regular non-symlink plan JSON file, strictly parse it and
    verify its filename equals ``<plan_id>.json``.
``persist_plan(run_dir, plan) -> dict``
    Create ``execution/plans/<plan_id>.json`` atomically without ever
    replacing existing content.  An existing canonical identical file is an
    idempotent no-op; a different or non-regular file at the target raises
    ``STATE_CONFLICT`` and is left untouched.  Returns ``plan_id``,
    ``plan_ref``, ``plan_path``, ``created``, ``changed`` and ``persisted``.
``plan_run(project=None, output=None, run_id=None, *, profile, cwd=None,
environ=None) -> dict``
    The CLI-facing operation behind ``rtc plan``.  It requires an explicit
    existing run and matching project, serializes on the workspace lock,
    persists at most one plan, and never changes run state/metadata.  Missing
    config/catalog/profile or paths returns ``status: BLOCKED`` with a
    ``gaps`` list; the CLI maps that to a failed exit-3 envelope while keeping
    the structured explanation in ``data``.  Missing material never creates
    the execution directory or a placeholder plan.  A successful reply has
    ``status: PLANNED``, ``persisted: true``, ``executed: false`` and
    ``approval: {"status": "NOT_REQUESTED", "required": true}``.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import stat
import tempfile
from collections.abc import Iterable, Mapping
from pathlib import Path

import run_store
import state
from rtc import CommandError


SCHEMA_VERSION = 1
PLAN_LIMIT_BYTES = 1024 * 1024
PROFILE_NAMES = ('quick', 'standard', 'deep')
POLICY_VERSION = 'rtc-execution-policy-v1'
PLAN_STATUS_PLANNED = 'PLANNED'
PLAN_STATUS_BLOCKED = 'BLOCKED'
_PLATFORMS = (('linux', 'amd64'), ('linux', 'arm64'))
_CLOSED_LIMIT_KEYS = frozenset({
    'cpu_count', 'memory_bytes', 'max_duration_seconds',
    'build_retries', 'test_retries',
})
_POSITIVE_LIMIT_KEYS = ('cpu_count', 'memory_bytes', 'max_duration_seconds')
_IDENTIFIER = re.compile(r'[a-z0-9][a-z0-9._-]{0,127}\Z')
_PROJECT_ID = re.compile(r'[0-9a-f]{64}\Z')
_DIGEST = re.compile(r'sha256:[0-9a-f]{64}\Z')
_PLAN_ID = re.compile(r'[0-9a-f]{64}\Z')
_PROFILE_LIMITS = {
    'quick': {'cpu_count': 2, 'memory_bytes': 4 * 1024 ** 3,
              'max_duration_seconds': 15 * 60,
              'build_retries': 1, 'test_retries': 1},
    'standard': {'cpu_count': 4, 'memory_bytes': 8 * 1024 ** 3,
                 'max_duration_seconds': 60 * 60,
                 'build_retries': 2, 'test_retries': 2},
    'deep': {'cpu_count': 8, 'memory_bytes': 16 * 1024 ** 3,
             'max_duration_seconds': 180 * 60,
             'build_retries': 3, 'test_retries': 3},
}
_PLAN_KEYS = frozenset({
    'schema_version', 'project_id', 'run_id', 'source_sha256',
    'image_digest', 'platform', 'recipe_id', 'test_ids', 'profiles',
    'limits', 'policy_version',
})
_CATALOG_KEYS = frozenset({
    'schema_version', 'source_sha256', 'image_digest', 'platform',
    'recipe_id', 'tests', 'profiles',
})
_CONFIG_KEYS = frozenset({'schema_version', 'policy_version', 'catalog'})
_PROFILE_KEYS = frozenset({'test_ids', 'limits'})
_TEST_KEYS = frozenset({'id', 'path'})
_PLATFORM_KEYS = frozenset({'os', 'architecture'})
_CATALOG_FILENAME = re.compile(r'[a-z0-9][a-z0-9._-]{0,63}\.json\Z')
_MISSING_MESSAGE = 'engineering test plan is blocked by missing inputs'
_SCHEMA_PATH = (Path(__file__).resolve().parent.parent / 'schemas'
                / 'execution-plan.schema.json')


class PlanError(ValueError):
    """Stable validation failure with a short, caller-safe message."""

    def __init__(self, code: str, message: str):
        if (not isinstance(code, str) or not re.fullmatch(
                r'[A-Z][A-Z0-9_]+', code)
                or not isinstance(message, str) or not message
                or len(message) > 200 or '\n' in message or '\r' in message):
            raise ValueError('invalid PlanError definition')
        self.code = code
        self.message = message
        super().__init__(message)


def _invalid(message):
    return PlanError('PLAN_INVALID', message)


def _conflict(message):
    return CommandError('STATE_CONFLICT', message)


def _json_safe_copy(value):
    try:
        return state._json_safe_copy(value)
    except (TypeError, ValueError, RecursionError, OverflowError) as exc:
        raise _invalid('plan data is not JSON-safe') from None


def _canonical_bytes(value):
    try:
        return json.dumps(
            value, ensure_ascii=False, allow_nan=False, sort_keys=True,
            separators=(',', ':')).encode('utf-8')
    except (TypeError, ValueError, RecursionError, OverflowError,
            UnicodeError) as exc:
        raise _invalid('plan data cannot be canonicalized') from None


def _reject_constant(token):
    raise ValueError('non-finite JSON constant')


def _pairs_no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON object key')
        result[key] = value
    return result


def _strict_json(raw):
    """Decode strict UTF-8 JSON, rejecting duplicate keys/NaN/Infinity."""
    try:
        if isinstance(raw, (bytes, bytearray)):
            text = bytes(raw).decode('utf-8')
        elif isinstance(raw, str):
            text = raw
        else:
            raise TypeError('JSON document must be text or bytes')
        return json.loads(
            text, object_pairs_hook=_pairs_no_duplicates,
            parse_constant=_reject_constant)
    except (UnicodeError, ValueError, TypeError, RecursionError, OverflowError):
        raise _invalid('JSON is malformed or contains duplicate keys') from None


def _closed(value, keys, label):
    if not isinstance(value, Mapping):
        raise _invalid(label + ' must be an object')
    if set(value) - set(keys):
        raise _invalid(label + ' contains unknown fields')
    if set(keys) - set(value):
        raise _invalid(label + ' is missing required fields')
    return _json_safe_copy(value)


def _string(value, label):
    if not isinstance(value, str) or not value:
        raise _invalid(label + ' is invalid')
    _json_safe_copy(value)
    return value


def _identifier(value, label):
    if not isinstance(value, str) or _IDENTIFIER.fullmatch(value) is None:
        raise _invalid(label + ' is invalid')
    return value


def _integer(value, label, minimum):
    # bool is an int subclass; it is never a valid limit.
    if type(value) is not int or value < minimum:
        raise _invalid(label + ' must be an integer')
    return value


def _platform(value):
    raw = _closed(value, _PLATFORM_KEYS, 'platform')
    pair = (raw['os'], raw['architecture'])
    if any(not isinstance(part, str) for part in pair) or pair not in _PLATFORMS:
        raise _invalid('platform is not supported')
    return {'os': pair[0], 'architecture': pair[1]}


def _digest(value, label):
    if not isinstance(value, str) or _DIGEST.fullmatch(value) is None:
        raise _invalid(label + ' must be a sha256 digest')
    return value


def _limits(value):
    raw = _closed(value, _CLOSED_LIMIT_KEYS, 'limits')
    return {
        key: _integer(raw[key], 'limit ' + key,
                      1 if key in _POSITIVE_LIMIT_KEYS else 0)
        for key in sorted(_CLOSED_LIMIT_KEYS)
    }


def _id_list(value, *, allow_empty=False):
    if (not isinstance(value, (list, tuple))
            or isinstance(value, (str, bytes, bytearray))):
        raise _invalid('test_ids must be an array of approved identifiers')
    if not value and not allow_empty:
        raise _invalid('test_ids must not be empty')
    seen = set()
    for item in value:
        if not isinstance(item, str) or _IDENTIFIER.fullmatch(item) is None:
            raise _invalid('test_ids contain an invalid identifier')
        if item in seen:
            raise _invalid('test_ids must not contain duplicates')
        seen.add(item)
    return sorted(seen)


def _profile_name(value):
    if not isinstance(value, str) or value not in PROFILE_NAMES:
        raise _invalid('profile must be quick, standard or deep')
    return value


def _project_relative_path(value):
    """Return literal segments of a canonical project-relative file path."""
    if not isinstance(value, str) or not value or value != value.strip():
        raise _invalid('catalog test path is invalid')
    try:
        # Reuses v0.2's traversal, odd-separator, percent-encoding, drive and
        # absolute-path checks.  It does not touch the filesystem.
        parts = state.relative_parts(value)
    except (ValueError, TypeError, UnicodeError):
        raise _invalid('catalog test path is outside the project') from None
    # Stricter still: canonical POSIX spelling only, no no-op '.' segments.
    if not parts or '/'.join(parts) != value:
        raise _invalid('catalog test path is not canonical')
    return parts


def _check_catalog_path_inside(root, parts):
    """Check an existing project-relative regular file without following
    links outside the project.  No file contents are read."""
    try:
        root = Path(root).resolve(strict=True)
        if not root.is_dir():
            raise ValueError('project root is not a directory')
        probe = root
        info = None
        for index, part in enumerate(parts):
            probe = probe / part
            info = os.lstat(probe)
            if stat.S_ISLNK(info.st_mode):
                # Path.resolve() would follow the link; require the resolved
                # target to stay inside the project.  Re-check every segment
                # so a symlinked directory cannot escape either.
                resolved = probe.resolve(strict=True)
                if not resolved.is_relative_to(root):
                    raise ValueError('catalog path escapes the project')
                info = os.stat(resolved)
                probe = resolved
            if index < len(parts) - 1:
                if not stat.S_ISDIR(info.st_mode):
                    raise ValueError('catalog path has a non-directory parent')
            elif not stat.S_ISREG(info.st_mode):
                raise ValueError('catalog path is not a regular file')
            if not probe.is_relative_to(root):
                raise ValueError('catalog path escapes the project')
        if not probe.is_relative_to(root):
            raise ValueError('catalog path escapes the project')
        return probe
    except (OSError, RuntimeError, ValueError):
        raise _invalid('catalog test path is not an approved project file') from None


def validate_catalog(value, *, project_root=None):
    """Validate a trusted catalog; return a canonical independent copy.

    When ``project_root`` is supplied, each catalog test path must identify an
    existing regular file below the project (escaping or non-regular links
    are rejected).  File contents are not read or executed.
    """
    with_project = None if project_root is None else Path(project_root)
    raw = _closed(value, _CATALOG_KEYS, 'catalog')
    if _integer(raw['schema_version'], 'catalog schema_version', 1) != SCHEMA_VERSION:
        raise _invalid('unsupported catalog schema_version')
    source = _digest(raw['source_sha256'], 'source_sha256')
    image = _digest(raw['image_digest'], 'image_digest')
    platform = _platform(raw['platform'])
    recipe = _identifier(raw['recipe_id'], 'recipe_id')

    tests = raw['tests']
    if not isinstance(tests, list) or not tests:
        raise _invalid('catalog tests must be a non-empty array')
    approved_ids = set()
    approved_paths = set()
    for item in tests:
        test = _closed(item, _TEST_KEYS, 'catalog test')
        identifier = _identifier(test['id'], 'catalog test id')
        if identifier in approved_ids:
            raise _invalid('catalog test ids must be unique')
        approved_ids.add(identifier)
        parts = _project_relative_path(test['path'])
        if parts in approved_paths:
            raise _invalid('catalog test paths must be unique')
        approved_paths.add(parts)
        if with_project is not None:
            _check_catalog_path_inside(with_project, parts)

    profiles_raw = _closed(raw['profiles'], PROFILE_NAMES, 'catalog profiles')
    profiles = {}
    for name in PROFILE_NAMES:
        entry = _closed(profiles_raw[name], _PROFILE_KEYS, 'catalog profile')
        selected = _id_list(entry['test_ids'])
        if not set(selected) <= approved_ids:
            raise _invalid('profile selects an unapproved test id')
        limits = _limits(entry['limits'])
        if limits != _PROFILE_LIMITS[name]:
            raise _invalid('profile limits do not match the fixed tier')
        profiles[name] = {'test_ids': selected, 'limits': limits}

    normalized = {
        'schema_version': SCHEMA_VERSION,
        'source_sha256': source,
        'image_digest': image,
        'platform': platform,
        'recipe_id': recipe,
        'tests': sorted(
            ({'id': item['id'], 'path': item['path']} for item in tests),
            key=lambda item: item['id']),
        'profiles': profiles,
    }
    return _json_safe_copy(normalized)


def validate_config(value):
    """Validate the closed, versioned execution config (no commands)."""
    raw = _closed(value, _CONFIG_KEYS, 'execution config')
    if _integer(raw['schema_version'], 'config schema_version', 1) != SCHEMA_VERSION:
        raise _invalid('unsupported execution config schema_version')
    policy = _identifier(raw['policy_version'], 'policy_version')
    if policy != POLICY_VERSION:
        raise _invalid('unsupported execution policy_version')
    catalog = raw['catalog']
    if (not isinstance(catalog, str)
            or _CATALOG_FILENAME.fullmatch(catalog) is None
            or catalog in ('.', '..')):
        raise _invalid('catalog reference must be one plain JSON filename')
    return {
        'schema_version': SCHEMA_VERSION,
        'policy_version': policy,
        'catalog': catalog,
    }


def validate_plan(value):
    """Validate all plan fields/cross-field rules; return a fresh copy."""
    raw = _closed(value, _PLAN_KEYS, 'plan')
    if _integer(raw['schema_version'], 'plan schema_version', 1) != SCHEMA_VERSION:
        raise _invalid('unsupported plan schema_version')
    project_id = raw['project_id']
    if (not isinstance(project_id, str)
            or _PROJECT_ID.fullmatch(project_id) is None):
        raise _invalid('project_id must be a lowercase sha256 digest')
    run_id = raw['run_id']
    if not isinstance(run_id, str):
        raise _invalid('run_id is invalid')
    try:
        state.validate_run_id(run_id)
    except ValueError:
        raise _invalid('run_id is invalid') from None
    source = _digest(raw['source_sha256'], 'source_sha256')
    image = _digest(raw['image_digest'], 'image_digest')
    platform = _platform(raw['platform'])
    recipe = _identifier(raw['recipe_id'], 'recipe_id')
    tests = _id_list(raw['test_ids'])
    profiles_raw = raw['profiles']
    if (not isinstance(profiles_raw, (list, tuple))
            or isinstance(profiles_raw, (str, bytes, bytearray))):
        raise _invalid('profiles must be an array of canonical names')
    seen = set()
    for name in profiles_raw:
        canonical = _profile_name(name)
        if canonical in seen:
            raise _invalid('profiles must not contain duplicates')
        if canonical != name:
            raise _invalid('profiles must contain canonical names')
        seen.add(canonical)
    if len(seen) != 1:
        raise _invalid('profiles must name exactly one selected tier')
    profiles = sorted(seen)
    limits = _limits(raw['limits'])
    # Limits may only tighten the selected tier (for example user, admin or
    # host-capacity caps, applied by later budget tasks).  They may never
    # exceed it, and each field remains a bounded integer.
    tier = _PROFILE_LIMITS[profiles[0]]
    for key in sorted(_CLOSED_LIMIT_KEYS):
        if limits[key] > tier[key]:
            raise _invalid('limits exceed the selected profile tier')
    policy = _identifier(raw['policy_version'], 'policy_version')
    return _json_safe_copy({
        'schema_version': SCHEMA_VERSION,
        'project_id': project_id,
        'run_id': run_id,
        'source_sha256': source,
        'image_digest': image,
        'platform': platform,
        'recipe_id': recipe,
        'test_ids': tests,
        'profiles': profiles,
        'limits': limits,
        'policy_version': policy,
    })


def parse_plan_json(document):
    """Strictly decode and validate a JSON plan (text or UTF-8 bytes)."""
    raw = _strict_json(document)
    return validate_plan(raw)


def plan_id(validated):
    """Return the canonical SHA-256 hex ID of a validated immutable plan."""
    normalized = validate_plan(validated)
    return hashlib.sha256(_canonical_bytes(normalized)).hexdigest()


def _check_plan_id(identifier):
    if not isinstance(identifier, str) or _PLAN_ID.fullmatch(identifier) is None:
        raise _invalid('plan id is invalid')
    return identifier


def plan_ref(identifier):
    """Return the stable run-relative reference for one canonical plan ID."""
    return 'execution/plans/' + _check_plan_id(identifier) + '.json'


def _run_root(run_dir):
    try:
        root = Path(run_dir).resolve(strict=True)
        if not root.is_dir():
            raise ValueError('run directory is not a directory')
        return root
    except (OSError, RuntimeError, ValueError, TypeError):
        raise _conflict('run directory is unavailable') from None


def plan_path(run_dir, identifier):
    """Return the contained absolute plan path for a validated run/ID."""
    root = _run_root(run_dir)
    name = _check_plan_id(identifier) + '.json'
    plans = root / 'execution' / 'plans'
    # Never follow a symlink in an existing parent chain while forming a
    # location for callers to inspect or write.
    for directory in (root / 'execution', plans):
        try:
            info = os.lstat(directory)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise _conflict('plan directory is unsafe')
        try:
            if directory.resolve(strict=True) != directory:
                raise _conflict('plan directory is unsafe')
        except (OSError, RuntimeError):
            raise _conflict('plan directory is unsafe') from None
        if not directory.is_relative_to(root):
            raise _conflict('plan directory is unsafe')
    return plans / name


def _load_schema():
    try:
        raw = _SCHEMA_PATH.read_bytes()
        schema = _strict_json(raw)
    except (OSError, PlanError):
        raise _invalid('plan schema is unavailable') from None
    if not isinstance(schema, Mapping):
        raise _invalid('plan schema is invalid')
    return schema


def load_schema():
    """Return a copy of the closed Draft 2020-12 plan schema.

    The schema enforces the structural plan rules, including each
    profile's conditional limits maxima.  :func:`validate_plan` remains the
    authoritative validator: the schema cannot reject integral float
    instances (for example ``1.0``) that this module rejects.
    """
    return copy.deepcopy(_load_schema())


def build_plan(catalog, config, *, profile, project_id, run_id,
               test_ids=None):
    """Build a canonical validated plan from trusted catalog and config."""
    normalized_catalog = validate_catalog(catalog)
    normalized_config = validate_config(config)
    name = _profile_name(profile)
    if (normalized_config['policy_version'] != POLICY_VERSION):
        raise _invalid('unsupported execution policy_version')
    # Validate the identity fields before any selection work.
    if (not isinstance(project_id, str)
            or _PROJECT_ID.fullmatch(project_id) is None):
        raise _invalid('project_id must be a lowercase sha256 digest')
    if not isinstance(run_id, str):
        raise _invalid('run_id is invalid')
    try:
        state.validate_run_id(run_id)
    except ValueError:
        raise _invalid('run_id is invalid') from None
    approved = normalized_catalog['profiles'][name]['test_ids']
    if test_ids is None:
        selected = list(approved)
    else:
        if (not isinstance(test_ids, Iterable)
                or isinstance(test_ids, (str, bytes, bytearray, Mapping))):
            raise _invalid('test_ids must be an array of approved identifiers')
        seen = set()
        for item in test_ids:
            if not isinstance(item, str) or _IDENTIFIER.fullmatch(item) is None:
                raise _invalid('test_ids contain an invalid identifier')
            if item in seen:
                raise _invalid('test_ids must not contain duplicates')
            if item not in approved:
                raise _invalid('test id is not in the selected approved profile')
            seen.add(item)
        selected = sorted(seen)
    return validate_plan({
        'schema_version': SCHEMA_VERSION,
        'project_id': project_id,
        'run_id': run_id,
        'source_sha256': normalized_catalog['source_sha256'],
        'image_digest': normalized_catalog['image_digest'],
        'platform': normalized_catalog['platform'],
        'recipe_id': normalized_catalog['recipe_id'],
        'test_ids': sorted(selected),
        'profiles': [name],
        'limits': normalized_catalog['profiles'][name]['limits'],
        'policy_version': normalized_config['policy_version'],
    })


def _serialized_plan(plan):
    """Deterministic pretty UTF-8 JSON bytes for a validated plan."""
    normalized = validate_plan(plan)
    try:
        return (json.dumps(normalized, ensure_ascii=False, allow_nan=False,
                           sort_keys=True, indent=2) + '\n').encode('utf-8')
    except (TypeError, ValueError, UnicodeError, OverflowError,
            RecursionError):
        raise _invalid('plan cannot be serialized') from None


def _read_bounded_regular(path, max_bytes, *, message='managed file is invalid'):
    """Read a byte-bounded regular non-symlink file; return bytes or None."""
    path = Path(path)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    except NotADirectoryError:
        raise _conflict(message) from None
    except OSError:
        raise
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise _conflict(message)
    if info.st_size < 0 or info.st_size > max_bytes:
        raise _conflict(message)
    try:
        with path.open('rb') as handle:
            raw = handle.read(max_bytes + 1)
    except OSError:
        raise
    if len(raw) > max_bytes:
        raise _conflict(message)
    try:
        current = os.lstat(path)
    except OSError:
        raise _conflict(message) from None
    if (not stat.S_ISREG(current.st_mode)
            or (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)
            or len(raw) != info.st_size):
        raise _conflict(message)
    return raw


def load_plan(path):
    """Read, strictly parse and verify a persisted canonical plan file."""
    try:
        file_path = Path(path)
        raw = _read_bounded_regular(file_path, PLAN_LIMIT_BYTES,
                                    message='plan file is unavailable or unsafe')
        if raw is None:
            raise CommandError('MISSING_MATERIAL', 'plan file was not found')
        value = parse_plan_json(raw)
        expected_name = plan_id(value) + '.json'
        if file_path.name != expected_name:
            raise _invalid('plan filename does not match its canonical id')
        if raw != _serialized_plan(value):
            raise _invalid('plan file is not in canonical serialized form')
        return value
    except PlanError:
        raise _conflict('plan file is invalid or has been modified') from None


def _ensure_plans_dir(run_dir):
    """Return the contained execution/plans directory, creating it safely."""
    root = _run_root(run_dir)
    execution = root / 'execution'
    plans = execution / 'plans'
    for directory, label in ((execution, 'execution directory'),
                             (plans, 'plans directory')):
        try:
            info = os.lstat(directory)
        except FileNotFoundError:
            try:
                directory.mkdir(mode=0o700)
                created = True
            except FileExistsError:
                created = False
            info = os.lstat(directory)
            if created:
                # Make the new directory entry durable in its parent before
                # it can hold a plan.
                _fsync_directory(directory.parent)
        except (OSError, ValueError):
            raise _conflict(label + ' is unsafe') from None
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise _conflict(label + ' is unsafe')
        try:
            resolved = directory.resolve(strict=True)
        except (OSError, RuntimeError):
            raise _conflict(label + ' is unsafe') from None
        if resolved != directory or not resolved.is_relative_to(root):
            raise _conflict(label + ' is unsafe')
    return plans


def _fsync_directory(directory):
    """Flush a directory entry's metadata so a linked plan survives crash."""
    flags = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0)
    descriptor = os.open(directory, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _install_new_file(target, payload):
    """Write a unique same-directory temp file, fsync, link it, fsync the dir.

    ``os.link`` fails if the target already exists, so there is no window in
    which an existing plan can be replaced.  A concurrent writer of the same
    canonical plan is handled by :func:`persist_plan` after re-reading.  Any
    failure removes only our own temp file and leaves no plan behind.  The
    linked name and removal of the temp name are made durable by syncing the
    containing directory before returning.
    """
    descriptor, temp_name = tempfile.mkstemp(
        prefix='.' + target.name + '.', suffix='.tmp', dir=str(target.parent))
    temp_path = Path(temp_name)
    installed = False
    try:
        with os.fdopen(descriptor, 'wb') as handle:
            handle.write(payload)
            handle.flush()
            os.fchmod(handle.fileno(), 0o600)
            os.fsync(handle.fileno())
        try:
            os.link(temp_path, target)
            installed = True
        except FileExistsError:
            installed = False
    finally:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass
    if installed:
        _fsync_directory(target.parent)
    return installed


def persist_plan(run_dir, plan):
    """Atomically create one immutable plan; identical reruns are no-ops.

    The caller must hold ``run_store.workspace_lock`` when concurrent writers
    may exist.  Even without it, an existing plan is never replaced: the
    no-clobber install and re-read below either observe identical canonical
    content or raise ``STATE_CONFLICT``.  No execution is started or recorded.
    A newly created plan file and the directories that contain it are fsynced
    before a successful reply reports the plan as persisted.
    """
    normalized = validate_plan(plan)
    identifier = hashlib.sha256(_canonical_bytes(normalized)).hexdigest()
    payload = _serialized_plan(normalized)
    plans = _ensure_plans_dir(run_dir)
    target = plans / (identifier + '.json')
    existing = None
    try:
        info = os.lstat(target)
    except FileNotFoundError:
        info = None
    except (OSError, ValueError):
        raise _conflict('plan file is unavailable or unsafe') from None

    def _existing_is_same():
        try:
            raw = _read_bounded_regular(
                target, PLAN_LIMIT_BYTES,
                message='plan file is unavailable or unsafe')
        except CommandError:
            raise
        if raw is None or raw != payload:
            raise _conflict('an existing plan differs from this plan')
        return True

    if info is not None:
        _existing_is_same()
        return {
            'plan_id': identifier,
            'plan_ref': plan_ref(identifier),
            'plan_path': str(target),
            'created': False,
            'changed': False,
            'persisted': True,
        }
    installed = _install_new_file(target, payload)
    if installed:
        # Verify the installed bytes before claiming a committed plan.
        existing_bytes = _read_bounded_regular(
            target, PLAN_LIMIT_BYTES,
            message='plan file is unavailable or unsafe')
        if existing_bytes != payload:
            raise _conflict('installed plan could not be verified')
        return {
            'plan_id': identifier,
            'plan_ref': plan_ref(identifier),
            'plan_path': str(target),
            'created': True,
            'changed': True,
            'persisted': True,
        }
    # Another writer won the no-clobber race: identical bytes are one plan.
    _existing_is_same()
    return {
        'plan_id': identifier,
        'plan_ref': plan_ref(identifier),
        'plan_path': str(target),
        'created': False,
        'changed': False,
        'persisted': True,
    }


def _gap(code, message, next_action):
    return {'code': code, 'message': message, 'next_action': next_action}


def _blocked(context, profile, gaps, *, policy_version=None):
    return {
        'status': PLAN_STATUS_BLOCKED,
        'profile': profile,
        'project_id': context['project_id'],
        'run_id': context['run_id'],
        'policy_version': policy_version,
        'plan_id': None,
        'plan_ref': None,
        'plan_path': None,
        'plan': None,
        'created': False,
        'changed': False,
        'persisted': False,
        'executed': False,
        'approval': {'status': 'NOT_REQUESTED', 'required': True},
        'gaps': gaps,
    }


def _load_trusted_json(path, *, missing_code, label):
    """Return ``(value, gap)`` for a bounded strict managed JSON document."""
    try:
        raw = _read_bounded_regular(path, PLAN_LIMIT_BYTES)
    except CommandError:
        raise _conflict(label + ' is unsafe or invalid') from None
    if raw is None:
        return None, _gap(
            missing_code, label + ' is missing',
            'provide a trusted ' + label + ' in the run workspace execution/')
    try:
        return _strict_json(raw), None
    except PlanError:
        raise _conflict(label + ' is unsafe or invalid') from None


def _trusted_inputs(context, profile):
    """Read trusted catalog/config and build the requested plan.

    Returns ``(config, plan, gaps)``.  ``gaps`` is an empty list on success;
    otherwise ``plan`` is None and the caller must not persist anything.
    """
    workspace = Path(context['workspace_root'])
    execution = workspace / 'execution'
    # The workspace itself is resolved/validated by run_store.locate_run; do
    # not follow a symlinked execution directory to read outside it.
    try:
        info = os.lstat(execution)
    except FileNotFoundError:
        return None, None, [
            _gap('EXECUTION_CONFIG_MISSING', 'execution config is missing',
                 'provide the trusted execution/config.json for this workspace'),
        ]
    except OSError:
        raise _conflict('execution directory is unsafe') from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise _conflict('execution directory is unsafe')
    try:
        if execution.resolve(strict=True) != execution:
            raise _conflict('execution directory is unsafe')
    except (OSError, RuntimeError):
        raise _conflict('execution directory is unsafe') from None
    raw_config, gap = _load_trusted_json(
        execution / 'config.json', missing_code='EXECUTION_CONFIG_MISSING',
        label='execution config')
    if gap is not None:
        return None, None, [gap]
    try:
        config = validate_config(raw_config)
    except PlanError:
        raise _conflict('execution config is invalid') from None
    if config['policy_version'] != POLICY_VERSION:
        raise _conflict('execution config is invalid')
    raw_catalog, gap = _load_trusted_json(
        execution / config['catalog'], missing_code='EXECUTION_CATALOG_MISSING',
        label='test catalog')
    if gap is not None:
        return config, None, [gap]
    try:
        catalog = validate_catalog(
            raw_catalog, project_root=context['project_root'])
        plan = build_plan(
            catalog, config, profile=profile,
            project_id=context['project_id'], run_id=context['run_id'])
    except PlanError:
        raise _conflict('execution catalog is invalid or unsuitable') from None
    return config, plan, []


def plan_run(project=None, output=None, run_id=None, *, profile, cwd=None,
             environ=None):
    """``rtc plan`` implementation: validate trusted inputs and persist one
    immutable data-only proposal.  Missing material yields ``BLOCKED`` and a
    structured gap; invalid material raises STATE_CONFLICT; no execution."""
    # Validate the profile before touching any run or filesystem output.
    if not isinstance(profile, str) or profile not in PROFILE_NAMES:
        raise CommandError('BAD_ARGUMENTS', 'profile must be quick, standard or deep')
    if run_id is None:
        raise CommandError('BAD_ARGUMENTS', 'plan requires an explicit run id')
    context = run_store.locate_run(
        project=project, output=output, run_id=run_id, cwd=cwd,
        environ=environ)
    workspace = Path(context['workspace_root'])
    with run_store.workspace_lock(workspace):
        # Re-resolve under the lock: verify a concurrently changed run rather
        # than writing an intent against stale project/run identity.
        context = run_store.locate_run(
            project=project, output=output, run_id=run_id, cwd=cwd,
            environ=environ)
        config, plan, gaps = _trusted_inputs(context, profile)
        if gaps:
            return _blocked(
                context, profile, gaps,
                policy_version=(config or {}).get('policy_version'),
            )
        identifier = plan_id(plan)
        stored = persist_plan(context['run_dir'], plan)
        return {
            'status': PLAN_STATUS_PLANNED,
            'profile': profile,
            'project_id': context['project_id'],
            'run_id': context['run_id'],
            'policy_version': plan['policy_version'],
            'plan_id': identifier,
            'plan_ref': stored['plan_ref'],
            'plan_path': stored['plan_path'],
            'plan': copy.deepcopy(plan),
            'created': stored['created'],
            'changed': stored['changed'],
            'persisted': True,
            'executed': False,
            'approval': {'status': 'NOT_REQUESTED', 'required': True},
            'gaps': [],
        }

"""Project-scoped workspace, run location, and configuration for the v0.2 CLI.

Workspace layout (all under one canonical workspace root)::

    <workspace>/config.yaml                 optional project preference layer
    <workspace>/latest.json                 validated per-project latest pointers
    <workspace>/runs/<run-id>/state.json    authoritative review state
    <workspace>/runs/<run-id>/metadata.json run/project/version/config metadata
    <workspace>/runs/<run-id>/manifest.json  same metadata under the v0.1 name
    <workspace>/runs/<run-id>/config.yaml   immutable effective config snapshot
    <workspace>/runs/<run-id>/environment.json  safe static environment record

The default workspace root is ``<project>/.report-to-crash-verify``.  An
explicit ``--output PATH`` is used as the workspace root verbatim (no hidden
directory is appended).  Several projects may share one workspace root: runs
are keyed by the SHA-256 digest of the resolved canonical project path in its
on-disk spelling (there is no cross-platform Unicode normalization), and
``latest.json`` maps that digest to a per-project pointer.  Its top-level
pointer fields are a convenience mirror of the most recently initialized
project and are never used for lookup.

Configuration files are optional preference layers.  They may contain only
``version`` (required, exactly 1), ``mode`` (``AUTO`` or ``INTERACTIVE``),
and the v0.1 policy sections ``budgets`` and ``retries``.  Unknown keys --
including any attempted permissions, authorization, command or output
override -- are rejected.  Precedence is explicit arguments, then the project
config at ``<workspace>/config.yaml``, then the user config at
``$HOME/.report-to-crash-verify/config/config.yaml``, then built-in defaults.
All YAML goes through ``policy.load_yaml_document``, so duplicate/merge keys
and arbitrary tags are rejected consistently.

Public Task 2+ API:

``resolve_workspace(project=None, output=None, *, cwd=None) -> dict``
    Canonical project/workspace identity without mutation.
``load_effective_config(workspace_root, *, home=None, explicit_mode=None)``
    Validated merged preferences plus per-field sources and file provenance.
``initialize_run(project=None, output=None, mode=None, *, cwd=None,
environ=None) -> dict``
    Create one run, its metadata/config/environment artifacts, then atomically
    update the per-project latest pointer.  Failure before the pointer commit
    removes the new run and leaves the previous pointer untouched.
``locate_run(project=None, output=None, run_id=None, *, cwd=None,
environ=None) -> dict``
    Resolve an explicit run or the validated latest pointer.  Returns
    ``run_id``, ``run_dir``, ``state_path``, ``metadata_path``,
    ``config_path``, ``environment_path``, ``metadata``, ``state``, ``config``,
    ``workspace_root``, ``project_root``, ``project_id``, ``latest_path`` and
    related context.  Explicit IDs never fall back to latest.
``status_run(...) -> dict`` and ``run_summary(context) -> dict``
    Read-only run information/progress derived from the stored state.
``workspace_lock(workspace_root)``
    Serialize a read/modify/write of one workspace root.
``execution_ledger_path(run_dir)``
    Path of the v0.3 cumulative execution budget snapshot below one run
    (``<run>/execution/ledger.json``); it creates nothing and does not change
    any legacy v0.2 workspace path.
``read_managed_json(path, *, missing_code=None, missing_message=None)``
    Read one managed regular JSON file without following a symlink.  A
    missing optional file returns ``None``; malformed or unsafe files raise
    the registered state-conflict/missing-material error.
``finding_status(record) -> str``
    Return the aggregate stage status label for one state finding record.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import platform
import re
import shutil
import stat
import sys
import tempfile
import unicodedata
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path

import policy
import state
from rtc import CommandError


WORKSPACE_DIRNAME = '.report-to-crash-verify'
USER_CONFIG_RELATIVE = ('.report-to-crash-verify', 'config', 'config.yaml')

CONFIG_VERSION = 1
LATEST_VERSION = 1
METADATA_VERSION = 1
ENVIRONMENT_VERSION = 1
RTC_VERSION = '0.4.0-rc.1'
SKILL_VERSION = RTC_VERSION

_CONFIG_KEYS = frozenset({'version', 'mode', 'budgets', 'retries'})
_CONFIG_SOURCES = frozenset({'builtin', 'user', 'project', 'argument'})
_DIGEST_RE = re.compile(r'[0-9a-f]{64}\Z')
_POINTER_KEYS = (
    'run_id', 'project_id', 'project_root', 'workspace_root',
    'run_dir', 'metadata', 'updated_at',
)
_POINTER_KEY_SET = frozenset(_POINTER_KEYS)
_LATEST_KEYS = frozenset({'version', 'projects'}) | _POINTER_KEY_SET
_METADATA_KEYS = frozenset({
    'version', 'run_id', 'created_at', 'project', 'source_root',
    'workspace_root', 'source', 'mode', 'config', 'config_sources',
    'config_files', 'versions',
})
_VERSION_KEYS = ('rtc', 'skill', 'config', 'state', 'metadata', 'environment')
QUALITY_POLICIES = ('dqm-v1',)


# ---------------------------------------------------------------------------
# Canonical paths and project identity
# ---------------------------------------------------------------------------

def _resolved_cwd(cwd=None):
    return Path(os.getcwd() if cwd is None else cwd)


def _matching_directory_name(parent, path, name, entries):
    """Return the on-disk spelling of an existing directory entry, if any."""
    try:
        info = os.stat(path, follow_symlinks=False)
    except OSError:
        return None
    normalized = unicodedata.normalize('NFC', name)
    folded = name.casefold()
    for entry in entries:
        if entry == name:
            return entry
        if (unicodedata.normalize('NFC', entry) != normalized
                and entry.casefold() != folded):
            continue
        try:
            candidate = os.stat(parent / entry, follow_symlinks=False)
        except OSError:
            continue
        if (stat.S_ISDIR(candidate.st_mode)
                and (candidate.st_dev, candidate.st_ino)
                == (info.st_dev, info.st_ino)):
            return entry
    return None


def _canonical_existing_path(path):
    """Return ``path`` with every existing component in its on-disk spelling.

    Project identity is the exact resolved filesystem path, not a Unicode
    normalization of its name.  A normalization- or case-insensitive
    filesystem can look a directory up through several spellings; resolving
    each existing component to the spelling recorded in the directory entry
    gives every alias the same canonical text.  On a filesystem where NFC and
    NFD are distinct names, both entries keep their own spelling and remain
    distinct projects.
    """
    absolute = Path(os.path.abspath(str(path)))
    parts = absolute.parts
    if not parts:
        return absolute
    current = Path(parts[0])
    canonical = [parts[0]]
    for name in parts[1:]:
        candidate = current / name
        try:
            is_directory = candidate.is_dir()
        except OSError:
            is_directory = False
        if is_directory:
            try:
                entries = os.listdir(current)
            except OSError:
                entries = None
            if entries is not None and name not in entries:
                matched = _matching_directory_name(
                    current, candidate, name, entries)
                if matched is not None:
                    name = matched
        current = current / name
        canonical.append(name)
    return Path(*canonical)


def _canonical_project_text(project_root):
    """Return the exact canonical project path text used for the digest."""
    return os.path.normcase(str(project_root))


def project_digest(project_root):
    """Return the stable SHA-256 digest of a canonical project path."""
    text = _canonical_project_text(project_root)
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def resolve_workspace(project=None, output=None, *, cwd=None):
    """Resolve and validate the source root and its workspace root.

    ``project`` defaults to ``cwd`` and ``output`` defaults to
    ``<project>/.report-to-crash-verify``.  An explicit output is the workspace
    root itself.  The workspace may not be the source root or one of its
    ancestors, and the default workspace may not resolve outside the project
    through a symlink.  No directory is created here.
    """
    if project is not None and (
            not isinstance(project, str) or not project.strip()):
        raise CommandError('BAD_ARGUMENTS', 'project root is invalid')
    if output is not None and (
            not isinstance(output, str) or not output.strip()):
        raise CommandError('BAD_ARGUMENTS', 'workspace root is invalid')
    cwd_path = _resolved_cwd(cwd)
    candidate = Path(cwd_path if project is None else project)
    if not candidate.is_absolute():
        candidate = cwd_path / candidate
    try:
        project_root = _canonical_existing_path(
            candidate.resolve(strict=True))
    except (OSError, RuntimeError):
        raise CommandError(
            'BAD_ARGUMENTS', 'project root is not available') from None
    if not project_root.is_dir():
        raise CommandError('BAD_ARGUMENTS', 'project root is not a directory')

    if output is None:
        default_workspace = True
        candidate = project_root / WORKSPACE_DIRNAME
    else:
        default_workspace = False
        candidate = Path(output)
        if not candidate.is_absolute():
            candidate = cwd_path / candidate
    try:
        workspace_root = _canonical_existing_path(
            candidate.resolve(strict=False))
    except (OSError, RuntimeError):
        raise CommandError(
            'BAD_ARGUMENTS', 'workspace root is not available') from None

    if default_workspace:
        if not workspace_root.is_relative_to(project_root):
            raise CommandError(
                'BAD_ARGUMENTS', 'workspace root escapes the project')
    if workspace_root == project_root or project_root.is_relative_to(
            workspace_root):
        raise CommandError(
            'BAD_ARGUMENTS',
            'workspace root must not be the source root or its ancestor')
    if workspace_root.exists() and not workspace_root.is_dir():
        raise CommandError(
            'BAD_ARGUMENTS', 'workspace root is not a directory')

    return {
        'project_root': str(project_root),
        'source_root': str(project_root),
        'project_id': project_digest(project_root),
        'project_name': project_root.name or str(project_root),
        'workspace_root': str(workspace_root),
        'default_workspace': default_workspace,
        'latest_path': str(workspace_root / 'latest.json'),
        'config_path': str(workspace_root / 'config.yaml'),
    }


def _workspace_home(environ):
    raw = (os.environ if environ is None else environ).get('HOME')
    if raw:
        return Path(raw)
    try:
        return Path.home()
    except RuntimeError:
        return None


# ---------------------------------------------------------------------------
# Safe YAML and preference layers
# ---------------------------------------------------------------------------

def _normalise_mode(value):
    if not isinstance(value, str):
        raise ValueError('mode must be a string')
    normalized = value.strip().upper()
    if normalized not in policy.MODES:
        raise ValueError('unsupported mode')
    return normalized


def _validate_config_layer(value, defaults):
    """Validate a partial preference layer and return only the keys present."""
    if not isinstance(value, Mapping):
        raise ValueError('config must be a mapping')
    keys = set(value)
    if not keys <= _CONFIG_KEYS:
        raise ValueError('unknown config key')
    if 'version' not in keys:
        raise ValueError('config version is required')
    version = value['version']
    if (isinstance(version, bool) or not isinstance(version, int)
            or version != CONFIG_VERSION):
        raise ValueError('unsupported config version')
    result = {}
    if 'mode' in keys:
        result['mode'] = _normalise_mode(value['mode'])
    if 'budgets' in keys or 'retries' in keys:
        validated = policy.validate_config({
            'version': CONFIG_VERSION,
            'budgets': value.get('budgets', defaults['budgets']),
            'retries': value.get('retries', defaults['retries']),
        })
        if 'budgets' in keys:
            result['budgets'] = validated['budgets']
        if 'retries' in keys:
            result['retries'] = validated['retries']
    return result


def _validate_effective_config(value):
    """Validate a complete effective snapshot and return a normalized copy."""
    if not isinstance(value, Mapping) or set(value) != _CONFIG_KEYS:
        raise ValueError('effective config has the wrong fields')
    mode = _normalise_mode(value['mode'])
    validated = policy.validate_config({
        'version': value['version'],
        'budgets': value['budgets'],
        'retries': value['retries'],
    })
    return {
        'version': CONFIG_VERSION,
        'mode': mode,
        'budgets': validated['budgets'],
        'retries': validated['retries'],
    }


def _read_config_layer(path, *, contained_in=None):
    """Read one optional layer; return ``(value, resolved_path)`` or ``(None, None)``."""
    try:
        resolved = Path(path).resolve(strict=False)
    except (OSError, RuntimeError):
        raise CommandError(
            'BAD_ARGUMENTS', 'configuration path is invalid') from None
    if contained_in is not None:
        if not resolved.is_relative_to(Path(contained_in)):
            raise CommandError(
                'BAD_ARGUMENTS', 'configuration path escapes the workspace')
    if not resolved.exists():
        return None, None
    if not resolved.is_file():
        raise CommandError(
            'BAD_ARGUMENTS', 'configuration path is not a regular file')
    try:
        value = policy.load_yaml_document(resolved)
    except (ValueError, UnicodeError):
        raise CommandError(
            'BAD_ARGUMENTS', 'configuration file is invalid') from None
    return value, resolved


def load_effective_config(workspace_root, *, home=None, explicit_mode=None):
    """Merge built-in, user, project and explicit preference layers.

    ``home`` is the user home containing ``.report-to-crash-verify/config/
    config.yaml`` (the caller passes ``$HOME``).  The project layer is
    ``<workspace_root>/config.yaml``.  Each layer is optional.  Invalid YAML,
    duplicate keys, unknown keys, bad versions/modes/budgets/retries all
    raise a fixed ``BAD_ARGUMENTS`` error.  Configuration never grants
    permissions or supplies commands because those keys are not part of the
    schema.
    """
    builtins = policy.load_config()
    config = {
        'version': CONFIG_VERSION,
        'mode': policy.MODE_AUTO,
        'budgets': builtins['budgets'],
        'retries': builtins['retries'],
    }
    sources = {key: 'builtin' for key in _CONFIG_KEYS}
    files = {'user': None, 'project': None}
    workspace_root = Path(workspace_root)

    layers = []
    if home is not None:
        layers.append(('user', Path(home).joinpath(*USER_CONFIG_RELATIVE), None))
    layers.append((
        'project', workspace_root / 'config.yaml', workspace_root))

    for label, path, contained_in in layers:
        value, resolved = _read_config_layer(
            path, contained_in=contained_in)
        if value is None and resolved is None:
            continue
        try:
            parsed = _validate_config_layer(value, builtins)
        except (ValueError, TypeError, KeyError):
            raise CommandError(
                'BAD_ARGUMENTS', 'configuration file is invalid') from None
        sources['version'] = label
        for key in ('mode', 'budgets', 'retries'):
            if key in parsed:
                config[key] = parsed[key]
                sources[key] = label
        files[label] = str(resolved)

    if explicit_mode is not None:
        try:
            config['mode'] = _normalise_mode(explicit_mode)
        except ValueError:
            raise CommandError(
                'BAD_ARGUMENTS', 'invalid mode') from None
        sources['mode'] = 'argument'

    return {'config': config, 'sources': sources, 'files': files}


# ---------------------------------------------------------------------------
# Managed workspace reads and atomic writes
# ---------------------------------------------------------------------------

def _conflict(message):
    raise CommandError('STATE_CONFLICT', message)


def _read_regular_json(path, *, missing_code=None, missing_message=None):
    """Read one managed regular JSON file, rejecting symlinks and specials."""
    path = Path(path)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        if missing_code is not None:
            raise CommandError(missing_code, missing_message) from None
        return None
    except NotADirectoryError:
        _conflict('managed path is not a directory')
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _conflict('managed file is not a regular file')
    try:
        return state.load(path)
    except ValueError:
        _conflict('managed JSON file is invalid')


def read_managed_json(path, *, missing_code=None, missing_message=None):
    """Read a managed regular JSON file; ``None`` means an optional file is absent.

    Symlinks, directories and malformed JSON are state conflicts (or the
    caller-selected missing-material error), never followed or reported with
    raw input.  This helper performs no writes.
    """
    return _read_regular_json(
        path, missing_code=missing_code, missing_message=missing_message)


def _safe_runs_root(workspace_root):
    candidate = Path(workspace_root) / 'runs'
    try:
        resolved = candidate.resolve(strict=False)
    except (OSError, RuntimeError):
        _conflict('workspace path is unsafe')
    if not resolved.is_relative_to(Path(workspace_root)):
        _conflict('workspace path is unsafe')
    if resolved.exists() and not resolved.is_dir():
        _conflict('workspace path is unsafe')
    return resolved


def _resolve_run_dir(runs_root, run_id):
    candidate = runs_root / run_id
    try:
        resolved = candidate.resolve(strict=False)
    except (OSError, RuntimeError):
        _conflict('workspace path is unsafe')
    if not resolved.is_relative_to(runs_root):
        _conflict('workspace path is unsafe')
    return resolved


def _validate_pointer(pointer):
    if not isinstance(pointer, Mapping) or set(pointer) != _POINTER_KEY_SET:
        raise ValueError('latest pointer has the wrong fields')
    run_id = state.validate_run_id(pointer['run_id'])
    if (not isinstance(pointer['project_id'], str)
            or _DIGEST_RE.fullmatch(pointer['project_id']) is None):
        raise ValueError('latest pointer has an invalid project id')
    for key in ('project_root', 'workspace_root', 'updated_at'):
        if not isinstance(pointer[key], str) or not pointer[key]:
            raise ValueError('latest pointer has an invalid field')
    if pointer['run_dir'] != f'runs/{run_id}':
        raise ValueError('latest pointer has an invalid run directory')
    if pointer['metadata'] != f'runs/{run_id}/metadata.json':
        raise ValueError('latest pointer has an invalid metadata path')


def _validate_latest_document(value, workspace_root):
    if not isinstance(value, Mapping) or set(value) - _LATEST_KEYS:
        raise ValueError('latest document has unknown fields')
    if 'version' not in value or 'projects' not in value:
        raise ValueError('latest document is missing fields')
    version = value['version']
    if (isinstance(version, bool) or not isinstance(version, int)
            or version != LATEST_VERSION):
        raise ValueError('unsupported latest document version')
    projects = value['projects']
    if not isinstance(projects, Mapping):
        raise ValueError('latest projects must be a mapping')
    workspace_text = str(workspace_root)
    for digest, pointer in projects.items():
        if (not isinstance(digest, str)
                or _DIGEST_RE.fullmatch(digest) is None):
            raise ValueError('latest document has an invalid project key')
        _validate_pointer(pointer)
        if pointer['project_id'] != digest:
            raise ValueError('latest pointer project id does not match its key')
        if pointer['workspace_root'] != workspace_text:
            raise ValueError('latest pointer belongs to another workspace')
    present = set(value) & _POINTER_KEY_SET
    if present:
        if present != _POINTER_KEY_SET:
            raise ValueError('latest top-level pointer is incomplete')
        digest = value['project_id']
        if digest not in projects:
            raise ValueError('latest top-level pointer is not indexed')
        pointer = projects[digest]
        for key in _POINTER_KEYS:
            if value[key] != pointer[key]:
                raise ValueError('latest top-level pointer does not match index')


def _empty_latest():
    return {'version': LATEST_VERSION, 'projects': {}}


def _load_latest_document(workspace_root):
    path = Path(workspace_root) / 'latest.json'
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return _empty_latest()
    except NotADirectoryError:
        _conflict('latest pointer is invalid')
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _conflict('latest pointer is invalid')
    try:
        value = state.load(path)
        _validate_latest_document(value, workspace_root)
    except (ValueError, TypeError, KeyError):
        _conflict('latest pointer is invalid')
    return value


def _make_pointer(paths, run_id, now):
    return {
        'run_id': run_id,
        'project_id': paths['project_id'],
        'project_root': paths['project_root'],
        'workspace_root': paths['workspace_root'],
        'run_dir': f'runs/{run_id}',
        'metadata': f'runs/{run_id}/metadata.json',
        'updated_at': now,
    }


@contextlib.contextmanager
def _workspace_lock(workspace_root):
    """Serialize latest-pointer read/modify/write without creating a file."""
    try:
        import fcntl
    except ImportError:  # pragma: no cover - the CLI targets POSIX hosts
        yield
        return
    descriptor = os.open(str(workspace_root), os.O_RDONLY)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


def workspace_lock(workspace_root):
    """Return the context manager that serializes workspace updates."""
    return _workspace_lock(workspace_root)


def execution_ledger_path(run_dir):
    """Return the cumulative execution ledger path inside one run (no I/O)."""
    return Path(run_dir) / 'execution' / 'ledger.json'


def _save_yaml(path, value):
    """Atomically write deterministic UTF-8 YAML with state.save-like safety."""
    import yaml

    path = Path(path)
    payload = yaml.safe_dump(
        value, sort_keys=True, default_flow_style=False,
        allow_unicode=True).encode('utf-8')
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
    descriptor, temp_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=str(parent))
    temp_path = Path(temp_name)
    try:
        with os.fdopen(descriptor, 'wb') as handle:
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


# ---------------------------------------------------------------------------
# Metadata and state validation
# ---------------------------------------------------------------------------

def _validate_metadata(value):
    if not isinstance(value, Mapping) or set(value) != _METADATA_KEYS:
        raise ValueError('run metadata has the wrong fields')
    version = value['version']
    if (isinstance(version, bool) or not isinstance(version, int)
            or version != METADATA_VERSION):
        raise ValueError('unsupported run metadata version')
    state.validate_run_id(value['run_id'])
    if not isinstance(value['created_at'], str) or not value['created_at']:
        raise ValueError('run metadata needs a creation time')
    project = value['project']
    if (not isinstance(project, Mapping)
            or set(project) != {'id', 'name', 'root'}):
        raise ValueError('run metadata project is invalid')
    if (not isinstance(project['id'], str)
            or _DIGEST_RE.fullmatch(project['id']) is None):
        raise ValueError('run metadata project id is invalid')
    if not isinstance(project['name'], str) or not project['name']:
        raise ValueError('run metadata project name is invalid')
    if not isinstance(project['root'], str) or not project['root']:
        raise ValueError('run metadata project root is invalid')
    if (not isinstance(value['source_root'], str)
            or value['source_root'] != project['root']):
        raise ValueError('run metadata source root does not match project')
    if not isinstance(value['workspace_root'], str) or not value['workspace_root']:
        raise ValueError('run metadata workspace root is invalid')
    source = value['source']
    if (not isinstance(source, Mapping)
            or set(source) != {'revision', 'revision_source'}):
        raise ValueError('run metadata source provenance is invalid')
    revision = source['revision']
    if revision is not None and (
            not isinstance(revision, str) or not revision.strip()):
        raise ValueError('source revision must be null/unknown or a string')
    if (not isinstance(source['revision_source'], str)
            or not source['revision_source'].strip()):
        raise ValueError('source revision provenance is invalid')
    if value['mode'] not in policy.MODES:
        raise ValueError('run metadata mode is invalid')
    effective = _validate_effective_config(value['config'])
    if effective['mode'] != value['mode']:
        raise ValueError('run metadata mode does not match its config snapshot')

    sources = value['config_sources']
    if (not isinstance(sources, Mapping)
            or set(sources) != _CONFIG_KEYS):
        raise ValueError('run metadata config sources are invalid')
    for key, label in sources.items():
        if not isinstance(label, str) or label not in _CONFIG_SOURCES:
            raise ValueError('run metadata config source is invalid')
        if key != 'mode' and label == 'argument':
            raise ValueError('run metadata config source is invalid')
    files = value['config_files']
    if (not isinstance(files, Mapping)
            or set(files) != {'user', 'project'}):
        raise ValueError('run metadata config files are invalid')
    for label in files.values():
        if label is not None and (
                not isinstance(label, str) or not label):
            raise ValueError('run metadata config file is invalid')
    versions = value['versions']
    allowed_versions = set(_VERSION_KEYS) | {'quality_policy'}
    if (not isinstance(versions, Mapping)
            or not set(_VERSION_KEYS) <= set(versions)
            or not set(versions) <= allowed_versions):
        raise ValueError('run metadata versions are invalid')
    if ('quality_policy' in versions
            and versions['quality_policy'] not in QUALITY_POLICIES):
        raise ValueError('run metadata quality policy is invalid')
    for item in versions.values():
        if isinstance(item, bool) or not isinstance(item, (str, int)):
            raise ValueError('run metadata version is invalid')
        if isinstance(item, str) and not item:
            raise ValueError('run metadata version is invalid')


def _read_run_metadata(run_dir):
    value = _read_regular_json(Path(run_dir) / 'metadata.json')
    if value is None:
        _conflict('run metadata is missing or invalid')
    try:
        _validate_metadata(value)
    except (ValueError, TypeError, KeyError):
        _conflict('run metadata is missing or invalid')
    manifest = _read_regular_json(
        Path(run_dir) / 'manifest.json',
        missing_code='STATE_CONFLICT',
        missing_message='run manifest is missing or invalid')
    if manifest != value:
        _conflict('run manifest does not match metadata')
    _validate_run_config(run_dir, value)
    _validate_run_environment(run_dir)
    return value


def quality_policy(run_dir):
    """Return the explicitly pinned quality policy, or None for a legacy run."""
    metadata = _read_run_metadata(run_dir)
    pinned = metadata['versions'].get('quality_policy')
    state_path = Path(run_dir) / 'state.json'
    state_doc = _read_regular_json(
        state_path, missing_code='STATE_CONFLICT',
        missing_message='run state is missing or invalid')
    if state_doc is None:
        _conflict('run state is missing or invalid')
    try:
        state.validate_state(state_doc)
    except (ValueError, TypeError, KeyError):
        _conflict('run state is missing or invalid')
    if 'quality_policy' in state_doc:
        anchored = state_doc['quality_policy']
        if anchored != pinned:
            _conflict('run quality policy does not match its anchored state')
        return anchored
    # Runs created before the state anchor existed remain readable; their
    # metadata pin, when present, is still enforced.
    return pinned


def _validate_run_config(run_dir, metadata):
    """Check the config snapshot is a regular, valid, exact metadata copy."""
    path = Path(run_dir) / 'config.yaml'
    try:
        info = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        _conflict('run config snapshot is missing or invalid')
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _conflict('run config snapshot is missing or invalid')
    try:
        config = policy.load_config(path)
    except (ValueError, UnicodeError, IsADirectoryError):
        _conflict('run config snapshot is missing or invalid')
    if config != metadata['config']:
        _conflict('run config snapshot does not match metadata')


def _validate_environment(value):
    """Validate the basic shape of the static environment record."""
    if not isinstance(value, Mapping) or set(value) != {
            'version', 'python', 'platform', 'rtc', 'config_version',
            'state_version'}:
        raise ValueError('run environment has the wrong fields')
    version = value['version']
    if (isinstance(version, bool) or not isinstance(version, int)
            or version != ENVIRONMENT_VERSION):
        raise ValueError('unsupported run environment version')
    python = value['python']
    if (not isinstance(python, Mapping)
            or set(python) != {'version', 'implementation', 'version_info'}):
        raise ValueError('run environment python record is invalid')
    for key in ('version', 'implementation'):
        if not isinstance(python[key], str) or not python[key].strip():
            raise ValueError('run environment python record is invalid')
    version_info = python['version_info']
    if (not isinstance(version_info, list) or len(version_info) != 3
            or any(isinstance(item, bool) or not isinstance(item, int)
                   or item < 0 for item in version_info)):
        raise ValueError('run environment python record is invalid')
    platform_record = value['platform']
    if (not isinstance(platform_record, Mapping)
            or set(platform_record) != {'system', 'release', 'machine'}):
        raise ValueError('run environment platform record is invalid')
    for key in ('system', 'release', 'machine'):
        if not isinstance(platform_record[key], str):
            raise ValueError('run environment platform record is invalid')
    if not isinstance(value['rtc'], str) or not value['rtc'].strip():
        raise ValueError('run environment rtc version is invalid')
    for key, expected in (('config_version', CONFIG_VERSION),
                          ('state_version', state.STATE_VERSION)):
        item = value[key]
        if (isinstance(item, bool) or not isinstance(item, int)
                or item != expected):
            raise ValueError('run environment version is invalid')


def _validate_run_environment(run_dir):
    value = _read_regular_json(
        Path(run_dir) / 'environment.json',
        missing_code='STATE_CONFLICT',
        missing_message='run environment record is missing or invalid')
    try:
        _validate_environment(value)
    except (ValueError, TypeError, KeyError):
        _conflict('run environment record is missing or invalid')


def _read_run_state(run_dir):
    path = Path(run_dir) / 'state.json'
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        _conflict('run state is missing or invalid')
    except NotADirectoryError:
        _conflict('run state is missing or invalid')
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        _conflict('run state is missing or invalid')
    try:
        value = state.load_state(path)
    except (ValueError, TypeError, KeyError):
        _conflict('run state is missing or invalid')
    # ``validate_state`` checks JSON-safety of the fingerprint mapping but only
    # a full fingerprint validation decides whether its fields and digest are
    # trustworthy.  A malformed baseline is never silently ignored.
    if value.get('fingerprint') is not None:
        try:
            state.validate_fingerprint(value['fingerprint'])
        except (ValueError, TypeError, KeyError):
            _conflict('run state fingerprint is invalid')
    return value


def _build_context(paths, run_id, run_dir, metadata, state_doc, pointer):
    run_dir = Path(run_dir)
    context = dict(paths)
    context.update({
        'run_id': run_id,
        'run_dir': str(run_dir),
        'state_path': str(run_dir / 'state.json'),
        'metadata_path': str(run_dir / 'metadata.json'),
        'manifest_path': str(run_dir / 'manifest.json'),
        'config_path': str(run_dir / 'config.yaml'),
        'environment_path': str(run_dir / 'environment.json'),
        'metadata': metadata,
        'state': state_doc,
        'config': metadata['config'],
        'pointer': pointer,
    })
    return context


# ---------------------------------------------------------------------------
# Locate and status
# ---------------------------------------------------------------------------

def locate_run(project=None, output=None, run_id=None, *, cwd=None, environ=None):
    """Return the validated context for an explicit run or the latest run.

    With ``run_id=None`` the project's entry in ``latest.json`` is validated
    and used.  An explicit ``run_id`` is validated syntactically, then its
    metadata must identify the same canonical source root, project digest and
    workspace root as the invocation.  A missing, malformed or wrong-project
    explicit run raises ``MISSING_MATERIAL``/``STATE_CONFLICT``; it never falls
    back to the latest pointer.  No files are created or modified.
    """
    paths = resolve_workspace(project, output, cwd=cwd)
    workspace = Path(paths['workspace_root'])
    pointer = None

    if run_id is not None:
        try:
            state.validate_run_id(run_id)
        except ValueError:
            raise CommandError('BAD_ARGUMENTS', 'invalid run id') from None
        runs_root = _safe_runs_root(workspace)
        candidate = _resolve_run_dir(runs_root, run_id)
        if not candidate.exists():
            raise CommandError(
                'MISSING_MATERIAL', 'the requested run was not found')
        if not candidate.is_dir():
            _conflict('the requested run is not a directory')
        run_dir = candidate
        metadata = _read_run_metadata(run_dir)
        if (metadata['run_id'] != run_id
                or metadata['project']['id'] != paths['project_id']
                or metadata['source_root'] != paths['project_root']):
            _conflict('the requested run belongs to another project')
        if metadata['workspace_root'] != str(workspace):
            _conflict('the requested run belongs to another workspace')
    else:
        doc = _load_latest_document(workspace)
        pointer = doc['projects'].get(paths['project_id'])
        if pointer is None:
            raise CommandError(
                'MISSING_MATERIAL',
                'no run has been initialized for this project')
        if (pointer['project_root'] != paths['project_root']
                or pointer['project_id'] != paths['project_id']):
            _conflict('latest pointer belongs to another project')
        run_id = pointer['run_id']
        runs_root = _safe_runs_root(workspace)
        run_dir = _resolve_run_dir(runs_root, run_id)
        if not run_dir.exists() or not run_dir.is_dir():
            _conflict('latest pointer refers to a missing run')
        metadata = _read_run_metadata(run_dir)
        if (metadata['run_id'] != run_id
                or metadata['project']['id'] != paths['project_id']
                or metadata['source_root'] != paths['project_root']
                or metadata['workspace_root'] != str(workspace)):
            _conflict('latest pointer refers to an inconsistent run')

    state_doc = _read_run_state(run_dir)
    if state_doc.get('run_id') != run_id:
        _conflict('run state does not identify the requested run')
    return _build_context(
        paths, run_id, run_dir, metadata, state_doc, pointer)


def _overall_status(state_doc):
    findings = list(state_doc['findings'].values())
    if not findings:
        return 'PENDING'
    statuses = [_finding_status(finding) for finding in findings]
    if all(status == 'COMPLETED' for status in statuses):
        return 'COMPLETED'
    for label in ('RUNNING', 'INTERRUPTED', 'FAILED', 'BLOCKED', 'SKIPPED'):
        if label in statuses:
            return label
    if 'COMPLETED' in statuses:
        return 'RUNNING'
    return 'PENDING'


def _finding_status(finding):
    stages = finding['stages']
    if all(stages[stage]['status'] == 'COMPLETED'
           for stage in state.STAGES):
        return 'COMPLETED'
    statuses = [stages[stage]['status'] for stage in state.STAGES]
    for label in ('RUNNING', 'INTERRUPTED', 'FAILED', 'BLOCKED', 'SKIPPED'):
        if label in statuses:
            return label
    if 'COMPLETED' in statuses:
        return 'RUNNING'
    return 'PENDING'


def finding_status(finding):
    """Return the aggregate stage status label for one state finding record."""
    return _finding_status(finding)


def _counts(state_doc):
    findings = state_doc['findings']
    by_stage = {
        stage: {status: 0 for status in state.STATUSES}
        for stage in state.STAGES
    }
    by_finding = {}
    findings_by_status = {
        status: 0 for status in (
            'PENDING', 'RUNNING', 'COMPLETED', 'BLOCKED', 'FAILED',
            'SKIPPED', 'INTERRUPTED')
    }
    for finding_id, finding in findings.items():
        stages = finding['stages']
        for stage in state.STAGES:
            by_stage[stage][stages[stage]['status']] += 1
        label = _finding_status(finding)
        findings_by_status[label] += 1
        by_finding[finding_id] = {
            'status': label,
            'stages': {
                stage: stages[stage]['status'] for stage in state.STAGES
            },
        }
    return {
        'findings': len(findings),
        'by_stage': by_stage,
        'stages': {stage: dict(counts) for stage, counts in by_stage.items()},
        'stage_totals': {stage: len(findings) for stage in state.STAGES},
        'findings_by_status': findings_by_status,
        'by_finding': by_finding,
    }


def _action_list(actions):
    return [
        {'finding_id': finding_id, 'stage': stage}
        for finding_id, stage in actions
    ]


def run_summary(context, metadata=None, state_doc=None):
    """Build the public read-only run information/progress summary."""
    metadata = context['metadata'] if metadata is None else metadata
    state_doc = context['state'] if state_doc is None else state_doc
    return {
        'run_id': context['run_id'],
        'project': metadata['project'],
        'project_id': metadata['project']['id'],
        'project_name': metadata['project']['name'],
        'project_root': metadata['project']['root'],
        'source_root': metadata['source_root'],
        'workspace_root': metadata['workspace_root'],
        'run_dir': context['run_dir'],
        'latest_path': context['latest_path'],
        'state_path': context['state_path'],
        'metadata_path': context['metadata_path'],
        'manifest_path': context['manifest_path'],
        'config_path': context['config_path'],
        'environment_path': context['environment_path'],
        'version': metadata['source']['revision'],
        'version_source': metadata['source']['revision_source'],
        'versions': metadata['versions'],
        'mode': metadata['mode'],
        'status': _overall_status(state_doc),
        'counts': _counts(state_doc),
        'pending': _action_list(state.next_actions(state_doc)),
        'ready': _action_list(state.ready_actions(state_doc)),
        'created_at': metadata['created_at'],
        'config': metadata['config'],
        'config_sources': metadata['config_sources'],
        'config_files': metadata['config_files'],
    }


def status_run(project=None, output=None, run_id=None, *, cwd=None,
               environ=None):
    """Read-only status for the explicit or latest project run."""
    context = locate_run(project=project, output=output, run_id=run_id,
                         cwd=cwd, environ=environ)
    return run_summary(context)


# ---------------------------------------------------------------------------
# Init
# ---------------------------------------------------------------------------

def _utc_now():
    return datetime.now(timezone.utc).replace(
        microsecond=0).isoformat().replace('+00:00', 'Z')


def _safe_environment():
    """Only static Python/platform facts; never probe the host or dump env."""
    return {
        'version': ENVIRONMENT_VERSION,
        'python': {
            'version': platform.python_version(),
            'implementation': platform.python_implementation(),
            'version_info': list(sys.version_info[:3]),
        },
        'platform': {
            'system': platform.system(),
            'release': platform.release(),
            'machine': platform.machine(),
        },
        'rtc': RTC_VERSION,
        'config_version': CONFIG_VERSION,
        'state_version': state.STATE_VERSION,
    }


def _metadata_for(paths, run_id, config, settings, created_at,
                  quality_policy_value=None):
    versions = {
        'rtc': RTC_VERSION,
        'skill': SKILL_VERSION,
        'config': CONFIG_VERSION,
        'state': state.STATE_VERSION,
        'metadata': METADATA_VERSION,
        'environment': ENVIRONMENT_VERSION,
    }
    if quality_policy_value is not None:
        if quality_policy_value not in QUALITY_POLICIES:
            raise ValueError('unsupported quality policy')
        versions['quality_policy'] = quality_policy_value
    return {
        'version': METADATA_VERSION,
        'run_id': run_id,
        'created_at': created_at,
        'project': {
            'id': paths['project_id'],
            'name': paths['project_name'],
            'root': paths['project_root'],
        },
        'source_root': paths['project_root'],
        'workspace_root': paths['workspace_root'],
        'source': {
            'revision': None,
            'revision_source': 'unknown',
        },
        'mode': config['mode'],
        'config': config,
        'config_sources': dict(settings['sources']),
        'config_files': dict(settings['files']),
        'versions': versions,
    }


def _ensure_workspace_directory(paths):
    """Create the workspace root and verify it still obeys the path rules."""
    root = Path(paths['workspace_root'])
    try:
        root.mkdir(parents=True, exist_ok=True)
        resolved = _canonical_existing_path(root.resolve(strict=True))
    except OSError:
        raise
    except RuntimeError:
        raise CommandError(
            'BAD_ARGUMENTS', 'workspace root is not available') from None
    if not resolved.is_dir():
        raise CommandError(
            'BAD_ARGUMENTS', 'workspace root is not a directory')
    if paths['default_workspace']:
        if not resolved.is_relative_to(Path(paths['project_root'])):
            raise CommandError(
                'BAD_ARGUMENTS', 'workspace root escapes the project')
    if (resolved == Path(paths['project_root'])
            or Path(paths['project_root']).is_relative_to(resolved)):
        raise CommandError(
            'BAD_ARGUMENTS',
            'workspace root must not be the source root or its ancestor')
    updated = dict(paths)
    updated['workspace_root'] = str(resolved)
    updated['latest_path'] = str(resolved / 'latest.json')
    updated['config_path'] = str(resolved / 'config.yaml')
    return updated


def _discard_uncommitted_run(workspace, project_id, run_id, run_dir):
    """Remove our new run unless the latest pointer already references it.

    Installing the pointer and setting the ``committed`` marker are not one
    atomic operation.  If the pointer save wrote the file and then raised or
    was interrupted, re-read latest before removing anything: deleting an
    already referenced run would leave a dangling pointer.
    """
    try:
        with _workspace_lock(workspace):
            try:
                latest = _load_latest_document(workspace)
            except CommandError:
                # A missing or invalid document cannot hold a valid pointer to
                # our new run (state.save installs valid documents atomically).
                latest = _empty_latest()
            pointer = latest['projects'].get(project_id)
            if pointer is not None and pointer['run_id'] == run_id:
                return
    except BaseException:
        return
    shutil.rmtree(run_dir, ignore_errors=True)


def initialize_run(project=None, output=None, mode=None, *, cwd=None,
                   environ=None, quality_policy=None):
    """Create a run, persist its artifacts, then atomically advance latest.

    The new run is created with state.create_run_in_workspace (atomic mkdir
    allocation).  Config snapshot, environment and metadata are written before
    latest.json; a failure at any of those steps or while saving the pointer
    removes the newly created run directory and leaves the previous pointer
    byte-for-byte untouched.  Concurrent inits get unique run IDs and
    serialize their latest-pointer read/modify/write on the workspace itself.
    """
    environ = os.environ if environ is None else environ
    paths = resolve_workspace(project, output, cwd=cwd)
    home = _workspace_home(environ)
    settings = load_effective_config(
        paths['workspace_root'], home=home, explicit_mode=mode)
    config = settings['config']
    paths = _ensure_workspace_directory(paths)
    workspace = Path(paths['workspace_root'])

    run = None
    run_dir = None
    committed = False
    try:
        try:
            run = state.create_run_in_workspace(workspace)
        except ValueError:
            _conflict('workspace path is unsafe')
        run_id = run['run_id']
        run_dir = Path(run['run_dir'])
        if quality_policy is not None:
            if quality_policy not in QUALITY_POLICIES:
                raise ValueError('unsupported quality policy')
            # Anchor the opt-in pin independently of mutable metadata and its
            # run-manifest mirror. Removing quality_policy from both files
            # must not turn the run back into a legacy evidence path.
            run['state']['quality_policy'] = quality_policy
            state.validate_state(run['state'])
            state.save(run_dir / 'state.json', run['state'])
        created_at = _utc_now()
        metadata = _metadata_for(paths, run_id, config, settings, created_at,
                                 quality_policy)
        environment = _safe_environment()

        _save_yaml(run_dir / 'config.yaml', config)
        state.save(run_dir / 'environment.json', environment)
        state.save(run_dir / 'metadata.json', metadata)
        state.save(run_dir / 'manifest.json', metadata)

        pointer = _make_pointer(paths, run_id, _utc_now())
        with _workspace_lock(workspace):
            latest = _load_latest_document(workspace)
            latest['projects'][paths['project_id']] = pointer
            latest.update(pointer)
            state.save(workspace / 'latest.json', latest)
            committed = True
    except BaseException:
        if run_dir is not None and not committed:
            _discard_uncommitted_run(
                workspace, paths['project_id'], run_id, run_dir)
        raise

    context = _build_context(
        paths, run_id, run_dir, metadata, run['state'], pointer)
    return run_summary(context, metadata, run['state'])

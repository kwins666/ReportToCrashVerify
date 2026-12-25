#!/usr/bin/env python3
"""Install, doctor and uninstall the offline Skill for a host platform.

Public entry points are the POSIX wrappers ``install.sh`` (install or
``--doctor``) and ``uninstall.sh``.  The Python API exposes :func:`install`,
:func:`doctor`, :func:`uninstall`, :func:`runtime_backend`, :func:`tree_digest`
and :func:`parse_requirements` for tests and maintainers.

State layout (all below the selected user HOME, default ``$HOME``)::

    ~/.report-to-crash-verify/install.json          ownership manifest (schema 1)
    ~/.report-to-crash-verify/install.lock          single-writer lock
    ~/.report-to-crash-verify/runtime/.venv         isolated Python runtime
    ~/.report-to-crash-verify/config/               user config, never deleted

Default DSH skill target: ``$DSH_HOME/skills/report-to-crash-verify`` when the
environment sets a non-blank ``DSH_HOME`` that resolves inside the selected
HOME (or ``~/.dsh/skills/...`` otherwise), i.e. the official ``user-dsh``
directory bundle verified for DSH 0.3.0-rc.4.  An ambient external
``DSH_HOME`` is never followed implicitly; see ``dsh.resolve``
for the explicit ``--home``/``--platform-dir`` and
``RTC_ALLOW_EXTERNAL_DSH_HOME=1`` rules.  ``--platform-dir DIR`` overrides the
skill registration root; ``--home DIR`` and ``--repo DIR`` sandbox or redirect
the run.  ``--dev`` links the whole skill directory into the repository; the
default formal mode copies a symlink-free source tree.

Mutating operations validate ownership and package pins first, stage new trees
beside their final locations, swap with backups, write the manifest atomically
only after every step succeeds, and restore the previous skill/runtime if any
step or the manifest write fails.  Unknown or modified targets are never
overwritten or deleted.  ``doctor`` only reads and never launches DSH.

Every runtime/skill probe is a Python >= 3.11 child invoked with ``-P`` and a
sanitized environment (``PYTHONSAFEPATH=1``, no inherited Python configuration
variables) from a trusted working directory.  Probe success requires the
actual runtime/interpreter metadata and modules loaded from the runtime prefix
and CLI modules loaded from the installed skill's ``scripts`` directory.
Host version verification fails closed as ``PLATFORM_UNVERIFIED`` unless
readable installed metadata (package.json or a packaged app's app.asar and
Info.plist ``CFBundleShortVersionString``) proves the verified version.
"""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
from shutil import which
import stat
import subprocess
import sys
import uuid
from typing import Iterable, Mapping, Sequence

try:  # Imported as ``tools.install_skill``.
    from . import platforms as _platforms
    from .platforms import dsh, PlatformError
    from .skill_version import require_skill_version
except ImportError:  # pragma: no cover - executed as a script from tools/
    import platforms as _platforms
    from platforms import dsh, PlatformError
    from skill_version import require_skill_version


TOOL_VERSION = '0.4.0'
# The previous stable and release-candidate installers used the same manifest
# and ownership contract. Keep the installer independent of Skill modules.
_SUPPORTED_SOURCE_VERSIONS = (TOOL_VERSION, '0.4.0-rc.1', '0.2.0')
MANIFEST_SCHEMA_VERSION = 1
SKILL_NAME = dsh.SKILL_NAME
STATE_DIR_NAME = '.report-to-crash-verify'
MANIFEST_NAME = 'install.json'
LOCK_NAME = 'install.lock'
RUNTIME_DIR_NAME = 'runtime'
RUNTIME_VENV_NAME = '.venv'
CONFIG_DIR_NAME = 'config'
OWNER_MARKER_NAME = '.report-to-crash-verify-owner.json'
MIN_PYTHON = (3, 11)
REQUIRED_DEPENDENCIES = ('jsonschema', 'PyYAML')

_PIN_RE = re.compile(
    r'^(?P<name>[A-Za-z0-9][A-Za-z0-9_.-]*)==(?P<version>[A-Za-z0-9][A-Za-z0-9_.+!-]*)$')
_COMMIT_RE = re.compile(r'^[0-9a-f]{40,64}$')
_DIGEST_RE = re.compile(r'^sha256:[0-9a-f]{64}$')
_MODULE_NAMES = {'jsonschema': ('jsonschema',), 'pyyaml': ('yaml',)}
_REQUIRED_SCHEMAS = ('finding.schema.json', 'evidence.schema.json', 'verdict.schema.json')
_REQUIRED_TEMPLATES = ('summary.html', 'summary.md', 'finding.md')


class InstallerError(Exception):
    """An actionable installation, ownership or health failure."""

    def __init__(self, message: str, *, code: str = 'INSTALL_ERROR', exit_code: int = 1):
        super().__init__(message)
        self.message = message
        self.code = code
        self.exit_code = exit_code


class UsageError(InstallerError):
    def __init__(self, message: str):
        super().__init__(message, code='USAGE', exit_code=2)


class _ProbeFailure(Exception):
    pass


# ---------------------------------------------------------------------------
# Small pure helpers
# ---------------------------------------------------------------------------

def runtime_backend(path: str | None = None) -> str:
    """Choose the dependency backend: ``uv`` when on PATH, else ``venv``."""
    return 'uv' if which('uv', path=path) else 'venv'


def _absolute(raw: os.PathLike[str] | str) -> Path:
    return Path(os.path.abspath(os.path.expanduser(os.fspath(raw))))


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')


def _token() -> str:
    return secrets.token_hex(8)


def parse_requirements(text: str) -> list[tuple[str, str]]:
    """Parse requirements.txt, accepting only exact ``name==version`` pins."""
    pins: list[tuple[str, str]] = []
    seen: set[str] = set()
    for number, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        match = _PIN_RE.fullmatch(line)
        if match is None:
            raise InstallerError(
                f'requirements.txt line {number} is not an exact pin: {line!r}. '
                'Dependencies must be pinned as name==version; refusing to install.',
                code='UNPINNED_REQUIREMENTS', exit_code=2)
        name, version = match.group('name'), match.group('version')
        normalized = name.lower().replace('_', '-')
        if normalized in seen:
            raise InstallerError(
                f'requirements.txt pins {name} more than once.',
                code='BAD_REQUIREMENTS', exit_code=2)
        seen.add(normalized)
        pins.append((name, version))
    if not pins:
        raise InstallerError(
            'requirements.txt is empty; expected pinned dependencies.',
            code='BAD_REQUIREMENTS', exit_code=2)
    for required in REQUIRED_DEPENDENCIES:
        if required.lower() not in seen:
            raise InstallerError(
                f'requirements.txt must pin required dependency {required}==<version>.',
                code='BAD_REQUIREMENTS', exit_code=2)
    return pins


def _modules_for_pins(pins: Iterable[tuple[str, str]]) -> list[str]:
    modules: list[str] = []
    for name, _version in pins:
        for module in _MODULE_NAMES.get(name.lower(), ()):
            if module not in modules:
                modules.append(module)
    return modules


def _requirements_digest(raw: bytes) -> str:
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def _read_requirements(repo: Path) -> tuple[list[tuple[str, str]], Path, str]:
    path = repo / 'requirements.txt'
    try:
        if path.is_symlink() or not path.is_file():
            raise InstallerError(
                f'pinned requirements file is missing or not a regular file: {path}',
                code='BAD_REQUIREMENTS', exit_code=2)
        raw = path.read_bytes()
    except OSError as error:
        raise InstallerError(f'cannot read {path}: {error}') from error
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as error:
        raise InstallerError(f'{path} is not valid UTF-8: {error}', code='BAD_REQUIREMENTS', exit_code=2) from error
    return parse_requirements(text), path, _requirements_digest(raw)


def tree_digest(root: os.PathLike[str] | str) -> str:
    """Deterministic content digest of a skill copy.

    Bytecode caches (``__pycache__`` directories, ``.pyc``/``.pyo`` files) are
    ignored because importing the installed CLI legitimately creates them.
    Any other added, removed or edited user file changes the digest.
    """
    root_path = Path(root)
    if root_path.is_symlink() or not root_path.is_dir():
        raise InstallerError(f'cannot digest non-directory skill copy: {root_path}')
    digest = hashlib.sha256()

    def visit(directory: Path, prefix: str) -> None:
        try:
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError as error:
            raise InstallerError(f'cannot read {directory}: {error}') from error
        for entry in entries:
            relative = f'{prefix}/{entry.name}' if prefix else entry.name
            encoded = relative.encode('utf-8', 'surrogateescape')
            if entry.is_symlink():
                digest.update(b'L\0' + encoded + b'\0')
                digest.update(os.fsencode(os.readlink(entry.path)) + b'\0')
            elif entry.is_dir(follow_symlinks=False):
                if entry.name == '__pycache__':
                    continue
                digest.update(b'D\0' + encoded + b'\0')
                visit(Path(entry.path), relative)
            elif entry.is_file(follow_symlinks=False):
                if entry.name.endswith(('.pyc', '.pyo')):
                    continue
                digest.update(b'F\0' + encoded + b'\0')
                try:
                    with open(entry.path, 'rb') as handle:
                        while True:
                            chunk = handle.read(1024 * 1024)
                            if not chunk:
                                break
                            digest.update(chunk)
                except OSError as error:
                    raise InstallerError(f'cannot read {entry.path}: {error}') from error
                digest.update(b'\0')
            else:
                digest.update(b'O\0' + encoded + b'\0')

    visit(root_path, '')
    return 'sha256:' + digest.hexdigest()


def _git_commit(repo: Path, env: Mapping[str, str]) -> str | None:
    try:
        completed = subprocess.run(
            ['git', '-C', str(repo), 'rev-parse', 'HEAD'],
            text=True, encoding='utf-8', capture_output=True, timeout=10, env=dict(env))
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    commit = completed.stdout.strip()
    return commit if _COMMIT_RE.fullmatch(commit) else None


def _remove_path(path: Path) -> None:
    """Remove one path this installer created; never follow a symlink."""
    if not os.path.lexists(path):
        return
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        path.unlink()
    else:
        shutil.rmtree(path)


# ---------------------------------------------------------------------------
# Paths, environment and lock
# ---------------------------------------------------------------------------

@contextlib.contextmanager
def _lock(state_dir: Path, lock_path: Path):
    try:
        if os.path.lexists(state_dir):
            info = state_dir.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise InstallerError(
                    f'refusing to use state directory {state_dir}: not a plain directory')
        else:
            state_dir.mkdir(mode=0o700, parents=True)
        flags = os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0)
        descriptor = os.open(lock_path, flags, 0o600)
    except OSError as error:
        raise InstallerError(f'cannot open install lock {lock_path}: {error}') from error
    try:
        import fcntl
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)


class _Paths:
    def __init__(self, home: Path, repo: Path, platform):
        self.home = home
        self.repo = repo
        self.platform = platform
        self.state = home / STATE_DIR_NAME
        self.manifest = self.state / MANIFEST_NAME
        self.lock = self.state / LOCK_NAME
        self.runtime_root = self.state / RUNTIME_DIR_NAME
        self.runtime = self.runtime_root / RUNTIME_VENV_NAME
        self.config = self.state / CONFIG_DIR_NAME
        self.target = platform.skill_target
        self.platform_root = platform.platform_root

    def skill_path_mismatch(self, data: dict) -> bool:
        return data.get('skill_path') != str(self.target) or data.get('platform_root') != str(self.platform_root)


def _resolve_home(explicit: str | os.PathLike[str] | None, env: Mapping[str, str]) -> tuple[Path, bool]:
    if explicit is not None:
        raw = os.fspath(explicit)
        if not raw.strip():
            raise UsageError('--home must not be empty')
        home = _absolute(raw)
        home_explicit = True
    else:
        raw = (env.get('RTC_HOME') or '').strip() or (env.get('HOME') or '').strip()
        if not raw:
            raise InstallerError('HOME is not set; pass --home DIR or set HOME', code='BAD_HOME', exit_code=2)
        home = _absolute(raw)
        home_explicit = False
    if not home.is_dir():
        raise InstallerError(f'home directory does not exist or is not a directory: {home}', code='BAD_HOME', exit_code=2)
    return home, home_explicit


def _default_repo() -> Path:
    return Path(__file__).resolve().parents[1]


def _resolve_repo(explicit: str | os.PathLike[str] | None) -> Path:
    raw = _default_repo() if explicit is None else os.fspath(explicit)
    if not str(raw).strip():
        raise UsageError('--repo must not be empty')
    repo = _absolute(raw).resolve()
    if not repo.is_dir():
        raise InstallerError(f'repository directory does not exist: {repo}', code='BAD_REPO', exit_code=2)
    return repo


def _build_paths(home: Path, home_explicit: bool, repo: Path | None, platform: str,
                 platform_dir, env: Mapping[str, str]) -> _Paths:
    try:
        resolved = _platforms.resolve(
            platform, home, platform_dir=platform_dir, env=env, home_explicit=home_explicit)
    except PlatformError as error:
        raise InstallerError(error.message, code=error.code, exit_code=2) from error
    if repo is None:
        repo = _default_repo()
    return _Paths(home, repo, resolved)


def _sanitize_python_env(env: dict[str, str]) -> dict[str, str]:
    """Remove inherited Python configuration and force safe-path semantics.

    Caller-supplied ``PYTHONPATH``/``PYTHONHOME``/startup hooks or user-site
    packages must never shadow the isolated runtime or execute code while a
    probe runs.  Non-Python configuration (PATH, HOME, uv/tool settings) is
    preserved for the backend tools.
    """
    for name in list(env):
        if name.startswith('PYTHON') or name == '__PYVENV_LAUNCHER__':
            env.pop(name)
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    env['PYTHONSAFEPATH'] = '1'
    env['PYTHONNOUSERSITE'] = '1'
    return env


def _child_env(env: Mapping[str, str], home: Path) -> dict[str, str]:
    child = dict(env)
    child['HOME'] = str(home)
    return _sanitize_python_env(child)


def _bootstrap_command(env: Mapping[str, str]) -> str:
    return (env.get('RTC_INSTALL_PYTHON') or '').strip() or sys.executable


def _ensure_source_valid(repo: Path) -> Path:
    skill = repo / 'skills' / SKILL_NAME
    if skill.is_symlink() or not skill.is_dir():
        raise InstallerError(f'skill source directory is missing or not a plain directory: {skill}', code='BAD_REPO', exit_code=2)
    for relative in ('SKILL.md', 'scripts/rtc.py', 'config/defaults.yaml', 'templates/summary.html'):
        candidate = skill / relative
        if candidate.is_symlink() or not candidate.is_file() or candidate.stat().st_size == 0:
            raise InstallerError(f'skill source is incomplete: missing {candidate}', code='BAD_REPO', exit_code=2)
    return skill


def _reject_source_symlinks(skill: Path) -> None:
    """Refuse symbolic links anywhere in a source tree copied in formal mode.

    ``tree_digest`` records links as links, while ``shutil.copytree`` would
    dereference them into regular files/directories.  The staged copy could
    never match the source digest (or could pull in files outside the skill),
    so a formal install requires a symlink-free source tree.
    """
    def scan(directory: Path) -> None:
        try:
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError as error:
            raise InstallerError(
                f'cannot inspect skill source {directory}: {error}', code='BAD_REPO', exit_code=2) from error
        for entry in entries:
            if entry.is_symlink():
                raise InstallerError(
                    f'skill source contains symbolic link {entry.path}; formal copy requires '
                    'regular files and directories only. Refusing to install.',
                    code='BAD_REPO', exit_code=2)
            if entry.is_dir(follow_symlinks=False):
                scan(Path(entry.path))

    scan(skill)


# ---------------------------------------------------------------------------
# Runtime probing and creation
# ---------------------------------------------------------------------------

_RUNTIME_PROBE = r'''
import importlib, importlib.metadata as metadata, json, platform as _platform, sys
from pathlib import Path
spec = json.loads(sys.argv[1])
runtime_root = Path(spec.get("runtime") or "")
backend = None
try:
    keys = {
        line.split("=", 1)[0].strip().lower()
        for line in (runtime_root / "pyvenv.cfg").read_text(encoding="utf-8").splitlines()
        if "=" in line
    }
    if keys:
        backend = "uv" if "uv" in keys else "venv"
except (OSError, UnicodeError):
    backend = None
result = {"version": _platform.python_version(), "version_info": list(sys.version_info[:3]),
          "prefix": sys.prefix, "base_prefix": sys.base_prefix, "backend": backend,
          "packages": {}, "imports": {}, "origins": {}, "errors": []}
for item in spec.get("pins", []):
    name, expected = item["name"], item["version"]
    try:
        actual = metadata.version(name)
    except Exception as error:
        actual = None
        result["errors"].append(f"{name} is not installed ({type(error).__name__})")
    ok = actual == expected
    result["packages"][name] = {"expected": expected, "actual": actual, "ok": ok}
    if actual is not None and not ok:
        result["errors"].append(f"{name} {actual} does not match pinned {expected}")
for module_name in spec.get("modules", []):
    try:
        module = importlib.import_module(module_name)
        result["origins"][module_name] = str(
            Path(getattr(module, "__file__", "") or "").resolve())
        result["imports"][module_name] = {"ok": True}
    except Exception as error:
        result["imports"][module_name] = {"ok": False, "error": f"{type(error).__name__}: {error}"}
        result["errors"].append(f"import {module_name} failed: {type(error).__name__}: {error}")
sys.stdout.write(json.dumps(result, ensure_ascii=True))
'''

_SKILL_PROBE = r'''
import importlib, importlib.metadata as metadata, json, platform as _platform, sys
from pathlib import Path
scripts = Path(sys.argv[1]).resolve()
skill = Path(sys.argv[2]).resolve()
pins = json.loads(sys.argv[3])
runtime_root = Path(sys.argv[4])
backend = None
try:
    keys = {
        line.split("=", 1)[0].strip().lower()
        for line in (runtime_root / "pyvenv.cfg").read_text(encoding="utf-8").splitlines()
        if "=" in line
    }
    if keys:
        backend = "uv" if "uv" in keys else "venv"
except (OSError, UnicodeError):
    backend = None
result = {"version": _platform.python_version(), "version_info": list(sys.version_info[:3]),
          "prefix": sys.prefix, "base_prefix": sys.base_prefix, "backend": backend,
          "packages": {}, "imports": {}, "origins": {}, "package_errors": []}
module_names = {"jsonschema": ["jsonschema"], "pyyaml": ["yaml"]}
needed_imports = []
for item in pins:
    name, expected = item["name"], item["version"]
    try:
        actual = metadata.version(name)
    except Exception as error:
        actual = None
        result["package_errors"].append(f"{name}: {type(error).__name__}")
    ok = actual == expected
    result["packages"][name] = {"expected": expected, "actual": actual, "ok": ok}
    if actual is not None and not ok:
        result["package_errors"].append(f"{name}: expected {expected}, found {actual}")
    for module_name in module_names.get(name.lower(), []):
        if module_name not in needed_imports:
            needed_imports.append(module_name)
for module_name in needed_imports + ["yaml", "jsonschema"]:
    if module_name in result["imports"]:
        continue
    try:
        module = importlib.import_module(module_name)
        result["origins"][module_name] = str(
            Path(getattr(module, "__file__", "") or "").resolve())
        result["imports"][module_name] = {"ok": True}
    except Exception as error:
        result["imports"][module_name] = {"ok": False, "error": f"{type(error).__name__}: {error}"}
# Load runtime third-party packages first; only then expose the installed
# skill scripts for the CLI module imports.  With -P/PYTHONSAFEPATH=1 neither
# the caller's cwd nor the installed scripts can shadow runtime packages.
sys.path.insert(0, str(scripts))
cli_modules = ["rtc", "intake", "records", "observations", "verdict", "state", "policy",
               "scheduler", "report", "run_store", "cli_intake", "cli_review",
               "cli_reports", "cli_fingerprints"]
loaded_cli = []
cli_errors = []
for module_name in cli_modules:
    try:
        module = importlib.import_module(module_name)
        origin = Path(getattr(module, "__file__", "") or "").resolve()
        if origin.parent != scripts:
            cli_errors.append(f"{module_name} resolved outside installed scripts: {origin}")
        else:
            loaded_cli.append(module_name)
    except Exception as error:
        cli_errors.append(f"{module_name}: {type(error).__name__}: {error}")
result["cli"] = {"ok": not cli_errors and len(loaded_cli) == len(cli_modules),
                 "modules": loaded_cli, "errors": cli_errors}
schema_errors = []
schemas = []
try:
    import jsonschema
    for path in sorted((skill / "schemas").glob("*.schema.json")):
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
            jsonschema.Draft202012Validator.check_schema(document)
            schemas.append(path.name)
        except Exception as error:
            schema_errors.append(f"{path.name}: {type(error).__name__}: {error}")
except Exception as error:
    schema_errors.append(f"jsonschema unavailable: {type(error).__name__}: {error}")
result["schemas"] = {"ok": not schema_errors, "present": schemas, "errors": schema_errors}
present = []
missing = []
for name in ["summary.html", "summary.md", "finding.md"]:
    path = skill / "templates" / name
    try:
        if path.is_file() and path.stat().st_size > 0:
            present.append(name)
        else:
            missing.append(name)
    except OSError:
        missing.append(name)
result["templates"] = {"ok": not missing, "present": present, "missing": missing}
config_ok = False
config_error = None
try:
    import yaml
    data = yaml.safe_load((skill / "config" / "defaults.yaml").read_text(encoding="utf-8"))
    if isinstance(data, dict) and data:
        config_ok = True
    else:
        config_error = "defaults.yaml is not a non-empty mapping"
except Exception as error:
    config_error = f"{type(error).__name__}: {error}"
result["config"] = {"ok": config_ok, "error": config_error,
                    "path": str(skill / "config" / "defaults.yaml")}
print(json.dumps(result, ensure_ascii=True))
'''


def _run_json_probe(python: str, code: str, arguments: Sequence[str], env: Mapping[str, str],
                    label: str, *, cwd: Path) -> dict:
    probe_env = _sanitize_python_env(dict(env))
    command = [str(python), '-B', '-P', '-c', code, *arguments]
    try:
        completed = subprocess.run(
            command, env=probe_env, cwd=str(cwd), text=True, encoding='utf-8',
            capture_output=True, timeout=120, shell=False)
    except (OSError, subprocess.SubprocessError) as error:
        raise _ProbeFailure(f'{label} could not run: {type(error).__name__}: {error}') from error
    if completed.returncode != 0:
        detail = (completed.stderr.strip() or completed.stdout.strip() or '(no output)')
        raise _ProbeFailure(f'{label} exited with code {completed.returncode}: {detail}')
    lines = [line for line in completed.stdout.splitlines() if line.strip()]
    if not lines:
        raise _ProbeFailure(f'{label} produced no probe result')
    try:
        value = json.loads(lines[-1])
    except json.JSONDecodeError as error:
        raise _ProbeFailure(f'{label} produced invalid probe output: {error}') from error
    if not isinstance(value, dict):
        raise _ProbeFailure(f'{label} produced a non-object probe result')
    return value


def _probe_runtime(python: Path, pins: Sequence[tuple[str, str]], env: Mapping[str, str],
                   cwd: Path) -> dict:
    spec = {
        'pins': [{'name': name, 'version': version} for name, version in pins],
        'modules': _modules_for_pins(pins),
        'runtime': str(Path(python).parent.parent),
    }
    return _run_json_probe(
        str(python), _RUNTIME_PROBE, [json.dumps(spec)], env, 'runtime probe', cwd=cwd)


def _runtime_health(python: Path, pins: Sequence[tuple[str, str]], env: Mapping[str, str],
                    cwd: Path, *, expected_backend: str | None = None) -> dict:
    if not python.exists() or not os.access(python, os.X_OK):
        raise _ProbeFailure(f'runtime interpreter is missing or not executable: {python}')
    result = _probe_runtime(python, pins, env, cwd)
    errors: list[str] = []
    version_info = tuple(result.get('version_info') or ())
    if len(version_info) < 2 or version_info[:2] < MIN_PYTHON:
        errors.append(f'Python {result.get("version")} is older than 3.11')
    backend = result.get('backend')
    if backend not in ('uv', 'venv'):
        errors.append(
            f'runtime backend could not be verified from {Path(python).parent.parent / "pyvenv.cfg"} '
            f'(found {backend!r})')
    elif expected_backend is not None and backend != expected_backend:
        errors.append(f'runtime backend is {backend}, expected {expected_backend}')
    prefix = result.get('prefix')
    if not prefix or prefix == result.get('base_prefix'):
        errors.append('interpreter is not a virtual environment')
    else:
        prefix_path = Path(str(prefix)).resolve()
        for module, item in result.get('imports', {}).items():
            if not item.get('ok'):
                continue
            origin_raw = result.get('origins', {}).get(module)
            if not origin_raw:
                errors.append(f'cannot determine import origin for {module}')
                continue
            origin = Path(str(origin_raw)).resolve()
            try:
                origin.relative_to(prefix_path)
            except ValueError:
                errors.append(
                    f'import {module} resolved outside the runtime prefix {prefix_path}: {origin}')
    for name, expected in pins:
        item = result.get('packages', {}).get(name, {})
        if not item.get('ok'):
            errors.append(f'{name} expected {expected}, found {item.get("actual")}')
    for module, item in result.get('imports', {}).items():
        if not item.get('ok'):
            errors.append(f'cannot import {module}: {item.get("error")}')
    if errors:
        raise _ProbeFailure('; '.join(errors + list(result.get('errors', []))))
    return {
        'version': str(result['version']), 'version_info': list(version_info),
        'prefix': result['prefix'], 'backend': backend,
    }


def _run_skill_probe(python: Path, target: Path, pins: Sequence[tuple[str, str]],
                     env: Mapping[str, str], *, cwd: Path) -> dict:
    spec = json.dumps([{'name': name, 'version': version} for name, version in pins])
    runtime_root = Path(python).parent.parent
    return _run_json_probe(
        str(python), _SKILL_PROBE,
        [str((target / 'scripts').resolve()), str(target.resolve()), spec, str(runtime_root)],
        env, 'installed skill probe', cwd=cwd)


def _run_tool(args: Sequence[str], *, env: Mapping[str, str], label: str, timeout: int = 1800) -> str:
    try:
        completed = subprocess.run(
            [str(arg) for arg in args], env=dict(env), text=True, encoding='utf-8',
            errors='replace', capture_output=True, timeout=timeout, shell=False)
    except (OSError, subprocess.SubprocessError) as error:
        raise InstallerError(f'{label} failed: {type(error).__name__}: {error}') from error
    if completed.returncode != 0:
        chunks = []
        if completed.stderr.strip():
            chunks.append(completed.stderr.strip())
        if completed.stdout.strip():
            chunks.append(completed.stdout.strip())
        detail = '\n'.join(chunks) or '(no output)'
        raise InstallerError(
            f'{label} failed with exit code {completed.returncode}; original error output:\n{detail}')
    return completed.stdout


def _ensure_runtime_root(runtime_root: Path) -> None:
    if os.path.lexists(runtime_root):
        info = runtime_root.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise InstallerError(f'refusing to use runtime directory {runtime_root}: not a plain directory')
    else:
        try:
            runtime_root.mkdir(mode=0o700, parents=True)
        except OSError as error:
            raise InstallerError(f'cannot create runtime directory {runtime_root}: {error}') from error


def _write_marker(runtime_stage: Path, marker: dict) -> None:
    path = runtime_stage / OWNER_MARKER_NAME
    text = json.dumps(marker, ensure_ascii=False, indent=2, sort_keys=True) + '\n'
    try:
        with open(path, 'x', encoding='utf-8') as handle:
            os.chmod(path, 0o600)
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as error:
        raise InstallerError(f'cannot write runtime ownership marker {path}: {error}') from error


def _read_runtime_marker(paths: _Paths) -> dict:
    runtime = paths.runtime
    marker = runtime / OWNER_MARKER_NAME
    try:
        if marker.is_symlink() or not marker.is_file():
            raise InstallerError(
                f'refusing to modify or remove runtime {runtime}: ownership marker is missing '
                'or replaced (directory was modified by someone else)')
        data = json.loads(marker.read_text(encoding='utf-8'))
    except InstallerError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise InstallerError(
            f'refusing to modify or remove runtime {runtime}: cannot read ownership marker: {error}') from error
    if not isinstance(data, dict):
        raise InstallerError(
            f'refusing to modify or remove runtime {runtime}: ownership marker is invalid')
    return data


def _validate_runtime_ownership(paths: _Paths, manifest: dict) -> None:
    runtime = paths.runtime
    recorded = manifest['runtime']
    if not recorded['owned'] or recorded['path'] != str(runtime):
        raise InstallerError(f'refusing to remove runtime {runtime}: manifest does not record it as owned')
    info = runtime.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise InstallerError(
            f'refusing to modify or remove runtime {runtime}: expected a real owned directory, found a link or file')
    marker = _read_runtime_marker(paths)
    if marker.get('installation_id') != manifest['installation_id'] or marker.get('path') != str(runtime):
        raise InstallerError(
            f'refusing to modify or remove runtime {runtime}: ownership marker does not match the install manifest '
            '(directory was modified or replaced)')


def _prepare_runtime(paths: _Paths, pins: Sequence[tuple[str, str]], req_path: Path,
                     existing: dict | None, installation_id: str,
                     child_env: Mapping[str, str]) -> dict:
    runtime = paths.runtime
    runtime_python = runtime / 'bin/python'
    runtime_exists = os.path.lexists(runtime)
    owned_before = bool(existing is not None and existing['runtime']['owned'])
    if runtime_exists:
        info = runtime.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise InstallerError(
                f'refusing to use runtime {runtime}: expected a real virtualenv directory, '
                'found a symbolic link or file')
        if owned_before:
            _validate_runtime_ownership(paths, existing)
    elif owned_before:
        # The manifest already records ownership; a missing runtime is replaced
        # by a newly staged runtime with the same installation id.
        pass

    health = None
    health_error = None
    if runtime_exists:
        try:
            expected_backend = existing['runtime_backend'] if existing is not None else None
            health = _runtime_health(
                runtime_python, pins, child_env, paths.runtime_root,
                expected_backend=expected_backend)
        except _ProbeFailure as failure:
            health_error = str(failure)
    if health is not None:
        return {
            'stage': None, 'owned': owned_before, 'backend': health['backend'],
            'python': str(runtime_python), 'python_version': health['version'],
        }
    if runtime_exists and not owned_before:
        raise InstallerError(
            f'refusing to modify preexisting runtime {runtime}: it is not recorded as owned by this installer '
            f'and failed pinned dependency verification ({health_error}). Recreate it or choose another HOME.')

    backend = runtime_backend(child_env.get('PATH'))
    _ensure_runtime_root(paths.runtime_root)
    token = _token()
    stage = paths.runtime_root / f'{RUNTIME_VENV_NAME}.stage-{token}'
    stage_python = stage / 'bin/python'
    bootstrap = _bootstrap_command(child_env)
    try:
        if backend == 'uv':
            uv_path = which('uv', path=child_env.get('PATH'))
            if not uv_path:
                raise InstallerError('uv backend was selected but uv is no longer available on PATH')
            _run_tool(
                [uv_path, 'venv', '--python', bootstrap, str(stage)],
                env=child_env,
                label=(f'uv venv at {uv_path} failed; uv was selected because it is on PATH, '
                       'so no fallback to venv/pip or system Python was attempted'))
            _run_tool(
                [uv_path, 'pip', 'install', '--python', str(stage_python), '--requirements', str(req_path)],
                env=child_env,
                label=(f'uv pip install at {uv_path} failed; uv was selected because it is on PATH, '
                       'so no fallback to venv/pip or system Python was attempted'))
        else:
            _run_tool(
                [bootstrap, '-m', 'venv', str(stage)],
                env=child_env,
                label='venv creation with the bootstrap Python failed; no system Python was modified')
            _run_tool(
                [str(stage_python), '-m', 'pip', 'install', '--disable-pip-version-check',
                 '--requirement', str(req_path)],
                env=child_env,
                label='pip install into the staged virtual environment failed; no system Python was modified')
        try:
            verified = _runtime_health(
                stage_python, pins, child_env, paths.runtime_root,
                expected_backend=backend)
        except _ProbeFailure as failure:
            raise InstallerError(
                f'new isolated runtime failed verification after dependency installation: {failure}') from failure
        _write_marker(stage, {
            'schema_version': MANIFEST_SCHEMA_VERSION,
            'name': SKILL_NAME,
            'installation_id': installation_id,
            'path': str(runtime),
            'created_at': _utc_now(),
        })
    except BaseException:
        if os.path.lexists(stage):
            try:
                _remove_path(stage)
            except OSError:
                pass
        raise
    return {
        'stage': stage, 'owned': True, 'backend': verified['backend'],
        'python': str(runtime_python), 'python_version': verified['version'],
    }


# ---------------------------------------------------------------------------
# Manifest validation and atomic write
# ---------------------------------------------------------------------------

def _invalid_manifest(reason: str) -> InstallerError:
    return InstallerError(f'install manifest is invalid: {reason}; refusing to use or modify this installation')


def _load_manifest(paths: _Paths) -> dict | None:
    path = paths.manifest
    if not os.path.lexists(path):
        return None
    try:
        info = path.lstat()
    except OSError as error:
        raise InstallerError(f'cannot inspect install manifest {path}: {error}') from error
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise InstallerError(f'install manifest {path} is not a regular file; refusing to trust ownership')
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise InstallerError(f'cannot read install manifest {path}: {error}') from error
    if not isinstance(data, dict):
        raise InstallerError(f'install manifest {path} is not a JSON object')
    return data


def _require_string(manifest: dict, key: str, *, allow_none: bool = False) -> str | None:
    if key not in manifest:
        raise _invalid_manifest(f'missing field {key!r}')
    value = manifest[key]
    if allow_none and value is None:
        return None
    if not isinstance(value, str) or not value:
        raise _invalid_manifest(f'field {key!r} must be a non-empty string')
    return value


def _validate_manifest(data: dict, paths: _Paths) -> None:
    version = data.get('schema_version')
    if type(version) is not int or version != MANIFEST_SCHEMA_VERSION:
        raise InstallerError(
            f'unsupported install manifest schema_version {version!r}; this installer supports '
            f'{MANIFEST_SCHEMA_VERSION}. Refusing to modify the installation.')
    if data.get('name') != SKILL_NAME:
        raise _invalid_manifest(f'name must be {SKILL_NAME!r}')
    if data.get('platform') != paths.platform.name:
        raise InstallerError(
            f'install manifest records a different platform {data.get("platform")!r}; '
            f'this command targets {paths.platform.name!r}. Use the matching --platform or uninstall first.')
    mode = data.get('mode')
    if mode not in ('dev', 'copy'):
        raise _invalid_manifest(f'unsupported mode {mode!r}')
    for key in ('source_repo', 'source_path', 'source_version', 'platform_root', 'skill_path',
                'installed_at', 'updated_at', 'installation_id', 'runtime_backend', 'python',
                'python_version', 'verified_dsh_version', 'config_path', 'skill_entry'):
        _require_string(data, key)
    if data['source_version'] not in _SUPPORTED_SOURCE_VERSIONS:
        raise InstallerError(
            f'install manifest was written by source version {data["source_version"]}; this installer is '
            f'{TOOL_VERSION}. Uninstall with the matching version before reinstalling.')
    if data['verified_dsh_version'] != dsh.VERIFIED_DSH_VERSION:
        raise InstallerError(
            f'install manifest was verified against DSH {data["verified_dsh_version"]}; this adapter targets '
            f'{dsh.VERIFIED_DSH_VERSION}. Refusing to mix adapter contracts.')
    if data['runtime_backend'] not in ('uv', 'venv'):
        raise _invalid_manifest('runtime_backend must be uv or venv')
    if 'source_commit' not in data or not (data['source_commit'] is None or (
            isinstance(data['source_commit'], str) and _COMMIT_RE.fullmatch(data['source_commit']))):
        raise _invalid_manifest('source_commit must be a git object id or null')
    if paths.skill_path_mismatch(data):
        raise InstallerError(
            f'install manifest records a different platform path: skill_path={data["skill_path"]!r}, '
            f'expected {str(paths.target)!r} for platform root {str(paths.platform_root)!r}. '
            'Pass the matching --platform-dir/DSH_HOME or uninstall the earlier installation first.')
    if data['platform_root'] != str(paths.platform_root):
        raise InstallerError(
            f'install manifest records a different platform root {data["platform_root"]!r}; '
            f'expected {str(paths.platform_root)!r}. Pass the matching --platform-dir/DSH_HOME.')
    if data['skill_path'] != str(paths.target):
        raise InstallerError(
            f'install manifest records a different skill target {data["skill_path"]!r}; expected {str(paths.target)!r}')
    if data['skill_entry'] != str(paths.target / 'SKILL.md'):
        raise _invalid_manifest('skill_entry does not match the platform skill target')
    if mode == 'dev':
        if data.get('skill_kind') != 'symlink' or data.get('skill_target') != data['source_path']:
            raise _invalid_manifest('dev mode must record a symlink to the source skill directory')
        if data.get('skill_digest') is not None:
            raise _invalid_manifest('dev mode must not record a copied-tree digest')
    else:
        if data.get('skill_kind') != 'directory' or data.get('skill_target') is not None:
            raise _invalid_manifest('copy mode must record a directory without a symlink target')
        if not isinstance(data.get('skill_digest'), str) or not _DIGEST_RE.fullmatch(data['skill_digest']):
            raise _invalid_manifest('copy mode must record a sha256 tree digest')
    runtime = data.get('runtime')
    if not isinstance(runtime, dict):
        raise _invalid_manifest('runtime must be an object')
    if runtime.get('path') != str(paths.runtime):
        raise _invalid_manifest('runtime path does not match this HOME')
    if runtime.get('python') != str(paths.runtime / 'bin/python') or data['python'] != str(paths.runtime / 'bin/python'):
        raise _invalid_manifest('recorded runtime interpreter path is inconsistent')
    if type(runtime.get('owned')) is not bool:
        raise _invalid_manifest('runtime.owned must be a boolean')
    if runtime.get('backend') != data['runtime_backend'] or runtime.get('python_version') != data['python_version']:
        raise _invalid_manifest('runtime metadata is inconsistent with top-level fields')
    requirements = runtime.get('requirements')
    if not isinstance(requirements, list) or not requirements:
        raise _invalid_manifest('runtime.requirements must be a non-empty list')
    pins: list[tuple[str, str]] = []
    for item in requirements:
        if not isinstance(item, dict) or set(item) != {'name', 'version'}:
            raise _invalid_manifest('runtime requirements entries must be name/version objects')
        if not isinstance(item['name'], str) or not isinstance(item['version'], str) or not _PIN_RE.fullmatch(f'{item["name"]}=={item["version"]}'):
            raise _invalid_manifest('runtime requirements must be exact pins')
        pins.append((item['name'], item['version']))
    parse_requirements('\n'.join(f'{name}=={version}' for name, version in pins))
    if not isinstance(runtime.get('requirements_digest'), str) or not _DIGEST_RE.fullmatch(runtime['requirements_digest']):
        raise _invalid_manifest('runtime.requirements_digest must be a sha256 digest')
    owned_paths = data.get('owned_paths')
    if not isinstance(owned_paths, list) or not all(isinstance(item, str) for item in owned_paths):
        raise _invalid_manifest('owned_paths must be a list of paths')
    if str(paths.target) not in owned_paths:
        raise _invalid_manifest('owned_paths must include the platform skill target')
    if runtime['owned'] and str(paths.runtime) not in owned_paths:
        raise _invalid_manifest('owned_paths must include an owned runtime')
    if not runtime['owned'] and str(paths.runtime) in owned_paths:
        raise _invalid_manifest('owned_paths must not claim a preexisting runtime')
    if not isinstance(data.get('host_check'), dict):
        raise _invalid_manifest('host_check must record the adapter evidence object')
    if not isinstance(data.get('preserved_paths'), list) or str(paths.config) not in data['preserved_paths']:
        raise _invalid_manifest('preserved_paths must include the user config directory')
    if data['config_path'] != str(paths.config):
        raise _invalid_manifest('config_path does not match this HOME')


def _write_manifest_atomic(path: Path, payload: dict) -> None:
    text = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + '\n'
    temp = path.parent / f'.install.json.tmp-{_token()}'
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    descriptor = None
    try:
        descriptor = os.open(temp, flags, 0o600)
        with os.fdopen(descriptor, 'w', encoding='utf-8') as handle:
            descriptor = None
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except BaseException:
        if descriptor is not None:
            os.close(descriptor)
        try:
            if os.path.lexists(temp):
                temp.unlink()
        except OSError:
            pass
        raise
    try:
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Skill staging and ownership checks
# ---------------------------------------------------------------------------

def _validate_existing_skill(paths: _Paths, manifest: dict) -> bool:
    """Return whether the recorded target exists after verifying ownership.

    Raises when the path exists but is not the exact symlink or copied tree
    recorded in the manifest, or when its mode contradicts the manifest.
    """
    target = paths.target
    if not os.path.lexists(target):
        return False
    mode = manifest['mode']
    if mode == 'dev':
        if not target.is_symlink():
            raise InstallerError(
                f'refusing to modify {target}: owned dev link was replaced or modified (expected a symlink recorded in the manifest)')
        actual = os.readlink(target)
        if actual != manifest['skill_target']:
            raise InstallerError(
                f'refusing to modify {target}: symlink target {actual!r} does not match the owned manifest target '
                f'{manifest["skill_target"]!r} (link was replaced or modified)')
        return True
    if target.is_symlink() or not target.is_dir():
        raise InstallerError(
            f'refusing to modify {target}: owned formal copy was modified or replaced (expected a real directory)')
    actual_digest = tree_digest(target)
    if actual_digest != manifest['skill_digest']:
        raise InstallerError(
            f'refusing to overwrite or delete {target}: owned formal copy was modified '
            f'(tree digest {actual_digest} does not match manifest {manifest["skill_digest"]})')
    return True


def _desired_skill_present(paths: _Paths, kind: str, target_value: str | None, digest: str | None) -> bool:
    target = paths.target
    if not os.path.lexists(target):
        return False
    if kind == 'symlink':
        return target.is_symlink() and os.readlink(target) == target_value
    if target.is_symlink() or not target.is_dir():
        return False
    return tree_digest(target) == digest


def _copy_ignore(_directory: str, names: list[str]) -> set[str]:
    return {
        name for name in names
        if name == '__pycache__' or name.endswith(('.pyc', '.pyo'))
    }


def _stage_skill(paths: _Paths, kind: str, source: Path, token: str) -> Path:
    root = paths.platform_root
    try:
        if os.path.lexists(root):
            if not root.is_dir():
                raise InstallerError(f'refusing to install below platform root {root}: not a directory')
        else:
            root.mkdir(parents=True, exist_ok=True)
    except InstallerError:
        raise
    except OSError as error:
        raise InstallerError(f'cannot create platform skill root {root}: {error}') from error
    stage = root / f'.rtc-stage-{token}'
    try:
        if kind == 'symlink':
            os.symlink(str(source.resolve()), str(stage))
        else:
            shutil.copytree(source, stage, symlinks=False, ignore=_copy_ignore)
    except OSError as error:
        if os.path.lexists(stage):
            try:
                _remove_path(stage)
            except OSError:
                pass
        raise InstallerError(f'cannot stage skill for {paths.target}: {error}') from error
    return stage


def _swap_staged(stage: Path, target: Path, backup_prefix: str) -> dict:
    token = _token()
    backup = target.parent / f'{backup_prefix}{token}'
    had_existing = os.path.lexists(target)
    if had_existing:
        os.replace(target, backup)
    try:
        os.replace(stage, target)
    except BaseException:
        if had_existing and os.path.lexists(backup) and not os.path.lexists(target):
            os.replace(backup, target)
        raise
    return {'target': target, 'backup': backup if had_existing else None}


def _rollback_swap(swap: dict) -> None:
    target: Path = swap['target']
    backup: Path | None = swap['backup']
    if os.path.lexists(target):
        _remove_path(target)
    if backup is not None and os.path.lexists(backup):
        os.replace(backup, target)


def _build_manifest(paths: _Paths, *, mode: str, source_skill: Path, source_digest: str | None,
                    runtime_plan: dict, pins: Sequence[tuple[str, str]], req_path: Path,
                    req_digest: str, host_check: dict, source_commit: str | None,
                    installation_id: str, installed_at: str, updated_at: str) -> dict:
    source_resolved = str(source_skill.resolve())
    owned_paths = [str(paths.target)]
    if runtime_plan['owned']:
        owned_paths.append(str(paths.runtime))
    return {
        'schema_version': MANIFEST_SCHEMA_VERSION,
        'name': SKILL_NAME,
        'platform': 'dsh',
        'mode': mode,
        'source_repo': str(paths.repo),
        'source_path': source_resolved,
        'source_commit': source_commit,
        'source_version': TOOL_VERSION,
        'platform_root': str(paths.platform_root),
        'platform_root_explicit': bool(paths.platform.platform_dir_explicit),
        'skill_path': str(paths.target),
        'skill_kind': 'symlink' if mode == 'dev' else 'directory',
        'skill_target': source_resolved if mode == 'dev' else None,
        'skill_digest': None if mode == 'dev' else source_digest,
        'skill_entry': str(paths.target / 'SKILL.md'),
        'installed_at': installed_at,
        'updated_at': updated_at,
        'installation_id': installation_id,
        'runtime_backend': runtime_plan['backend'],
        'python': runtime_plan['python'],
        'python_version': runtime_plan['python_version'],
        'runtime': {
            'path': str(paths.runtime),
            'owned': bool(runtime_plan['owned']),
            'backend': runtime_plan['backend'],
            'python': runtime_plan['python'],
            'python_version': runtime_plan['python_version'],
            'requirements': [{'name': name, 'version': version} for name, version in pins],
            'requirements_file': str(req_path),
            'requirements_digest': req_digest,
        },
        'config_path': str(paths.config),
        'preserved_paths': [str(paths.config)],
        'owned_paths': owned_paths,
        'verified_dsh_version': dsh.VERIFIED_DSH_VERSION,
        'host_check': host_check,
    }


# ---------------------------------------------------------------------------
# Public operations
# ---------------------------------------------------------------------------

def install(*, home: str | os.PathLike[str] | None = None,
            repo: str | os.PathLike[str] | None = None,
            dev: bool = False, platform: str = 'dsh',
            platform_dir: str | os.PathLike[str] | None = None,
            env: Mapping[str, str] | None = None) -> dict:
    """Install or upgrade the skill and isolated runtime. Returns a result dict."""
    env = os.environ if env is None else env
    home_path, home_explicit = _resolve_home(home, env)
    child_env = _child_env(env, home_path)
    try:
        paths = _build_paths(home_path, home_explicit, None, platform, platform_dir, env)
        host_check = dsh.inspect_host(paths.platform, env)
    except PlatformError as error:
        raise InstallerError(error.message, code=error.code, exit_code=2) from error
    repo_path = _resolve_repo(repo)
    source_skill = _ensure_source_valid(repo_path)
    try:
        require_skill_version(source_skill, TOOL_VERSION)
    except ValueError as exc:
        raise InstallerError(
            f'{exc}. Legacy install/upgrade requires the v{TOOL_VERSION} checkout; '
            'for portable packages use the verified archive instead.', code='BAD_REPO', exit_code=2
        ) from exc
    pins, req_path, req_digest = _read_requirements(repo_path)
    paths.repo = repo_path
    mode = 'dev' if dev else 'copy'
    if mode == 'copy':
        _reject_source_symlinks(source_skill)
    token = _token()

    with _lock(paths.state, paths.lock):
        existing = _load_manifest(paths)
        if existing is not None:
            _validate_manifest(existing, paths)
        if existing is None:
            if os.path.lexists(paths.target):
                raise InstallerError(
                    f'refusing to overwrite {paths.target}: an existing skill directory or link is not recorded '
                    'as owned by a Report-to-Crash-Verify install manifest. Move it away or choose another '
                    '--platform-dir; it was left untouched.')
        elif os.path.lexists(paths.target):
            _validate_existing_skill(paths, existing)
        if os.path.lexists(paths.config):
            config_info = paths.config.lstat()
            if stat.S_ISLNK(config_info.st_mode) or not stat.S_ISDIR(config_info.st_mode):
                raise InstallerError(
                    f'refusing to use config path {paths.config}: it exists and is not a plain directory; '
                    'user config is never overwritten')
        installation_id = existing['installation_id'] if existing is not None else uuid.uuid4().hex
        skill_kind = 'symlink' if mode == 'dev' else 'directory'
        source_resolved = str(source_skill.resolve())
        desired_target = source_resolved if mode == 'dev' else None
        # Hash the source before staging the runtime: a digest failure must not
        # leave an orphan runtime stage (the try/finally below starts later).
        desired_digest = None if mode == 'dev' else tree_digest(source_skill)
        runtime_plan = _prepare_runtime(paths, pins, req_path, existing, installation_id, child_env)
        runtime_stage: Path | None = runtime_plan['stage']
        skill_stage: Path | None = None
        applied: list[dict] = []
        config_created = False
        try:
            if not _desired_skill_present(paths, skill_kind, desired_target, desired_digest):
                skill_stage = _stage_skill(paths, skill_kind, source_skill, token)
            now = _utc_now()
            source_commit = _git_commit(repo_path, child_env)
            desired = _build_manifest(
                paths, mode=mode, source_skill=source_skill, source_digest=desired_digest,
                runtime_plan=runtime_plan, pins=pins, req_path=req_path, req_digest=req_digest,
                host_check=host_check, source_commit=source_commit,
                installation_id=installation_id,
                installed_at=(existing['installed_at'] if existing is not None else now),
                updated_at=(existing['updated_at'] if existing is not None else now))
            if existing is not None and existing == desired and runtime_stage is None and skill_stage is None:
                return {
                    'status': 'unchanged', 'manifest': existing,
                    'message': (f'{SKILL_NAME} {mode} installation for {paths.target} is already up to date; '
                                'no changes were made'),
                }
            desired['updated_at'] = now
            if not os.path.lexists(paths.config):
                try:
                    paths.config.mkdir(mode=0o700)
                    config_created = True
                except OSError as error:
                    raise InstallerError(f'cannot create user config directory {paths.config}: {error}') from error
            try:
                if runtime_stage is not None:
                    swap = _swap_staged(runtime_stage, paths.runtime, f'{RUNTIME_VENV_NAME}.backup-')
                    applied.append(swap)
                if skill_stage is not None:
                    swap = _swap_staged(skill_stage, paths.target, '.rtc-backup-')
                    applied.append(swap)
                _write_manifest_atomic(paths.manifest, desired)
            except Exception as error:
                rollback_errors: list[str] = []
                for swap in reversed(applied):
                    try:
                        _rollback_swap(swap)
                    except Exception as rollback_error:  # pragma: no cover - defensive
                        rollback_errors.append(str(rollback_error))
                if config_created:
                    try:
                        paths.config.rmdir()
                    except OSError:
                        pass
                message = f'installation failed: {error}'
                if rollback_errors:
                    message += '; rollback errors: ' + '; '.join(rollback_errors)
                else:
                    message += '; previous installation was restored'
                raise InstallerError(message) from error
            # Committed: remove the backups of the previous owned files.
            cleanup_warnings: list[str] = []
            for swap in applied:
                backup = swap['backup']
                if backup is not None and os.path.lexists(backup):
                    try:
                        _remove_path(backup)
                    except OSError as cleanup_error:  # pragma: no cover - defensive
                        cleanup_warnings.append(f'{backup}: {cleanup_error}')
            message = (
                f'installed {SKILL_NAME} for dsh ({mode}) at {paths.target}; '
                f'runtime backend {desired["runtime_backend"]} with Python {desired["python_version"]} at '
                f'{paths.runtime}; manifest {paths.manifest}')
            if cleanup_warnings:
                message += '; warnings: ' + '; '.join(cleanup_warnings)
            return {'status': 'installed', 'manifest': desired, 'message': message}
        finally:
            for stage in (runtime_stage, skill_stage):
                if stage is not None and os.path.lexists(stage):
                    try:
                        _remove_path(stage)
                    except OSError:  # pragma: no cover - defensive
                        pass


def uninstall(*, home: str | os.PathLike[str] | None = None,
              repo: str | os.PathLike[str] | None = None,
              platform: str = 'dsh',
              platform_dir: str | os.PathLike[str] | None = None,
              env: Mapping[str, str] | None = None) -> dict:
    """Remove only targets recorded as owned and unmodified. Preserve config/history."""
    env = os.environ if env is None else env
    home_path, home_explicit = _resolve_home(home, env)
    repo_path = _resolve_repo(repo) if repo is not None else _default_repo()
    paths = _build_paths(home_path, home_explicit, repo_path, platform, platform_dir, env)
    # Read-only early absence check: a no-op uninstall must not create the
    # state directory or install.lock.  Only validate existing state layout
    # when it is present.
    if not os.path.lexists(paths.manifest):
        if os.path.lexists(paths.state):
            info = paths.state.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise InstallerError(
                    f'refusing to use state directory {paths.state}: not a plain directory')
        if os.path.lexists(paths.target):
            raise InstallerError(
                f'refusing to remove {paths.target}: no install manifest records it as owned; '
                'it was left untouched')
        return {'removed': [], 'message': f'nothing to uninstall: no install manifest at {paths.manifest}'}
    with _lock(paths.state, paths.lock):
        manifest = _load_manifest(paths)
        if manifest is None:
            if os.path.lexists(paths.target):
                raise InstallerError(
                    f'refusing to remove {paths.target}: no install manifest records it as owned; '
                    'it was left untouched')
            return {'removed': [], 'message': f'nothing to uninstall: no install manifest at {paths.manifest}'}
        _validate_manifest(manifest, paths)
        remove_skill = False
        if os.path.lexists(paths.target):
            _validate_existing_skill(paths, manifest)
            remove_skill = True
        remove_runtime = False
        if manifest['runtime']['owned'] and os.path.lexists(paths.runtime):
            _validate_runtime_ownership(paths, manifest)
            remove_runtime = True
        token = _token()
        moved: list[tuple[Path, Path]] = []
        try:
            if remove_skill:
                trash = paths.target.parent / f'.rtc-remove-{token}'
                os.replace(paths.target, trash)
                moved.append((paths.target, trash))
            if remove_runtime:
                trash = paths.runtime.parent / f'{RUNTIME_VENV_NAME}.remove-{token}'
                os.replace(paths.runtime, trash)
                moved.append((paths.runtime, trash))
            os.unlink(paths.manifest)
        except Exception as error:
            for original, trash in reversed(moved):
                if os.path.lexists(trash) and not os.path.lexists(original):
                    try:
                        os.replace(trash, original)
                    except OSError:  # pragma: no cover - defensive
                        pass
            raise InstallerError(f'uninstall failed: {error}; owned paths were restored') from error
        removed: list[str] = []
        warnings: list[str] = []
        for original, trash in moved:
            removed.append(str(original))
            try:
                _remove_path(trash)
            except OSError as error:  # pragma: no cover - defensive
                warnings.append(f'could not finish removing {original} (left at {trash}): {error}')
        message = (
            'uninstalled owned paths: ' + (', '.join(removed) if removed else '(none present)') +
            f'; preserved user config {paths.config} and any project histories')
        if warnings:
            message += '; warnings: ' + '; '.join(warnings)
        return {'removed': removed, 'message': message}


def doctor(*, home: str | os.PathLike[str] | None = None,
           repo: str | os.PathLike[str] | None = None,
           platform: str = 'dsh',
           platform_dir: str | os.PathLike[str] | None = None,
           env: Mapping[str, str] | None = None) -> dict:
    """Read-only health report. Does not write, lock, launch DSH or load its profile."""
    env = os.environ if env is None else env
    checks: list[dict] = []
    host_loaded = {
        'status': 'not_verified',
        'reason': ('doctor checks files on disk only; it never launches DSH or queries a running DSH session, '
                   'so whether the host has actually loaded this skill is not verified'),
    }

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({'name': name, 'ok': bool(ok), 'detail': str(detail)})

    def finish(home_path: Path | None) -> dict:
        return {
            'healthy': bool(checks) and all(check['ok'] for check in checks),
            'platform': platform,
            'home': str(home_path) if home_path is not None else None,
            'checks': checks,
            'host_loaded': host_loaded,
        }

    try:
        home_path, home_explicit = _resolve_home(home, env)
    except InstallerError as error:
        add('home', False, str(error))
        return finish(None)
    try:
        repo_path = _resolve_repo(repo) if repo is not None else _default_repo()
        paths = _build_paths(home_path, home_explicit, repo_path, platform, platform_dir, env)
        try:
            host_check = dsh.inspect_host(paths.platform, env)
            add('host.adaptation', True,
                f'adapted for DSH {dsh.VERIFIED_DSH_VERSION}; discovery: {dsh.DISCOVERY_SUMMARY}; '
                f'version source: {host_check.get("version_source")}')
        except PlatformError as error:
            add('host.adaptation', False, error.message)
            return finish(home_path)
        try:
            manifest = _load_manifest(paths)
            if manifest is None:
                raise InstallerError(
                    f'no install manifest at {paths.manifest}; nothing is installed for {home_path}. '
                    'Run ./install.sh --platform dsh [--dev].')
            _validate_manifest(manifest, paths)
        except InstallerError as error:
            add('manifest', False, str(error))
            return finish(home_path)
        add('manifest', True,
            f'schema_version {manifest["schema_version"]}; mode {manifest["mode"]}; '
            f'installed_at {manifest["installed_at"]}; updated_at {manifest["updated_at"]}')
    except InstallerError as error:
        add('manifest', False, str(error))
        return finish(home_path)

    if manifest['runtime']['owned']:
        if not os.path.lexists(paths.runtime):
            add('runtime.ownership', False, f'owned runtime is missing: {paths.runtime}')
        else:
            try:
                _validate_runtime_ownership(paths, manifest)
            except (InstallerError, OSError) as error:
                add('runtime.ownership', False, str(error))
            else:
                add('runtime.ownership', True,
                    'runtime ownership marker matches the manifest installation id')
    else:
        add('runtime.ownership', True,
            'runtime predates this installer and is not owned; it is reused read-only and preserved by uninstall')

    target = paths.target
    skill_problems: list[str] = []
    try:
        if manifest['mode'] == 'dev':
            if not target.is_symlink():
                skill_problems.append(f'{target} is not the symlinked directory recorded in the manifest')
            else:
                actual = os.readlink(target)
                if actual != manifest['skill_target']:
                    skill_problems.append(
                        f'symlink target {actual!r} does not match recorded {manifest["skill_target"]!r}')
                elif not target.exists():
                    skill_problems.append(f'symlink target {actual!r} is dangling (repository/skill source missing)')
                elif not (target / 'SKILL.md').is_file():
                    skill_problems.append(f'{target}/SKILL.md is missing')
                else:
                    add('skill.registration', True,
                        f'dev symlink {target} -> {actual}; files are available on disk')
        else:
            if target.is_symlink() or not target.is_dir():
                skill_problems.append(f'{target} is not the directory copy recorded in the manifest')
            else:
                actual_digest = tree_digest(target)
                if actual_digest != manifest['skill_digest']:
                    skill_problems.append(
                        f'copied skill tree was modified (digest {actual_digest} != manifest {manifest["skill_digest"]})')
                elif not (target / 'SKILL.md').is_file():
                    skill_problems.append(f'{target}/SKILL.md is missing')
                else:
                    add('skill.registration', True,
                        f'formal copy {target} matches recorded digest {actual_digest}; files are available on disk')
    except (OSError, InstallerError) as error:
        skill_problems.append(str(error))
    if skill_problems:
        add('skill.registration', False, '; '.join(skill_problems))

    manifest_pins = [(item['name'], item['version']) for item in manifest['runtime']['requirements']]
    try:
        repo_pins, _req_path, _digest = _read_requirements(paths.repo)
        if [(name.lower(), version) for name, version in repo_pins] != [
                (name.lower(), version) for name, version in manifest_pins]:
            add('requirements.pins', False,
                f'repository requirements.txt pins {repo_pins} differ from installed runtime pins {manifest_pins}; '
                'rerun ./install.sh to upgrade the runtime')
        else:
            add('requirements.pins', True,
                'repository requirements are exact pins matching the installed runtime: ' +
                ', '.join(f'{name}=={version}' for name, version in manifest_pins))
    except InstallerError as error:
        add('requirements.pins', False, str(error))

    child_env = _child_env(env, home_path)
    runtime = paths.runtime
    runtime_python = runtime / 'bin/python'
    probe = None
    probe_error = None
    runtime_basic_problem = None
    try:
        if runtime.is_symlink() or not runtime.is_dir():
            runtime_basic_problem = f'recorded runtime directory is missing or not a real directory: {runtime}'
        elif runtime_python.is_symlink() and not runtime_python.exists():
            runtime_basic_problem = f'runtime interpreter symlink is dangling: {runtime_python}'
        elif not runtime_python.is_file():
            runtime_basic_problem = f'runtime interpreter is missing: {runtime_python}'
        elif not os.access(runtime_python, os.X_OK):
            runtime_basic_problem = f'runtime interpreter is not executable: {runtime_python}'
        else:
            probe = _run_skill_probe(
                runtime_python, target, manifest_pins, child_env, cwd=paths.repo)
    except (_ProbeFailure, OSError, InstallerError) as error:
        probe_error = str(error)
    if runtime_basic_problem is not None:
        add('runtime.python', False, runtime_basic_problem)
    elif probe is None:
        add('runtime.python', False, f'runtime interpreter probe failed: {probe_error}')
    else:
        version_info = tuple(probe.get('version_info') or ())
        problems = []
        actual_backend = probe.get('backend')
        recorded_backend = manifest['runtime_backend']
        if len(version_info) < 2 or version_info[:2] < MIN_PYTHON:
            problems.append(f'Python {probe.get("version")} is older than 3.11')
        if probe.get('version') != manifest['python_version']:
            problems.append(
                f'probed Python {probe.get("version")} does not match manifest record '
                f'{manifest["python_version"]}')
        if actual_backend not in ('uv', 'venv'):
            problems.append(
                f'probed runtime backend could not be verified from {runtime / "pyvenv.cfg"} '
                f'(found {actual_backend!r}); manifest records {recorded_backend}')
        elif actual_backend != recorded_backend:
            problems.append(
                f'probed runtime backend {actual_backend} does not match manifest record {recorded_backend}')
        if not probe.get('prefix') or probe.get('prefix') == probe.get('base_prefix'):
            problems.append('recorded interpreter is not a virtual environment')
        if problems:
            add('runtime.python', False, '; '.join(problems))
        else:
            add('runtime.python', True,
                f'Python {probe["version"]} at {runtime_python} (venv prefix {probe["prefix"]})')
        if actual_backend not in ('uv', 'venv'):
            add('runtime.backend', False,
                f'probed runtime backend could not be verified from {runtime / "pyvenv.cfg"} '
                f'(found {actual_backend!r}); manifest records {recorded_backend}')
        elif actual_backend != recorded_backend:
            add('runtime.backend', False,
                f'probed runtime backend {actual_backend} does not match manifest record {recorded_backend}')
        else:
            add('runtime.backend', True,
                f'probed runtime backend {actual_backend} matches manifest record {recorded_backend}')

    if probe is None:
        detail = f'runtime unavailable or probe failed: {runtime_basic_problem or probe_error}'
        add('runtime.packages', False, detail)
        add('runtime.backend', False, detail)
        add('cli.import', False, detail)
        add('skill.schemas', False, detail)
        add('skill.templates', False, detail)
        add('skill.config', False, detail)
    else:
        package_problems = list(probe.get('package_errors', []))
        prefix_raw = probe.get('prefix')
        prefix_path = Path(str(prefix_raw)).resolve() if prefix_raw else None
        for module, item in probe.get('imports', {}).items():
            if not item.get('ok'):
                package_problems.append(f'import {module}: {item.get("error")}')
                continue
            origin_raw = probe.get('origins', {}).get(module)
            if not origin_raw:
                package_problems.append(f'import {module} has no recorded runtime origin')
                continue
            origin = Path(str(origin_raw)).resolve()
            if prefix_path is None:
                package_problems.append(f'import {module} has no runtime prefix to verify: {origin}')
                continue
            try:
                origin.relative_to(prefix_path)
            except ValueError:
                package_problems.append(
                    f'import {module} resolved outside the runtime prefix {prefix_path}: {origin}')
        package_summary = ', '.join(
            f'{name}=={item.get("actual")}' for name, item in probe.get('packages', {}).items())
        add('runtime.packages', not package_problems,
            (f'pinned packages installed and importable: {package_summary}; imports ' +
             ', '.join(sorted(probe.get('imports', {}))) + ' ok')
            if not package_problems else '; '.join(package_problems))
        cli = probe.get('cli', {})
        cli_errors = list(cli.get('errors', []))
        add('cli.import', bool(cli.get('ok')) and not cli_errors,
            (f'imported {len(cli.get("modules", []))} installed modules from {target / "scripts"}: ' +
             ', '.join(cli.get('modules', []))) if not cli_errors else '; '.join(cli_errors))
        schemas = probe.get('schemas', {})
        present_schemas = list(schemas.get('present', []))
        missing_schemas = [name for name in _REQUIRED_SCHEMAS if name not in present_schemas]
        schema_errors = list(schemas.get('errors', []))
        if missing_schemas:
            schema_errors.append('missing required schemas: ' + ', '.join(missing_schemas))
        add('skill.schemas', bool(schemas.get('ok')) and not missing_schemas and not schema_errors,
            (f'validated {len(present_schemas)} JSON Schemas: ' + ', '.join(present_schemas))
            if not schema_errors else '; '.join(schema_errors))
        templates = probe.get('templates', {})
        present_templates = list(templates.get('present', []))
        missing_templates = list(templates.get('missing', []))
        add('skill.templates', bool(templates.get('ok')) and not missing_templates,
            (f'templates present and non-empty: {", ".join(present_templates)}')
            if not missing_templates else 'missing templates: ' + ', '.join(missing_templates))
        config = probe.get('config', {})
        add('skill.config', bool(config.get('ok')),
            (f'parsed YAML defaults at {config.get("path")}')
            if config.get('ok') else f'config check failed: {config.get("error")}')
    return finish(home_path)


def render_doctor(report: dict) -> str:
    lines = [
        f'Report-to-Crash-Verify doctor: platform {report["platform"]}',
        f'home: {report["home"]}',
    ]
    for check in report['checks']:
        status = 'OK' if check['ok'] else 'FAIL'
        lines.append(f'{status}  {check["name"]}: {check["detail"]}')
    attached = any(check['name'] == 'skill.registration' and check['ok'] for check in report['checks'])
    lines.append('Files available: ' + ('yes' if attached else 'no'))
    lines.append('Host loaded: NOT VERIFIED — doctor checks files on disk only; it never launches DSH, '
                 'so whether a running host session actually loaded this skill was not verified.')
    lines.append('doctor: ' + ('healthy' if report['healthy'] else 'unhealthy'))
    return '\n'.join(lines)


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def _parser(command: str, prog: str):
    import argparse
    description = (
        'Install or upgrade the Report-to-Crash-Verify Skill and its isolated runtime.'
        if command == 'install' else
        'Remove only the owned Skill target and installer-owned runtime; preserve user config/history.')
    examples = (
        '  ./install.sh --platform dsh --dev      # development: symlink the whole skill directory\n'
        '  ./install.sh --platform dsh            # formal: copy the skill directory atomically\n'
        '  ./install.sh --doctor [--json]         # read-only checks; never launches DSH\n'
        '  ./uninstall.sh --platform dsh          # remove owned files only'
        if command == 'install' else
        '  ./uninstall.sh --platform dsh\n'
        '  ./uninstall.sh --platform dsh --platform-dir DIR --home HOME'
    )
    parser = argparse.ArgumentParser(
        prog=prog, description=description, epilog='Examples:\n' + examples,
        formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    parser.add_argument('--platform', default='dsh', metavar='NAME',
                        help='host platform (only dsh is verified; default: dsh)')
    if command == 'install':
        parser.add_argument('--dev', action='store_true',
                            help='development mode: symlink the entire skill directory to this repository')
        parser.add_argument('--doctor', action='store_true',
                            help='read-only health check; exits nonzero when unhealthy; never launches DSH')
    parser.add_argument('--json', action='store_true',
                        help='with --doctor: print one machine-readable JSON report')
    parser.add_argument('--home', metavar='DIR', default=None,
                        help='user HOME for runtime/config/manifest and default platform root (default: $HOME)')
    parser.add_argument('--repo', metavar='DIR', default=None,
                        help='repository checkout containing skills/report-to-crash-verify (default: this checkout)')
    parser.add_argument('--platform-dir', metavar='DIR', default=None,
                        help='override platform skill registration root (DSH default: $DSH_HOME/skills or ~/.dsh/skills)')
    return parser


def main(argv: Sequence[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    command = 'install'
    prog = 'install.sh'
    if arguments and arguments[0] == 'uninstall':
        command = 'uninstall'
        prog = 'uninstall.sh'
        arguments = arguments[1:]
    parser = _parser(command, prog)
    namespace = parser.parse_args(arguments)
    env = os.environ if env is None else env
    try:
        if namespace.platform != 'dsh':
            supported = ', '.join(_platforms.SUPPORTED_PLATFORMS)
            raise UsageError(
                f'unsupported platform {namespace.platform!r}; supported platforms: {supported}. '
                'Claude Code and Codex are not claimed compatible by this release.')
        if command == 'uninstall':
            if getattr(namespace, 'doctor', False) or getattr(namespace, 'dev', False):
                raise UsageError('uninstall.sh does not accept --doctor or --dev')
            outcome = uninstall(
                home=namespace.home, repo=namespace.repo, platform=namespace.platform,
                platform_dir=namespace.platform_dir, env=env)
            print(outcome['message'])
            return 0
        if namespace.doctor and namespace.dev:
            raise UsageError('--doctor is read-only and cannot be combined with --dev')
        if namespace.doctor:
            report = doctor(
                home=namespace.home, repo=namespace.repo, platform=namespace.platform,
                platform_dir=namespace.platform_dir, env=env)
            if namespace.json:
                print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
            else:
                print(render_doctor(report))
            return 0 if report['healthy'] else 1
        outcome = install(
            home=namespace.home, repo=namespace.repo, dev=namespace.dev,
            platform=namespace.platform, platform_dir=namespace.platform_dir, env=env)
        if namespace.json:
            print(json.dumps(outcome['manifest'], ensure_ascii=False, indent=2, sort_keys=True))
        else:
            print(outcome['message'])
        return 0
    except InstallerError as error:
        print(f'error: {error.message}', file=sys.stderr)
        return error.exit_code


if __name__ == '__main__':
    raise SystemExit(main())
